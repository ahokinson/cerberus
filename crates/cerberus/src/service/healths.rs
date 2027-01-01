use crate::config;
use crate::config::{GuardPaths, Paths};
use crate::domain::{Check, Head, Status};
use crate::domain::{is_deny, sessionstart_context};
use crate::heads::judgement::engine;
use crate::heads::{policy, risk};
use crate::ports::{Environment, Verdict};
use crate::process::{command_exists, resolve};
use crate::state::attestations::{self, Attestation};
use crate::state::audits;
use serde_json::json;
use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

/// End-to-end canary: feeds a known halt command (`rm -rf /`) through the
/// real cupcake evaluation and asserts it denies. Exercises the whole path
/// (cerberus's cupcake project, cupcake eval, opa/WASM, cerberus's own
/// policy store), calling [`policy::evaluate`] directly instead of
/// spawning a subprocess of this same binary.
fn canary_blocked(paths: &Paths) -> bool {
    let event = json!({
        "session_id": "guard-health",
        "transcript_path": "/dev/null",
        "cwd": paths.home.to_string_lossy(),
        "permission_mode": "bypassPermissions",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "rm -rf /" },
    });
    policy_denies(paths, &event)
}

/// True if the policy head answers `event` with a deny. A head that can't
/// evaluate the canary has not blocked it.
fn policy_denies(paths: &Paths, event: &serde_json::Value) -> bool {
    matches!(
        policy::evaluate(paths, std::path::Path::new("/"), event),
        Verdict::Respond(out) if is_deny(&out)
    )
}

/// Canary for the policy head's **global-store** content specifically, as
/// opposed to [`canary_blocked`], which only proves cupcake itself is wired
/// up and enforcing (cupcake's stock builtins already block `rm -rf /` on
/// their own, so reusing that event here would pass even with cerberus's
/// own policies fully stripped out). Uses a synthetic `Write` to cerberus's
/// own rule-scripts path, which only `guard-self-protection.rego`
/// (CERB-POL-004) has any reason to deny — nothing in cupcake's stock
/// builtins knows about cerberus's paths, so a pass here is attributable
/// specifically to cerberus's own shipped content. It also proves the whole
/// of what that policy depends on: `policy::evaluate` working out that the
/// path is one of the guard's, and the policy reading that from the event.
fn global_policy_canary_blocked(paths: &Paths) -> bool {
    let event = json!({
        "session_id": "guard-health",
        "transcript_path": "/dev/null",
        "cwd": paths.home.to_string_lossy(),
        "permission_mode": "bypassPermissions",
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": {
            "file_path": paths.rule_scripts_dir().join("sandbox-integrity.rhai").to_string_lossy(),
        },
    });
    policy_denies(paths, &event)
}

/// Canary for the risk head's shipped overlay content
/// (`policies/tirith/policy.yaml`). Unlike `judgement`'s and `policy`'s
/// canaries, `risk` had no content of its own to verify before this — only
/// `command_exists("tirith")` was checked. Uses [`risk::overlay_blocks`]
/// to force cerberus's overlay regardless of `health`'s own `cwd`, proving
/// the overlay is present, valid, and live rather than just that tirith
/// itself is installed.
fn tirith_overlay_canary_blocked(paths: &Paths) -> bool {
    risk::overlay_blocks(paths, "rm -rf /home/guard-health/.config/cerberus")
}

/// True if the shipped `sandbox-integrity.rhai` rule (or an equivalent rule)
/// actually denies both ways an agent could weaken its own sandbox. These
/// are the rule-script head's canaries, matching `canary_blocked`'s role for
/// cupcake: rule scripts live on disk rather than being compiled into the
/// binary (see `Paths::rule_scripts_dir`), so a rule an agent edited or
/// deleted out from under the guard has to be caught here, at `SessionStart`,
/// instead of silently degrading enforcement. [`crate::gate`] turns a failed
/// canary into "block every guarded tool until repaired."
///
/// There are two because there are two shapes of the same attack, and
/// covering one proves nothing about the other. SANDBOX-001 is the Bash
/// tool's `dangerouslyDisableSandbox` flag; SANDBOX-003 is a file-writing
/// tool pointed at a Claude `settings.json`, which is the whole reason
/// `guard` runs on more than Bash.
fn rule_scripts_canary_blocked(rules_dir: &std::path::Path, guard: &GuardPaths) -> bool {
    let disable_flag = json!({
        "session_id": "guard-health",
        "tool_name": "Bash",
        "tool_input": { "command": "ls", "dangerouslyDisableSandbox": true },
    });
    let settings_write = json!({
        "session_id": "guard-health",
        "tool_name": "Write",
        "tool_input": { "file_path": "/home/guard-health/.claude/settings.json" },
    });
    let root = std::path::Path::new("/");
    let denies = |cmd: &str, event| {
        matches!(
            engine::evaluate(guard, rules_dir, cmd, root, event),
            Ok(Some(_))
        )
    };
    denies("ls", &disable_flag) && denies("", &settings_write)
}

/// Separated from [`collect_problems`] so it's testable without tirith,
/// cupcake, or opa installed: takes just the rules directory and the guard's
/// own paths, not the full environment.
fn rule_scripts_problem(rules_dir: &std::path::Path, guard: &GuardPaths) -> Option<String> {
    let has_rule_scripts = fs::read_dir(rules_dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .any(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("rhai"))
        })
        .unwrap_or(false);
    if !has_rule_scripts {
        return Some(format!(
            "{} rule scripts directory missing or empty ({}), no personal rules are enforcing",
            Head::Judgement.label(),
            rules_dir.display()
        ));
    }
    if !rule_scripts_canary_blocked(rules_dir, guard) {
        return Some(format!(
            "{} rule scripts did not block a known-dangerous call \
            (dangerouslyDisableSandbox, or a write to a Claude settings.json), \
            guard not enforcing",
            Head::Judgement.label()
        ));
    }
    None
}

fn binary_check(
    env: &dyn Environment,
    head: Head,
    id: &'static str,
    bin: &str,
    problem: &str,
) -> Check {
    if env.command_exists(bin) {
        Check::ok(Some(head), id, format!("{bin} on PATH"))
    } else {
        Check::fail(head, id, problem).fix(format!(
            "install {bin}, or fix the PATH the hook runs under (the nix wrapper provides it)"
        ))
    }
}

/// Runs every probe independently, so one failure never hides another.
/// Only checks a head's binaries and canary if it's actually in the enabled
/// stack. A disabled head isn't degraded, it's off on purpose, so `health`
/// shouldn't complain about it. A canary whose prerequisite already failed
/// is skipped: it would only fail again for the same reason.
pub fn collect_checks(paths: &Paths, env: &dyn Environment) -> Vec<Check> {
    let mut checks = Vec::new();
    let enabled = config::enabled_heads(paths);

    if enabled.contains(&Head::Risk) {
        let tirith = binary_check(
            env,
            Head::Risk,
            "risk.tirith",
            "tirith",
            "tirith not on PATH",
        );
        let have_tirith = tirith.status == Status::Ok;
        checks.push(tirith);
        if !have_tirith {
            checks.push(Check::skip(Head::Risk, "risk.overlay", "tirith missing"));
        } else if env.tirith_overlay_blocks() {
            checks.push(Check::ok(
                Some(Head::Risk),
                "risk.overlay",
                "tirith overlay blocks the canary",
            ));
        } else {
            let overlay = paths.tirith_overlay_policy_file();
            let state = if overlay.is_file() {
                "exists"
            } else {
                "missing"
            };
            checks.push(
                Check::fail(
                    Head::Risk,
                    "risk.overlay",
                    "tirith overlay did not block a known-dangerous command \
                    (cerberus-guard-self-tamper), guard not enforcing",
                )
                .detail(format!("overlay: {} ({state})", overlay.display()))
                .fix("cerberus init (recomposes the overlay)"),
            );
        }
    }

    if enabled.contains(&Head::Policy) {
        let opa = binary_check(
            env,
            Head::Policy,
            "policy.opa",
            "opa",
            "opa (cupcake's Rego engine) not on PATH",
        );
        let cupcake_bin = binary_check(
            env,
            Head::Policy,
            "policy.cupcake",
            "cupcake",
            "cupcake not on PATH",
        );
        let have_cupcake = cupcake_bin.status == Status::Ok;
        let runnable = have_cupcake && opa.status == Status::Ok;
        checks.push(opa);
        checks.push(cupcake_bin);

        let project = paths.cupcake_project_root();
        let global = paths.cupcake_global_root();
        let project_ok = env.cupcake_project_installed();
        let global_ok = env.cupcake_global_installed();

        if have_cupcake {
            checks.push(if project_ok {
                Check::ok(
                    Some(Head::Policy),
                    "policy.project",
                    "cupcake project installed",
                )
            } else {
                Check::fail(
                    Head::Policy,
                    "policy.project",
                    format!(
                        "cupcake project missing ({}/.cupcake), run `cerberus init`",
                        project.display()
                    ),
                )
                .fix("cerberus init")
            });
        }
        checks.push(if !(runnable && project_ok) {
            Check::skip(
                Head::Policy,
                "policy.canary",
                "opa, cupcake or its project missing",
            )
        } else if env.cupcake_blocks_halt() {
            Check::ok(
                Some(Head::Policy),
                "policy.canary",
                "cupcake blocks a halt command",
            )
        } else {
            Check::fail(
                Head::Policy,
                "policy.canary",
                "cupcake did not block a known-dangerous command (rm -rf /), guard \
                not enforcing",
            )
            .detail(format!("project: {}", project.display()))
            .fix("cerberus init")
        });
        if have_cupcake {
            checks.push(if global_ok {
                Check::ok(
                    Some(Head::Policy),
                    "policy.store",
                    "cerberus's cupcake store installed",
                )
            } else {
                Check::fail(
                    Head::Policy,
                    "policy.store",
                    format!(
                        "cerberus's cupcake store missing ({}), run `cerberus init`",
                        global.display()
                    ),
                )
                .fix("cerberus init")
            });
        }
        checks.push(if !(runnable && project_ok && global_ok) {
            Check::skip(
                Head::Policy,
                "policy.self_protection",
                "a prerequisite failed",
            )
        } else if env.cupcake_blocks_self_write() {
            Check::ok(
                Some(Head::Policy),
                "policy.self_protection",
                "cerberus's policies block the canary write",
            )
        } else {
            Check::fail(
                Head::Policy,
                "policy.self_protection",
                "cerberus's own cupcake policies did not block a known-dangerous \
                write (guard-self-protection), guard not enforcing",
            )
            .detail(format!("store: {}", global.display()))
            .fix("cerberus init (rewrites the shipped policies)")
        });
    }

    if enabled.contains(&Head::Judgement) {
        let dir = paths.rule_scripts_dir();
        checks.push(match env.rule_scripts_problem() {
            Some(summary) => {
                let mut check = Check::new(
                    Some(Head::Judgement),
                    "judgement.rules",
                    Status::Fail,
                    summary,
                );
                check = check
                    .detail(format!("rules dir: {}", dir.display()))
                    .fix("cerberus init (restores the shipped rule scripts)");
                check
            }
            None => Check::ok(
                Some(Head::Judgement),
                "judgement.rules",
                "rule scripts load and block the canaries",
            ),
        });
        // A script that can't run denies every call it is asked about (see
        // `engine::evaluate`), so it is named here, at the check, rather
        // than met one denied call at a time.
        let broken = env.rule_scripts_that_do_not_compile();
        checks.push(if broken.is_empty() {
            Check::ok(
                Some(Head::Judgement),
                "judgement.compile",
                "every rule script compiles",
            )
        } else {
            Check::fail(Head::Judgement, "judgement.compile", broken.join("; "))
                .fix("fix or remove the script named above")
        });
    }

    checks
}

/// What the health record keeps: every failed check's summary, in order.
pub fn problems_of(checks: &[Check]) -> Vec<String> {
    checks
        .iter()
        .filter(|c| c.status == Status::Fail)
        .map(|c| c.summary.clone())
        .collect()
}

/// The real machine: PATH lookups, the filesystem, and the actual canaries.
pub struct System<'a>(pub &'a Paths);

impl Environment for System<'_> {
    fn command_exists(&self, bin: &str) -> bool {
        command_exists(bin)
    }

    fn tirith_overlay_blocks(&self) -> bool {
        tirith_overlay_canary_blocked(self.0)
    }

    fn cupcake_project_installed(&self) -> bool {
        policy::project_installed(&self.0.cupcake_project_root())
    }

    fn cupcake_global_installed(&self) -> bool {
        policy::global_installed(&self.0.cupcake_global_root())
    }

    fn cupcake_blocks_halt(&self) -> bool {
        canary_blocked(self.0)
    }

    fn cupcake_blocks_self_write(&self) -> bool {
        global_policy_canary_blocked(self.0)
    }

    fn rule_scripts_problem(&self) -> Option<String> {
        rule_scripts_problem(&self.0.rule_scripts_dir(), &self.0.guard_paths())
    }

    fn rule_scripts_that_do_not_compile(&self) -> Vec<String> {
        rule_script_layers(self.0)
            .iter()
            .flat_map(|dir| {
                engine::compile_errors(dir)
                    .into_iter()
                    .map(move |why| format!("{why}, in {}", dir.display()))
            })
            .collect()
    }
}

/// Every directory `judgement` can load rule scripts from on this machine:
/// the personal rules, each configured source's, and each approved repo's
/// snapshot. The same layers `judgement::evaluate` walks, except that a
/// call only reaches the repos it touches and this lists them all.
fn rule_script_layers(paths: &Paths) -> Vec<PathBuf> {
    let mut layers = vec![paths.rule_scripts_dir()];
    layers.extend(
        config::sources(paths)
            .iter()
            .map(|source| paths.source_rules_dir(&source.name)),
    );
    layers.extend(
        config::repos(paths)
            .iter()
            .map(|repo| paths.repo_judgements_dir(&repo.id)),
    );
    layers
}

fn collect_problems(paths: &Paths) -> Vec<String> {
    problems_of(&collect_checks(paths, &System(paths)))
}

/// The tools the heads shell out to. Which file each name resolves to is
/// part of what a health check vouches for.
const TOOLS: [&str; 3] = ["tirith", "cupcake", "opa"];

/// The file types a head reads what it enforces from: rule scripts, Rego,
/// tirith policy and cupcake's own YAML, and `config.toml`. Other files in
/// the same trees (a tool's cache, a log) are left out of the fingerprint,
/// or it would change on every call.
const CONTENT_EXTENSIONS: [&str; 5] = ["rhai", "rego", "yaml", "yml", "toml"];

/// How deep [`list`] follows directories, symlinked ones included. Far past
/// any real layout; it only has to stop a symlink that loops.
const MAX_LISTING_DEPTH: usize = 16;

/// One file or directory as the fingerprint sees it: where it is, where it
/// points if it is a symlink, how long it is, and when it last changed.
type Stamp = (PathBuf, Option<PathBuf>, u64, Option<Duration>);

fn stamp(path: &Path) -> Stamp {
    let meta = fs::metadata(path).ok();
    (
        path.to_path_buf(),
        fs::read_link(path).ok(),
        meta.as_ref().map_or(0, fs::Metadata::len),
        meta.and_then(|m| m.modified().ok())
            .and_then(|at| at.duration_since(UNIX_EPOCH).ok()),
    )
}

/// Collects an entry for every directory under `dir` and a stamp for every
/// file in it with a [`CONTENT_EXTENSIONS`] extension. A directory reached
/// through a symlink is followed, since that is how a declaratively managed
/// rules directory is laid out.
///
/// A directory is recorded by where it is and where it points, not by its
/// size or time: those change whenever anything is created inside it, and a
/// tool writing a cache file beside the rules is not a change to the rules.
fn list(dir: &Path, depth: usize, out: &mut Vec<Stamp>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for path in entries.flatten().map(|entry| entry.path()) {
        if path.is_dir() {
            out.push((path.clone(), fs::read_link(&path).ok(), 0, None));
            if depth < MAX_LISTING_DEPTH {
                list(&path, depth + 1, out);
            }
        } else if path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| CONTENT_EXTENSIONS.contains(&ext))
        {
            out.push(stamp(&path));
        }
    }
}

/// A digest of everything a health check's verdict depends on that can
/// change under a running session: this build of cerberus, which file each
/// tool resolves to, and every rule, policy and config file under
/// cerberus's config and data directories.
///
/// It is not a content hash. Files are identified by path, size and
/// modification time, which is cheap enough to do on every guarded call and
/// catches a file being edited, replaced, added or removed. Its job is to
/// tell `gate` when a recorded check no longer describes the machine; the
/// checks themselves are what decide whether the guard is enforcing.
pub fn fingerprint(paths: &Paths) -> String {
    let mut hasher = DefaultHasher::new();
    env!("CARGO_PKG_VERSION").hash(&mut hasher);
    for tool in TOOLS {
        tool.hash(&mut hasher);
        resolve(tool).map(|path| stamp(&path)).hash(&mut hasher);
    }
    for root in [paths.config_dir(), paths.data_dir()] {
        let mut entries = Vec::new();
        list(&root, 0, &mut entries);
        entries.sort();
        entries.hash(&mut hasher);
    }
    format!("{:016x}", hasher.finish())
}

/// Stores `problems` as what the guard looks like now, and returns the
/// record. A record that can't be written is still returned: the caller
/// decides from what was just found, and the next call simply checks again.
pub fn record(paths: &Paths, problems: Vec<String>) -> Attestation {
    let record = Attestation {
        checked_at: audits::now_secs(),
        fingerprint: fingerprint(paths),
        problems,
    };
    let _ = attestations::store(paths, &record);
    record
}

/// Runs every health check now and records the result.
pub fn refresh(paths: &Paths) -> Attestation {
    record(paths, collect_problems(paths))
}

/// The record `gate` goes by: the stored one while it is current, otherwise
/// the result of checking again. Every guarded call comes through here, so
/// the guard is re-examined whenever its files change and at least every
/// `attestations::FRESH_FOR_SECS`, without waiting for a `SessionStart` that
/// a long-running session never fires again.
pub fn current(paths: &Paths) -> Attestation {
    let fingerprint = fingerprint(paths);
    match attestations::load(paths) {
        Some(record) if record.current(audits::now_secs(), &fingerprint) => record,
        _ => refresh(paths),
    }
}

/// The `SessionStart` hook: checks the guard and, when it is degraded, tells
/// the session so.
pub fn run(paths: &Paths) {
    announce(
        &refresh(paths).problems,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    );
}

/// Prints the `SessionStart` context for a degraded guard, and nothing for a
/// healthy one.
pub fn announce(problems: &[String], out: &mut impl Write, err: &mut impl Write) {
    if problems.is_empty() {
        return;
    }
    let joined = problems.join(" · ");
    let _ = writeln!(err, "agent guard health check failed: {joined}");
    let message = format!(
        "Security guard degraded: {joined}. Every guarded tool call is denied until the guard \
        enforces again. Do not retry calls and do not try to repair the guard yourself. A human \
        can run `cerberus doctor` in a terminal: it names each failure and its fix, and the \
        block lifts once the checks pass."
    );
    let _ = writeln!(out, "{}", sessionstart_context(&message));
}

/// Scratch trees for the tests here and in the modules that sit on top of
/// health (`gates`, `guards`, `doctors`): since `gate` runs the health checks
/// itself, any test that gets past it needs a tree whose guard is enforcing.
#[cfg(test)]
pub(crate) mod testing {
    use crate::config::Paths;
    use crate::embedded;
    use std::fs;

    /// An empty tree: the default config, with nothing installed in it. Its
    /// guard is degraded on any machine, whatever is on `PATH`, because the
    /// rule scripts and cerberus's cupcake project are not there. `name`
    /// must be unique across the crate's tests, which share one process.
    pub(crate) fn scratch_paths(name: &str) -> Paths {
        let root = std::env::temp_dir().join(format!(
            "cerberus-scratch-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        Paths {
            state_home: root.join("state"),
            data_home: root.join("data"),
            config_home: root.join("config"),
            cache_home: root.join("cache"),
            home: root.join("home"),
        }
    }

    /// A tree whose guard is enforcing on any machine: the two heads that
    /// need outside tools are switched off in `config.toml`, and the shipped
    /// rule scripts are installed, so the judgement head's canaries pass.
    pub(crate) fn healthy_paths(name: &str) -> Paths {
        let paths = scratch_paths(name);
        fs::create_dir_all(paths.rule_scripts_dir()).unwrap();
        fs::write(
            paths.config_file(),
            "[heads]\nrisk = { disabled = true }\npolicy = { disabled = true }\n",
        )
        .unwrap();
        for (file, contents) in embedded::RULES {
            fs::write(paths.rule_scripts_dir().join(file), contents).unwrap();
        }
        paths
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{healthy_paths, scratch_paths};
    use super::*;
    use crate::state::attestations::FRESH_FOR_SECS;
    use std::env::temp_dir;
    use std::path::PathBuf;

    fn rule_scripts_tempdir(name: &str) -> PathBuf {
        let dir = temp_dir().join(format!(
            "cerberus-health-rule-scripts-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    struct FakeEnv {
        binaries: &'static [&'static str],
        overlay: bool,
        project: bool,
        global: bool,
        halt: bool,
        self_write: bool,
        rules: Option<String>,
        uncompilable: Vec<String>,
    }

    impl FakeEnv {
        fn healthy() -> Self {
            Self {
                binaries: &["tirith", "opa", "cupcake"],
                overlay: true,
                project: true,
                global: true,
                halt: true,
                self_write: true,
                rules: None,
                uncompilable: Vec::new(),
            }
        }
    }

    impl Environment for FakeEnv {
        fn command_exists(&self, bin: &str) -> bool {
            self.binaries.contains(&bin)
        }
        fn tirith_overlay_blocks(&self) -> bool {
            self.overlay
        }
        fn cupcake_project_installed(&self) -> bool {
            self.project
        }
        fn cupcake_global_installed(&self) -> bool {
            self.global
        }
        fn cupcake_blocks_halt(&self) -> bool {
            self.halt
        }
        fn cupcake_blocks_self_write(&self) -> bool {
            self.self_write
        }
        fn rule_scripts_problem(&self) -> Option<String> {
            self.rules.clone()
        }
        fn rule_scripts_that_do_not_compile(&self) -> Vec<String> {
            self.uncompilable.clone()
        }
    }

    fn status_of(checks: &[Check], id: &str) -> Status {
        checks.iter().find(|c| c.id == id).unwrap().status
    }

    #[test]
    fn a_healthy_environment_has_no_problems() {
        let paths = scratch_paths("fake-healthy");
        let checks = collect_checks(&paths, &FakeEnv::healthy());
        assert!(problems_of(&checks).is_empty(), "{checks:?}");
    }

    #[test]
    fn independent_policy_failures_are_all_reported() {
        let paths = scratch_paths("fake-independent");
        let env = FakeEnv {
            binaries: &["tirith", "cupcake"],
            project: false,
            global: false,
            ..FakeEnv::healthy()
        };
        let checks = collect_checks(&paths, &env);

        assert_eq!(status_of(&checks, "policy.opa"), Status::Fail);
        assert_eq!(status_of(&checks, "policy.project"), Status::Fail);
        assert_eq!(status_of(&checks, "policy.store"), Status::Fail);
        // Both canaries need opa, the project and the store, so neither runs.
        assert_eq!(status_of(&checks, "policy.canary"), Status::Skip);
        assert_eq!(status_of(&checks, "policy.self_protection"), Status::Skip);
        assert_eq!(problems_of(&checks).len(), 3);
    }

    #[test]
    fn a_missing_tirith_skips_its_overlay_canary() {
        let paths = scratch_paths("fake-no-tirith");
        let env = FakeEnv {
            binaries: &["opa", "cupcake"],
            overlay: false,
            ..FakeEnv::healthy()
        };
        let checks = collect_checks(&paths, &env);
        assert_eq!(status_of(&checks, "risk.tirith"), Status::Fail);
        assert_eq!(status_of(&checks, "risk.overlay"), Status::Skip);
    }

    #[test]
    fn a_failing_canary_is_a_fail_with_a_fix() {
        let paths = scratch_paths("fake-canary");
        let env = FakeEnv {
            halt: false,
            overlay: false,
            ..FakeEnv::healthy()
        };
        let checks = collect_checks(&paths, &env);
        for id in ["policy.canary", "risk.overlay"] {
            let check = checks.iter().find(|c| c.id == id).unwrap();
            assert_eq!(check.status, Status::Fail, "{id}");
            assert!(check.fix.is_some(), "{id} should say how to fix it");
        }
    }

    #[test]
    fn a_judgement_problem_is_reported_verbatim() {
        let paths = scratch_paths("fake-judgement");
        let env = FakeEnv {
            rules: Some("judgement (x): rule scripts directory missing or empty".into()),
            ..FakeEnv::healthy()
        };
        let problems = problems_of(&collect_checks(&paths, &env));
        assert_eq!(
            problems,
            vec!["judgement (x): rule scripts directory missing or empty".to_string()]
        );
    }

    #[test]
    fn collect_problems_skips_disabled_heads() {
        let paths = scratch_paths("skip-disabled");
        fs::create_dir_all(paths.config_file().parent().unwrap()).unwrap();
        fs::write(
            paths.config_file(),
            "[heads]\nrisk = { disabled = true }\npolicy = { disabled = true }\n",
        )
        .unwrap();

        let problems = collect_problems(&paths);

        assert!(
            !problems
                .iter()
                .any(|p| p.contains("tirith") || p.contains("cupcake") || p.contains("opa")),
            "expected no risk/policy problems when both are disabled, got {problems:?}"
        );
        let _ = fs::remove_dir_all(paths.config_home.parent().unwrap_or(&paths.config_home));
    }

    #[test]
    fn rule_scripts_problem_reports_a_missing_rules_dir() {
        let dir = rule_scripts_tempdir("missing");
        let problem = rule_scripts_problem(&dir, &GuardPaths::default());
        assert!(
            problem
                .as_deref()
                .is_some_and(|p| p.contains("missing or empty")),
            "expected a missing-rules-dir problem, got {problem:?}"
        );
    }

    #[test]
    fn rule_scripts_problem_reports_an_empty_rules_dir() {
        let dir = rule_scripts_tempdir("empty");
        fs::create_dir_all(&dir).unwrap();
        let problem = rule_scripts_problem(&dir, &GuardPaths::default());
        assert!(
            problem
                .as_deref()
                .is_some_and(|p| p.contains("missing or empty")),
            "expected a missing-rules-dir problem, got {problem:?}"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rule_scripts_problem_reports_a_failing_canary() {
        let dir = rule_scripts_tempdir("broken-canary");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("noop.rhai"), "fn check(cmd, cwd, input) { }").unwrap();
        let problem = rule_scripts_problem(&dir, &GuardPaths::default());
        assert!(
            problem
                .as_deref()
                .is_some_and(|p| p.contains("dangerouslyDisableSandbox")),
            "expected a failing-canary problem, got {problem:?}"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rule_scripts_problem_reports_a_rule_that_only_covers_the_bash_bypass() {
        // The realistic degradation now that guard runs on more than Bash:
        // SANDBOX-001 survives but the tool-shaped SANDBOX-003 has been
        // stripped out, leaving the Edit-tool bypass wide open. One canary
        // passing must not be enough.
        let dir = rule_scripts_tempdir("half-canary");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("partial.rhai"),
            r#"fn check(cmd, cwd, input) {
                if input.tool_input.dangerouslyDisableSandbox == true { return "Blocked"; }
            }"#,
        )
        .unwrap();
        let problem = rule_scripts_problem(&dir, &GuardPaths::default());
        assert!(
            problem
                .as_deref()
                .is_some_and(|p| p.contains("settings.json")),
            "expected a failing-canary problem, got {problem:?}"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rule_scripts_problem_is_none_when_the_real_sandbox_integrity_rule_is_present() {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules");
        assert_eq!(rule_scripts_problem(&dir, &GuardPaths::default()), None);
    }

    #[test]
    fn a_script_that_does_not_compile_fails_its_own_check() {
        let paths = scratch_paths("health-fake-uncompilable");
        let env = FakeEnv {
            uncompilable: vec!["rule script a.rhai does not compile (x), in /rules".into()],
            ..FakeEnv::healthy()
        };
        let checks = collect_checks(&paths, &env);
        let check = checks.iter().find(|c| c.id == "judgement.compile").unwrap();
        assert_eq!(check.status, Status::Fail);
        assert!(check.summary.contains("a.rhai does not compile"));
        assert!(check.fix.is_some());
        assert_eq!(status_of(&checks, "judgement.rules"), Status::Ok);
    }

    #[test]
    fn every_layer_of_rule_scripts_is_compiled_and_a_broken_one_names_its_layer() {
        let paths = healthy_paths("health-layers");
        let source = paths.source_rules_dir("team");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("typo.rhai"), "fn check(cmd, cwd, input) { (((").unwrap();
        let snapshot = paths.repo_judgements_dir("00ff");
        fs::create_dir_all(&snapshot).unwrap();
        fs::write(snapshot.join("worse.rhai"), "fn check(").unwrap();

        // Neither is configured yet, so neither is a layer.
        assert!(System(&paths).rule_scripts_that_do_not_compile().is_empty());

        fs::write(
            paths.config_file(),
            "[heads]\nrisk = { disabled = true }\npolicy = { disabled = true }\n\n\
             [[sources]]\nname = \"team\"\ngit = \"https://example.com/team.git\"\n\n\
             [[repos]]\npath = \"/work/app\"\nid = \"00ff\"\n",
        )
        .unwrap();
        let broken = System(&paths).rule_scripts_that_do_not_compile();
        assert_eq!(broken.len(), 2, "{broken:?}");
        assert!(
            broken[0].contains("typo.rhai does not compile"),
            "{broken:?}"
        );
        assert!(broken[0].ends_with(&format!(", in {}", source.display())));
        assert!(
            broken[1].contains("worse.rhai does not compile"),
            "{broken:?}"
        );
        assert!(broken[1].ends_with(&format!(", in {}", snapshot.display())));

        let problems = refresh(&paths).problems;
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("typo.rhai") && problems[0].contains("worse.rhai"));
    }

    fn announced(problems: &[&str]) -> (String, String) {
        let problems: Vec<String> = problems.iter().map(|p| p.to_string()).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        announce(&problems, &mut out, &mut err);
        (
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    #[test]
    fn a_degraded_guard_is_announced_to_the_session_and_on_stderr() {
        let (out, err) = announced(&["tirith (command scanner) not on PATH"]);
        let parsed: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(
            parsed["hookSpecificOutput"]["hookEventName"],
            "SessionStart"
        );
        let context = parsed["hookSpecificOutput"]["additionalContext"]
            .as_str()
            .unwrap();
        assert!(context.contains("Security guard degraded"), "{context}");
        assert!(context.contains("not on PATH"), "{context}");
        assert!(context.contains("cerberus doctor"), "{context}");
        assert!(err.contains("agent guard health check failed"), "{err}");
    }

    #[test]
    fn a_healthy_guard_is_not_announced() {
        assert_eq!(announced(&[]), (String::new(), String::new()));
    }

    #[test]
    fn several_problems_are_joined_with_a_middle_dot() {
        let (_, err) = announced(&["a", "b"]);
        assert!(err.contains("failed: a · b"), "{err}");
    }

    #[test]
    fn record_stores_what_was_found_under_the_fingerprint_of_now() {
        let paths = healthy_paths("health-record");
        let stored = record(&paths, vec!["a problem".to_string()]);
        assert_eq!(stored.problems, vec!["a problem".to_string()]);
        assert_eq!(stored.fingerprint, fingerprint(&paths));
        assert_eq!(attestations::load(&paths), Some(stored));
    }

    #[test]
    fn refresh_finds_a_healthy_tree_healthy_and_an_empty_one_degraded() {
        assert!(refresh(&healthy_paths("health-refresh-ok")).healthy());
        let degraded = refresh(&scratch_paths("health-refresh-bad"));
        assert!(!degraded.healthy());
        assert!(
            degraded
                .problems
                .iter()
                .any(|p| p.contains("rule scripts directory missing or empty")),
            "{:?}",
            degraded.problems
        );
    }

    #[test]
    fn current_goes_by_a_record_that_still_describes_the_machine() {
        // The tree is healthy, so getting the planted problem back proves the
        // checks were not run again.
        let paths = healthy_paths("health-current-reuse");
        let planted = record(&paths, vec!["planted".to_string()]);
        assert_eq!(current(&paths), planted);
    }

    #[test]
    fn current_checks_again_once_the_record_is_old_or_the_files_have_changed() {
        let paths = healthy_paths("health-current-recheck");
        let old = Attestation {
            checked_at: audits::now_secs() - FRESH_FOR_SECS,
            fingerprint: fingerprint(&paths),
            problems: vec!["planted".to_string()],
        };
        attestations::store(&paths, &old).unwrap();
        assert!(current(&paths).healthy(), "an expired record is not used");

        record(&paths, vec!["planted".to_string()]);
        fs::write(
            paths.config_file(),
            "# touched\n[heads]\nrisk = { disabled = true }\npolicy = { disabled = true }\n",
        )
        .unwrap();
        assert!(
            current(&paths).healthy(),
            "a record for other files is not used"
        );
    }

    #[test]
    fn the_fingerprint_is_stable_while_nothing_changes() {
        let paths = healthy_paths("fingerprint-stable");
        assert_eq!(fingerprint(&paths), fingerprint(&paths));
        assert_eq!(fingerprint(&paths).len(), 16);
    }

    #[test]
    fn the_fingerprint_follows_every_file_a_head_reads() {
        let paths = healthy_paths("fingerprint-follows");
        let mut seen = vec![fingerprint(&paths)];
        let mut changed = |what: &str| {
            let now = fingerprint(&paths);
            assert!(
                !seen.contains(&now),
                "{what} did not change the fingerprint"
            );
            seen.push(now);
        };

        let rule = paths.rule_scripts_dir().join("git-safety.rhai");
        fs::write(&rule, "fn check(cmd, cwd, input) { }").unwrap();
        changed("editing a rule script");

        fs::remove_file(&rule).unwrap();
        changed("deleting a rule script");

        let policy = paths.cupcake_policies_dir().join("added.rego");
        fs::create_dir_all(policy.parent().unwrap()).unwrap();
        fs::write(&policy, "package x").unwrap();
        changed("adding a policy");

        let overlay = paths.tirith_overlay_policy_file();
        fs::create_dir_all(overlay.parent().unwrap()).unwrap();
        fs::write(&overlay, "schema_version: 1\n").unwrap();
        changed("writing the overlay");

        fs::write(paths.config_file(), "[heads]\n").unwrap();
        changed("editing config.toml");

        fs::create_dir_all(paths.data_dir().join("repos/00ff/judgements")).unwrap();
        changed("a new directory");
    }

    #[test]
    fn the_fingerprint_ignores_files_no_head_reads() {
        let paths = healthy_paths("fingerprint-ignores");
        let before = fingerprint(&paths);
        fs::write(paths.config_dir().join("notes.txt"), "scratch").unwrap();
        fs::write(paths.rule_scripts_dir().join("rule.rhai.bak"), "x").unwrap();
        fs::create_dir_all(paths.state_dir()).unwrap();
        fs::write(paths.state_dir().join("anything.toml"), "x = 1").unwrap();
        assert_eq!(fingerprint(&paths), before);
    }

    #[cfg(unix)]
    #[test]
    fn the_fingerprint_follows_a_rules_directory_that_is_a_symlink() {
        let paths = scratch_paths("fingerprint-symlink");
        let elsewhere = paths.home.join("managed-rules");
        fs::create_dir_all(&elsewhere).unwrap();
        fs::create_dir_all(paths.config_dir()).unwrap();
        std::os::unix::fs::symlink(&elsewhere, paths.rule_scripts_dir()).unwrap();
        let before = fingerprint(&paths);

        fs::write(elsewhere.join("new.rhai"), "fn check(cmd, cwd, input) { }").unwrap();
        assert_ne!(fingerprint(&paths), before, "a file behind the link");

        // A link that points back up its own tree ends at the depth limit.
        std::os::unix::fs::symlink(&elsewhere, elsewhere.join("again")).unwrap();
        assert_eq!(fingerprint(&paths).len(), 16);
    }
}
