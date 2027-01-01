pub mod compose;
mod overlay;

pub(crate) use overlay::has_risks;
pub use overlay::{write_repo_overlay, write_tirith_overlay};

use crate::config::Paths;
use crate::domain::{pretooluse_ask, pretooluse_deny, shell_command};
use crate::ports::Verdict;
use crate::process::{HEAD_DEADLINE, command_exists, run_to_exit};
use crate::repos;
use serde::Deserialize;
use serde_json::Value;
use std::path::Path;
use std::process::Command;

const DENY_REASON_FALLBACK: &str = "Blocked by tirith: dangerous command pattern (e.g. \
pipe-to-shell, homograph URL, terminal injection, data exfiltration). Run \
`tirith check -- '<command>'` to see the findings.";

#[derive(Deserialize, Default)]
struct Finding {
    rule_id: Option<String>,
    severity: Option<String>,
    title: Option<String>,
    description: Option<String>,
    /// Which `custom_rules[].id` produced this finding. tirith reports every
    /// custom-rule hit under the generic `rule_id: "custom_rule_match"`, so
    /// this is the only field that attributes one to a specific rule — which
    /// is what [`rules_that_never_fire`] needs.
    custom_rule_id: Option<String>,
}

#[derive(Deserialize, Default)]
struct CheckOutput {
    /// tirith's own word for its verdict. See [`ACTION_ALLOW`].
    action: Option<String>,
    /// A warning tirith's policy says a person has to acknowledge (its
    /// `strict_warn`, approval rules and `warn_ack` overrides). Absent
    /// before tirith 0.5, which is the same as false.
    #[serde(default)]
    requires_approval: bool,
    #[serde(default)]
    findings: Vec<Finding>,
    policy_path_used: Option<String>,
}

/// tirith's exit codes, as its own shell hook reads them: 0 is clean, 1 is a
/// block, 2 is a warning it lets through. Anything else is tirith failing,
/// not tirith answering.
const EXIT_CLEAN: i32 = 0;
const EXIT_BLOCK: i32 = 1;
const EXIT_WARN: i32 = 2;

/// The `action` tirith's JSON carries with each of the two exit codes that
/// let a command through.
const ACTION_ALLOW: &str = "allow";
const ACTION_WARN: &str = "warn";

/// What tirith decided about one command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answer {
    /// Clean, or a warning tirith lets through.
    Allow,
    /// A warning its policy wants a person to acknowledge.
    Ask,
    Block,
}

/// What one `tirith check` said.
struct Checked {
    answer: Answer,
    /// What it found, for a block or an ask. Empty for an allow.
    findings: Vec<Finding>,
    policy_path_used: Option<String>,
}

impl Checked {
    fn blocked(&self) -> bool {
        self.answer == Answer::Block
    }
}

/// Reads one `tirith check` result from its exit code and what it printed.
/// `Err` means there is no verdict at all, which the caller must not read
/// as an allow.
///
/// The exit code is the verdict, and for anything but a block the JSON has
/// to say the same thing. tirith exits 2 for a warning, and also, since
/// 0.5, for a command line it cannot parse, with nothing on stdout. Going
/// by the code alone, an option this passes that some later tirith no
/// longer knows would turn every check into "warned, let it through", with
/// nothing anywhere to say so.
///
/// A block needs no second opinion. It denies with or without the JSON;
/// when that is missing or unparsable, [`DENY_REASON_FALLBACK`] stands in
/// for the findings.
fn read_verdict(code: i32, stdout: &str) -> Result<Checked, String> {
    let parsed = serde_json::from_str::<CheckOutput>(stdout).unwrap_or_default();
    let answer = match (code, parsed.action.as_deref()) {
        (EXIT_BLOCK, _) => Answer::Block,
        (EXIT_CLEAN, Some(ACTION_ALLOW)) => Answer::Allow,
        (EXIT_WARN, Some(ACTION_WARN)) if parsed.requires_approval => Answer::Ask,
        (EXIT_WARN, Some(ACTION_WARN)) => Answer::Allow,
        (EXIT_CLEAN | EXIT_WARN, _) => {
            return Err(format!(
                "tirith exited with code {code} and did not print the verdict that goes with it"
            ));
        }
        (code, _) => return Err(format!("tirith exited with an unexpected code ({code})")),
    };
    Ok(Checked {
        answer,
        findings: match answer {
            Answer::Allow => Vec::new(),
            Answer::Ask | Answer::Block => parsed.findings,
        },
        policy_path_used: parsed.policy_path_used,
    })
}

/// True for an environment variable tirith reads its behavior from:
/// `TIRITH` itself (`TIRITH=0` asks it to skip the check), everything under
/// `TIRITH_` (`TIRITH_FAIL_OPEN`, `TIRITH_DEFER`, `TIRITH_OFFLINE`, and so
/// on), and the `_TIRITH_` ones its shell hooks pass along.
fn steers_tirith(name: &str) -> bool {
    name == "TIRITH" || name.starts_with("TIRITH_") || name.starts_with("_TIRITH_")
}

/// Runs `tirith check` on one command and reads the verdict
/// ([`read_verdict`]). `Err` also covers a tirith that would not start, ran
/// past its deadline, or died on a signal.
///
/// `--format json` is what makes the verdict checkable, and lets a deny
/// carry tirith's actual finding text instead of telling the user to go run
/// `tirith check` themselves. `--no-daemon` keeps the analysis in this
/// process, under this environment and this policy root, so a verdict never
/// depends on a tirith daemon that happens to be running.
///
/// tirith reads its behavior from environment variables as well as from its
/// policy ([`steers_tirith`]). Whatever the harness's environment carries is
/// stripped here, so the only one this call honors is the
/// `TIRITH_POLICY_ROOT` set below.
///
/// `policy_root_override`, when set, is applied via `TIRITH_POLICY_ROOT` on
/// this specific subprocess call only — never the user's own shell or
/// environment — so cerberus's overlay policy never leaks outside the one
/// `tirith check` invocation it's meant for. `TIRITH_POLICY_ROOT` was
/// confirmed against the real binary to take full precedence over a policy
/// tirith would otherwise discover on its own (a repo's `.tirith/policy.yaml`,
/// say): the scope becomes `org` with nothing neutralized. That is the
/// point. cerberus owns what its risk head enforces.
fn check(cmd: &str, policy_root_override: Option<&Path>) -> Result<Checked, String> {
    let mut command = Command::new("tirith");
    command.args([
        "check",
        "--non-interactive",
        "--no-daemon",
        "--format",
        "json",
        "--",
        cmd,
    ]);
    for (name, _) in std::env::vars_os() {
        if steers_tirith(&name.to_string_lossy()) {
            command.env_remove(name);
        }
    }
    if let Some(root) = policy_root_override {
        command.env("TIRITH_POLICY_ROOT", root);
    }
    let (code, stdout) = run_to_exit("tirith", command, None, HEAD_DEADLINE)?;
    read_verdict(code, &stdout)
}

/// Runs `check` against `root` and, if tirith's own report shows the
/// override didn't actually apply (`policy_path_used` isn't
/// `tirith_overlay_policy_file`), self-heals by recomposing the overlay (see
/// [`compose`]) and retries once. The case this was written for: tirith
/// before 0.4 reports `NotRegularFile` for a policy file that's a symlink,
/// e.g. one deployed via a nix-store symlink, and silently falls back to
/// "fail-closed", its own built-ins only, dropping every custom rule with no
/// error at guard time. From 0.4 on it reads such a link, and there is
/// nothing to heal. Still not applied after that just returns what `check` gave: an
/// overlay tirith won't read is `health`'s to report, not a reason to deny
/// this one call. A `check` that gives no verdict at all is passed up as
/// `Err`.
///
/// Recomposing rather than rewriting a fixed blob is load-bearing: the file
/// this repairs to must be the one `init` would write, fragments and
/// sources included, or a self-heal would silently strip a team's injected
/// rules for the rest of the session.
///
/// `repo` is the id of an approved repo that ships `risks/`, whose overlay
/// is used in place of the machine's; `None` is the machine overlay.
fn check_with_overlay(cmd: &str, paths: &Paths, repo: Option<&str>) -> Result<Checked, String> {
    let (root, overlay_file) = match repo {
        Some(id) => {
            let root = paths.tirith_repo_overlay_root(id);
            let file = root.join(".tirith/policy.yaml");
            (root, file)
        }
        None => (
            paths.tirith_overlay_root(),
            paths.tirith_overlay_policy_file(),
        ),
    };
    let first = check(cmd, Some(&root))?;
    if first.policy_path_used.as_deref() == Some(overlay_file.to_string_lossy().as_ref()) {
        return Ok(first);
    }
    let healed = match repo {
        Some(id) => write_repo_overlay(paths, id).is_ok(),
        None => write_tirith_overlay(paths).is_ok(),
    };
    if !healed {
        return Ok(first);
    }
    check(cmd, Some(&root))
}

fn format_finding(finding: &Finding) -> String {
    let title = finding
        .title
        .as_deref()
        .unwrap_or("dangerous command pattern");
    let mut segment = match finding.severity.as_deref() {
        Some(severity) => format!("[{severity}] {title}"),
        None => title.to_string(),
    };
    if let Some(description) = finding.description.as_deref() {
        let normalized = description.split_whitespace().collect::<Vec<_>>().join(" ");
        if !normalized.is_empty() {
            segment.push_str(" — ");
            segment.push_str(&normalized);
        }
    }
    // The generic id says nothing about which custom rule fired, so prefer
    // the specific one. Tagged so the audit log can recover it from the reason.
    if let Some(id) = finding
        .custom_rule_id
        .as_deref()
        .or(finding.rule_id.as_deref())
    {
        segment.push_str(&format!(" (rule: {id})"));
    }
    segment
}

/// Every finding, one after the other. `None` when there are none.
fn describe(findings: &[Finding]) -> Option<String> {
    let segments: Vec<String> = findings.iter().map(format_finding).collect();
    Some(segments.join(" | ")).filter(|described| !described.is_empty())
}

fn build_reason(findings: &[Finding]) -> String {
    match describe(findings) {
        Some(described) => format!("Blocked by tirith: {described}"),
        None => DENY_REASON_FALLBACK.to_string(),
    }
}

/// The reason for a warning tirith wants acknowledged.
fn ask_reason(findings: &[Finding]) -> String {
    let described = describe(findings)
        .unwrap_or_else(|| "a warning its policy requires someone to acknowledge".to_string());
    format!("tirith wants this confirmed before it runs: {described}")
}

/// The `risk` part of `guard`: command-pattern scanning via the `tirith`
/// binary. Responds with the full ready-to-print `PreToolUse` JSON: a deny
/// for a block, and an ask for a warning tirith's policy wants a person to
/// acknowledge. Allows when the call runs no shell command or tirith itself
/// allows, and is `Broken` when tirith is missing or gives no verdict.
///
/// This head stays shell-only by design even though `guard` now runs on
/// every tool: tirith scans shell command strings, and there is no
/// meaningful command to hand it for a `Write` or a `WebFetch`. See
/// [`shell_command`] for why the tool is checked by name rather than by
/// whether a `command` field happens to be present.
///
/// Always applies cerberus's own overlay policy
/// (`paths.tirith_overlay_policy_file`, self-healed by recomposing it if
/// missing or unreadable — see [`check_with_overlay`]) by pointing
/// `TIRITH_POLICY_ROOT` at it, whatever policy the repo being guarded
/// carries. A repo's own `.tirith/policy.yaml` is never read: cerberus owns
/// what it enforces, and a repo adds to that through its approved
/// `.cerberus/risks/` instead (see `crate::repos`), whose overlay is used
/// here when `cwd` is inside such a repo.
pub fn evaluate(paths: &Paths, cwd: &Path, input: &Value) -> Verdict {
    let Some(cmd) = shell_command(input) else {
        return Verdict::Allow;
    };
    if !command_exists("tirith") {
        return Verdict::Broken("tirith not on PATH".to_string());
    }

    // tirith reads one policy, so of the approved repos this call touches the
    // first that ships `risks/` supplies the overlay.
    let repo = repos::approved_for(paths, cwd, input)
        .into_iter()
        .find(|r| has_risks(paths, &r.id));
    let checked = match check_with_overlay(cmd, paths, repo.as_ref().map(|r| r.id.as_str())) {
        Ok(checked) => checked,
        Err(why) => return Verdict::Broken(why),
    };
    match checked.answer {
        Answer::Allow => Verdict::Allow,
        Answer::Ask => Verdict::Respond(pretooluse_ask(&ask_reason(&checked.findings))),
        Answer::Block => Verdict::Respond(pretooluse_deny(&build_reason(&checked.findings))),
    }
}

/// Checks that each rule in a composed policy can actually fire, and names
/// the ones that can't.
///
/// This exists because of a trap that is very easy to walk into and very
/// hard to notice. Under tirith 0.3, `tirith check` — what `risk` actually
/// runs — only evaluates `custom_rules` once tirith's *own* built-in tier-1
/// detections have already escalated analysis past tier 1. A rule whose
/// pattern has no overlap with tirith's built-in categories is never
/// consulted in production, no matter the `paranoia` setting, even though
/// `tirith rule validate` and `tirith rule test` both report it as fine.
/// Confirmed against 0.3.3: cerberus's own `cerberus-guard-self-tamper`
/// reaches tier 3 and blocks, while an otherwise-identical rule matching
/// `brew uninstall <some tool>` stops at tier 1 and never runs.
///
/// tirith 0.5.5, the version cerberus pins, no longer does this: with any
/// custom rule in the policy every command reaches tier 3, and a rule fires
/// whenever its pattern matches (confirmed the same way). The check stays,
/// because a machine may run an older tirith, and because a rule can fail
/// to fire for plainer reasons: a pattern that does not match its own
/// examples, a `context` it never runs in, a severity that only warns.
///
/// Layering makes that far worse than it was. cerberus's own single rule
/// was verified by hand once; a source repo can ship any number, and
/// "cerberus installed your team's rules and they silently enforce nothing"
/// is precisely the failure this codebase exists to prevent. So a rule may
/// declare `examples_bad:` — commands it is supposed to catch — and this
/// runs each one through the real `tirith check` against the real composed
/// policy, reporting any rule that never fires.
///
/// Only rules that declare examples are checked. A rule without them isn't
/// reported as broken, just unverified: cerberus has no way to guess a
/// command that ought to trip it.
pub(crate) fn rules_that_never_fire(composed_yaml: &str, scratch_root: &Path) -> Vec<String> {
    if !command_exists("tirith") {
        return Vec::new();
    }
    let policy_file = scratch_root.join(".tirith/policy.yaml");
    if std::fs::create_dir_all(policy_file.parent().unwrap_or(scratch_root)).is_err()
        || std::fs::write(&policy_file, composed_yaml).is_err()
    {
        return Vec::new();
    }

    compose::rules_with_examples(composed_yaml)
        .into_iter()
        .filter(|(id, examples)| {
            !examples
                .iter()
                .any(|example| fires_for(id, example, scratch_root))
        })
        .map(|(id, _)| id)
        .collect()
}

/// Whether `rule_id` produces a finding for `command` under the policy at
/// `policy_root`. Deliberately goes through [`check`] — the same function
/// `evaluate` uses in production — rather than `tirith rule test`, which
/// bypasses tirith's tiering and would report success for exactly the rules
/// this is trying to catch.
fn fires_for(rule_id: &str, command: &str, policy_root: &Path) -> bool {
    check(command, Some(policy_root)).is_ok_and(|checked| {
        checked
            .findings
            .iter()
            .any(|f| f.custom_rule_id.as_deref() == Some(rule_id))
    })
}

/// `health`'s canary for this head's shipped overlay content: forces
/// the machine overlay regardless of `cwd` (unlike [`evaluate`], which uses
/// an approved repo's own when there is one), so a pass here is attributable
/// specifically to cerberus's own `policies/tirith/policy.yaml` being
/// present, valid, and live — not just that tirith itself is installed.
pub(crate) fn overlay_blocks(paths: &Paths, cmd: &str) -> bool {
    check_with_overlay(cmd, paths, None).is_ok_and(|checked| checked.blocked())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn tempdir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cerberus-tirith-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A scratch root with cerberus's shipped overlay installed as
    /// `.tirith/policy.yaml`, ready to hand to [`check`] via
    /// `policy_root_override` — the same mechanism `evaluate`/
    /// `overlay_blocks` use in production, deliberately not
    /// `tirith rule test`'s cwd-based auto-discovery (no `.git` boundary
    /// needed here, since `check` never walks for one).
    ///
    /// `name` must be unique per test: tests run in parallel and each removes
    /// its root when done, so a shared directory is deleted out from under
    /// whichever test is still using it.
    fn overlay_root_with_shipped_policy(name: &str) -> std::path::PathBuf {
        let dir = tempdir(&format!("overlay-root-{name}"));
        fs::create_dir_all(dir.join(".tirith")).unwrap();
        fs::write(
            dir.join(".tirith/policy.yaml"),
            crate::embedded::TIRITH_POLICY,
        )
        .unwrap();
        dir
    }

    /// Syntax/shape validation for the shipped overlay: only needs
    /// `tirith`, not a full repo setup beyond what `tirith rule validate`
    /// itself requires.
    // Runs the real tool, so it's left out of coverage builds, where it would
    // only skip itself on a runner without it. `cargo test` still runs it.
    #[cfg(not(coverage))]
    #[test]
    fn shipped_tirith_overlay_validates() {
        if !command_exists("tirith") {
            eprintln!("skipping: tirith not on PATH");
            return;
        }
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/tirith/policy.yaml");
        let status = Command::new("tirith")
            .args(["rule", "validate", "--path"])
            .arg(&path)
            .status()
            .expect("failed to run tirith rule validate");
        assert!(status.success(), "tirith rule validate failed for {path:?}");
    }

    fn scratch_paths(name: &str) -> Paths {
        let root = tempdir(name);
        Paths {
            state_home: root.join("state"),
            data_home: root.join("data"),
            config_home: root.join("config"),
            cache_home: root.join("cache"),
            home: root.join("home"),
        }
    }

    /// Reproduces the real outage: a deployment that symlinks the overlay
    /// into some other location (a nix-store path, in production) instead
    /// of writing a regular file there. tirith before 0.4 refuses to read
    /// it ("NotRegularFile") and reports `policy_path_used: "fail-closed"`,
    /// silently dropping every custom rule — `check_with_overlay` has to
    /// notice that and self-heal, not just check `overlay.is_file()`
    /// (which a symlink to a real file still satisfies). tirith from 0.4 on
    /// reads the link as it is. Either way the rule behind it has to fire,
    /// which is all this asserts: whether the link was replaced on the way
    /// depends on the tirith that ran.
    // Runs the real tool, so it's left out of coverage builds, where it would
    // only skip itself on a runner without it. `cargo test` still runs it.
    #[cfg(not(coverage))]
    #[test]
    fn a_symlinked_overlay_still_enforces() {
        if !command_exists("tirith") {
            eprintln!("skipping: tirith not on PATH");
            return;
        }
        let paths = scratch_paths("self-heal-symlink");
        let elsewhere = overlay_root_with_shipped_policy("self-heal");

        let overlay_file = paths.tirith_overlay_policy_file();
        let target = elsewhere.join(".tirith/policy.yaml");
        fs::create_dir_all(overlay_file.parent().unwrap()).unwrap();
        #[cfg(unix)]
        {
            // Read-only target, matching production: a symlink into a nix
            // store path. Proves self-heal replaces the symlink itself
            // rather than trying to write through it - fs::write follows a
            // symlink to its target and would just fail here otherwise.
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o444)).unwrap();
            std::os::unix::fs::symlink(&target, &overlay_file).unwrap();
        }

        let checked = check_with_overlay("cargo uninstall cerberus", &paths, None).unwrap();
        assert!(
            checked.blocked(),
            "the overlay behind the link should have been enforced"
        );
        assert!(
            checked.findings.iter().any(|f| f.title.as_deref()
                == Some("Removing or uninstalling the guard's own tooling/config")),
            "expected a guard-self-tamper finding, got: {}",
            build_reason(&checked.findings)
        );

        fs::remove_dir_all(&elsewhere).ok();
    }

    /// A totally missing overlay (never provisioned at all, not just
    /// broken) must self-heal the same way — `evaluate`/`overlay_blocks`
    /// used to require `overlay.is_file()` before ever trying, which meant
    /// a missing file silently skipped cerberus's own rules forever with
    /// no error and no repair.
    // Runs the real tool, so it's left out of coverage builds, where it would
    // only skip itself on a runner without it. `cargo test` still runs it.
    #[cfg(not(coverage))]
    #[test]
    fn check_with_overlay_self_heals_a_missing_overlay() {
        if !command_exists("tirith") {
            eprintln!("skipping: tirith not on PATH");
            return;
        }
        let paths = scratch_paths("self-heal-missing");
        assert!(!paths.tirith_overlay_policy_file().exists());

        let checked = check_with_overlay("cargo uninstall cerberus", &paths, None).unwrap();
        assert!(
            checked.blocked(),
            "self-heal should have written the overlay from scratch"
        );
        assert!(paths.tirith_overlay_policy_file().is_file());
    }

    /// The one shipped custom rule fires on the input it's meant to catch
    /// and stays silent on a benign counterpart — exercised through
    /// [`check`], the exact function `evaluate`/`overlay_blocks` call in
    /// production, deliberately **not** `tirith rule test`. That
    /// distinction is load-bearing: `tirith rule test` evaluates a named
    /// rule directly regardless of tirith's own tiered analysis, but
    /// `tirith check` (what `check` — and therefore `guard` — actually
    /// runs) only evaluates `custom_rules` once tirith's own built-in
    /// tier-1 detections have already escalated past tier 1. A rule that
    /// only "fires" under `tirith rule test` can still never fire in
    /// production; see `policies/tirith/policy.yaml`'s header for the full
    /// story and why only one rule ships.
    // Runs the real tool, so it's left out of coverage builds, where it would
    // only skip itself on a runner without it. `cargo test` still runs it.
    #[cfg(not(coverage))]
    #[test]
    fn shipped_tirith_overlay_rule_fires_through_the_real_check_path() {
        if !command_exists("tirith") {
            eprintln!("skipping: tirith not on PATH");
            return;
        }
        let root = overlay_root_with_shipped_policy("rule-fires");

        let checked = check("rm -rf /home/x/.config/cerberus", Some(&root)).unwrap();
        assert!(
            checked.blocked(),
            "expected cerberus-guard-self-tamper to fire"
        );
        assert!(
            checked.findings.iter().any(|f| f.title.as_deref()
                == Some("Removing or uninstalling the guard's own tooling/config")),
            "expected a guard-self-tamper finding, got: {}",
            build_reason(&checked.findings)
        );

        let checked = check("cargo uninstall cerberus", Some(&root)).unwrap();
        assert!(
            checked.blocked(),
            "expected the uninstall branch to fire too"
        );

        let checked = check("rm -rf ./build", Some(&root)).unwrap();
        assert!(
            !checked.blocked(),
            "expected an unrelated rm -rf to stay silent"
        );

        fs::remove_dir_all(&root).ok();
    }

    /// Two rules that both validate cleanly, one whose example trips it and
    /// one whose example cannot. Only the first enforces anything, and
    /// `rules_that_never_fire` has to say so: `tirith rule validate` sees no
    /// difference between them.
    ///
    /// The second rule here fails on every tirith, because its example does
    /// not match its pattern. Under tirith 0.3 a rule also lands in this
    /// list when its pattern matches its example and nothing tirith's
    /// built-ins escalate on (see `rules_that_never_fire`); 0.5.5 has no
    /// such case, so there is no longer one to pin.
    // Runs the real tool, so it's left out of coverage builds, where it would
    // only skip itself on a runner without it. `cargo test` still runs it.
    #[cfg(not(coverage))]
    #[test]
    fn rules_that_never_fire_names_the_rule_its_own_example_cannot_trip() {
        if !command_exists("tirith") {
            eprintln!("skipping: tirith not on PATH");
            return;
        }
        let dir = tempdir("never-fire");
        let composed = crate::heads::risk::compose::compose(
            crate::embedded::TIRITH_POLICY,
            &[compose::Layer {
                label: "test".to_string(),
                namespace: None,
                yaml: "custom_rules:\n\
                       \x20 - id: escalates\n\
                       \x20   context: [exec]\n\
                       \x20   pattern: '/srv/never-fire-probe'\n\
                       \x20   severity: CRITICAL\n\
                       \x20   action: block\n\
                       \x20   title: Escalating rule\n\
                       \x20   examples_bad: ['rm -rf /srv/never-fire-probe']\n\
                       \x20 - id: misses-its-example\n\
                       \x20   context: [exec]\n\
                       \x20   pattern: 'zzz-inert-probe'\n\
                       \x20   severity: CRITICAL\n\
                       \x20   action: block\n\
                       \x20   title: Inert rule\n\
                       \x20   examples_bad: ['echo something-else-entirely']\n"
                    .to_string(),
            }],
        );

        let never_fire = rules_that_never_fire(&composed.yaml, &dir);
        assert!(
            never_fire.contains(&"misses-its-example".to_string()),
            "a rule its own example cannot trip must be reported, got {never_fire:?}"
        );
        assert!(
            !never_fire.contains(&"escalates".to_string()),
            "a rule that does fire must not be reported, got {never_fire:?}"
        );
        assert!(
            !never_fire.contains(&"cerberus-guard-self-tamper".to_string()),
            "cerberus's own rule declares no examples, so it is unverifiable rather than \
             broken and must not be reported: {never_fire:?}"
        );
        fs::remove_dir_all(&dir).ok();
    }

    fn finding(severity: Option<&str>, title: Option<&str>, description: Option<&str>) -> Finding {
        Finding {
            rule_id: None,
            severity: severity.map(String::from),
            title: title.map(String::from),
            description: description.map(String::from),
            custom_rule_id: None,
        }
    }

    /// What tirith prints with a verdict, cut down to what is read.
    fn said(action: &str) -> String {
        format!(
            r#"{{"action":"{action}","findings":[{{"title":"Danger","severity":"HIGH"}}],"policy_path_used":"/p"}}"#
        )
    }

    #[test]
    fn a_clean_exit_with_tiriths_allow_is_an_allow() {
        let checked = read_verdict(EXIT_CLEAN, &said("allow")).unwrap();
        assert_eq!(checked.answer, Answer::Allow);
        assert!(checked.findings.is_empty());
        assert_eq!(checked.policy_path_used.as_deref(), Some("/p"));
    }

    #[test]
    fn a_warning_is_let_through_unless_its_policy_wants_it_acknowledged() {
        let warned = read_verdict(EXIT_WARN, &said("warn")).unwrap();
        assert_eq!(warned.answer, Answer::Allow);
        assert!(warned.findings.is_empty());

        let needs_a_person = r#"{"action":"warn","requires_approval":true,
            "findings":[{"title":"Danger","severity":"MEDIUM"}]}"#;
        let asked = read_verdict(EXIT_WARN, needs_a_person).unwrap();
        assert_eq!(asked.answer, Answer::Ask);
        assert_eq!(
            ask_reason(&asked.findings),
            "tirith wants this confirmed before it runs: [MEDIUM] Danger"
        );
    }

    #[test]
    fn a_block_denies_with_or_without_its_json() {
        for stdout in [
            said("block"),
            String::new(),
            "not json".to_string(),
            said("allow"),
        ] {
            let checked = read_verdict(EXIT_BLOCK, &stdout).unwrap();
            assert!(checked.blocked(), "{stdout:?}");
        }
    }

    #[test]
    fn an_exit_code_that_lets_a_command_through_needs_the_verdict_to_match() {
        // Exit 2 is a warning, and it is also a command line tirith could not
        // parse: a usage error, with nothing on stdout.
        for (code, stdout) in [
            (EXIT_WARN, String::new()),
            (
                EXIT_WARN,
                "error: unexpected argument '--no-daemon' found".to_string(),
            ),
            (EXIT_WARN, said("allow")),
            (EXIT_WARN, said("block")),
            (EXIT_CLEAN, String::new()),
            (EXIT_CLEAN, "tirith: no issues".to_string()),
            (EXIT_CLEAN, said("warn")),
            (EXIT_CLEAN, r#"{"findings":[]}"#.to_string()),
        ] {
            let why = read_verdict(code, &stdout)
                .err()
                .unwrap_or_else(|| panic!("exit {code} with {stdout:?} was read as a verdict"));
            assert!(
                why.contains("did not print the verdict that goes with it"),
                "{why}"
            );
            assert!(why.contains(&format!("code {code}")), "{why}");
        }
    }

    #[test]
    fn a_code_outside_tiriths_table_is_no_verdict() {
        for code in [3, 4, 126, 127, -1] {
            let why = read_verdict(code, &said("allow")).err().unwrap();
            assert!(why.contains(&format!("unexpected code ({code})")), "{why}");
        }
    }

    #[test]
    fn an_ask_with_nothing_found_still_says_why() {
        assert_eq!(
            ask_reason(&[]),
            "tirith wants this confirmed before it runs: a warning its policy requires someone \
             to acknowledge"
        );
    }

    #[test]
    fn every_variable_tirith_takes_direction_from_is_stripped() {
        for name in [
            "TIRITH",
            "TIRITH_FAIL_OPEN",
            "TIRITH_DEFER",
            "TIRITH_OFFLINE",
            "TIRITH_POLICY_ROOT",
            "_TIRITH_INTERACTIVE_COMMENTS",
        ] {
            assert!(steers_tirith(name), "{name}");
        }
        for name in ["PATH", "HOME", "TIRITHX", "MY_TIRITH_VAR", "tirith"] {
            assert!(!steers_tirith(name), "{name}");
        }
    }

    #[test]
    fn format_finding_includes_severity_title_and_description() {
        let f = finding(
            Some("HIGH"),
            Some("Pipe to interpreter: curl | bash"),
            Some("Downloaded content will run."),
        );
        assert_eq!(
            format_finding(&f),
            "[HIGH] Pipe to interpreter: curl | bash — Downloaded content will run."
        );
    }

    #[test]
    fn format_finding_normalizes_embedded_newlines_and_indentation() {
        let f = finding(
            Some("HIGH"),
            Some("Title"),
            Some("Line one.\n  Safer: do the other thing."),
        );
        assert_eq!(
            format_finding(&f),
            "[HIGH] Title — Line one. Safer: do the other thing."
        );
    }

    #[test]
    fn format_finding_falls_back_when_fields_are_missing() {
        let f = finding(None, None, None);
        assert_eq!(format_finding(&f), "dangerous command pattern");
    }

    #[test]
    fn build_reason_joins_multiple_findings() {
        let findings = vec![
            finding(Some("HIGH"), Some("A"), None),
            finding(Some("MEDIUM"), Some("B"), None),
        ];
        assert_eq!(
            build_reason(&findings),
            "Blocked by tirith: [HIGH] A | [MEDIUM] B"
        );
    }

    #[test]
    fn finding_is_tagged_with_its_specific_rule_id() {
        let mut f = finding(Some("HIGH"), Some("T"), None);
        f.rule_id = Some("custom_rule_match".into());
        f.custom_rule_id = Some("cerberus-guard-self-tamper".into());
        assert_eq!(
            format_finding(&f),
            "[HIGH] T (rule: cerberus-guard-self-tamper)"
        );
    }

    #[test]
    fn build_reason_falls_back_to_generic_message_when_findings_empty() {
        assert_eq!(build_reason(&[]), DENY_REASON_FALLBACK);
    }

    #[test]
    fn parses_the_real_curl_pipe_shell_finding_shape() {
        let raw = r#"{
            "schema_version":3,"action":"block",
            "findings":[{"rule_id":"curl_pipe_shell","severity":"HIGH",
                "title":"Pipe to interpreter: curl | bash",
                "description":"Command pipes output from 'curl' directly to interpreter 'bash'. Downloaded content will be executed without inspection.\n  Safer: tirith run https://example.com/install.sh",
                "evidence":[],"mitre_id":"T1059.004","remediation":"Download first."}],
            "tier_reached":3
        }"#;
        let parsed: CheckOutput = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.findings.len(), 1);
        let reason = build_reason(&parsed.findings);
        assert!(
            reason.starts_with("Blocked by tirith: [HIGH] Pipe to interpreter: curl | bash — ")
        );
        assert!(reason.contains("Downloaded content will be executed without inspection."));
        assert!(reason.contains("Safer: tirith run https://example.com/install.sh"));
    }
}
