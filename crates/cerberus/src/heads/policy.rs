use crate::config::Paths;
use crate::domain::shell_command;
use crate::heads::judgement::tool;
use crate::ports::Verdict;
use crate::process::{HEAD_DEADLINE, command_exists, run_to_exit};
use crate::repos;
use serde_json::{Value, json};
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

/// Spawns `cupcake eval` against cerberus's own project and policy store,
/// feeding it the raw hook event JSON, and returns what it printed. `Err`
/// says why there is nothing to read: the binary would not start, ran past
/// its deadline, exited non-zero, or printed nothing.
///
/// Printing nothing is a failure, not an allow. cupcake 0.5.2 answers a
/// plain allow with `{}`, and prints nothing (still exiting 0) only when it
/// could not read the event at all.
///
/// Both locations are passed explicitly rather than inherited from the
/// process environment. cerberus used to run this with `current_dir` set to
/// a stub project because cupcake discovered its project from the cwd;
/// `--policy-dir` removes that need, and `--global-config` points cupcake
/// at cerberus's own store instead of the user's `~/.config/cupcake`.
///
/// Both flags were confirmed against cupcake 0.5.2 rather than taken from
/// `--help`, which is misleading on both:
///
/// - `--policy-dir` wants the project root's `.cupcake` directory, not the
///   `policies` directory inside it. cupcake derives the project root as
///   this path's *parent* and re-joins `.cupcake/policies/<harness>`, so
///   passing the deeper path makes it look for `.cupcake/.cupcake/policies/
///   claude` and fail to initialize. See `Paths::cupcake_policy_dir`.
/// - `--global-config` is described as a "file path" but must be an
///   absolute *directory* that already exists. It's honored here by `eval`,
///   but silently ignored by `cupcake verify`/`inspect` — so neither of
///   those can be used to check what cerberus's store actually contains.
///
/// `policy_dir` is the project phase's `.cupcake`: cerberus's own stub
/// project, or an approved repo's (see [`write_repo_project`]), which adds
/// that repo's policies without touching the global store.
fn spawn_eval(paths: &Paths, policy_dir: &Path, input_json: &str) -> Result<String, String> {
    let mut command = Command::new("cupcake");
    command
        .args(["eval", "--harness", "claude"])
        .arg("--policy-dir")
        .arg(policy_dir)
        .arg("--global-config")
        .arg(paths.cupcake_global_root());
    let (code, out) = run_to_exit(
        "cupcake",
        command,
        Some(input_json.as_bytes()),
        HEAD_DEADLINE,
    )?;
    if code != 0 {
        return Err(format!("cupcake exited with code {code}"));
    }
    if out.trim().is_empty() {
        return Err("cupcake printed nothing, where an allow prints `{}`".to_string());
    }
    Ok(out)
}

/// True if `root` has a real cupcake project set up for the `claude`
/// harness (i.e. `cupcake init --harness claude` has been run there).
/// Shared by [`evaluate`], `health`'s problem collection, and `init`'s
/// bootstrap check, so there's exactly one definition of "installed."
pub fn project_installed(root: &Path) -> bool {
    root.join(".cupcake/policies/claude").is_dir()
}

/// True if `root` has a real cupcake **global** store for the `claude`
/// harness (i.e. `cupcake init --global --harness claude` has been run).
/// Mirrors [`project_installed`]'s shape but checks the global store's
/// layout (`policies/claude/`, no `.cupcake/` prefix). Shared by `init`'s
/// bootstrap check and `health`'s canary.
pub fn global_installed(root: &Path) -> bool {
    root.join("policies/claude").is_dir()
}

/// Reads what `cupcake eval` printed as a verdict. A decision that is
/// present and isn't `"allow"` (`deny`, `ask`, or any future kind) is a
/// response the harness has to see; an explicit allow, or JSON carrying no
/// decision at all (`{}`), is an allow. Text that isn't JSON is cupcake
/// failing rather than answering.
fn verdict_of(output: &str) -> Verdict {
    let Ok(value) = serde_json::from_str::<Value>(output) else {
        return Verdict::Broken("cupcake printed output that is not JSON".to_string());
    };
    let decision = value
        .get("hookSpecificOutput")
        .and_then(|specific| specific.get("permissionDecision"))
        .and_then(Value::as_str);
    match decision {
        None | Some("allow") => Verdict::Allow,
        Some(_) => Verdict::Respond(output.to_string()),
    }
}

/// The key cerberus adds to the event it hands cupcake. See [`annotated`].
const ANNOTATION: &str = "cerberus";

/// The event as cupcake is handed it: the canonical event, plus what only
/// cerberus can work out and a policy needs in order to decide.
///
/// A Rego policy sees the event and nothing else. It cannot know where the
/// guard's own files are on this machine (they move with `XDG_*`), and it
/// cannot resolve a path: `..`, `~`, a relative path and a symlink are all
/// opaque strings to it. So the question "does this call name one of the
/// guard's files" is answered here, with `tool::guard_paths_named`, and the
/// answer rides along as `cerberus.guard_paths`: the paths, as the tool
/// wrote them, that are the guard's. Empty when there are none.
///
/// `guard-self-protection.rego` reads that list instead of matching the
/// path against the guard's directory names, which also matched any
/// checkout living in a directory called `cerberus`.
fn annotated(paths: &Paths, cwd: &Path, input: &Value) -> Value {
    let mut event = input.clone();
    if let Some(fields) = event.as_object_mut() {
        let guard_paths = tool::guard_paths_named(input, cwd, &paths.guard_paths());
        fields.insert(
            ANNOTATION.to_string(),
            json!({ "guard_paths": guard_paths }),
        );
        complete(fields, input, cwd);
    }
    event
}

/// The envelope fields cupcake will not read an event without, and wants as
/// strings, that a harness may have nothing to put in.
const REQUIRED_STRINGS: [&str; 2] = ["session_id", "transcript_path"];

/// The tool name a call is given when it names none and is read as a shell
/// command (`domain::shell_command`), so cupcake routes it as one too.
const SHELL_TOOL: &str = "Bash";

/// Fills in what cupcake needs in order to read the event at all.
///
/// cupcake parses the event as Claude Code's own hook input. It refuses one
/// whose `session_id`, `transcript_path` or `cwd` is missing or is not a
/// string, and one with no `tool_name` or no `tool_input` (confirmed
/// against 0.5.2, field by field). Claude Code always sends all five. The
/// events cerberus builds for Cursor, and the ones its Hermes and opencode
/// plugins send, carry no transcript path, and a session id can be null.
///
/// Left as they came, cupcake exits non-zero on every one of those. That
/// used to be read as an allow, so the policy head never judged those
/// harnesses' calls at all, and is now read as a head that could not
/// evaluate, which would deny every one of them.
///
/// Nothing is invented here that a policy could act on: an empty string
/// where the harness had nothing to say, the directory the call is being
/// judged in, and the tool name cerberus itself reads the call as.
fn complete(fields: &mut serde_json::Map<String, Value>, input: &Value, cwd: &Path) {
    let is_string = |fields: &serde_json::Map<String, Value>, key: &str| {
        fields.get(key).is_some_and(Value::is_string)
    };
    for key in REQUIRED_STRINGS {
        if !is_string(fields, key) {
            fields.insert(key.to_string(), json!(""));
        }
    }
    if !is_string(fields, "cwd") {
        fields.insert("cwd".to_string(), json!(cwd.to_string_lossy()));
    }
    if !is_string(fields, "tool_name") && shell_command(input).is_some() {
        fields.insert("tool_name".to_string(), json!(SHELL_TOOL));
    }
    if !fields.contains_key("tool_input") {
        fields.insert("tool_input".to_string(), json!({}));
    }
}

/// The `policy` part of `guard`: policy evaluation via the `cupcake`
/// binary. Responds with cupcake's own output whenever it wants to (deny
/// or ask), allows on an explicit or absent decision, and is `Broken` when
/// cupcake or its project is missing or the evaluation gives no answer.
///
/// `input` is the canonical event. cupcake is handed it [`annotated`].
pub fn evaluate(paths: &Paths, cwd: &Path, input: &Value) -> Verdict {
    if !command_exists("cupcake") {
        return Verdict::Broken("cupcake not on PATH".to_string());
    }
    let project = paths.cupcake_project_root();
    if !project_installed(&project) {
        return Verdict::Broken(format!(
            "cerberus's cupcake project is missing ({}/.cupcake)",
            project.display()
        ));
    }
    // A repo's own `.cupcake/` is never read. An approved repo's
    // `.cerberus/policies` is, through a project of cerberus's making; if
    // that project is missing the machine's own is used, so a broken repo
    // layer can only ever mean less added, never nothing enforced.
    //
    // cupcake takes one project, so of the approved repos the call touches
    // the first that ships `policies/` supplies it.
    let policy_dir = repos::approved_for(paths, cwd, input)
        .iter()
        .map(|r| paths.cupcake_repo_policy_dir(&r.id))
        .find(|dir| dir.join("policies/claude").is_dir())
        .unwrap_or_else(|| paths.cupcake_policy_dir());
    let event = annotated(paths, cwd, input).to_string();
    match spawn_eval(paths, &policy_dir, &event) {
        Ok(out) => verdict_of(&out),
        Err(why) => Verdict::Broken(why),
    }
}

/// Builds the cupcake project for an approved repo: cerberus's own stub
/// project (so it carries the scaffold the installed cupcake wants) with the
/// repo's approved `.rego` added under `policies/claude/repo/`, the same
/// `claude` addressing the global store uses. Replaced wholesale each time,
/// and it holds nothing of cerberus's own policies, which stay in the global
/// store, so there is nothing in it for `init` or a source sync to make stale.
///
/// Fails if the stub project isn't installed yet; `init` creates it.
pub fn write_repo_project(paths: &Paths, id: &str) -> io::Result<()> {
    let stub = paths.cupcake_policy_dir();
    if !stub.is_dir() {
        return Err(io::Error::other(
            "cerberus's cupcake project isn't installed",
        ));
    }
    let dest = paths.cupcake_repo_policy_dir(id);
    let _ = fs::remove_dir_all(paths.cupcake_repo_project_root(id));
    copy_tree(&stub, &dest)?;
    // The stub's own example policy is scaffolding, not part of a repo's layer.
    let policies = dest.join("policies/claude");
    fs::create_dir_all(&policies)?;
    copy_tree(&paths.repo_policies_dir(id), &policies.join("repo"))
}

/// Copies `src` into `dest` recursively. Symlinks are skipped rather than
/// followed, so content from a repo can't pull in a file from elsewhere.
fn copy_tree(src: &Path, dest: &Path) -> io::Result<()> {
    fs::create_dir_all(dest)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let target = dest.join(entry.file_name());
        if kind.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else if kind.is_file() {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::is_deny;
    use serde_json::json;
    use std::env::temp_dir;
    use std::fs;

    /// Cheap syntax check for every shipped policy: only needs `opa`, not a
    /// full cupcake project. Complements the end-to-end test below, which
    /// needs `cupcake` too and is far more expensive to run.
    // Runs the real tool, so it's left out of coverage builds, where it would
    // only skip itself on a runner without it. `cargo test` still runs it.
    #[cfg(not(coverage))]
    #[test]
    fn shipped_cupcake_policies_pass_opa_check() {
        if !command_exists("opa") {
            eprintln!("skipping: opa not on PATH");
            return;
        }
        let policies_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/cupcake");
        for (name, _) in crate::embedded::CUPCAKE_POLICIES {
            let status = Command::new("opa")
                .arg("check")
                .arg(policies_dir.join(name))
                .status()
                .expect("failed to run opa check");
            assert!(status.success(), "opa check failed for {name}");
        }
    }

    /// End-to-end through the real [`evaluate`], not a re-implementation of
    /// it: real `cupcake init`, real `cupcake eval`, real `opa`/WASM
    /// compilation, one deny event and one clearly-benign counterpart per
    /// shipped policy, asserted against the actual
    /// `permissionDecisionReason` text rather than mocked.
    ///
    /// Going through `evaluate` is what makes this cover the invocation
    /// itself — that `--policy-dir` gets the `.cupcake` directory and
    /// `--global-config` gets cerberus's store. Those two flags replaced a
    /// `current_dir` and an inherited `XDG_CONFIG_HOME`, and getting either
    /// wrong fails *open* (cupcake finds no policies and allows), which no
    /// assertion on a hand-rolled subprocess would have caught.
    ///
    /// Isolation is now structural rather than environmental: a scratch
    /// `Paths` puts both the project and the policy store under a temp
    /// directory, so the developer's real `~/.config/cupcake` is untouched
    /// without needing to override `XDG_CONFIG_HOME` for the eval at all.
    /// The decoy `HOME` is still needed for `init`, which auto-wires its own
    /// hook into `$HOME/.claude/settings.json` otherwise.
    // Runs the real tool, so it's left out of coverage builds, where it would
    // only skip itself on a runner without it. `cargo test` still runs it.
    #[cfg(not(coverage))]
    #[test]
    fn shipped_cupcake_policies_evaluate_correctly_end_to_end() {
        if !command_exists("cupcake") || !command_exists("opa") {
            eprintln!("skipping: cupcake and/or opa not on PATH");
            return;
        }

        let root = temp_dir().join(format!("cerberus-cupcake-e2e-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = Paths {
            state_home: root.join("state"),
            data_home: root.join("data"),
            config_home: root.join("config"),
            cache_home: root.join("cache"),
            home: root.join("home"),
        };
        let decoy_home = paths.cupcake_init_decoy_home();
        fs::create_dir_all(&decoy_home).unwrap();
        fs::create_dir_all(paths.cupcake_project_root()).unwrap();

        let global_init = Command::new("cupcake")
            .args(["init", "--global", "--harness", "claude"])
            .env("HOME", &decoy_home)
            .env("XDG_CONFIG_HOME", paths.cupcake_init_xdg_config_home())
            .status()
            .expect("failed to run cupcake init --global");
        assert!(global_init.success(), "cupcake init --global failed");
        assert!(
            global_installed(&paths.cupcake_global_root()),
            "the XDG_CONFIG_HOME redirect must land the store at {}",
            paths.cupcake_global_root().display()
        );

        let policies_dir = paths.cupcake_policies_dir();
        fs::create_dir_all(&policies_dir).unwrap();
        for (name, contents) in crate::embedded::CUPCAKE_POLICIES {
            fs::write(policies_dir.join(name), contents).unwrap();
        }

        let project_init = Command::new("cupcake")
            .args(["init", "--harness", "claude"])
            .current_dir(paths.cupcake_project_root())
            .env("HOME", &decoy_home)
            .status()
            .expect("failed to run cupcake init (project)");
        assert!(project_init.success(), "cupcake init (project) failed");

        let event = |tool: &str, tool_input: serde_json::Value| {
            json!({
                "session_id": "t",
                "transcript_path": "/dev/null",
                "cwd": "/repo",
                "hook_event_name": "PreToolUse",
                "tool_name": tool,
                "tool_input": tool_input,
            })
        };
        let denial = |tool: &str, tool_input: serde_json::Value| -> String {
            let out = response(evaluate(
                &paths,
                Path::new("/repo"),
                &event(tool, tool_input),
            ));
            assert!(is_deny(&out), "{out}");
            out
        };
        let allows = |tool: &str, tool_input: serde_json::Value| {
            let out = evaluate(&paths, Path::new("/repo"), &event(tool, tool_input));
            assert_eq!(out, Verdict::Allow, "expected an allow");
        };

        // CERB-POL-001: sandbox-integrity.rego
        let out = denial(
            "Bash",
            json!({"command": "ls", "dangerouslyDisableSandbox": true}),
        );
        assert!(out.contains("dangerouslyDisableSandbox"), "{out}");
        allows("Bash", json!({"command": "ls -la"}));

        // CERB-POL-002: webfetch-ssrf.rego
        let out = denial(
            "WebFetch",
            json!({"url": "http://169.254.169.254/latest/meta-data/"}),
        );
        assert!(out.contains("SSRF"), "{out}");
        allows("WebFetch", json!({"url": "https://example.com"}));

        // CERB-POL-003: ci-trust-boundary.rego
        let out = denial(
            "Write",
            json!({"file_path": "/repo/.github/workflows/ci.yml"}),
        );
        assert!(out.contains("CI/CD"), "{out}");
        allows("Write", json!({"file_path": "/repo/src/main.rs"}));

        // CERB-POL-004: guard-self-protection.rego. The denied path is built
        // from the scratch `Paths` rather than hardcoded, so this stays
        // honest about which paths cerberus reports to the policy as its own.
        let out = denial(
            "Write",
            json!({"file_path": paths.rule_scripts_dir().join("sandbox-integrity.rhai")}),
        );
        assert!(out.contains("the guard's own files"), "{out}");
        allows("Write", json!({"file_path": "/repo/src/lib.rs"}));
        // A checkout that merely lives in a directory named like the guard's
        // is nobody's runtime configuration.
        allows(
            "Write",
            json!({"file_path": "/repo/cerberus/crates/cerberus/rules/git-safety.rhai"}),
        );

        // The rest of what the guard depends on is covered the same way:
        // its policy store, its state, and a harness's hook configuration,
        // however the path is spelled.
        denial(
            "Write",
            json!({"file_path": paths.cupcake_policies_dir().join("sandbox-integrity.rego")}),
        );
        denial("Edit", json!({"file_path": paths.health_file()}));
        denial("Write", json!({"file_path": paths.codex_hooks_json()}));
        denial(
            "Edit",
            json!({"file_path": "/repo/src/../.claude/settings.local.json"}),
        );

        // A repo's approved `.cerberus/policies` rides in cupcake's project
        // phase: it denies what the global store doesn't, while the global
        // store keeps denying inside that repo, and a repo that wasn't
        // approved is unaffected.
        let repo = root.join("work/app");
        fs::create_dir_all(repo.join(".git")).unwrap();
        let repo = repo.canonicalize().unwrap();
        let team = repo.join(".cerberus/policies/team");
        fs::create_dir_all(&team).unwrap();
        fs::write(
            team.join("no-prod.rego"),
            r#"# METADATA
# scope: package
# custom:
#   routing:
#     required_events: ["PreToolUse"]
#     required_tools: ["Bash"]
package cupcake.policies.repo.team.no_prod

import rego.v1

deny contains decision if {
	input.tool_name == "Bash"
	contains(input.tool_input.command, "deploy-to-prod")
	decision := {
		"rule_id": "REPO-001",
		"reason": "Blocked by this repo: no prod deploys from an agent.",
		"severity": "HIGH",
	}
}
"#,
        )
        .unwrap();
        let bash = event("Bash", json!({"command": "deploy-to-prod now"}));
        assert_eq!(
            evaluate(&paths, &repo, &bash),
            Verdict::Allow,
            "an unapproved .cerberus/ must enforce nothing"
        );

        let outcome = crate::repos::trust(&paths, &repo).unwrap();
        assert!(matches!(outcome, crate::repos::Outcome::Approved { .. }));
        let out = response(evaluate(&paths, &repo, &bash));
        assert!(is_deny(&out) && out.contains("no prod deploys"), "{out}");
        let global_inside_repo = event(
            "Bash",
            json!({"command": "ls", "dangerouslyDisableSandbox": true}),
        );
        // cerberus's own policies must still deny inside an approved repo.
        let out = response(evaluate(&paths, &repo, &global_inside_repo));
        assert!(out.contains("dangerouslyDisableSandbox"), "{out}");
        assert_eq!(
            evaluate(&paths, Path::new("/repo"), &bash),
            Verdict::Allow,
            "another repo must not inherit it"
        );

        fs::remove_dir_all(&root).ok();
    }

    /// The hook output a head responded with, or a panic naming what it did
    /// instead.
    fn response(verdict: Verdict) -> String {
        match verdict {
            Verdict::Respond(out) => out,
            other => panic!("expected a response, got {other:?}"),
        }
    }

    #[test]
    fn a_deny_or_an_ask_is_a_response() {
        for decision in ["deny", "ask"] {
            let out = format!(r#"{{"hookSpecificOutput":{{"permissionDecision":"{decision}"}}}}"#);
            assert_eq!(verdict_of(&out), Verdict::Respond(out.clone()));
        }
    }

    #[test]
    fn an_explicit_or_absent_decision_is_an_allow() {
        assert_eq!(
            verdict_of(r#"{"hookSpecificOutput":{"permissionDecision":"allow"}}"#),
            Verdict::Allow
        );
        assert_eq!(verdict_of(r#"{"hookSpecificOutput":{}}"#), Verdict::Allow);
        // What cupcake 0.5.2 prints for a call no policy objects to.
        assert_eq!(verdict_of("{}"), Verdict::Allow);
    }

    #[test]
    fn output_that_is_not_json_is_broken_not_an_allow() {
        assert!(matches!(verdict_of("not json"), Verdict::Broken(_)));
        assert!(matches!(verdict_of(""), Verdict::Broken(_)));
    }

    #[test]
    fn a_missing_binary_or_project_is_broken_not_an_allow() {
        let root = temp_dir().join(format!(
            "cerberus-cupcake-test-{}-broken",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let paths = Paths {
            state_home: root.join("state"),
            data_home: root.join("data"),
            config_home: root.join("config"),
            cache_home: root.join("cache"),
            home: root.join("home"),
        };
        // No project was ever scaffolded under this scratch tree, so whether
        // or not cupcake is installed here the head cannot evaluate.
        let verdict = evaluate(&paths, Path::new("/"), &json!({}));
        assert!(matches!(verdict, Verdict::Broken(_)), "{verdict:?}");
    }

    #[test]
    fn the_event_cupcake_gets_says_which_of_its_paths_are_the_guards() {
        let root = Path::new("/cerberus-policy-test/home/someone");
        let paths = Paths {
            state_home: root.join(".local/state"),
            data_home: root.join(".local/share"),
            config_home: root.join(".config"),
            cache_home: root.join(".cache"),
            home: root.to_path_buf(),
        };
        let cwd = root.join("work/app");
        let write = |file_path: &str| json!({ "tool_name": "Write", "tool_input": { "file_path": file_path } });

        let guarded = annotated(&paths, &cwd, &write("../../.config/cerberus/config.toml"));
        assert_eq!(
            guarded["cerberus"]["guard_paths"],
            json!(["../../.config/cerberus/config.toml"])
        );
        // The event itself is passed on untouched beside the annotation.
        assert_eq!(guarded["tool_name"], "Write");
        assert_eq!(
            guarded["tool_input"]["file_path"],
            "../../.config/cerberus/config.toml"
        );

        let ordinary = annotated(&paths, &cwd, &write("src/main.rs"));
        assert_eq!(ordinary["cerberus"]["guard_paths"], json!([]));

        // Whatever an event already carried under that key is replaced: the
        // annotation is cerberus's to write, not the harness's.
        let mut forged = write(".claude/settings.json");
        forged["cerberus"] = json!({ "guard_paths": [] });
        let annotated_forged = annotated(&paths, &cwd, &forged);
        assert_eq!(
            annotated_forged["cerberus"]["guard_paths"],
            json!([".claude/settings.json"])
        );
    }

    /// Paths for a machine that exists nowhere, for the tests that only
    /// build the event.
    fn nowhere() -> Paths {
        let root = Path::new("/cerberus-policy-test/home/someone");
        Paths {
            state_home: root.join(".local/state"),
            data_home: root.join(".local/share"),
            config_home: root.join(".config"),
            cache_home: root.join(".cache"),
            home: root.to_path_buf(),
        }
    }

    /// The five fields cupcake refuses an event without.
    fn cupcake_can_read(event: &Value) -> bool {
        ["session_id", "transcript_path", "cwd", "tool_name"]
            .iter()
            .all(|key| event[key].is_string())
            && event.get("tool_input").is_some()
    }

    #[test]
    fn an_event_from_claude_code_is_handed_over_as_it_came() {
        let event = json!({
            "session_id": "s1",
            "transcript_path": "/home/someone/.claude/projects/x.jsonl",
            "cwd": "/work/app",
            "hook_event_name": "PreToolUse",
            "permission_mode": "bypassPermissions",
            "tool_name": "Bash",
            "tool_input": { "command": "ls" },
        });
        let mut handed = annotated(&nowhere(), Path::new("/elsewhere"), &event);
        assert!(cupcake_can_read(&handed));
        handed.as_object_mut().unwrap().remove(ANNOTATION);
        assert_eq!(handed, event, "nothing but the annotation was added");
    }

    #[test]
    fn an_event_from_a_harness_with_less_to_say_is_completed_for_cupcake() {
        // What cerberus builds from a Cursor shell hook: no transcript, and a
        // session id that is null when Cursor sent none.
        let cursor = crate::harnesses::cursor::to_canonical(&json!({
            "hook_event_name": "beforeShellExecution",
            "cwd": "/work/app",
            "command": "ls",
        }))
        .unwrap();
        assert!(!cupcake_can_read(&cursor), "{cursor}");

        let handed = annotated(&nowhere(), Path::new("/work/app"), &cursor);
        assert!(cupcake_can_read(&handed), "{handed}");
        assert_eq!(handed["session_id"], "");
        assert_eq!(handed["transcript_path"], "");
        assert_eq!(handed["cwd"], "/work/app");
        assert_eq!(handed["tool_input"]["command"], "ls");
    }

    #[test]
    fn what_is_filled_in_is_what_the_call_is_being_judged_as() {
        // No `cwd`, no `tool_name`, and a command: cerberus reads this as a
        // shell call run from the directory it was given.
        let bare = json!({ "tool_input": { "command": "ls" } });
        let handed = annotated(&nowhere(), Path::new("/judged/here"), &bare);
        assert!(cupcake_can_read(&handed), "{handed}");
        assert_eq!(handed["cwd"], "/judged/here");
        assert_eq!(handed["tool_name"], "Bash");

        // No `tool_input` at all is an empty one.
        let no_input = json!({ "session_id": "s", "cwd": "/w", "tool_name": "SomeTool" });
        let handed = annotated(&nowhere(), Path::new("/w"), &no_input);
        assert_eq!(handed["tool_input"], json!({}));
        assert_eq!(handed["tool_name"], "SomeTool");
    }

    #[test]
    fn a_call_that_names_no_tool_and_runs_no_command_is_left_for_cupcake_to_refuse() {
        // There is nothing to read it as, and a call nobody can read is not
        // one to let through.
        let unreadable = json!({ "session_id": "s", "tool_input": { "file_path": "/w/a" } });
        let handed = annotated(&nowhere(), Path::new("/w"), &unreadable);
        assert!(handed.get("tool_name").is_none());
        assert!(!cupcake_can_read(&handed));
    }

    #[test]
    fn stub_installed_false_when_missing() {
        let dir = temp_dir().join(format!(
            "cerberus-cupcake-test-{}-missing",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        assert!(!project_installed(&dir));
    }

    #[test]
    fn stub_installed_true_when_policies_dir_present() {
        let dir = temp_dir().join(format!(
            "cerberus-cupcake-test-{}-present",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".cupcake/policies/claude")).unwrap();
        assert!(project_installed(&dir));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn global_installed_false_when_missing() {
        let dir = temp_dir().join(format!(
            "cerberus-cupcake-global-test-{}-missing",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        assert!(!global_installed(&dir));
    }

    #[test]
    fn global_installed_true_when_policies_dir_present() {
        let dir = temp_dir().join(format!(
            "cerberus-cupcake-global-test-{}-present",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("policies/claude")).unwrap();
        assert!(global_installed(&dir));
        fs::remove_dir_all(&dir).ok();
    }
}
