//! One module per agent harness cerberus can guard, each a
//! [`HarnessInstaller`]. Codex CLI's hook file already matches Claude's
//! shape, so the two share [`settings::install_hooks`]; Cursor's payload
//! differs and has its own translation in [`cursor`], and Codex's file
//! edits arrive as a patch that [`codex`] takes apart.

pub mod claude;
pub mod codex;
pub mod cursor;
pub mod hermes;
pub mod opencode;
pub mod settings;

use crate::config::Paths;
use crate::domain::Check;
use crate::ports::HarnessInstaller;
use crate::process::{PROBE_DEADLINE, run_with_deadline};
use crate::state::sightings;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

/// Which harness sent a hook event, read off the event itself, so `cerberus
/// guard` needs no `--harness` flag and the identical command line works in
/// every harness's hook config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Harness {
    /// Claude Code, and the Hermes and opencode plugins, which send
    /// Claude's shape and carry nothing that tells them apart.
    Claude,
    Codex,
    Cursor,
}

impl Harness {
    /// Cursor names its own hook events. Codex adds a `turn_id` to every
    /// event, required by its schema. Anything else is Claude's shape.
    pub fn of(event: &Value) -> Self {
        if cursor::to_canonical(event).is_some() {
            Harness::Cursor
        } else if event.get("turn_id").is_some() {
            Harness::Codex
        } else {
            Harness::Claude
        }
    }

    /// The name the decision record keeps.
    pub fn name(self) -> &'static str {
        match self {
            Harness::Claude => "claude",
            Harness::Codex => "codex",
            Harness::Cursor => "cursor",
        }
    }

    /// The canonical (Claude-shaped) events the heads judge for one hook
    /// event: usually the event itself, Cursor's translated into Claude's
    /// envelope, and a Codex patch as one event per file it touches. `Err`
    /// is an event that can't be turned into something to judge.
    pub fn canonical(self, event: Value) -> Result<Vec<Value>, String> {
        match self {
            Harness::Claude => Ok(vec![event]),
            Harness::Cursor => Ok(vec![cursor::to_canonical(&event).unwrap_or(event)]),
            Harness::Codex => codex::to_canonical(event),
        }
    }

    /// Whether this harness can put an `ask` to a person. Codex cannot: it
    /// reads `ask` as hook output it does not support and runs the call.
    pub fn can_ask(self) -> bool {
        !matches!(self, Harness::Codex)
    }

    /// Puts a decision in the shape this harness reads. `None` means there
    /// is nothing to print.
    pub fn render(self, decision: String) -> Option<String> {
        match self {
            Harness::Cursor => cursor::from_decision(&decision),
            Harness::Claude | Harness::Codex => Some(decision),
        }
    }
}

/// A harness CLI's version: major, minor, patch.
pub(crate) type Version = (u64, u64, u64);

fn dotted(version: Version) -> String {
    format!("{}.{}.{}", version.0, version.1, version.2)
}

/// Pulls the first `N.N.N` out of whatever `<harness> --version` printed:
/// `2.1.358 (Claude Code)`, `codex-cli 0.180.0`, `0.181.0-alpha.34`.
pub(crate) fn parse_version(text: &str) -> Option<Version> {
    text.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .find_map(|token| {
            let mut numbers = token.split('.').map(str::parse::<u64>);
            let version = (
                numbers.next()?.ok()?,
                numbers.next()?.ok()?,
                numbers.next()?.ok()?,
            );
            Some(version)
        })
}

/// What `<bin> --version` reports, or `None` when it can't be run or read.
fn cli_version(bin: &str) -> Option<Version> {
    let mut command = Command::new(bin);
    command.arg("--version");
    let ran = run_with_deadline(command, None, PROBE_DEADLINE).ok()?;
    parse_version(&String::from_utf8_lossy(&ran.stdout))
}

/// Whether the harness behind `bin` is new enough to be told to block a
/// tool call when the guard hook fails (see `settings::guard_hook`), and the
/// problem to report when it isn't.
///
/// `since` is the first version that knows the key. A version that can't be
/// read is treated as too old: writing a key a harness doesn't know risks
/// the whole hooks file being refused, which is worse than a guard that is
/// wired but fails open, and the problem text says which of the two the user
/// now has.
pub(crate) fn blocks_on_failure(name: &str, bin: &str, since: Version) -> (bool, Option<String>) {
    let consequence = "The guard hook was written without `onFailure: \"block\"`, so a guard \
        that crashes, hangs or cannot start lets the tool call through";
    match cli_version(bin) {
        Some(found) if found >= since => (true, None),
        Some(found) => (
            false,
            Some(format!(
                "{name} {} is older than {}, the first version that can block a tool call when \
                a hook fails. {consequence}. Update {name}, then run `cerberus init` again.",
                dotted(found),
                dotted(since)
            )),
        ),
        None => (
            false,
            Some(format!(
                "couldn't read {name}'s version from `{bin} --version`, and only {} or newer can \
                block a tool call when a hook fails. {consequence}. Run `cerberus init` again \
                once `{bin} --version` works.",
                dotted(since)
            )),
        ),
    }
}

/// Every supported harness, in the order `init` wires them.
pub fn all() -> Vec<Box<dyn HarnessInstaller>> {
    vec![
        Box::new(claude::Claude),
        Box::new(codex::Codex),
        Box::new(cursor::Cursor),
        Box::new(hermes::Hermes),
        Box::new(opencode::Opencode),
    ]
}

/// One settings or hooks file a harness reads, parsed.
#[derive(Clone, Debug)]
pub(crate) struct Layer {
    pub path: PathBuf,
    /// `Null` for a file that is missing or does not parse: it wires
    /// nothing and sets nothing.
    pub settings: Value,
}

impl Layer {
    pub(crate) fn read(path: PathBuf) -> Self {
        let settings = fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or(Value::Null);
        Self { path, settings }
    }

    /// [`Self::read`], for a file that is there. `None` for one that isn't.
    pub(crate) fn existing(path: PathBuf) -> Option<Self> {
        path.is_file().then(|| Self::read(path))
    }
}

/// Every file named `relative` in `dir` and in each directory above it,
/// nearest first: where a harness looks for a project's own settings.
pub(crate) fn in_and_above(dir: &Path, relative: &[&str]) -> Vec<PathBuf> {
    dir.ancestors()
        .flat_map(|ancestor| relative.iter().map(move |name| ancestor.join(name)))
        .filter(|file| file.is_file())
        .collect()
}

/// `doctor`'s check for a harness nobody is expected to be running.
pub(crate) fn not_in_use(id: &'static str, name: &str) -> Check {
    Check::ok(None, id, format!("{name}: harness not in use"))
}

/// A harness's hook definition: the part of each of `layers` that decides
/// whether the guard is called, one after the other.
pub(crate) fn definition_of<'a>(layers: impl IntoIterator<Item = &'a Layer>) -> String {
    layers
        .into_iter()
        .map(|layer| settings::definition(&layer.settings))
        .collect()
}

/// `doctor`'s check that a harness calls the guard, not merely that its
/// files say it should: whether a call from it has arrived since cerberus
/// first saw its hooks read `definition`. See `state::sightings`.
///
/// `how` is what a person does to prove it. `now` is the moment a
/// definition cerberus has not seen before is taken to have been first
/// seen.
pub(crate) fn seen_check(
    id: &'static str,
    name: &str,
    harness: Harness,
    paths: &Paths,
    definition: &str,
    how: &str,
    now: SystemTime,
) -> Check {
    let since = sightings::first_seen(paths, harness.name(), definition, now);
    match sightings::last(paths, harness.name()) {
        Some(seen) if seen >= since => Check::ok(
            None,
            id,
            format!("{name} has called the guard since its hooks last changed"),
        ),
        seen => Check::exposed(
            id,
            match seen {
                Some(_) => format!("{name} has not called the guard since its hooks last changed"),
                None => format!("{name} has never called the guard"),
            },
        )
        .detail(
            "a hooks file says what a harness was asked to run; only a call arriving shows that \
            it does",
        )
        .fix(how),
    }
}

/// `doctor`'s check for a harness wired through a plugin file or directory.
pub(crate) fn plugin_check(id: &'static str, name: &str, expected: bool, file: &Path) -> Check {
    if !expected {
        not_in_use(id, name)
    } else if file.exists() {
        Check::ok(None, id, format!("{name} installed"))
    } else {
        Check::exposed(id, format!("{name} missing"))
            .detail(format!("expected {}", file.display()))
            .fix("cerberus init")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Status;

    #[test]
    fn a_layer_that_is_missing_or_garbled_sets_nothing() {
        let dir =
            std::env::temp_dir().join(format!("cerberus-harness-layer-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("settings.json");

        assert!(Layer::existing(file.clone()).is_none());
        assert_eq!(Layer::read(file.clone()).settings, Value::Null);

        fs::write(&file, "{ not json").unwrap();
        assert_eq!(Layer::existing(file.clone()).unwrap().settings, Value::Null);

        fs::write(&file, r#"{"disableAllHooks":true}"#).unwrap();
        let layer = Layer::existing(file.clone()).unwrap();
        assert_eq!(layer.settings["disableAllHooks"], true);
        assert_eq!(layer.path, file);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn project_files_are_found_in_the_directory_and_above_it_nearest_first() {
        let root =
            std::env::temp_dir().join(format!("cerberus-harness-above-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let inner = root.join("repo/crates/inner");
        fs::create_dir_all(inner.join(".claude")).unwrap();
        fs::create_dir_all(root.join("repo/.claude")).unwrap();
        fs::write(inner.join(".claude/settings.json"), "{}").unwrap();
        fs::write(root.join("repo/.claude/settings.local.json"), "{}").unwrap();

        let found = in_and_above(
            &inner,
            &[".claude/settings.local.json", ".claude/settings.json"],
        );
        let under_root: Vec<&PathBuf> = found.iter().filter(|f| f.starts_with(&root)).collect();
        assert_eq!(
            under_root,
            [
                &inner.join(".claude/settings.json"),
                &root.join("repo/.claude/settings.local.json"),
            ]
        );
        let _ = fs::remove_dir_all(&root);
    }

    use crate::service::healths::testing::scratch_paths;
    use crate::state::sightings::testing::seen_at;
    use std::time::Duration;

    /// A moment `secs` into a made-up day, so a test says what came first.
    fn at(secs: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000 + secs)
    }

    /// The check for Codex, whose hooks read `definition` at `now`.
    fn seen(paths: &Paths, definition: &str, now: SystemTime) -> Check {
        seen_check(
            "seen.codex",
            "Codex",
            Harness::Codex,
            paths,
            definition,
            "trust the hook",
            now,
        )
    }

    #[test]
    fn a_harness_has_to_call_the_guard_after_cerberus_first_saw_its_hooks() {
        let paths = scratch_paths("harness-seen");

        let never = seen(&paths, "hooks v1", at(100));
        assert_eq!(never.status, Status::Exposed);
        assert!(never.summary.contains("has never called the guard"));
        assert_eq!(never.fix.as_deref(), Some("trust the hook"));

        seen_at(&paths, "codex", at(200));
        let called = seen(&paths, "hooks v1", at(300));
        assert_eq!(called.status, Status::Ok, "{}", called.summary);

        // The hooks change: the earlier call proves nothing about them.
        let stale = seen(&paths, "hooks v2", at(400));
        assert_eq!(stale.status, Status::Exposed);
        assert!(stale.summary.contains("has not called the guard since"));

        seen_at(&paths, "codex", at(500));
        assert_eq!(seen(&paths, "hooks v2", at(600)).status, Status::Ok);
    }

    #[test]
    fn hooks_that_still_read_the_same_ask_for_no_new_proof() {
        let paths = scratch_paths("harness-seen-unchanged");
        seen(&paths, "hooks v1", at(100));
        seen_at(&paths, "codex", at(200));
        // Looked at again much later, with nothing about the hooks changed.
        assert_eq!(seen(&paths, "hooks v1", at(9_000)).status, Status::Ok);
    }

    #[test]
    fn a_call_from_before_cerberus_saw_the_hooks_is_not_proof_of_them() {
        // The call may have been made under whatever the hooks said before.
        let paths = scratch_paths("harness-seen-too-early");
        seen_at(&paths, "codex", at(100));
        let check = seen(&paths, "hooks v1", at(200));
        assert_eq!(check.status, Status::Exposed);
        assert!(check.summary.contains("has not called the guard since"));
    }

    #[test]
    fn a_definition_is_every_layers_hooks_and_nothing_else_in_them() {
        let layer = |settings: Value| Layer {
            path: PathBuf::from("/x/settings.json"),
            settings,
        };
        let system = layer(serde_json::json!({ "hooks": { "PreToolUse": [] } }));
        let user = layer(serde_json::json!({ "hooks": {}, "model": "a" }));
        let retuned = layer(serde_json::json!({ "hooks": {}, "model": "b" }));
        let rewired = layer(serde_json::json!({ "hooks": { "Stop": [] }, "model": "a" }));

        let definition = definition_of([&system, &user]);
        assert_eq!(definition, definition_of([&system, &retuned]));
        assert_ne!(definition, definition_of([&system, &rewired]));
        assert_ne!(definition, definition_of([&user]));
    }

    #[test]
    fn the_harness_is_read_off_the_event() {
        use serde_json::json;
        let claude = json!({ "session_id": "s", "tool_name": "Bash", "tool_input": {} });
        assert_eq!(Harness::of(&claude), Harness::Claude);
        let codex = json!({ "session_id": "s", "turn_id": "t", "tool_name": "Bash" });
        assert_eq!(Harness::of(&codex), Harness::Codex);
        let cursor = json!({ "hook_event_name": "beforeShellExecution", "command": "ls" });
        assert_eq!(Harness::of(&cursor), Harness::Cursor);
        assert_eq!(Harness::of(&json!({})), Harness::Claude);

        assert_eq!(Harness::Claude.name(), "claude");
        assert_eq!(Harness::Codex.name(), "codex");
        assert_eq!(Harness::Cursor.name(), "cursor");
    }

    #[test]
    fn only_codex_cannot_put_an_ask_to_a_person() {
        assert!(Harness::Claude.can_ask());
        assert!(Harness::Cursor.can_ask());
        assert!(!Harness::Codex.can_ask());
    }

    #[test]
    fn each_harness_gets_its_own_canonical_events_and_its_own_answer() {
        use serde_json::json;
        let claude = json!({ "tool_name": "Bash", "tool_input": { "command": "ls" } });
        assert_eq!(
            Harness::Claude.canonical(claude.clone()),
            Ok(vec![claude.clone()])
        );

        let cursor = json!({ "hook_event_name": "beforeShellExecution", "command": "ls" });
        let events = Harness::Cursor.canonical(cursor).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["tool_name"], "Bash");
        assert_eq!(events[0]["tool_input"]["command"], "ls");

        let patch = json!({
            "turn_id": "t", "cwd": "/w", "tool_name": "apply_patch",
            "tool_input": { "command": "*** Add File: a\n+x\n*** Add File: b\n+y" },
        });
        assert_eq!(Harness::Codex.canonical(patch).unwrap().len(), 2);

        let deny = crate::domain::pretooluse_deny("no");
        assert_eq!(Harness::Claude.render(deny.clone()), Some(deny.clone()));
        assert_eq!(Harness::Codex.render(deny.clone()), Some(deny.clone()));
        let rendered = Harness::Cursor.render(deny).unwrap();
        assert!(rendered.contains("\"permission\":\"deny\""), "{rendered}");
    }

    #[test]
    fn parse_version_finds_the_first_dotted_triple() {
        assert_eq!(parse_version("2.1.358 (Claude Code)"), Some((2, 1, 358)));
        assert_eq!(parse_version("codex-cli 0.180.0\n"), Some((0, 180, 0)));
        assert_eq!(parse_version("0.181.0-alpha.34"), Some((0, 181, 0)));
        assert_eq!(parse_version("v10.20.30.40"), Some((10, 20, 30)));
        for unreadable in ["", "claude", "1.2", "version .3.4", "1..2"] {
            assert_eq!(parse_version(unreadable), None, "{unreadable:?}");
        }
    }

    #[test]
    fn versions_compare_by_major_then_minor_then_patch() {
        assert!((2, 1, 295) >= (2, 1, 295));
        assert!((2, 2, 0) >= (2, 1, 295));
        assert!((2, 1, 294) < (2, 1, 295));
        assert!((1, 99, 999) < (2, 1, 295));
    }

    #[test]
    fn a_harness_whose_version_cannot_be_read_is_treated_as_too_old() {
        let (blocks, problem) =
            blocks_on_failure("Some Harness", "cerberus-test-no-such-harness", (1, 2, 3));
        assert!(!blocks);
        let problem = problem.unwrap();
        assert!(
            problem.contains("couldn't read Some Harness's version"),
            "{problem}"
        );
        assert!(problem.contains("1.2.3 or newer"), "{problem}");
        assert!(problem.contains("lets the tool call through"), "{problem}");
    }

    #[test]
    fn a_plugin_is_a_way_past_only_when_expected_and_missing() {
        let dir =
            std::env::temp_dir().join(format!("cerberus-harness-plugin-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("plugin.ts");

        assert_eq!(plugin_check("p", "x", false, &file).status, Status::Ok);
        assert_eq!(plugin_check("p", "x", true, &file).status, Status::Exposed);
        fs::write(&file, "").unwrap();
        assert_eq!(plugin_check("p", "x", true, &file).status, Status::Ok);
        let _ = fs::remove_dir_all(&dir);
    }
}
