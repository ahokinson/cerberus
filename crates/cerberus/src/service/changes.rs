use crate::config::Paths;
use crate::domain::{parse_event, read_stdin_raw, str_field};
use crate::harnesses::settings::{disables_hooks, wires_guard};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The exit code Claude Code reads as "do not apply this settings change".
const EXIT_BLOCK: i32 = 2;

/// The `ConfigChange` sources that are the user's own settings file, and a
/// project's shared and local ones.
const USER_SETTINGS: &str = "user_settings";
const PROJECT_SETTINGS: [&str; 2] = ["project_settings", "local_settings"];

/// Why a settings file that just changed must not be applied to the running
/// session, or `None` to let the reload go ahead.
///
/// Claude Code watches its settings files and reloads them live, hooks
/// included, and a project's or a local file's `disableAllHooks` outranks
/// the user's. So one edit to one file, made by the agent, by a `git pull`,
/// or by anything else, takes the guard out of a session that is still
/// running, and `PreToolUse` cannot see it: the tool call that wrote the
/// file may have been judged, but the reload is not a tool call. This runs
/// on the reload itself.
///
/// Two changes are refused:
///
/// - any of the three files now sets `disableAllHooks`;
/// - the user's file no longer runs `cerberus guard` (it was emptied,
///   replaced, or no longer parses), and the system-level settings do not
///   run it either.
///
/// A project file that doesn't parse, or is gone, switches nothing off and
/// is let through. A refused change is not undone on disk: the session
/// keeps the settings it had, and the file takes effect at the next start,
/// which is a person's to notice. `doctor` reports both conditions.
///
/// `managed` is where the system-level settings may be
/// (`Paths::claude_managed_settings`).
fn objection(paths: &Paths, managed: &[PathBuf], event: &Value) -> Option<String> {
    let source = str_field(event, "source")?;
    let is_user = source == USER_SETTINGS;
    if !is_user && !PROJECT_SETTINGS.contains(&source) {
        return None;
    }
    let file = str_field(event, "file_path")
        .map(PathBuf::from)
        .or_else(|| is_user.then(|| paths.claude_settings_json()))?;
    let settings = read(&file);

    if settings.as_ref().is_some_and(disables_hooks) {
        return Some(format!(
            "cerberus: refusing to reload {}: it sets `disableAllHooks`, which would switch the \
            guard off for this session. Hooks stay as they were. Whether the guard runs is a \
            human's call.",
            file.display()
        ));
    }
    let guard_still_wired = settings.as_ref().is_some_and(wires_guard)
        || managed
            .iter()
            .filter_map(|file| read(file))
            .any(|settings| wires_guard(&settings));
    if is_user && !guard_still_wired {
        return Some(format!(
            "cerberus: refusing to reload {}: it no longer runs `cerberus guard` on PreToolUse \
            (the hook is gone, or the file is missing or does not parse), which would leave this \
            session unguarded. Hooks stay as they were. Run `cerberus init` to restore the hook.",
            file.display()
        ));
    }
    None
}

/// The settings file at `path` as JSON, or `None` when there isn't one that
/// can be read and parsed.
fn read(path: &Path) -> Option<Value> {
    serde_json::from_str(&fs::read_to_string(path).ok()?).ok()
}

/// Decides one `ConfigChange` hook event and returns the exit code. A block
/// is exit [`EXIT_BLOCK`] with the reason on stderr.
///
/// An event that can't be read is refused. There is no telling what changed,
/// and the cost of refusing is only that the session keeps the settings it
/// already had.
fn decide(paths: &Paths, managed: &[PathBuf], raw: &str, err: &mut impl Write) -> i32 {
    let why = match parse_event(raw) {
        Some(event) => objection(paths, managed, &event),
        None => Some(
            "cerberus: refusing a settings reload it could not read the hook event for (it was \
            empty or not a JSON object). Hooks stay as they were."
                .to_string(),
        ),
    };
    match why {
        Some(why) => {
            let _ = writeln!(err, "{why}");
            EXIT_BLOCK
        }
        None => 0,
    }
}

/// The `ConfigChange` hook.
pub fn run(paths: &Paths) -> i32 {
    decide(
        paths,
        &Paths::claude_managed_settings(),
        &read_stdin_raw(),
        &mut std::io::stderr(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harnesses::settings::{Wiring, install_hooks};
    use crate::service::healths::testing::scratch_paths;
    use serde_json::json;

    /// A settings file under `paths.home`, holding `contents`.
    fn settings_file(paths: &Paths, relative: &str, contents: &str) -> PathBuf {
        let file = paths.home.join(relative);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, contents).unwrap();
        file
    }

    /// The user's settings file with the guard wired the way `init` does it.
    fn wired_user_settings(paths: &Paths) -> PathBuf {
        let file = paths.claude_settings_json();
        let wiring = Wiring {
            block_on_failure: true,
            vets_config_changes: true,
        };
        install_hooks(&file, wiring).unwrap();
        file
    }

    fn change(source: &str, file: &Path) -> String {
        json!({
            "hook_event_name": "ConfigChange",
            "session_id": "s1",
            "source": source,
            "file_path": file,
        })
        .to_string()
    }

    /// Decided on a machine with no system-level settings.
    fn decided(paths: &Paths, raw: &str) -> (i32, String) {
        let mut err = Vec::new();
        let code = decide(paths, &[], raw, &mut err);
        (code, String::from_utf8(err).unwrap())
    }

    #[test]
    fn a_guard_wired_at_the_system_level_covers_a_user_file_without_it() {
        let paths = scratch_paths("changes-managed");
        let user = settings_file(&paths, ".claude/settings.json", "{}");
        let managed = paths.home.join("managed-settings.json");
        install_hooks(
            &managed,
            Wiring {
                block_on_failure: true,
                vets_config_changes: true,
            },
        )
        .unwrap();
        let absent = paths.home.join("no-such-managed-settings.json");

        let mut err = Vec::new();
        let raw = change("user_settings", &user);
        assert_eq!(
            decide(&paths, &[absent.clone(), managed], &raw, &mut err),
            0
        );
        assert_eq!(decide(&paths, &[absent], &raw, &mut err), EXIT_BLOCK);
        // Nothing at the system level excuses switching every hook off.
        fs::write(&user, r#"{"disableAllHooks":true}"#).unwrap();
        assert_eq!(decided(&paths, &raw).0, EXIT_BLOCK);
    }

    #[test]
    fn an_ordinary_change_is_let_through() {
        let paths = scratch_paths("changes-ordinary");
        let user = wired_user_settings(&paths);
        assert_eq!(
            decided(&paths, &change("user_settings", &user)),
            (0, String::new())
        );

        let project = settings_file(&paths, "work/.claude/settings.json", r#"{"model":"opus"}"#);
        assert_eq!(decided(&paths, &change("project_settings", &project)).0, 0);
        let local = settings_file(&paths, "work/.claude/settings.local.json", "{}");
        assert_eq!(decided(&paths, &change("local_settings", &local)).0, 0);
    }

    #[test]
    fn a_file_that_switches_every_hook_off_is_refused_whichever_file_it_is() {
        let paths = scratch_paths("changes-disable-all");
        wired_user_settings(&paths);
        for (source, relative) in [
            ("local_settings", "work/.claude/settings.local.json"),
            ("project_settings", "work/.claude/settings.json"),
            ("user_settings", ".claude/settings.json"),
        ] {
            let file = settings_file(&paths, relative, r#"{"disableAllHooks":true}"#);
            let (code, why) = decided(&paths, &change(source, &file));
            assert_eq!(code, EXIT_BLOCK, "{source}");
            assert!(why.contains("sets `disableAllHooks`"), "{why}");
            assert!(why.contains(&file.display().to_string()), "{why}");
        }
    }

    #[test]
    fn a_user_settings_file_that_drops_the_guard_is_refused() {
        let paths = scratch_paths("changes-unwired");
        for contents in [
            "{}",
            r#"{"hooks":{}}"#,
            r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"other"}]}]}}"#,
            "this is not json",
        ] {
            let file = settings_file(&paths, ".claude/settings.json", contents);
            let (code, why) = decided(&paths, &change("user_settings", &file));
            assert_eq!(code, EXIT_BLOCK, "{contents}");
            assert!(why.contains("no longer runs `cerberus guard`"), "{why}");
        }
        // Deleted outright.
        let gone = paths.claude_settings_json();
        fs::remove_file(&gone).unwrap();
        assert_eq!(
            decided(&paths, &change("user_settings", &gone)).0,
            EXIT_BLOCK
        );
    }

    #[test]
    fn the_users_file_is_looked_up_when_the_event_does_not_name_it() {
        let paths = scratch_paths("changes-no-path");
        let unnamed = json!({ "source": "user_settings" }).to_string();
        assert_eq!(decided(&paths, &unnamed).0, EXIT_BLOCK, "nothing is wired");
        wired_user_settings(&paths);
        assert_eq!(decided(&paths, &unnamed).0, 0);
        // A project change that names no file leaves nothing to look at.
        let project = json!({ "source": "project_settings" }).to_string();
        assert_eq!(decided(&paths, &project).0, 0);
    }

    #[test]
    fn a_project_file_that_is_broken_or_gone_switches_nothing_off() {
        let paths = scratch_paths("changes-project-broken");
        let broken = settings_file(&paths, "work/.claude/settings.json", "{ not json");
        assert_eq!(decided(&paths, &change("project_settings", &broken)).0, 0);
        let gone = paths.home.join("work/.claude/settings.local.json");
        assert_eq!(decided(&paths, &change("local_settings", &gone)).0, 0);
    }

    #[test]
    fn changes_this_hook_is_not_asked_about_are_let_through() {
        let paths = scratch_paths("changes-other-sources");
        let file = settings_file(&paths, "x.json", r#"{"disableAllHooks":true}"#);
        for source in ["policy_settings", "skills", "something_new"] {
            assert_eq!(decided(&paths, &change(source, &file)).0, 0, "{source}");
        }
        assert_eq!(decided(&paths, "{}").0, 0, "an event with no source");
    }

    #[test]
    fn an_event_that_cannot_be_read_is_refused() {
        let paths = scratch_paths("changes-unreadable");
        for raw in ["", "not json", "[]"] {
            let (code, why) = decided(&paths, raw);
            assert_eq!(code, EXIT_BLOCK, "{raw:?}");
            assert!(why.contains("could not read the hook event"), "{why}");
        }
    }
}
