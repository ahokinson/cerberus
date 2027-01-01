use super::{Version, blocks_on_failure, hooks_check, settings};
use crate::config::Paths;
use crate::domain::{Check, str_field, tool_input_command, tool_name};
use crate::ports::HarnessInstaller;
use crate::process::command_exists;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

/// The first Codex release whose hook handlers accept `onFailure`.
const ON_FAILURE_SINCE: Version = (0, 173, 0);

/// The `[features]` keys that switch Codex's hooks on and off. `hooks` is
/// the current one, stable and on by default; `codex_hooks` is the name it
/// had while the engine was under development, still honored as an alias.
const HOOKS_FEATURE_KEYS: [&str; 2] = ["hooks", "codex_hooks"];

/// The `[features]` key that explicitly switches hooks off in Codex's own
/// `config.toml`, if one does.
///
/// cerberus used to write `codex_hooks = true` here, because hooks were off
/// by default and silent no-ops without it. They are on by default now, so
/// there is nothing to write and this only reads: an explicit `false` is the
/// one way the file can still leave cerberus's hooks wired and dead, and it
/// is the user's own line, reported rather than overridden.
fn hooks_disabled_by(config_path: &Path) -> Option<&'static str> {
    let doc: toml::Value = toml::from_str(&fs::read_to_string(config_path).ok()?).ok()?;
    let features = doc.get("features")?;
    HOOKS_FEATURE_KEYS
        .into_iter()
        .find(|key| features.get(key).and_then(toml::Value::as_bool) == Some(false))
}

/// The tool name Codex's file edits arrive under. Its `tool_input.command`
/// is the whole patch as text, not a command line.
const APPLY_PATCH: &str = "apply_patch";

/// The header lines that name a file in a Codex patch.
const ADD_FILE: &str = "*** Add File: ";
const UPDATE_FILE: &str = "*** Update File: ";
const DELETE_FILE: &str = "*** Delete File: ";
const MOVE_TO: &str = "*** Move to: ";

/// One file's part of a Codex patch.
#[derive(Debug, PartialEq, Eq)]
struct Section {
    /// The patch creates this file, as opposed to changing or deleting it.
    creates: bool,
    path: String,
    /// Where an update also moves the file to.
    moved_to: Option<String>,
    /// The patch lines under this file's header.
    body: String,
}

/// The path a patch header line names, if `line` is that kind of header.
fn header<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    line.strip_prefix(prefix)
        .map(str::trim)
        .filter(|path| !path.is_empty())
}

/// The files a Codex patch touches, in order.
///
/// Every rule and policy about a path reads `tool_input.file_path`, which a
/// patch does not have: the paths are inside the patch text. Until they are
/// pulled out, nothing path-based (the Claude settings file, CI workflows,
/// cerberus's own files) applied to an edit Codex made.
fn sections(patch: &str) -> Vec<Section> {
    let mut found: Vec<Section> = Vec::new();
    for line in patch.lines() {
        let added = header(line, ADD_FILE);
        let changed = header(line, UPDATE_FILE).or_else(|| header(line, DELETE_FILE));
        if let Some(path) = added.or(changed) {
            found.push(Section {
                creates: added.is_some(),
                path: path.to_string(),
                moved_to: None,
                body: String::new(),
            });
        } else if let Some(current) = found.last_mut() {
            if let Some(target) = header(line, MOVE_TO) {
                current.moved_to = Some(target.to_string());
            } else if !line.starts_with("*** ") {
                current.body.push_str(line);
                current.body.push('\n');
            }
        }
    }
    found
}

/// The content a patch gives a file: its `+` lines with the marker removed.
/// For a new file that is everything a `Write` of it would have carried.
fn added_content(body: &str) -> String {
    body.lines()
        .filter_map(|line| line.strip_prefix('+'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The canonical events for one Codex hook event. Everything but a patch is
/// already in Claude's shape and is returned as it came. A patch becomes one
/// event per file it names, each with an absolute `file_path`, so the heads
/// judge every file the patch touches:
///
/// - `Write` for a file it creates, and for the place it moves one to;
/// - `Edit` for a file it changes or deletes. A deletion has no tool of its
///   own in Claude's vocabulary, and `Edit` is what makes a path rule look
///   at it.
///
/// A patch that names no file is an error: there is nothing to judge, and a
/// patch `guard` can't read is not one it has looked at.
pub fn to_canonical(event: Value) -> Result<Vec<Value>, String> {
    if tool_name(&event) != Some(APPLY_PATCH) {
        return Ok(vec![event]);
    }
    let found = sections(tool_input_command(&event).unwrap_or_default());
    if found.is_empty() {
        return Err("the patch names no file".to_string());
    }
    let cwd = PathBuf::from(str_field(&event, "cwd").unwrap_or_default());
    let absolute = |path: &str| cwd.join(path).to_string_lossy().into_owned();
    let canonical = |tool: &str, tool_input: Value| {
        let mut canonical = event.clone();
        canonical["tool_name"] = json!(tool);
        canonical["tool_input"] = tool_input;
        canonical
    };

    let mut events = Vec::new();
    for section in &found {
        let content = added_content(&section.body);
        events.push(if section.creates {
            canonical(
                "Write",
                json!({ "file_path": absolute(&section.path), "content": content }),
            )
        } else {
            canonical(
                "Edit",
                json!({ "file_path": absolute(&section.path), "patch": section.body }),
            )
        });
        if let Some(target) = &section.moved_to {
            events.push(canonical(
                "Write",
                json!({ "file_path": absolute(target), "content": content }),
            ));
        }
    }
    Ok(events)
}

/// Codex CLI: hooks in `~/.codex/hooks.json`.
pub struct Codex;

impl HarnessInstaller for Codex {
    fn detected(&self, _paths: &Paths) -> bool {
        command_exists("codex")
    }

    fn skipped(&self) -> &'static str {
        "codex: not on PATH, skipping hooks.json wiring"
    }

    fn install(&self, paths: &Paths) -> Vec<String> {
        let (block_on_failure, too_old) = blocks_on_failure("Codex", "codex", ON_FAILURE_SINCE);
        let mut problems: Vec<String> = too_old.into_iter().collect();
        // Codex has no event for a config reload, and rebuilds its hooks
        // only when a client asks it to, so there is nothing to vet.
        let wiring = settings::Wiring {
            block_on_failure,
            vets_config_changes: false,
        };
        match settings::install_hooks(&paths.codex_hooks_json(), wiring) {
            Ok(report) => {
                if report.pretooluse_changed {
                    println!("codex hooks.json: `cerberus guard` now runs first on PreToolUse");
                } else {
                    println!("codex hooks.json: PreToolUse entry already up to date");
                }
                if report.sessionstart_changed {
                    println!("codex hooks.json: `cerberus health` now runs first on SessionStart");
                } else {
                    println!("codex hooks.json: SessionStart entry already up to date");
                }
                // Codex runs a user-level hook only once a person has trusted
                // that exact definition, and any change to it voids the trust.
                if report.pretooluse_changed || report.sessionstart_changed {
                    problems.push(format!(
                        "Codex skips a hook until you trust its exact definition, and cerberus \
                        just wrote or changed its hooks in {}. Start `codex`, review the hooks it \
                        lists, and trust them. Until you do, Codex runs unguarded, and `codex \
                        exec` skips untrusted hooks without saying so",
                        paths.codex_hooks_json().display()
                    ));
                }
            }
            Err(e) => problems.push(format!(
                "couldn't update {}: {e}",
                paths.codex_hooks_json().display()
            )),
        }
        if let Some(key) = hooks_disabled_by(&paths.codex_config_toml()) {
            problems.push(format!(
                "{} has `[features] {key} = false` set explicitly. cerberus's Codex hooks are \
                installed but will not fire until that line is removed (left alone since you set \
                it, not cerberus)",
                paths.codex_config_toml().display()
            ));
        }
        problems
    }

    fn check(&self, paths: &Paths) -> Check {
        hooks_check(
            "hooks.codex",
            "Codex hooks.json",
            &paths.codex_hooks_json(),
            self.expected(paths),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with(name: &str, contents: Option<&str>) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("cerberus-codex-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        if let Some(contents) = contents {
            fs::write(&path, contents).unwrap();
        }
        path
    }

    fn cleanup(path: &Path) {
        fs::remove_dir_all(path.parent().unwrap()).ok();
    }

    const PATCH: &str = "*** Begin Patch\n\
        *** Add File: docs/new.md\n\
        +# Title\n\
        +body\n\
        *** Update File: src/main.rs\n\
        *** Move to: src/app.rs\n\
        @@ fn main\n\
        -old\n\
        +new\n\
        *** Delete File: /abs/old.txt\n\
        *** End Patch";

    fn patch_event(patch: &str) -> Value {
        json!({
            "session_id": "s1",
            "turn_id": "t1",
            "cwd": "/work/app",
            "hook_event_name": "PreToolUse",
            "tool_name": "apply_patch",
            "tool_input": { "command": patch },
        })
    }

    #[test]
    fn sections_finds_each_file_with_its_own_lines() {
        let found = sections(PATCH);
        assert_eq!(found.len(), 3, "{found:?}");
        assert_eq!(
            found[0],
            Section {
                creates: true,
                path: "docs/new.md".into(),
                moved_to: None,
                body: "+# Title\n+body\n".into(),
            }
        );
        assert!(!found[1].creates);
        assert_eq!(found[1].path, "src/main.rs");
        assert_eq!(found[1].moved_to.as_deref(), Some("src/app.rs"));
        assert_eq!(found[1].body, "@@ fn main\n-old\n+new\n");
        assert_eq!(found[2].path, "/abs/old.txt");
        assert_eq!(found[2].body, "");
    }

    #[test]
    fn sections_ignores_what_names_no_file() {
        for nothing in [
            "",
            "*** Begin Patch\n*** End Patch",
            "*** Add File: \n+x",
            "*** Move to: orphan.rs\n+x",
            "+a line with no file above it",
        ] {
            assert!(sections(nothing).is_empty(), "{nothing:?}");
        }
    }

    #[test]
    fn a_patch_becomes_one_event_per_file_with_absolute_paths() {
        let events = to_canonical(patch_event(PATCH)).unwrap();
        let seen: Vec<(&str, &str)> = events
            .iter()
            .map(|e| {
                (
                    e["tool_name"].as_str().unwrap(),
                    e["tool_input"]["file_path"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            vec![
                ("Write", "/work/app/docs/new.md"),
                ("Edit", "/work/app/src/main.rs"),
                ("Write", "/work/app/src/app.rs"),
                ("Edit", "/abs/old.txt"),
            ]
        );
        assert_eq!(events[0]["tool_input"]["content"], "# Title\nbody");
        assert_eq!(events[1]["tool_input"]["patch"], "@@ fn main\n-old\n+new\n");
        assert_eq!(events[2]["tool_input"]["content"], "new");
        // The rest of the envelope rides along on every one of them.
        for event in &events {
            assert_eq!(event["session_id"], "s1");
            assert_eq!(event["turn_id"], "t1");
            assert_eq!(event["cwd"], "/work/app");
        }
    }

    #[test]
    fn a_patch_that_names_no_file_is_an_error() {
        let empty = to_canonical(patch_event("*** Begin Patch\n*** End Patch"));
        assert_eq!(empty, Err("the patch names no file".to_string()));
        let mut no_command = patch_event("");
        no_command["tool_input"] = json!({});
        assert!(to_canonical(no_command).is_err());
    }

    #[test]
    fn anything_but_a_patch_is_returned_as_it_came() {
        let bash =
            json!({ "turn_id": "t", "tool_name": "Bash", "tool_input": { "command": "ls" } });
        assert_eq!(to_canonical(bash.clone()), Ok(vec![bash]));
    }

    #[test]
    fn hooks_are_on_when_nothing_says_otherwise() {
        for (name, contents) in [
            ("missing", None),
            ("empty", Some("")),
            ("no-features", Some("model = \"gpt-5\"\n")),
            ("other-feature", Some("[features]\nother_feature = false\n")),
            (
                "enabled",
                Some("[features]\nhooks = true\ncodex_hooks = true\n"),
            ),
            ("unparseable", Some("this is = = not toml")),
        ] {
            let path = config_with(name, contents);
            assert_eq!(hooks_disabled_by(&path), None, "{name}");
            cleanup(&path);
        }
    }

    #[test]
    fn an_explicit_false_on_either_key_is_found_and_named() {
        let current = config_with("hooks-false", Some("[features]\nhooks = false\n"));
        assert_eq!(hooks_disabled_by(&current), Some("hooks"));
        cleanup(&current);

        let alias = config_with("alias-false", Some("[features]\ncodex_hooks = false\n"));
        assert_eq!(hooks_disabled_by(&alias), Some("codex_hooks"));
        cleanup(&alias);
    }

    #[test]
    fn reading_the_config_never_changes_it() {
        let contents = "# mine\nmodel = \"gpt-5\"\n\n[features]\nhooks = false\n";
        let path = config_with("untouched", Some(contents));
        hooks_disabled_by(&path);
        assert_eq!(fs::read_to_string(&path).unwrap(), contents);
        cleanup(&path);
    }
}
