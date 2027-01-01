//! Cursor's own hook mechanism: subprocess/JSON like Claude Code and
//! Codex, but split across two events with two different payload shapes
//! (`beforeShellExecution`, `beforeMCPExecution`) instead of one unified
//! `tool_name`/`tool_input` envelope, and a different response vocabulary
//! (`permission` rather than `permissionDecision`). Every Cursor hook
//! payload carries a `hook_event_name` field cerberus dispatches on
//! directly (see `guard::run`), so no `--harness` flag is needed.
//!
//! Cursor has no pre-write file hook (only the post-hoc `afterFileEdit`),
//! so cerberus can only guard Cursor's Bash and MCP tool calls, never
//! Write/Edit/NotebookEdit. That's a permanent limit of Cursor's current
//! hook surface, not a gap in cerberus.
//!
//! Cursor's `hooks.json` is additive across scope layers (enterprise/team/
//! project/user all run), unlike Claude's single contested array, so
//! [`install_hooks`] only needs idempotent add-if-missing, not the
//! remove-then-prepend dance `settings::merge` does, though it still
//! prepends to keep cerberus first defensively.

use super::{Harness, Layer, definition_of, not_in_use, seen_check};
use crate::config::Paths;
use crate::domain::permission_decision;
use crate::domain::{Check, Status};
use crate::harnesses::settings::{GUARD_COMMAND, array_entry, install_into};
use crate::ports::HarnessInstaller;
use crate::state::sightings;
use serde_json::{Value, json};
use std::io;
use std::path::Path;
use std::time::SystemTime;

const BEFORE_SHELL_EXECUTION: &str = "beforeShellExecution";
const BEFORE_MCP_EXECUTION: &str = "beforeMCPExecution";

/// Reshapes a Cursor hook payload into the Claude-Code-shaped envelope
/// every existing head already understands, so `judgement::engine`, `tirith`,
/// and `cupcake` need no Cursor awareness at all. `None` for any event
/// cerberus doesn't recognize (defensive: `init` only ever wires the two
/// above).
pub fn to_canonical(input: &Value) -> Option<Value> {
    match input.get("hook_event_name").and_then(Value::as_str) {
        Some(BEFORE_SHELL_EXECUTION) => Some(json!({
            "session_id": input.get("conversation_id"),
            "cwd": input.get("cwd"),
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": { "command": input.get("command") },
        })),
        Some(BEFORE_MCP_EXECUTION) => Some(json!({
            "session_id": input.get("conversation_id"),
            "cwd": input.get("cwd").or_else(|| input.get("workspace_roots")?.get(0)),
            "hook_event_name": "PreToolUse",
            "tool_name": input.get("tool_name"),
            "tool_input": input.get("tool_input"),
        })),
        _ => None,
    }
}

/// Reshapes cerberus's Claude-shaped decision (whatever a head's
/// `pretooluse_deny`-style output was) into Cursor's own
/// `{"permission", "user_message", "agent_message"}` response. `None`
/// means allow: nothing to print, same convention as the Claude/Codex
/// path.
pub fn from_decision(decision_output: &str) -> Option<String> {
    let permission = match permission_decision(decision_output)?.as_str() {
        "deny" => "deny",
        "ask" => "ask",
        _ => return None,
    };
    let reason = serde_json::from_str::<Value>(decision_output)
        .ok()
        .and_then(|v| {
            v.get("hookSpecificOutput")?
                .get("permissionDecisionReason")?
                .as_str()
                .map(String::from)
        })
        .unwrap_or_default();
    Some(
        json!({
            "permission": permission,
            "user_message": reason,
            "agent_message": reason,
        })
        .to_string(),
    )
}

/// What [`merge`] changed, mirroring `settings::MergeReport`'s role for
/// Claude/Codex.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MergeReport {
    pub before_shell_execution_changed: bool,
    pub before_mcp_execution_changed: bool,
}

fn merge_event(hooks: &mut Value, event: &str) -> bool {
    let entries = array_entry(hooks, event);
    let before = entries.clone();
    entries.retain(|h| h.get("command").and_then(Value::as_str) != Some(GUARD_COMMAND));
    entries.insert(0, json!({ "command": GUARD_COMMAND }));
    *entries != before
}

/// Merges cerberus's own entries into an existing (or fresh) Cursor
/// `hooks.json` value. Pure function, same testability rationale as
/// `settings::merge`.
fn merge(hooks_json: Value) -> (Value, MergeReport) {
    let mut hooks_json = if hooks_json.is_object() {
        hooks_json
    } else {
        json!({})
    };

    let obj = hooks_json.as_object_mut().expect("coerced to object above");
    obj.entry("version").or_insert(json!(1));
    let hooks = obj.entry("hooks").or_insert_with(|| json!({}));
    if !hooks.is_object() {
        *hooks = json!({});
    }

    let before_shell_execution_changed = merge_event(hooks, BEFORE_SHELL_EXECUTION);
    let before_mcp_execution_changed = merge_event(hooks, BEFORE_MCP_EXECUTION);

    (
        hooks_json,
        MergeReport {
            before_shell_execution_changed,
            before_mcp_execution_changed,
        },
    )
}

/// Installs cerberus's hooks into Cursor's `hooks.json`. See
/// `settings::install_into` for the shared file-handling contract.
pub fn install_hooks(hooks_path: &Path) -> io::Result<MergeReport> {
    install_into(hooks_path, merge)
}

/// Cursor: hooks in `~/.cursor/hooks.json`. Cursor is a GUI app, not
/// reliably a CLI on PATH, so it's detected by its config directory.
pub struct Cursor;

impl HarnessInstaller for Cursor {
    fn name(&self) -> &'static str {
        Harness::Cursor.name()
    }

    fn detected(&self, paths: &Paths) -> bool {
        paths.home.join(".cursor").is_dir()
    }

    fn skipped(&self) -> &'static str {
        "cursor: no ~/.cursor directory found, skipping hooks.json wiring"
    }

    fn install(&self, paths: &Paths) -> Vec<String> {
        let installed = install_hooks(&paths.cursor_hooks_json());
        // The definition is remembered as of now, so the next call Cursor
        // makes is the one that proves it.
        let layer = Layer::read(paths.cursor_hooks_json());
        sightings::first_seen(
            paths,
            self.name(),
            &definition_of([&layer]),
            SystemTime::now(),
        );
        match installed {
            Ok(report) => {
                if report.before_shell_execution_changed {
                    println!(
                        "cursor hooks.json: `cerberus guard` now runs first on beforeShellExecution"
                    );
                } else {
                    println!("cursor hooks.json: beforeShellExecution entry already up to date");
                }
                if report.before_mcp_execution_changed {
                    println!(
                        "cursor hooks.json: `cerberus guard` now runs first on beforeMCPExecution"
                    );
                } else {
                    println!("cursor hooks.json: beforeMCPExecution entry already up to date");
                }
                println!(
                    "cursor hooks.json: note: Cursor has no pre-write file hook, so Write/\
                    Edit/NotebookEdit-equivalent calls are not guarded there"
                );
                Vec::new()
            }
            Err(e) => vec![format!(
                "couldn't update {}: {e}",
                paths.cursor_hooks_json().display()
            )],
        }
    }

    fn checks(&self, paths: &Paths, _cwd: &Path) -> Vec<Check> {
        if !self.expected(paths) {
            return vec![not_in_use(HOOKS_ID, LABEL)];
        }
        let layer = Layer::read(paths.cursor_hooks_json());
        let hooks = hooks_check(&layer);
        let reads_right = hooks.status != Status::Exposed;
        let mut checks = vec![hooks];
        if reads_right {
            checks.push(seen_check(
                "seen.cursor",
                LABEL,
                Harness::Cursor,
                paths,
                &definition_of([&layer]),
                SEEN_HOW,
                SystemTime::now(),
            ));
        }
        checks
    }

    fn wiring(&self) -> Option<String> {
        serde_json::to_string_pretty(&merge(json!({})).0).ok()
    }

    fn preflight(&self, paths: &Paths, _cwd: &Path) -> Vec<Check> {
        if !self.expected(paths) {
            return Vec::new();
        }
        vec![
            Check::warn(
                None,
                "edits.cursor",
                format!("{LABEL}: its file edits never reach the guard"),
            )
            .detail("Cursor has no hook that runs before a file edit, only one that runs after"),
        ]
    }
}

const LABEL: &str = "Cursor";
const HOOKS_ID: &str = "hooks.cursor";
const SEEN_HOW: &str =
    "have Cursor's agent run one shell command, then run `cerberus doctor` again";

/// Whether Cursor's `hooks.json` runs the guard on both events cerberus
/// wires.
fn hooks_check(layer: &Layer) -> Check {
    let wired = |event: &str| {
        layer
            .settings
            .get("hooks")
            .and_then(|hooks| hooks.get(event))
            .and_then(Value::as_array)
            .is_some_and(|entries| {
                entries
                    .iter()
                    .any(|hook| hook.get("command").and_then(Value::as_str) == Some(GUARD_COMMAND))
            })
    };
    let missing: Vec<&str> = [BEFORE_SHELL_EXECUTION, BEFORE_MCP_EXECUTION]
        .into_iter()
        .filter(|event| !wired(event))
        .collect();
    if missing.is_empty() {
        return Check::ok(
            None,
            HOOKS_ID,
            format!("{LABEL} hooks.json: guard hook wired"),
        );
    }
    Check::exposed(
        HOOKS_ID,
        format!(
            "{LABEL} hooks.json: no `{GUARD_COMMAND}` hook on {}",
            missing.join(", ")
        ),
    )
    .detail(format!("checked {}", layer.path.display()))
    .fix("cerberus init")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_execution_becomes_a_bash_envelope() {
        let input = json!({
            "hook_event_name": "beforeShellExecution",
            "conversation_id": "conv-1",
            "command": "rm -rf /",
            "cwd": "/repo",
            "sandbox": false,
        });
        let canonical = to_canonical(&input).unwrap();
        assert_eq!(canonical["session_id"], "conv-1");
        assert_eq!(canonical["cwd"], "/repo");
        assert_eq!(canonical["tool_name"], "Bash");
        assert_eq!(canonical["tool_input"]["command"], "rm -rf /");
    }

    #[test]
    fn mcp_execution_carries_tool_name_and_input_through() {
        let input = json!({
            "hook_event_name": "beforeMCPExecution",
            "conversation_id": "conv-2",
            "tool_name": "mcp__fs__write",
            "tool_input": { "file_path": "/repo/x" },
            "mcp_server_name": "fs",
            "workspace_roots": ["/repo"],
        });
        let canonical = to_canonical(&input).unwrap();
        assert_eq!(canonical["tool_name"], "mcp__fs__write");
        assert_eq!(canonical["tool_input"]["file_path"], "/repo/x");
        // No top-level cwd on this event: falls back to workspace_roots[0].
        assert_eq!(canonical["cwd"], "/repo");
    }

    #[test]
    fn mcp_execution_prefers_an_explicit_cwd_over_workspace_roots() {
        let input = json!({
            "hook_event_name": "beforeMCPExecution",
            "cwd": "/explicit",
            "workspace_roots": ["/repo"],
            "tool_name": "mcp__fs__write",
            "tool_input": {},
        });
        let canonical = to_canonical(&input).unwrap();
        assert_eq!(canonical["cwd"], "/explicit");
    }

    #[test]
    fn unrecognized_events_are_not_translated() {
        assert!(to_canonical(&json!({ "hook_event_name": "afterFileEdit" })).is_none());
        assert!(to_canonical(&json!({})).is_none());
    }

    #[test]
    fn from_decision_maps_deny_to_cursor_permission_shape() {
        let deny = crate::domain::pretooluse_deny("dangerous command");
        let output = from_decision(&deny).unwrap();
        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["permission"], "deny");
        assert_eq!(parsed["user_message"], "dangerous command");
        assert_eq!(parsed["agent_message"], "dangerous command");
    }

    #[test]
    fn from_decision_maps_ask_and_passes_through_allow_as_none() {
        let ask = json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": "needs confirmation",
            }
        })
        .to_string();
        let output = from_decision(&ask).unwrap();
        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["permission"], "ask");

        assert_eq!(
            from_decision(r#"{"hookSpecificOutput":{"permissionDecision":"allow"}}"#),
            None
        );
        assert_eq!(from_decision("not json"), None);
    }

    #[test]
    fn merge_adds_both_events_and_is_idempotent() {
        let (once, report) = merge(json!({}));
        assert!(report.before_shell_execution_changed);
        assert!(report.before_mcp_execution_changed);
        assert_eq!(once["version"], 1);
        assert_eq!(
            once["hooks"]["beforeShellExecution"][0]["command"],
            GUARD_COMMAND
        );
        assert_eq!(
            once["hooks"]["beforeMCPExecution"][0]["command"],
            GUARD_COMMAND
        );

        let (twice, report2) = merge(once.clone());
        assert!(!report2.before_shell_execution_changed);
        assert!(!report2.before_mcp_execution_changed);
        assert_eq!(once, twice);
    }

    #[test]
    fn merge_leaves_other_entries_and_layers_alone() {
        let existing = json!({
            "version": 1,
            "hooks": {
                "beforeShellExecution": [
                    { "command": "./hooks/log-shell.sh" }
                ],
                "afterFileEdit": [
                    { "command": "./hooks/format.sh" }
                ]
            }
        });
        let (merged, _) = merge(existing);
        let shell = merged["hooks"]["beforeShellExecution"].as_array().unwrap();
        assert_eq!(shell.len(), 2, "cerberus prepends, doesn't replace");
        assert_eq!(shell[0]["command"], GUARD_COMMAND);
        assert_eq!(shell[1]["command"], "./hooks/log-shell.sh");
        assert_eq!(
            merged["hooks"]["afterFileEdit"][0]["command"],
            "./hooks/format.sh"
        );
    }

    fn layer(settings: Value) -> Layer {
        Layer {
            path: "/home/u/.cursor/hooks.json".into(),
            settings,
        }
    }

    #[test]
    fn the_entries_to_place_by_hand_are_the_ones_the_check_accepts() {
        let entries: Value = serde_json::from_str(&Cursor.wiring().unwrap()).unwrap();
        assert_eq!(hooks_check(&layer(entries)).status, Status::Ok);
        assert_eq!(Cursor.name(), "cursor");
    }

    #[test]
    fn a_hooks_file_missing_the_guard_on_either_event_is_a_way_past() {
        let unwired = hooks_check(&layer(Value::Null));
        assert_eq!(unwired.status, Status::Exposed);
        assert!(
            unwired
                .summary
                .contains("on beforeShellExecution, beforeMCPExecution"),
            "{}",
            unwired.summary
        );

        let shell_only = json!({ "hooks": {
            "beforeShellExecution": [{ "command": "cerberus guard" }],
            "beforeMCPExecution": [{ "command": "./something-else.sh" }],
        }});
        let half = hooks_check(&layer(shell_only));
        assert_eq!(half.status, Status::Exposed);
        assert!(half.summary.ends_with("on beforeMCPExecution"));
    }

    fn cursor_tree(name: &str) -> Paths {
        let paths = crate::service::healths::testing::scratch_paths(name);
        std::fs::create_dir_all(paths.home.join(".cursor")).unwrap();
        paths
    }

    #[test]
    fn a_cursor_that_is_not_installed_is_not_checked() {
        let paths = crate::service::healths::testing::scratch_paths("cursor-absent");
        let checks = Cursor.checks(&paths, Path::new("/"));
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, Status::Ok);
        assert!(checks[0].summary.contains("harness not in use"));
        assert!(Cursor.preflight(&paths, Path::new("/")).is_empty());
    }

    #[test]
    fn an_installed_cursor_is_checked_for_wiring_and_then_for_calls() {
        let paths = cursor_tree("cursor-present");
        let unwired = Cursor.checks(&paths, Path::new("/"));
        assert_eq!(unwired.len(), 1);
        assert_eq!(unwired[0].status, Status::Exposed);

        install_hooks(&paths.cursor_hooks_json()).unwrap();
        let wired = Cursor.checks(&paths, Path::new("/"));
        assert_eq!(wired[0].status, Status::Ok);
        assert_eq!(wired[1].id, "seen.cursor");
        assert_eq!(wired[1].status, Status::Exposed);

        // A call made after cerberus first saw those hooks.
        sightings::testing::seen_at(
            &paths,
            Harness::Cursor.name(),
            SystemTime::now() + std::time::Duration::from_secs(1),
        );
        assert_eq!(Cursor.checks(&paths, Path::new("/"))[1].status, Status::Ok);

        let preflight = Cursor.preflight(&paths, Path::new("/"));
        assert_eq!(preflight[0].id, "edits.cursor");
        assert_eq!(preflight[0].status, Status::Warn);
    }
}
