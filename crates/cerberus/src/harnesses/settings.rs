use serde_json::{Value, json};
use std::fs;
use std::io;
use std::path::Path;

/// The matcher that fires `cerberus guard` on every tool. Claude Code and
/// Codex both read `*` that way.
///
/// This used to list the tools known to change something. A tool a harness
/// added later was on nobody's list, so the hook never fired for it and it
/// ran unguarded. Which calls need no judging is now `guard`'s own decision
/// (`domain::always_allowed`), made after it has seen the call: a read-only
/// tool costs one short process launch, and a tool nobody has heard of is
/// judged rather than missed.
const GUARD_MATCHER: &str = "*";
/// `pub(crate)`: `harness::cursor`'s own merge logic runs the same
/// remove-then-prepend idea against a differently-shaped hooks array and
/// needs to key on the identical command string.
pub(crate) const GUARD_COMMAND: &str = "cerberus guard";
const HEALTH_COMMAND: &str = "cerberus health";
/// Seconds the harness waits on `cerberus guard` before it gives up. Both
/// Claude Code and Codex default to 600, which is ten minutes of an agent
/// sitting on one tool call. `guard`'s own subprocess deadlines
/// (`process::HEAD_DEADLINE`, `process::PROBE_DEADLINE`) add up to well under
/// this, so the harness's timeout is only ever the backstop.
const GUARD_TIMEOUT_SECS: u64 = 60;
/// The hook-handler key, and its value, that makes a failed hook block the
/// tool call. Claude Code and Codex share both. Without it either harness
/// treats a guard that crashed, hung, or could not start as a hook that had
/// nothing to say, and runs the call.
const ON_FAILURE: &str = "onFailure";
const ON_FAILURE_BLOCK: &str = "block";

/// What [`merge`] actually changed, so `init` can report it to the user.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MergeReport {
    pub pretooluse_changed: bool,
    pub sessionstart_changed: bool,
}

fn command_hook(command: &str) -> Value {
    json!({ "type": "command", "command": command })
}

/// The guard's own hook handler: the command, a short timeout, and (when the
/// harness is new enough to know the key) the instruction to block the call
/// if the hook fails.
///
/// `block_on_failure` is the caller's to decide because an older harness
/// does not know `onFailure`, and Codex refuses a hooks file carrying a key
/// it doesn't know, which would leave no hooks at all.
fn guard_hook(block_on_failure: bool) -> Value {
    let mut hook = json!({
        "type": "command",
        "command": GUARD_COMMAND,
        "timeout": GUARD_TIMEOUT_SECS,
    });
    if block_on_failure {
        hook[ON_FAILURE] = json!(ON_FAILURE_BLOCK);
    }
    hook
}

/// Coerces `parent[key]` to an array and hands it back, replacing whatever
/// was there if it wasn't one. `pub(crate)`: shared with `harness::cursor`,
/// whose `hooks.json` shape needs the same array-or-replace coercion even
/// though its entries don't nest a second `hooks` array the way Claude's
/// and Codex's do.
pub(crate) fn array_entry<'a>(parent: &'a mut Value, key: &str) -> &'a mut Vec<Value> {
    let slot = parent
        .as_object_mut()
        .expect("caller coerced parent to an object")
        .entry(key)
        .or_insert_with(|| json!([]));
    if !slot.is_array() {
        *slot = json!([]);
    }
    slot.as_array_mut().expect("coerced to array above")
}

/// Strips every hook running `command` out of a hook-event array, dropping
/// any entry left with no hooks at all.
///
/// The remove half of cerberus's remove-then-prepend wiring. It's keyed on
/// the command string, never on the matcher, which is what keeps the
/// invariant honest: the only hooks cerberus can possibly touch are ones
/// running a cerberus command, i.e. ones cerberus wrote. An entry it shares
/// with somebody else's hooks survives, minus cerberus's own.
fn remove_command(entries: &mut Vec<Value>, command: &str) {
    for entry in entries.iter_mut() {
        let Some(hooks) = entry.get_mut("hooks").and_then(Value::as_array_mut) else {
            continue;
        };
        hooks.retain(|hook| hook.get("command").and_then(Value::as_str) != Some(command));
    }
    entries.retain(|entry| match entry.get("hooks").and_then(Value::as_array) {
        Some(hooks) => !hooks.is_empty(),
        // An entry with no `hooks` key at all isn't ours to judge.
        None => true,
    });
}

/// Merges cerberus's own hook entries into an existing (or fresh)
/// `settings.json` value. Pure function: no I/O, so it's fully testable
/// against fabricated `Value`s shaped like the real file.
///
/// **cerberus owns no hook slot.** It never removes or modifies a hook it
/// didn't write; the only hooks it touches are the ones running
/// `cerberus guard` or `cerberus health`. Both events get the same
/// remove-then-prepend treatment:
///
/// 1. strip cerberus's command from every entry in the array, dropping any
///    entry left empty, then
/// 2. prepend cerberus's own single-hook entry at index 0, so the guard
///    runs first in the slot.
///
/// That shape buys three things. It's idempotent by construction (the
/// second run removes and re-adds exactly what the first left). It makes
/// changing [`GUARD_MATCHER`] a free migration, since the old entry is
/// found by its command rather than by a matcher string that just changed.
/// And it can't clobber a third party: an unrelated `.*` entry, or a
/// SessionStart entry cerberus happens to share, keeps everything except
/// cerberus's own hook.
pub fn merge(settings: Value, block_on_failure: bool) -> (Value, MergeReport) {
    let mut settings = if settings.is_object() {
        settings
    } else {
        json!({})
    };

    let obj = settings
        .as_object_mut()
        .expect("settings coerced to object above");
    let hooks = obj.entry("hooks").or_insert_with(|| json!({}));
    if !hooks.is_object() {
        *hooks = json!({});
    }

    let pretooluse = array_entry(hooks, "PreToolUse");
    let before_pretooluse = pretooluse.clone();
    remove_command(pretooluse, GUARD_COMMAND);
    pretooluse.insert(
        0,
        json!({ "matcher": GUARD_MATCHER, "hooks": [guard_hook(block_on_failure)] }),
    );
    let pretooluse_changed = *pretooluse != before_pretooluse;

    let sessionstart = array_entry(hooks, "SessionStart");
    let before_sessionstart = sessionstart.clone();
    remove_command(sessionstart, HEALTH_COMMAND);
    sessionstart.insert(0, json!({ "hooks": [command_hook(HEALTH_COMMAND)] }));
    let sessionstart_changed = *sessionstart != before_sessionstart;

    let report = MergeReport {
        pretooluse_changed,
        sessionstart_changed,
    };
    (settings, report)
}

/// Shared skeleton for idempotently installing cerberus's hooks into a JSON
/// config file, regardless of that harness's exact hook-array shape: reads
/// `settings_path` (treating a missing file as `{}`), backs it up to a
/// sibling `<filename>.bak-pre-cerberus-init` file if it existed, hands the
/// parsed value to `merge_fn` to produce the new content plus a
/// shape-specific report, then writes the result back. [`merge`]
/// (Claude/Codex's nested-array shape) and `harness::cursor`'s own
/// flat-array merge both build on this, so the file I/O and backup
/// contract only exists once.
pub fn install_into<R>(
    settings_path: &Path,
    merge_fn: impl FnOnce(Value) -> (Value, R),
) -> io::Result<R> {
    let backup_name = format!(
        "{}.bak-pre-cerberus-init",
        settings_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
    );

    let existing = match fs::read_to_string(settings_path) {
        Ok(raw) => {
            if let Some(parent) = settings_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(settings_path.with_file_name(&backup_name), &raw)?;
            serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
        }
        Err(_) => json!({}),
    };

    let (merged, report) = merge_fn(existing);

    if let Some(parent) = settings_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(settings_path, serde_json::to_string_pretty(&merged)?)?;

    Ok(report)
}

/// Installs cerberus's hooks using [`merge`], Claude Code's and Codex
/// CLI's shared nested-array shape. See [`install_into`] for the shared
/// file-handling contract, and [`guard_hook`] for `block_on_failure`.
pub fn install_hooks(settings_path: &Path, block_on_failure: bool) -> io::Result<MergeReport> {
    install_into(settings_path, |settings| merge(settings, block_on_failure))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`super::merge`] for a harness new enough to block on a failed hook,
    /// which is what nearly every test here is about.
    fn merge(settings: Value) -> (Value, MergeReport) {
        super::merge(settings, true)
    }

    #[test]
    fn the_guard_hook_blocks_on_failure_and_has_a_short_timeout() {
        let (merged, _) = merge(json!({}));
        let hook = &merged["hooks"]["PreToolUse"][0]["hooks"][0];
        assert_eq!(hook["type"], "command");
        assert_eq!(hook["command"], "cerberus guard");
        assert_eq!(hook["timeout"], GUARD_TIMEOUT_SECS);
        assert_eq!(hook["onFailure"], "block");
        // The health hook has no call to block, so it stays a bare command.
        let health = &merged["hooks"]["SessionStart"][0]["hooks"][0];
        assert_eq!(
            *health,
            json!({ "type": "command", "command": "cerberus health" })
        );
    }

    #[test]
    fn an_older_harness_gets_the_hook_without_the_key_it_does_not_know() {
        let (merged, _) = super::merge(json!({}), false);
        let hook = &merged["hooks"]["PreToolUse"][0]["hooks"][0];
        assert_eq!(hook["command"], "cerberus guard");
        assert_eq!(hook["timeout"], GUARD_TIMEOUT_SECS);
        assert!(hook.get("onFailure").is_none(), "{hook}");
    }

    #[test]
    fn a_bare_entry_from_an_earlier_version_is_upgraded_in_place() {
        let (merged, report) = merge(already_installed_the_old_way());
        assert!(report.pretooluse_changed);
        let guards: Vec<&Value> = merged["hooks"]["PreToolUse"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|entry| entry["hooks"].as_array().unwrap())
            .filter(|hook| hook["command"] == "cerberus guard")
            .collect();
        assert_eq!(guards.len(), 1, "exactly one guard hook: {guards:?}");
        assert_eq!(guards[0]["onFailure"], "block");
    }

    fn realistic_settings() -> Value {
        json!({
            "permissions": { "defaultMode": "bypassPermissions" },
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            { "type": "command", "command": "zsh ~/.claude/hooks/guard-gate.zsh" },
                            { "type": "command", "command": "zsh ~/.claude/hooks/guard-tirith.zsh" },
                            { "type": "command", "command": "zsh ~/.claude/hooks/guard-cupcake.zsh" },
                            { "type": "command", "command": "zsh ~/.claude/hooks/guard-context.zsh" }
                        ]
                    },
                    {
                        "matcher": "Read|Grep|Glob|WebFetch",
                        "hooks": [{ "type": "command", "command": "zsh ~/.claude/hooks/guard-cupcake.zsh" }]
                    },
                    {
                        "matcher": ".*",
                        "hooks": [{ "type": "command", "command": "pharos tmux dispatch tool" }]
                    },
                    {
                        "matcher": "AskUserQuestion",
                        "hooks": [{ "type": "command", "command": "pharos tmux dispatch ask" }]
                    }
                ],
                "SessionStart": [
                    {
                        "hooks": [
                            { "type": "command", "command": "zsh ~/.claude/hooks/guard-health.zsh" },
                            { "type": "command", "command": "psyche --format claude ~/SOUL.md" },
                            { "type": "command", "command": "pharos tmux dispatch off" }
                        ]
                    }
                ]
            },
            "theme": "dark-ansi"
        })
    }

    /// The shape `cerberus init` leaves behind, as it looked before this
    /// wiring was self-managing: guard under a bare `Bash` matcher, health
    /// buried inside the shared SessionStart entry.
    fn already_installed_the_old_way() -> Value {
        json!({
            "hooks": {
                "PreToolUse": [
                    { "matcher": "Bash", "hooks": [{ "type": "command", "command": "cerberus guard" }] },
                    { "matcher": ".*", "hooks": [{ "type": "command", "command": "pharos tmux dispatch tool" }] }
                ],
                "SessionStart": [
                    {
                        "hooks": [
                            { "type": "command", "command": "cerberus health" },
                            { "type": "command", "command": "psyche --format claude ~/SOUL.md" }
                        ]
                    }
                ]
            }
        })
    }

    fn commands_in(entry: &Value) -> Vec<&str> {
        entry["hooks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h["command"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn guard_runs_first_on_pretooluse_with_the_wide_matcher() {
        let (merged, report) = merge(realistic_settings());
        assert!(report.pretooluse_changed);

        let first = &merged["hooks"]["PreToolUse"][0];
        assert_eq!(first["matcher"], GUARD_MATCHER);
        assert_eq!(commands_in(first), vec!["cerberus guard"]);
    }

    #[test]
    fn health_runs_first_on_sessionstart_in_its_own_entry() {
        let (merged, report) = merge(realistic_settings());
        assert!(report.sessionstart_changed);

        let first = &merged["hooks"]["SessionStart"][0];
        assert_eq!(commands_in(first), vec!["cerberus health"]);
    }

    #[test]
    fn leaves_other_pretooluse_matchers_untouched() {
        let before = realistic_settings();
        let (merged, _) = merge(before.clone());
        let pretooluse = merged["hooks"]["PreToolUse"].as_array().unwrap();

        // Every entry the input had, byte-identical, still present.
        for original in before["hooks"]["PreToolUse"].as_array().unwrap() {
            assert!(
                pretooluse.contains(original),
                "entry was modified or dropped: {original}"
            );
        }
        // Notably the `.*` entry, which the old matcher-keyed merge would
        // have clobbered the moment GUARD_MATCHER stopped being "Bash".
        let dotstar = pretooluse.iter().find(|e| e["matcher"] == ".*").unwrap();
        assert_eq!(dotstar["hooks"][0]["command"], "pharos tmux dispatch tool");

        assert_eq!(pretooluse.len(), 5, "exactly one entry added");
    }

    #[test]
    fn sessionstart_keeps_unrelated_commands() {
        let (merged, _) = merge(realistic_settings());
        let shared = &merged["hooks"]["SessionStart"][1];
        assert_eq!(
            commands_in(shared),
            vec![
                "zsh ~/.claude/hooks/guard-health.zsh",
                "psyche --format claude ~/SOUL.md",
                "pharos tmux dispatch off",
            ]
        );
    }

    #[test]
    fn an_old_install_is_migrated_rather_than_orphaned() {
        let (merged, report) = merge(already_installed_the_old_way());
        assert!(report.pretooluse_changed);
        assert!(report.sessionstart_changed);

        let pretooluse = merged["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(
            pretooluse.len(),
            2,
            "the old Bash entry was reused, not left behind"
        );
        assert_eq!(pretooluse[0]["matcher"], GUARD_MATCHER);
        assert!(
            !pretooluse.iter().any(|e| e["matcher"] == "Bash"),
            "a stale Bash entry would run guard twice: {pretooluse:?}"
        );
        assert_eq!(
            pretooluse[1]["hooks"][0]["command"],
            "pharos tmux dispatch tool"
        );

        // health is hoisted out of the shared entry, which keeps psyche.
        let sessionstart = merged["hooks"]["SessionStart"].as_array().unwrap();
        assert_eq!(commands_in(&sessionstart[0]), vec!["cerberus health"]);
        assert_eq!(
            commands_in(&sessionstart[1]),
            vec!["psyche --format claude ~/SOUL.md"]
        );
    }

    #[test]
    fn an_entry_left_empty_by_removal_is_dropped() {
        // cerberus's own entry from a previous install, alone in the array.
        // Removing its hook empties it, so it must not linger as `{}`.
        let (merged, _) = merge(json!({
            "hooks": { "PreToolUse": [
                { "matcher": "Bash", "hooks": [{ "type": "command", "command": "cerberus guard" }] }
            ]}
        }));
        let pretooluse = merged["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pretooluse.len(), 1);
        assert_eq!(pretooluse[0]["matcher"], GUARD_MATCHER);
    }

    #[test]
    fn unrelated_top_level_keys_survive() {
        let (merged, _) = merge(realistic_settings());
        assert_eq!(merged["theme"], "dark-ansi");
        assert_eq!(merged["permissions"]["defaultMode"], "bypassPermissions");
    }

    #[test]
    fn second_merge_is_a_no_op() {
        let (once, _) = merge(realistic_settings());
        let (twice, report) = merge(once.clone());
        assert!(!report.pretooluse_changed);
        assert!(!report.sessionstart_changed);
        assert_eq!(once, twice);
    }

    #[test]
    fn builds_hooks_from_scratch_when_settings_is_empty() {
        let (merged, report) = merge(json!({}));
        assert!(report.pretooluse_changed);
        assert!(report.sessionstart_changed);

        let pretooluse = merged["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pretooluse.len(), 1);
        assert_eq!(pretooluse[0]["matcher"], GUARD_MATCHER);
        assert_eq!(pretooluse[0]["hooks"][0]["command"], "cerberus guard");

        let sessionstart = merged["hooks"]["SessionStart"].as_array().unwrap();
        assert_eq!(sessionstart.len(), 1);
        assert_eq!(sessionstart[0]["hooks"][0]["command"], "cerberus health");
    }

    #[test]
    fn install_hooks_backs_up_with_the_real_filename_not_a_hardcoded_one() {
        // install_hooks is shared across harnesses now (Claude's
        // settings.json, Codex's hooks.json, ...), so the backup name has
        // to be derived from whatever file it's actually pointed at.
        let dir = std::env::temp_dir().join(format!(
            "cerberus-settings-test-{}-backup-name",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let hooks_path = dir.join("hooks.json");
        fs::write(&hooks_path, r#"{"description": "pre-existing"}"#).unwrap();

        install_hooks(&hooks_path, true).unwrap();

        let backup = dir.join("hooks.json.bak-pre-cerberus-init");
        assert!(
            backup.is_file(),
            "expected a hooks.json-named backup, not settings.json's"
        );
        assert_eq!(
            fs::read_to_string(&backup).unwrap(),
            r#"{"description": "pre-existing"}"#
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_guard_hook_fires_for_every_tool() {
        // No tool is left off by a list that went stale. What needs no
        // judging is decided inside `guard`, see `domain::always_allowed`.
        assert_eq!(GUARD_MATCHER, "*");
        let (merged, _) = merge(json!({}));
        assert_eq!(merged["hooks"]["PreToolUse"][0]["matcher"], "*");
    }

    #[test]
    fn an_entry_with_the_old_list_of_tools_is_replaced_by_the_one_for_every_tool() {
        let (merged, report) = merge(json!({
            "hooks": { "PreToolUse": [{
                "matcher": "Bash|Write|Edit|NotebookEdit|WebFetch|mcp__.*",
                "hooks": [{ "type": "command", "command": "cerberus guard" }],
            }]}
        }));
        assert!(report.pretooluse_changed);
        let pretooluse = merged["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pretooluse.len(), 1);
        assert_eq!(pretooluse[0]["matcher"], "*");
    }
}
