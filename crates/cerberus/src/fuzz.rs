//! Narrow entry points compiled only for coverage-guided fuzzing.

use crate::config::GuardPaths;
use crate::domain::{
    always_allowed, is_deny, parse_event, permission_decision, permission_reason, shell_command,
    str_field, tool_name,
};
use crate::harnesses::{Harness, cursor, settings};
use crate::heads::judgement::{shell, tool};
use std::path::Path;

/// Exercises everything cerberus does with bytes it doesn't control: the hook
/// event a harness sends, the decision JSON a head sends back, each
/// harness's payload translation (Cursor's envelope, a Codex patch), the
/// decision about which calls need judging, the shell tokenizer the rules
/// lean on, the two questions about the guard's own files (which of them a
/// call names, which a command line would write), and the reading of a
/// harness's settings file.
pub fn hook_event(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    // No roots of its own: the harness files every machine has are enough
    // to reach every branch, and nothing here depends on whose machine it is.
    let guard = GuardPaths::default();
    let root = Path::new("/");

    let _ = permission_decision(&text);
    let _ = permission_reason(&text);
    let _ = is_deny(&text);
    let _ = cursor::from_decision(&text);

    if let Some(event) = parse_event(&text) {
        let _ = tool_name(&event);
        let _ = str_field(&event, "cwd");
        let _ = str_field(&event, "session_id");
        let _ = always_allowed(&event);
        if let Some(command) = shell_command(&event) {
            let _ = shell::tokenize(command);
            let _ = shell::guard_paths_written(command, root, &guard);
        }
        let _ = tool::guard_paths_named(&event, root, &guard);
        // The same bytes as a settings file a harness would read.
        let _ = settings::guard_fault(&event);
        let _ = settings::wires_guard(&event);
        let _ = settings::disables_hooks(&event);
        let _ = settings::definition(&event);
        // Each harness's translation is tried on every event, not only the
        // one `Harness::of` would pick, so a Codex patch parser sees input
        // that never carried a `turn_id`.
        let _ = Harness::of(&event);
        for harness in [Harness::Claude, Harness::Codex, Harness::Cursor] {
            if let Ok(events) = harness.canonical(event.clone()) {
                for canonical in &events {
                    let _ = always_allowed(canonical);
                }
            }
        }
    }

    // A raw byte string is as plausible a shell command as one nested in JSON.
    let _ = shell::tokenize(&text);
    let _ = shell::guard_paths_written(&text, root, &guard);
}
