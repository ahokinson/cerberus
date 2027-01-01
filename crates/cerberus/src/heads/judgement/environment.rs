use crate::process::{PROBE_DEADLINE, command_exists, run_to_exit};
use std::path::Path;
use std::process::Command;

const PROD_HINTS: [&str; 3] = ["prod", "production", "live"];

/// True if `name` looks like a production cluster/workspace name. Shared
/// state-query helper for any rule script that cares (currently
/// `environment-awareness.rhai`).
pub(super) fn looks_like_production(name: &str) -> bool {
    let lower = name.to_lowercase();
    PROD_HINTS.iter().any(|hint| lower.contains(hint))
}

/// Asks `tool` for the one name it prints. `Ok(None)` is the tool answering
/// that there is none (it isn't installed, so nothing can be running against
/// it, or it exited non-zero, which is how both tools say "no context" and
/// "not initialized"). `Err` is the tool not answering: it would not start,
/// ran past the probe deadline, or was ended by a signal. A rule must not
/// read that as "not production".
fn name_from(tool: &str, command: Command) -> Result<Option<String>, String> {
    if !command_exists(tool) {
        return Ok(None);
    }
    let (code, out) = run_to_exit(&format!("`{tool}`"), command, None, PROBE_DEADLINE)?;
    if code != 0 {
        return Ok(None);
    }
    Ok(Some(out.trim().to_string()).filter(|name| !name.is_empty()))
}

pub(super) fn kube_context() -> Result<Option<String>, String> {
    let mut command = Command::new("kubectl");
    command.args(["config", "current-context"]);
    name_from("kubectl", command)
}

pub(super) fn terraform_workspace(cwd: &Path) -> Result<Option<String>, String> {
    let mut command = Command::new("terraform");
    command.current_dir(cwd).args(["workspace", "show"]);
    name_from("terraform", command)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn a_tool_that_is_not_installed_has_no_name_to_give() {
        let command = Command::new("cerberus-test-no-such-tool");
        assert_eq!(name_from("cerberus-test-no-such-tool", command), Ok(None));
    }

    #[test]
    fn the_name_is_what_the_tool_printed_and_failure_or_silence_is_none() {
        assert_eq!(
            name_from("sh", sh("echo ' prod-east '")),
            Ok(Some("prod-east".to_string()))
        );
        assert_eq!(name_from("sh", sh("echo prod-east; exit 1")), Ok(None));
        assert_eq!(name_from("sh", sh("true")), Ok(None));
    }

    #[test]
    fn a_tool_that_gives_no_answer_is_an_error_not_a_none() {
        // Installed (`sh` is on PATH) but the command itself cannot start.
        let cannot_start = Command::new("cerberus-test-no-such-tool");
        let err = name_from("sh", cannot_start).unwrap_err();
        assert!(err.starts_with("`sh` could not run ("), "{err}");

        let err = name_from("sh", sh("kill -9 $$")).unwrap_err();
        assert_eq!(err, "`sh` was ended by a signal");
    }

    #[test]
    fn looks_like_production_matches_common_names() {
        assert!(looks_like_production("prod"));
        assert!(looks_like_production("production"));
        assert!(looks_like_production("my-prod-cluster"));
        assert!(looks_like_production("Production-East"));
        assert!(looks_like_production("live"));
        assert!(!looks_like_production("staging"));
        assert!(!looks_like_production("dev"));
    }
}
