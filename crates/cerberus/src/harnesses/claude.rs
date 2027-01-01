use super::{Version, blocks_on_failure, hooks_check, settings};
use crate::config::Paths;
use crate::domain::Check;
use crate::ports::HarnessInstaller;
use crate::process::command_exists;

/// The first Claude Code release whose hook handlers accept `onFailure`.
const ON_FAILURE_SINCE: Version = (2, 1, 295);

/// Claude Code: hooks merged into `~/.claude/settings.json`.
pub struct Claude;

impl HarnessInstaller for Claude {
    fn detected(&self, _paths: &Paths) -> bool {
        command_exists("claude")
    }

    fn skipped(&self) -> &'static str {
        "claude: not on PATH, skipping settings.json wiring"
    }

    /// The hooks matter whenever Claude Code reads this settings.json, even
    /// from a shell where the binary isn't on PATH.
    fn expected(&self, _paths: &Paths) -> bool {
        true
    }

    fn install(&self, paths: &Paths) -> Vec<String> {
        let (block_on_failure, too_old) =
            blocks_on_failure("Claude Code", "claude", ON_FAILURE_SINCE);
        let mut problems: Vec<String> = too_old.into_iter().collect();
        // A Claude Code too old for `onFailure` is not given a hook event it
        // may not know either. Both come back with the update the problem
        // above asks for.
        let wiring = settings::Wiring {
            block_on_failure,
            vets_config_changes: block_on_failure,
        };
        match settings::install_hooks(&paths.claude_settings_json(), wiring) {
            Ok(report) => {
                if report.configchange_changed {
                    println!(
                        "settings.json: `cerberus config-change` now vets settings reloads on \
                        ConfigChange"
                    );
                } else if wiring.vets_config_changes {
                    println!("settings.json: ConfigChange entry already up to date");
                }
                if report.pretooluse_changed {
                    println!("settings.json: `cerberus guard` now runs first on PreToolUse");
                } else {
                    println!("settings.json: PreToolUse entry already up to date");
                }
                if report.sessionstart_changed {
                    println!("settings.json: `cerberus health` now runs first on SessionStart");
                } else {
                    println!("settings.json: SessionStart entry already up to date");
                }
            }
            Err(e) => problems.push(format!(
                "couldn't update {}: {e}",
                paths.claude_settings_json().display()
            )),
        }
        problems
    }

    fn check(&self, paths: &Paths) -> Check {
        hooks_check(
            "hooks.claude",
            "Claude Code settings.json",
            &paths.claude_settings_json(),
            self.expected(paths),
        )
    }
}
