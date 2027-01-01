//! One module per agent harness cerberus can guard, each a
//! [`HarnessInstaller`]. Codex CLI's wire format already matches Claude's
//! byte for byte, so the two share [`settings::install_hooks`]; Cursor's
//! payload differs and has its own translation in [`cursor`].

pub mod claude;
pub mod codex;
pub mod cursor;
pub mod hermes;
pub mod opencode;
pub mod settings;

use crate::domain::Check;
use crate::ports::HarnessInstaller;
use crate::process::{PROBE_DEADLINE, run_with_deadline};
use std::fs;
use std::path::Path;
use std::process::Command;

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

/// `doctor`'s check for a harness wired through a hooks file: warns when
/// the guard or health hook is missing from it. Never degrades the guard.
pub(crate) fn hooks_check(id: &'static str, name: &str, file: &Path, expected: bool) -> Check {
    if !expected {
        return Check::ok(None, id, format!("{name}: harness not in use"));
    }
    let wired = |cmd: &str| {
        fs::read_to_string(file)
            .map(|text| text.contains(cmd))
            .unwrap_or(false)
    };
    let missing: Vec<&str> = ["cerberus guard", "cerberus health"]
        .into_iter()
        .filter(|cmd| !wired(cmd))
        .collect();
    if missing.is_empty() {
        Check::ok(None, id, format!("{name}: guard and health hooks wired"))
    } else {
        Check::warn(
            None,
            id,
            format!("{name}: no hook for `{}`", missing.join("`, `")),
        )
        .detail(format!("checked {}", file.display()))
        .fix("cerberus init")
    }
}

/// `doctor`'s check for a harness wired through a plugin file or directory.
pub(crate) fn plugin_check(id: &'static str, name: &str, expected: bool, file: &Path) -> Check {
    if !expected {
        Check::ok(None, id, format!("{name}: harness not in use"))
    } else if file.exists() {
        Check::ok(None, id, format!("{name} installed"))
    } else {
        Check::warn(None, id, format!("{name} missing"))
            .detail(format!("expected {}", file.display()))
            .fix("cerberus init")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Status;

    #[test]
    fn hooks_check_warns_when_unwired_and_passes_when_wired() {
        let dir =
            std::env::temp_dir().join(format!("cerberus-harness-hooks-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("settings.json");

        assert_eq!(hooks_check("h", "x", &file, true).status, Status::Warn);
        assert_eq!(hooks_check("h", "x", &file, false).status, Status::Ok);

        fs::write(
            &file,
            r#"{"command":"cerberus guard"} {"command":"cerberus health"}"#,
        )
        .unwrap();
        assert_eq!(hooks_check("h", "x", &file, true).status, Status::Ok);
        let _ = fs::remove_dir_all(&dir);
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
    fn plugin_check_warns_only_when_expected_and_missing() {
        let dir =
            std::env::temp_dir().join(format!("cerberus-harness-plugin-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("plugin.ts");

        assert_eq!(plugin_check("p", "x", false, &file).status, Status::Ok);
        assert_eq!(plugin_check("p", "x", true, &file).status, Status::Warn);
        fs::write(&file, "").unwrap();
        assert_eq!(plugin_check("p", "x", true, &file).status, Status::Ok);
        let _ = fs::remove_dir_all(&dir);
    }
}
