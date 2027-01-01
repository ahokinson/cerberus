use super::{Version, blocks_on_failure, hooks_check, settings};
use crate::config::Paths;
use crate::domain::Check;
use crate::ports::HarnessInstaller;
use crate::process::command_exists;
use std::fs;
use std::path::Path;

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
        match settings::install_hooks(&paths.codex_hooks_json(), block_on_failure) {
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
