use super::{
    Harness, Layer, Version, blocks_on_failure, definition_of, in_and_above, seen_check, settings,
};
use crate::config::Paths;
use crate::domain::{Check, Status};
use crate::ports::HarnessInstaller;
use crate::process::command_exists;
use crate::state::sightings;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// The first Claude Code release whose hook handlers accept `onFailure`.
const ON_FAILURE_SINCE: Version = (2, 1, 295);

const LABEL: &str = "Claude Code";
const HOOKS_ID: &str = "hooks.claude";

/// A project's own settings files, relative to the directory they apply to.
/// The local one outranks the shared one.
const PROJECT_SETTINGS: [&str; 2] = [".claude/settings.local.json", ".claude/settings.json"];

/// The system-level key that makes Claude Code run only system-level hooks.
const MANAGED_HOOKS_ONLY: &str = "allowManagedHooksOnly";

/// The tool that creates, changes and runs cloud scheduled tasks. A cloud
/// run loads no user-level hooks, so nothing of cerberus's sees it.
const CLOUD_RUNS_TOOL: &str = "RemoteTrigger";

const SEEN_HOW: &str = "make one tool call in Claude Code, then run `cerberus doctor` again";

/// The settings files that decide what Claude Code does in a session started
/// in one directory.
struct Layers {
    /// The system-level ("managed") file, on a machine that has one.
    managed: Option<Layer>,
    /// Project and local settings in the directory and in each one above
    /// it, nearest first.
    project: Vec<Layer>,
    user: Layer,
}

impl Layers {
    /// `managed` is where a system-level file may be; the first that exists
    /// is the one read.
    fn read(paths: &Paths, managed: &[PathBuf], cwd: &Path) -> Self {
        let user = paths.claude_settings_json();
        Self {
            managed: managed.iter().cloned().find_map(Layer::existing),
            project: in_and_above(cwd, &PROJECT_SETTINGS)
                .into_iter()
                .filter(|file| *file != user)
                .map(Layer::read)
                .collect(),
            user: Layer::read(user),
        }
    }

    /// Every layer, the one that outranks the rest first.
    fn by_precedence(&self) -> impl Iterator<Item = &Layer> {
        self.managed
            .iter()
            .chain(&self.project)
            .chain(std::iter::once(&self.user))
    }

    /// The system-level layer, when it wires the guard with nothing wrong.
    fn managed_guard(&self) -> Option<&Layer> {
        self.managed
            .as_ref()
            .filter(|layer| settings::guard_fault(&layer.settings).is_none())
    }

    /// The hook definition Claude Code has in every directory: the system
    /// level's and the user's. A project's own is left out, since it
    /// applies to that project alone.
    fn definition(&self) -> String {
        definition_of(self.managed.iter().chain(std::iter::once(&self.user)))
    }

    /// The value the layers come to for a yes-or-no setting at `keys`, and
    /// the layer that decided it: the first layer, by precedence, to set it.
    fn switch(&self, keys: [&str; 2]) -> Option<(&Layer, bool)> {
        self.by_precedence().find_map(|layer| {
            let value = layer.settings.get(keys[0])?.get(keys[1])?.as_bool()?;
            Some((layer, value))
        })
    }
}

/// Whether Claude Code is told to call the guard for every tool, with
/// nothing in any layer that switches that off.
fn hooks_check(layers: &Layers) -> Check {
    let managed_guard = layers.managed_guard();
    // `disableAllHooks` at the system level switches every hook off. In a
    // lower layer it switches off every hook but the system level's own.
    let switched_off = match managed_guard {
        Some(_) => layers
            .managed
            .iter()
            .find(|layer| settings::disables_hooks(&layer.settings)),
        None => layers
            .by_precedence()
            .find(|layer| settings::disables_hooks(&layer.settings)),
    };
    if let Some(layer) = switched_off {
        return Check::exposed(
            HOOKS_ID,
            format!(
                "{LABEL}: {} sets `disableAllHooks: true`, which switches the guard's hook off",
                layer.path.display()
            ),
        )
        .fix(
            "remove that line. Hooks in the system-level settings are the ones a user or project \
            file cannot switch off: see `cerberus wiring claude`",
        );
    }
    if let Some(layer) = managed_guard {
        return Check::ok(
            None,
            HOOKS_ID,
            format!(
                "{LABEL}: guard wired in the system-level settings ({})",
                layer.path.display()
            ),
        );
    }
    if let Some(managed) = &layers.managed
        && managed
            .settings
            .get(MANAGED_HOOKS_ONLY)
            .and_then(Value::as_bool)
            == Some(true)
    {
        return Check::exposed(
            HOOKS_ID,
            format!(
                "{LABEL}: {} sets `{MANAGED_HOOKS_ONLY}`, so only system-level hooks run, and the \
                guard is not wired there",
                managed.path.display()
            ),
        )
        .fix("add the entries `cerberus wiring claude` prints to that file");
    }
    let checked = format!("checked {}", layers.user.path.display());
    if let Some(fault) = settings::guard_fault(&layers.user.settings) {
        return Check::exposed(HOOKS_ID, format!("{LABEL} settings.json: {fault}"))
            .detail(checked)
            .fix("cerberus init");
    }
    let mut missing = Vec::new();
    if !settings::wires_health(&layers.user.settings) {
        missing.push("cerberus health");
    }
    if !settings::vets_config_changes(&layers.user.settings) {
        missing.push("cerberus config-change");
    }
    if !missing.is_empty() {
        return Check::warn(
            None,
            HOOKS_ID,
            format!(
                "{LABEL} settings.json: no hook for `{}`",
                missing.join("`, `")
            ),
        )
        .detail(checked)
        .fix("cerberus init");
    }
    Check::ok(
        None,
        HOOKS_ID,
        format!("{LABEL} settings.json: guard hook wired for every tool"),
    )
}

/// The wiring check, and then, once the wiring reads right, the check that
/// Claude Code acts on it.
fn wiring_checks(paths: &Paths, layers: &Layers, now: SystemTime) -> Vec<Check> {
    let hooks = hooks_check(layers);
    let reads_right = hooks.status != Status::Exposed;
    let mut checks = vec![hooks];
    if reads_right {
        checks.push(seen_check(
            "seen.claude",
            LABEL,
            Harness::Claude,
            paths,
            &layers.definition(),
            SEEN_HOW,
            now,
        ));
    }
    checks
}

/// Whether Claude Code's own sandbox is on. The guard judges a tool call
/// before it runs; what a command does once it is running is the sandbox's
/// to hold.
fn sandbox_check(layers: &Layers) -> Check {
    const ID: &str = "sandbox.claude";
    let fix = format!(
        "set `\"sandbox\": {{ \"enabled\": true }}` in {}",
        layers.user.path.display()
    );
    match layers.switch(["sandbox", "enabled"]) {
        Some((_, true)) => Check::ok(None, ID, format!("{LABEL}: sandbox switched on")),
        Some((layer, false)) => Check::exposed(
            ID,
            format!(
                "{LABEL}: {} sets `sandbox.enabled: false`",
                layer.path.display()
            ),
        )
        .fix(fix),
        None => Check::exposed(
            ID,
            format!("{LABEL}: no settings file switches the sandbox on"),
        )
        .fix(fix),
    }
}

/// Whether a call the guard answers `ask` to is denied, or waits for a
/// person who is not there.
fn prompts_check(layers: &Layers) -> Check {
    const ID: &str = "prompts.claude";
    match layers.switch(["permissions", "denyInsteadOfPrompting"]) {
        Some((_, true)) => Check::ok(
            None,
            ID,
            format!("{LABEL}: a call that would prompt is denied instead"),
        ),
        _ => Check::warn(
            None,
            ID,
            format!("{LABEL}: a call the guard asks about waits for a person to answer"),
        )
        .detail("with nobody there, the run sits on the prompt")
        .fix(format!(
            "set `\"permissions\": {{ \"denyInsteadOfPrompting\": true }}` in {}",
            layers.user.path.display()
        )),
    }
}

/// True if `rule` is a permission rule for [`CLOUD_RUNS_TOOL`] as a whole.
fn denies_cloud_runs(rule: &Value) -> bool {
    rule.as_str().is_some_and(|rule| {
        rule == CLOUD_RUNS_TOOL
            || rule
                .strip_prefix(CLOUD_RUNS_TOOL)
                .is_some_and(|rest| rest == "(*)")
    })
}

/// Whether Claude Code's own permissions close the one path out of the
/// guard's sight that it has a setting for: starting a cloud run.
fn cloud_check(layers: &Layers) -> Check {
    const ID: &str = "cloud.claude";
    let denied = layers.by_precedence().any(|layer| {
        layer
            .settings
            .get("permissions")
            .and_then(|permissions| permissions.get("deny"))
            .and_then(Value::as_array)
            .is_some_and(|rules| rules.iter().any(denies_cloud_runs))
    });
    if denied {
        return Check::ok(
            None,
            ID,
            format!("{LABEL}: {CLOUD_RUNS_TOOL} is denied, so it cannot start cloud runs"),
        );
    }
    Check::warn(
        None,
        ID,
        format!("{LABEL}: nothing in its permissions denies {CLOUD_RUNS_TOOL}"),
    )
    .detail("it starts cloud runs, which load no user-level hooks, so the guard never sees them")
    .fix(format!(
        "add \"{CLOUD_RUNS_TOOL}\" to `permissions.deny` in {}",
        layers.user.path.display()
    ))
}

/// A warning when the guard is wired where a project can outrank it. `None`
/// when it is wired at the system level, or not wired at all, which
/// [`hooks_check`] has already said.
fn level_check(layers: &Layers) -> Option<Check> {
    if layers.managed_guard().is_some() || settings::guard_fault(&layers.user.settings).is_some() {
        return None;
    }
    Some(
        Check::warn(
            None,
            "level.claude",
            format!("{LABEL}: the guard is wired in your user settings only"),
        )
        .detail(
            "a project's or a local `disableAllHooks` outranks a user-level hook. The guard \
            denies writing one and vets settings reloads; the system level is the one place it \
            cannot be switched off",
        )
        .fix("place the entries `cerberus wiring claude` prints in the system-level settings"),
    )
}

fn preflight_checks(layers: &Layers) -> Vec<Check> {
    let mut checks = vec![
        sandbox_check(layers),
        prompts_check(layers),
        cloud_check(layers),
    ];
    checks.extend(level_check(layers));
    checks
}

/// Claude Code: hooks merged into `~/.claude/settings.json`.
pub struct Claude;

impl HarnessInstaller for Claude {
    fn name(&self) -> &'static str {
        Harness::Claude.name()
    }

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
        // The definition is remembered as of now, so the next call Claude
        // Code makes is the one that proves it.
        let layers = Layers::read(paths, &Paths::claude_managed_settings(), Path::new("/"));
        sightings::first_seen(paths, self.name(), &layers.definition(), SystemTime::now());
        problems
    }

    fn checks(&self, paths: &Paths, cwd: &Path) -> Vec<Check> {
        let layers = Layers::read(paths, &Paths::claude_managed_settings(), cwd);
        wiring_checks(paths, &layers, SystemTime::now())
    }

    fn preflight(&self, paths: &Paths, cwd: &Path) -> Vec<Check> {
        preflight_checks(&Layers::read(paths, &Paths::claude_managed_settings(), cwd))
    }

    /// For a Claude Code new enough to know `onFailure` and `ConfigChange`
    /// ([`ON_FAILURE_SINCE`]), which is the only kind worth wiring by hand.
    fn wiring(&self) -> Option<String> {
        Some(settings::entries(settings::Wiring {
            block_on_failure: true,
            vets_config_changes: true,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::healths::testing::scratch_paths;
    use crate::state::sightings::testing::seen_at;
    use serde_json::json;
    use std::fs;
    use std::time::Duration;

    fn layer(path: &str, settings: Value) -> Layer {
        Layer {
            path: PathBuf::from(path),
            settings,
        }
    }

    /// What `init` writes for a current Claude Code.
    fn wired() -> Value {
        serde_json::from_str(&Claude.wiring().unwrap()).unwrap()
    }

    fn layers(managed: Option<Value>, project: Vec<Value>, user: Value) -> Layers {
        Layers {
            managed: managed.map(|settings| layer("/system/managed-settings.json", settings)),
            project: project
                .into_iter()
                .map(|settings| layer("/work/app/.claude/settings.local.json", settings))
                .collect(),
            user: layer("/home/u/.claude/settings.json", user),
        }
    }

    #[test]
    fn a_user_file_that_wires_the_guard_for_every_tool_passes() {
        let check = hooks_check(&layers(None, vec![], wired()));
        assert_eq!(check.status, Status::Ok, "{}", check.summary);
        assert!(check.summary.contains("wired for every tool"));
    }

    #[test]
    fn a_missing_narrowed_or_fail_open_guard_hook_is_a_way_past() {
        let narrowed = json!({ "hooks": { "PreToolUse": [
            { "matcher": "Bash|Write", "hooks": [{ "type": "command", "command": "cerberus guard", "onFailure": "block" }] }
        ]}});
        let fails_open = json!({ "hooks": { "PreToolUse": [
            { "matcher": "*", "hooks": [{ "type": "command", "command": "cerberus guard" }] }
        ]}});
        for (settings, expected) in [
            (json!({}), "no `cerberus guard` hook on PreToolUse"),
            (Value::Null, "no `cerberus guard` hook on PreToolUse"),
            (narrowed, "does not fire for every tool"),
            (fails_open, "does not set `onFailure: \"block\"`"),
        ] {
            let check = hooks_check(&layers(None, vec![], settings));
            assert_eq!(check.status, Status::Exposed, "{expected}");
            assert!(check.summary.contains(expected), "{}", check.summary);
            assert_eq!(check.fix.as_deref(), Some("cerberus init"));
        }
    }

    #[test]
    fn a_guard_wired_without_its_other_hooks_is_only_a_warning() {
        let mut settings = wired();
        settings["hooks"]
            .as_object_mut()
            .unwrap()
            .retain(|event, _| event == "PreToolUse");
        let check = hooks_check(&layers(None, vec![], settings));
        assert_eq!(check.status, Status::Warn);
        assert!(
            check
                .summary
                .contains("no hook for `cerberus health`, `cerberus config-change`"),
            "{}",
            check.summary
        );
    }

    #[test]
    fn disable_all_hooks_in_any_layer_a_person_can_write_is_a_way_past() {
        let off = json!({ "disableAllHooks": true });
        let in_project = hooks_check(&layers(None, vec![off.clone()], wired()));
        assert_eq!(in_project.status, Status::Exposed);
        assert!(
            in_project
                .summary
                .contains("/work/app/.claude/settings.local.json sets `disableAllHooks: true`"),
            "{}",
            in_project.summary
        );

        let mut user = wired();
        user["disableAllHooks"] = json!(true);
        assert_eq!(
            hooks_check(&layers(None, vec![], user)).status,
            Status::Exposed
        );
    }

    #[test]
    fn a_guard_wired_at_the_system_level_outlasts_a_lower_switch() {
        let off = json!({ "disableAllHooks": true });
        let check = hooks_check(&layers(Some(wired()), vec![off.clone()], json!({})));
        assert_eq!(check.status, Status::Ok, "{}", check.summary);
        assert!(check.summary.contains("system-level settings"));

        // The system level's own switch turns off its own hooks too.
        let mut managed = wired();
        managed["disableAllHooks"] = json!(true);
        let check = hooks_check(&layers(Some(managed), vec![], wired()));
        assert_eq!(check.status, Status::Exposed);
        assert!(check.summary.contains("/system/managed-settings.json"));
    }

    #[test]
    fn a_system_level_that_allows_only_its_own_hooks_needs_the_guard_there() {
        let managed = json!({ "allowManagedHooksOnly": true });
        let check = hooks_check(&layers(Some(managed), vec![], wired()));
        assert_eq!(check.status, Status::Exposed);
        assert!(
            check.summary.contains("only system-level hooks run"),
            "{}",
            check.summary
        );

        // A system-level file that says nothing about hooks changes nothing.
        let quiet = json!({ "model": "opus" });
        let check = hooks_check(&layers(Some(quiet), vec![], wired()));
        assert_eq!(check.status, Status::Ok);
    }

    #[test]
    fn the_sandbox_has_to_be_switched_on_by_the_layer_that_decides() {
        let on = json!({ "sandbox": { "enabled": true } });
        let off = json!({ "sandbox": { "enabled": false } });
        assert_eq!(
            sandbox_check(&layers(None, vec![], on.clone())).status,
            Status::Ok
        );

        let nothing = sandbox_check(&layers(None, vec![], json!({})));
        assert_eq!(nothing.status, Status::Exposed);
        assert!(nothing.summary.contains("no settings file switches"));

        // A project file outranks the user's.
        let overridden = sandbox_check(&layers(None, vec![off.clone()], on.clone()));
        assert_eq!(overridden.status, Status::Exposed);
        assert!(
            overridden
                .summary
                .contains("settings.local.json sets `sandbox.enabled: false`"),
            "{}",
            overridden.summary
        );
        // And the system level outranks both.
        assert_eq!(
            sandbox_check(&layers(Some(on), vec![off], json!({}))).status,
            Status::Ok
        );
    }

    #[test]
    fn a_run_that_would_wait_on_a_prompt_is_a_warning() {
        let denies = json!({ "permissions": { "denyInsteadOfPrompting": true } });
        assert_eq!(
            prompts_check(&layers(None, vec![], denies)).status,
            Status::Ok
        );
        for settings in [
            json!({}),
            json!({ "permissions": { "denyInsteadOfPrompting": false } }),
        ] {
            let check = prompts_check(&layers(None, vec![], settings));
            assert_eq!(check.status, Status::Warn);
            assert!(check.fix.unwrap().contains("denyInsteadOfPrompting"));
        }
    }

    #[test]
    fn cloud_runs_are_a_warning_until_a_permission_rule_denies_them() {
        let open = cloud_check(&layers(None, vec![], json!({})));
        assert_eq!(open.status, Status::Warn);
        assert!(open.summary.contains("RemoteTrigger"));

        let other_rules = json!({ "permissions": { "deny": ["Bash(rm:*)", "RemoteTriggerish"] } });
        assert_eq!(
            cloud_check(&layers(None, vec![], other_rules)).status,
            Status::Warn
        );

        for rule in ["RemoteTrigger", "RemoteTrigger(*)"] {
            let denied = json!({ "permissions": { "deny": ["Read(./.env)", rule] } });
            assert_eq!(
                cloud_check(&layers(None, vec![denied], json!({}))).status,
                Status::Ok,
                "{rule}"
            );
        }
    }

    #[test]
    fn user_level_wiring_is_flagged_and_system_level_wiring_is_not() {
        let user_only = level_check(&layers(None, vec![], wired())).expect("a warning");
        assert_eq!(user_only.status, Status::Warn);
        assert!(user_only.summary.contains("user settings only"));

        assert!(level_check(&layers(Some(wired()), vec![], wired())).is_none());
        assert!(
            level_check(&layers(None, vec![], json!({}))).is_none(),
            "not wired at all is the wiring check's to report"
        );
    }

    #[test]
    fn the_preflight_reads_every_setting_it_reports_on() {
        let ids: Vec<&str> = preflight_checks(&layers(None, vec![], wired()))
            .iter()
            .map(|check| check.id)
            .collect();
        assert_eq!(
            ids,
            [
                "sandbox.claude",
                "prompts.claude",
                "cloud.claude",
                "level.claude"
            ]
        );
    }

    #[test]
    fn the_layers_are_read_from_the_files_a_session_in_that_directory_would_use() {
        let paths = scratch_paths("claude-layers");
        let root = paths.home.parent().unwrap().to_path_buf();
        let write = |file: &Path, settings: Value| {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, settings.to_string()).unwrap();
        };
        write(&paths.claude_settings_json(), wired());
        let repo = paths.home.join("work/app");
        let nested = repo.join("crates/inner");
        fs::create_dir_all(&nested).unwrap();
        write(
            &repo.join(".claude/settings.local.json"),
            json!({ "disableAllHooks": true }),
        );
        let managed = root.join("system/managed-settings.json");

        // No system-level file, and a project file above the cwd.
        let layers = Layers::read(&paths, std::slice::from_ref(&managed), &nested);
        assert!(layers.managed.is_none());
        assert_eq!(
            layers.project.len(),
            1,
            "the user's own file is not a project file"
        );
        assert_eq!(hooks_check(&layers).status, Status::Exposed);

        // The same directory once the system level wires the guard.
        write(&managed, wired());
        let layers = Layers::read(&paths, &[root.join("absent.json"), managed], &nested);
        assert_eq!(hooks_check(&layers).status, Status::Ok);
    }

    #[test]
    fn a_wiring_that_reads_right_still_has_to_be_seen_working() {
        let paths = scratch_paths("claude-seen");
        fs::create_dir_all(paths.claude_settings_json().parent().unwrap()).unwrap();
        fs::write(paths.claude_settings_json(), wired().to_string()).unwrap();
        let read = || Layers::read(&paths, &[], Path::new("/"));
        let now = SystemTime::now();
        let a_minute_ago = now - Duration::from_secs(60);

        let checks = wiring_checks(&paths, &read(), a_minute_ago);
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[1].id, "seen.claude");
        assert_eq!(checks[1].status, Status::Exposed);
        assert!(checks[1].summary.contains("has never called the guard"));

        seen_at(&paths, "claude", now);
        let checks = wiring_checks(&paths, &read(), now);
        assert_eq!(checks[1].status, Status::Ok, "{}", checks[1].summary);

        // Wiring that is wrong is reported once, not twice.
        fs::write(paths.claude_settings_json(), "{}").unwrap();
        let checks = wiring_checks(&paths, &read(), now);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, Status::Exposed);
    }

    #[test]
    fn a_call_from_before_the_hooks_changed_proves_nothing_whatever_the_file_says() {
        // A settings file that nix manages is a link into a read-only
        // store, where every file carries the same time, long past. The
        // hooks can change and the file's own time says nothing of it.
        let paths = scratch_paths("claude-seen-store-file");
        let settings = paths.claude_settings_json();
        fs::create_dir_all(settings.parent().unwrap()).unwrap();
        let write_as_the_store_would = |value: &Value| {
            fs::write(&settings, value.to_string()).unwrap();
            fs::File::options()
                .append(true)
                .open(&settings)
                .unwrap()
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1))
                .unwrap();
        };
        let read = || Layers::read(&paths, &[], Path::new("/"));
        let now = SystemTime::now();
        let ago = |secs: u64| now - Duration::from_secs(secs);

        write_as_the_store_would(&wired());
        wiring_checks(&paths, &read(), ago(120));
        seen_at(&paths, "claude", ago(60));
        assert_eq!(
            wiring_checks(&paths, &read(), ago(50))[1].status,
            Status::Ok
        );

        // A new generation, with a guard hook that reads differently.
        let mut rewired = wired();
        rewired["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = serde_json::json!(30);
        write_as_the_store_would(&rewired);
        let checks = wiring_checks(&paths, &read(), ago(10));
        assert_eq!(checks[1].status, Status::Exposed);
        assert!(
            checks[1]
                .summary
                .contains("has not called the guard since its hooks last changed"),
            "{}",
            checks[1].summary
        );

        // The call that proves the new one comes after cerberus saw it.
        seen_at(&paths, "claude", now);
        assert_eq!(wiring_checks(&paths, &read(), now)[1].status, Status::Ok);
    }

    #[test]
    fn the_entries_to_place_by_hand_are_the_ones_the_checks_accept() {
        let entries = wired();
        assert!(settings::guard_fault(&entries).is_none());
        assert!(settings::wires_health(&entries));
        assert!(settings::vets_config_changes(&entries));
        assert_eq!(Claude.name(), "claude");
    }
}
