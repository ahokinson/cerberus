use super::{
    Harness, Layer, Version, blocks_on_failure, definition_of, in_and_above, not_in_use,
    seen_check, settings,
};
use crate::config::Paths;
use crate::domain::{Check, Status, str_field, tool_input_command, tool_name};
use crate::ports::HarnessInstaller;
use crate::process::command_exists;
use crate::state::sightings;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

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
    fn name(&self) -> &'static str {
        Harness::Codex.name()
    }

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
        // The definition is remembered as of now, so the next call Codex
        // makes is the one that proves it has been trusted.
        let layers = Layers::read(paths, &Paths::codex_system_hooks_json(), Path::new("/"));
        sightings::first_seen(paths, self.name(), &layers.definition(), SystemTime::now());
        problems
    }

    fn checks(&self, paths: &Paths, cwd: &Path) -> Vec<Check> {
        if !self.expected(paths) {
            return vec![not_in_use(HOOKS_ID, LABEL)];
        }
        let layers = Layers::read(paths, &Paths::codex_system_hooks_json(), cwd);
        wiring_checks(paths, &layers, SystemTime::now())
    }

    fn preflight(&self, paths: &Paths, cwd: &Path) -> Vec<Check> {
        if !self.expected(paths) {
            return Vec::new();
        }
        let layers = Layers::read(paths, &Paths::codex_system_hooks_json(), cwd);
        let config = read_toml(&paths.codex_config_toml());
        let requirements = read_toml(&Paths::codex_requirements_toml());
        preflight_checks(&layers, &config, &requirements)
    }

    /// For a Codex new enough to know `onFailure` ([`ON_FAILURE_SINCE`]).
    fn wiring(&self) -> Option<String> {
        Some(settings::entries(settings::Wiring {
            block_on_failure: true,
            vets_config_changes: false,
        }))
    }
}

const LABEL: &str = "Codex";
const HOOKS_ID: &str = "hooks.codex";

/// A project's own Codex config, relative to the directory it applies to.
const PROJECT_CONFIG: [&str; 1] = [".codex/config.toml"];

const SEEN_HOW: &str = "start `codex`, trust the hooks it lists, make one tool call, then run \
    `cerberus doctor` again";

/// The `sandbox_mode` that switches Codex's sandbox off.
const NO_SANDBOX: &str = "danger-full-access";
/// The `web_search` mode, and the one entry of `allowed_web_search_modes`,
/// that switches hosted web search off.
const NO_WEB_SEARCH: &str = "disabled";

/// The files that decide whether Codex calls the guard in a session started
/// in one directory.
struct Layers {
    /// The system-level hooks file, on a machine that has one. Codex runs
    /// its hooks without the trust step a user-level hook needs.
    system: Option<Layer>,
    user: Layer,
    /// Every `config.toml` that can switch hooks off: the user's, then a
    /// project's own in the directory and in each one above it.
    configs: Vec<PathBuf>,
}

impl Layers {
    fn read(paths: &Paths, system: &Path, cwd: &Path) -> Self {
        let user_config = paths.codex_config_toml();
        let mut configs = vec![user_config.clone()];
        configs.extend(
            in_and_above(cwd, &PROJECT_CONFIG)
                .into_iter()
                .filter(|file| *file != user_config),
        );
        Self {
            system: Layer::existing(system.to_path_buf()),
            user: Layer::read(paths.codex_hooks_json()),
            configs,
        }
    }

    /// The system-level layer, when it wires the guard with nothing wrong.
    fn system_guard(&self) -> Option<&Layer> {
        self.system
            .as_ref()
            .filter(|layer| settings::guard_fault(&layer.settings).is_none())
    }

    /// The hook definition Codex has in every directory: the system
    /// level's and the user's.
    fn definition(&self) -> String {
        definition_of(self.system.iter().chain(std::iter::once(&self.user)))
    }
}

/// Whether Codex is told to call the guard for every tool, with its hooks
/// left switched on. Whether it has trusted the hook is not in any file
/// cerberus can read the answer from; `seen_check` is what covers that.
fn hooks_check(layers: &Layers) -> Check {
    let switched_off = layers
        .configs
        .iter()
        .find_map(|config| Some((config, hooks_disabled_by(config)?)));
    if let Some((config, key)) = switched_off {
        return Check::exposed(
            HOOKS_ID,
            format!(
                "{LABEL}: {} sets `[features] {key} = false`, which switches its hooks off",
                config.display()
            ),
        )
        .fix("remove that line");
    }
    if let Some(layer) = layers.system_guard() {
        return Check::ok(
            None,
            HOOKS_ID,
            format!(
                "{LABEL}: guard wired in the system-level hooks ({}), which need no trust",
                layer.path.display()
            ),
        );
    }
    let checked = format!("checked {}", layers.user.path.display());
    if let Some(fault) = settings::guard_fault(&layers.user.settings) {
        return Check::exposed(HOOKS_ID, format!("{LABEL} hooks.json: {fault}"))
            .detail(checked)
            .fix("cerberus init");
    }
    if !settings::wires_health(&layers.user.settings) {
        return Check::warn(
            None,
            HOOKS_ID,
            format!("{LABEL} hooks.json: no hook for `cerberus health`"),
        )
        .detail(checked)
        .fix("cerberus init");
    }
    Check::ok(
        None,
        HOOKS_ID,
        format!("{LABEL} hooks.json: guard hook wired for every tool"),
    )
}

/// The wiring check, and then, once the wiring reads right, the check that
/// Codex acts on it.
fn wiring_checks(paths: &Paths, layers: &Layers, now: SystemTime) -> Vec<Check> {
    let hooks = hooks_check(layers);
    let reads_right = hooks.status != Status::Exposed;
    let mut checks = vec![hooks];
    if reads_right {
        checks.push(seen_check(
            "seen.codex",
            LABEL,
            Harness::Codex,
            paths,
            &layers.definition(),
            SEEN_HOW,
            now,
        ));
    }
    checks
}

/// A TOML file's contents. An empty table for one that is missing or does
/// not parse: it sets nothing.
fn read_toml(path: &Path) -> toml::Value {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| toml::from_str(&raw).ok())
        .unwrap_or_else(|| toml::Value::Table(toml::Table::new()))
}

/// Whether Codex's own config switches its sandbox off. What a flag on the
/// command line does is not something a file says.
fn sandbox_check(config: &toml::Value) -> Check {
    const ID: &str = "sandbox.codex";
    if config.get("sandbox_mode").and_then(toml::Value::as_str) == Some(NO_SANDBOX) {
        return Check::exposed(
            ID,
            format!("{LABEL}: config.toml sets `sandbox_mode = \"{NO_SANDBOX}\"`"),
        )
        .detail(
            "the guard judges a tool call before it runs; what a command does once it is running \
            is the sandbox's to hold",
        )
        .fix("set `sandbox_mode = \"workspace-write\"`");
    }
    Check::ok(
        None,
        ID,
        format!("{LABEL}: config.toml does not switch the sandbox off"),
    )
}

/// Whether a goal has a budget of its own to end on.
fn budget_check(config: &toml::Value) -> Check {
    const ID: &str = "budget.codex";
    let budgeted = config
        .get("goals")
        .and_then(|goals| goals.get("max_goal_token_budget"))
        .is_some();
    if budgeted {
        return Check::ok(None, ID, format!("{LABEL}: a goal has a token budget"));
    }
    Check::warn(None, ID, format!("{LABEL}: a goal has no token budget"))
        .detail(
            "a call the guard blocks does not count toward a goal's own stop thresholds, so a \
            goal that keeps being denied runs until cerberus locks the session",
        )
        .fix("set `max_goal_token_budget` under `[goals]` in config.toml")
}

/// Whether Codex's hosted web search, which does not pass through the hook,
/// is switched off: by the user's config, or pinned off by the system's
/// requirements.
fn search_check(config: &toml::Value, requirements: &toml::Value) -> Check {
    const ID: &str = "search.codex";
    let off = config.get("web_search").and_then(toml::Value::as_str) == Some(NO_WEB_SEARCH);
    let pinned_off = requirements
        .get("allowed_web_search_modes")
        .and_then(toml::Value::as_array)
        .is_some_and(|modes| {
            !modes.is_empty()
                && modes
                    .iter()
                    .all(|mode| mode.as_str() == Some(NO_WEB_SEARCH))
        });
    if off || pinned_off {
        return Check::ok(
            None,
            ID,
            format!("{LABEL}: hosted web search is switched off"),
        );
    }
    Check::warn(
        None,
        ID,
        format!("{LABEL}: hosted web search is not switched off"),
    )
    .detail("it runs on the provider's side and does not pass through the hook")
    .fix(format!(
        "set `web_search = \"{NO_WEB_SEARCH}\"` in config.toml"
    ))
}

/// A warning when the guard is wired where it depends on trust. `None` when
/// it is wired at the system level, or not wired at all, which
/// [`hooks_check`] has already said.
fn level_check(layers: &Layers) -> Option<Check> {
    if layers.system_guard().is_some() || settings::guard_fault(&layers.user.settings).is_some() {
        return None;
    }
    Some(
        Check::warn(
            None,
            "level.codex",
            format!("{LABEL}: the guard is wired in your user hooks only"),
        )
        .detail(
            "Codex runs a user-level hook only while its exact definition is trusted, and `codex \
            exec` skips an untrusted one without saying so. System-level hooks need no trust",
        )
        .fix(format!(
            "place the entries `cerberus wiring codex` prints in {}",
            Paths::codex_system_hooks_json().display()
        )),
    )
}

fn preflight_checks(
    layers: &Layers,
    config: &toml::Value,
    requirements: &toml::Value,
) -> Vec<Check> {
    let mut checks = vec![
        sandbox_check(config),
        budget_check(config),
        search_check(config, requirements),
    ];
    checks.extend(level_check(layers));
    checks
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

    fn layer(path: &str, settings: Value) -> Layer {
        Layer {
            path: PathBuf::from(path),
            settings,
        }
    }

    /// What `init` writes for a current Codex.
    fn wired() -> Value {
        serde_json::from_str(&Codex.wiring().unwrap()).unwrap()
    }

    fn layers(system: Option<Value>, user: Value) -> Layers {
        Layers {
            system: system.map(|settings| layer("/system/codex/hooks.json", settings)),
            user: layer("/home/u/.codex/hooks.json", user),
            configs: Vec::new(),
        }
    }

    fn toml(text: &str) -> toml::Value {
        toml::from_str(text).unwrap()
    }

    #[test]
    fn a_user_file_that_wires_the_guard_for_every_tool_passes() {
        let check = hooks_check(&layers(None, wired()));
        assert_eq!(check.status, Status::Ok, "{}", check.summary);
        assert!(wired()["hooks"].get("ConfigChange").is_none());
        assert_eq!(Codex.name(), "codex");
    }

    #[test]
    fn a_guard_hook_that_is_missing_or_narrowed_is_a_way_past() {
        let narrowed = json!({ "hooks": { "PreToolUse": [
            { "matcher": "Bash", "hooks": [{ "type": "command", "command": "cerberus guard", "onFailure": "block" }] }
        ]}});
        for (settings, expected) in [
            (Value::Null, "no `cerberus guard` hook on PreToolUse"),
            (narrowed, "does not fire for every tool"),
        ] {
            let check = hooks_check(&layers(None, settings));
            assert_eq!(check.status, Status::Exposed, "{expected}");
            assert!(check.summary.contains(expected), "{}", check.summary);
        }
    }

    #[test]
    fn a_guard_without_the_health_hook_is_only_a_warning() {
        let mut settings = wired();
        settings["hooks"]
            .as_object_mut()
            .unwrap()
            .retain(|event, _| event == "PreToolUse");
        let check = hooks_check(&layers(None, settings));
        assert_eq!(check.status, Status::Warn);
        assert!(check.summary.contains("no hook for `cerberus health`"));
    }

    #[test]
    fn a_config_that_switches_hooks_off_is_a_way_past_whatever_is_wired() {
        let config = config_with("check-hooks-false", Some("[features]\nhooks = false\n"));
        let mut layers = layers(Some(wired()), wired());
        layers.configs = vec![config.clone()];
        let check = hooks_check(&layers);
        assert_eq!(check.status, Status::Exposed);
        assert!(
            check.summary.contains("sets `[features] hooks = false`"),
            "{}",
            check.summary
        );
        assert!(check.summary.contains(&config.display().to_string()));
        cleanup(&config);
    }

    #[test]
    fn a_guard_wired_at_the_system_level_needs_no_user_file() {
        let check = hooks_check(&layers(Some(wired()), Value::Null));
        assert_eq!(check.status, Status::Ok, "{}", check.summary);
        assert!(check.summary.contains("need no trust"), "{}", check.summary);

        // A system-level file that does not wire the guard changes nothing.
        let other = json!({ "hooks": { "Stop": [] } });
        assert_eq!(
            hooks_check(&layers(Some(other), Value::Null)).status,
            Status::Exposed
        );
    }

    #[test]
    fn the_layers_are_read_from_the_files_a_session_in_that_directory_would_use() {
        let paths = crate::service::healths::testing::scratch_paths("codex-layers");
        let write = |file: &Path, text: &str| {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, text).unwrap();
        };
        write(&paths.codex_hooks_json(), &wired().to_string());
        write(&paths.codex_config_toml(), "model = \"x\"\n");
        let repo = paths.home.join("work/app");
        let nested = repo.join("src");
        fs::create_dir_all(&nested).unwrap();
        write(
            &repo.join(".codex/config.toml"),
            "[features]\nhooks = false\n",
        );
        let system = paths.home.join("system-hooks.json");

        let layers = Layers::read(&paths, &system, &nested);
        assert!(layers.system.is_none());
        assert_eq!(
            layers.configs,
            [paths.codex_config_toml(), repo.join(".codex/config.toml")],
            "the user's config once, then the project's"
        );
        let check = hooks_check(&layers);
        assert_eq!(check.status, Status::Exposed);
        assert!(check.summary.contains("work/app/.codex/config.toml"));

        // From somewhere that project's config does not apply.
        write(&system, &wired().to_string());
        let layers = Layers::read(&paths, &system, &paths.home);
        assert!(layers.system.is_some());
        assert_eq!(hooks_check(&layers).status, Status::Ok);
    }

    #[test]
    fn a_wiring_that_reads_right_still_has_to_be_seen_working() {
        let paths = crate::service::healths::testing::scratch_paths("codex-seen");
        fs::create_dir_all(paths.codex_hooks_json().parent().unwrap()).unwrap();
        fs::write(paths.codex_hooks_json(), wired().to_string()).unwrap();
        let read = || {
            Layers::read(
                &paths,
                Path::new("/cerberus-test/absent.json"),
                Path::new("/"),
            )
        };

        let now = SystemTime::now();
        let a_minute_ago = now - std::time::Duration::from_secs(60);

        let checks = wiring_checks(&paths, &read(), a_minute_ago);
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[1].id, "seen.codex");
        assert_eq!(checks[1].status, Status::Exposed);
        assert!(
            checks[1]
                .fix
                .as_deref()
                .unwrap()
                .contains("trust the hooks")
        );

        crate::state::sightings::testing::seen_at(&paths, Harness::Codex.name(), now);
        assert_eq!(wiring_checks(&paths, &read(), now)[1].status, Status::Ok);

        fs::write(paths.codex_hooks_json(), "{}").unwrap();
        let checks = wiring_checks(&paths, &read(), now);
        assert_eq!(checks.len(), 1, "wiring that is wrong is reported once");
    }

    #[test]
    fn a_config_that_switches_the_sandbox_off_is_a_way_past() {
        let off = sandbox_check(&toml("sandbox_mode = \"danger-full-access\"\n"));
        assert_eq!(off.status, Status::Exposed);
        assert!(off.fix.unwrap().contains("workspace-write"));
        for config in [
            "sandbox_mode = \"workspace-write\"\n",
            "model = \"x\"\n",
            "",
        ] {
            assert_eq!(
                sandbox_check(&toml(config)).status,
                Status::Ok,
                "{config:?}"
            );
        }
    }

    #[test]
    fn a_goal_without_a_budget_is_a_warning() {
        assert_eq!(budget_check(&toml("")).status, Status::Warn);
        assert_eq!(
            budget_check(&toml("[goals]\nother = 1\n")).status,
            Status::Warn
        );
        assert_eq!(
            budget_check(&toml("[goals]\nmax_goal_token_budget = 2000000\n")).status,
            Status::Ok
        );
    }

    #[test]
    fn hosted_web_search_is_a_warning_until_it_is_switched_or_pinned_off() {
        let nothing = toml("");
        for config in ["", "web_search = \"live\"\n", "web_search = \"cached\"\n"] {
            let check = search_check(&toml(config), &nothing);
            assert_eq!(check.status, Status::Warn, "{config:?}");
        }
        assert_eq!(
            search_check(&toml("web_search = \"disabled\"\n"), &nothing).status,
            Status::Ok
        );

        let pinned = toml("allowed_web_search_modes = [\"disabled\"]\n");
        assert_eq!(search_check(&nothing, &pinned).status, Status::Ok);
        for loose in [
            "allowed_web_search_modes = [\"disabled\", \"live\"]\n",
            "allowed_web_search_modes = []\n",
        ] {
            assert_eq!(
                search_check(&nothing, &toml(loose)).status,
                Status::Warn,
                "{loose}"
            );
        }
    }

    #[test]
    fn user_level_wiring_is_flagged_and_system_level_wiring_is_not() {
        let user_only = level_check(&layers(None, wired())).expect("a warning");
        assert_eq!(user_only.status, Status::Warn);
        assert!(user_only.detail.unwrap().contains("trusted"));

        assert!(level_check(&layers(Some(wired()), wired())).is_none());
        assert!(level_check(&layers(None, Value::Null)).is_none());
    }

    #[test]
    fn the_preflight_reads_every_setting_it_reports_on() {
        let nothing = toml("");
        let ids: Vec<&str> = preflight_checks(&layers(None, wired()), &nothing, &nothing)
            .iter()
            .map(|check| check.id)
            .collect();
        assert_eq!(
            ids,
            [
                "sandbox.codex",
                "budget.codex",
                "search.codex",
                "level.codex"
            ]
        );
    }

    #[test]
    fn a_toml_file_that_is_missing_or_garbled_sets_nothing() {
        let missing = config_with("read-toml-missing", None);
        assert_eq!(read_toml(&missing), toml(""));
        cleanup(&missing);

        let garbled = config_with("read-toml-garbled", Some("this is = = not toml"));
        assert_eq!(read_toml(&garbled), toml(""));
        cleanup(&garbled);

        let fine = config_with("read-toml-fine", Some("web_search = \"disabled\"\n"));
        assert_eq!(read_toml(&fine)["web_search"].as_str(), Some("disabled"));
        cleanup(&fine);
    }
}
