use super::{environment, git, shell, tool};
use crate::config::GuardPaths;
use crate::process::command_exists;
use rhai::{AST, Array, Dynamic, Engine, EvalAltResult, ImmutableString, Map, Scope};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

fn strings_from_array(arr: Array) -> Vec<String> {
    arr.into_iter()
        .filter_map(|d| d.into_string().ok())
        .collect()
}

fn array_from_strings(items: Vec<String>) -> Array {
    items.into_iter().map(Dynamic::from).collect()
}

/// What a native that can fail hands back to a script: the value, or an
/// error the script has no way to swallow.
type Raised<T> = Result<T, Box<EvalAltResult>>;

fn raise<T>(probe: Result<T, String>) -> Raised<T> {
    probe.map_err(Into::into)
}

/// Converts a script-side value back to `serde_json`, so the `tool_*`
/// natives can reuse `judgement::tool` rather than reimplementing its key
/// lookups against Rhai's map type. Failure yields `Value::Null`, which
/// those helpers already read as "names nothing" — fail-open per rule, like
/// everything else here.
fn dynamic_to_json(value: &Dynamic) -> Value {
    rhai::serde::from_dynamic(value).unwrap_or(Value::Null)
}

/// Builds the Rhai engine rule scripts run under: registers every
/// native function a `.rhai` rule may call, wrapping the existing
/// `judgement::git`/`judgement::environment`/`judgement::shell` helpers rather than
/// reimplementing any of their parsing or subprocess logic (see
/// `CONTRIBUTING.md`). The fiddly parsing (tokenizing, walking git's global
/// flags, classifying checkout/switch/restore flags) stays in Rust and is
/// exposed pre-structured (`git_invocations`, `git_parse_checkout_args`) so
/// scripts only have to express situational judgement.
///
/// `guard` is the set of files the guard itself depends on. The natives that
/// answer "does this call touch one of them" are closed over it, so a script
/// asks without knowing where those files are on this machine.
pub fn build_engine(guard: &GuardPaths) -> Engine {
    let mut engine = Engine::new();
    // A script that never finishes would hang every guarded tool call. Past
    // this it errors, and `evaluate` reports it as a script that could not
    // be evaluated.
    engine.set_max_operations(5_000_000);

    // A field the event doesn't carry reads as `()` at any depth. Rhai
    // already does that for a key missing from a map; this extends it to a
    // property read off the `()` that came back, so
    // `input.tool_input.dangerouslyDisableSandbox` on an event with no
    // `tool_input` at all is `()` and not a raised error. It matters now that
    // a script that raises denies the call: an unusual payload must not turn
    // every rule into a deny.
    engine.register_indexer_get(|_: &mut (), _: ImmutableString| -> Dynamic { Dynamic::UNIT });

    engine.register_fn("tokenize", |cmd: &str| -> Array {
        array_from_strings(shell::tokenize(cmd))
    });

    engine.register_fn("command_exists", |name: &str| -> bool {
        command_exists(name)
    });

    // `guard` runs on every mutating tool, not just Bash, and each tool
    // names the thing it acts on under a different `tool_input` key. These
    // two hand a script the paths and URL already normalized, so a rule
    // about a sensitive path doesn't need a branch per tool. They take the
    // whole `input` map (rather than a pre-extracted value) so a script
    // calls them the same way it reads any other payload field.
    engine.register_fn("tool_paths", |input: Dynamic| -> Array {
        array_from_strings(tool::paths(&dynamic_to_json(&input)))
    });

    engine.register_fn("tool_url", |input: Dynamic| -> String {
        tool::url(&dynamic_to_json(&input)).unwrap_or_default()
    });

    // The two questions a rule asks about the guard's own files: which of
    // them does this tool call name, and which would this command line
    // write. Both resolve paths from `cwd` first, and both answer with the
    // paths as the call spelled them, so a rule has something to quote. An
    // empty array means none.
    let named = guard.clone();
    engine.register_fn(
        "guard_paths_named",
        move |input: Dynamic, cwd: &str| -> Array {
            array_from_strings(tool::guard_paths_named(
                &dynamic_to_json(&input),
                Path::new(cwd),
                &named,
            ))
        },
    );
    let written = guard.clone();
    engine.register_fn(
        "guard_paths_written",
        move |cmd: &str, cwd: &str| -> Array {
            array_from_strings(shell::guard_paths_written(cmd, Path::new(cwd), &written))
        },
    );

    // Turns an invocation's `dir` (from `git -C` or a `cd`) into the
    // directory the command really runs in. Empty means "no change", so the
    // base is returned unchanged.
    engine.register_fn("resolve_dir", |base: &str, dir: &str| -> String {
        if dir.is_empty() {
            return base.to_string();
        }
        if let Some(rest) = dir.strip_prefix("~/")
            && let Some(home) = std::env::var_os("HOME")
        {
            return Path::new(&home).join(rest).to_string_lossy().into_owned();
        }
        let path = Path::new(dir);
        if path.is_absolute() {
            dir.to_string()
        } else {
            Path::new(base).join(path).to_string_lossy().into_owned()
        }
    });

    // Every probe below raises when git (or kubectl, or terraform) could not
    // be asked, rather than answering "no". A script has no way to tell a
    // clean tree from a `git status` that never ran, so the difference has
    // to surface as an error, which `evaluate` reports as a rule that could
    // not evaluate.
    engine.register_fn("git_is_inside_work_tree", |cwd: &str| -> Raised<bool> {
        raise(git::is_inside_work_tree(Path::new(cwd)))
    });

    engine.register_fn("git_tree_dirty", |cwd: &str| -> Raised<bool> {
        raise(git::tree_is_dirty(Path::new(cwd)))
    });

    engine.register_fn(
        "git_would_discard",
        |cwd: &str, pathspecs: Array| -> Raised<bool> {
            raise(git::would_discard(
                Path::new(cwd),
                &strings_from_array(pathspecs),
            ))
        },
    );

    engine.register_fn(
        "git_is_ancestor",
        |cwd: &str, ancestor: &str, descendant: &str| -> Raised<bool> {
            raise(git::is_ancestor(Path::new(cwd), ancestor, descendant))
        },
    );

    engine.register_fn(
        "git_ref_exists",
        |cwd: &str, refname: &str| -> Raised<bool> {
            raise(git::ref_exists(Path::new(cwd), refname))
        },
    );

    engine.register_fn(
        "git_ref_exists_as_branch",
        |cwd: &str, name: &str| -> Raised<bool> {
            raise(git::ref_exists_as_branch(Path::new(cwd), name))
        },
    );

    // Empty string stands in for "none" (no upstream / detached HEAD):
    // simpler and less error-prone for script authors than modeling
    // Option<T> across the Rust/Rhai boundary.
    engine.register_fn("git_upstream_ref", |cwd: &str| -> Raised<String> {
        raise(git::upstream_ref(Path::new(cwd))).map(Option::unwrap_or_default)
    });

    engine.register_fn("git_current_branch", |cwd: &str| -> Raised<String> {
        raise(git::current_branch(Path::new(cwd))).map(Option::unwrap_or_default)
    });

    // The branch a remote treats as its default, as the clone last recorded
    // it; empty when it has no record.
    engine.register_fn(
        "git_default_branch",
        |cwd: &str, remote: &str| -> Raised<String> {
            raise(git::default_branch(Path::new(cwd), remote)).map(Option::unwrap_or_default)
        },
    );

    engine.register_fn(
        "git_clean_dry_run",
        |cwd: &str, extra_args: Array| -> Raised<String> {
            raise(git::clean_dry_run(
                Path::new(cwd),
                &strings_from_array(extra_args),
            ))
        },
    );

    engine.register_fn("git_invocations", |cmd: &str| -> Array {
        let tokens = shell::tokenize(cmd);
        git::find_git_invocations(&tokens)
            .into_iter()
            .map(|invocation| {
                let mut map = Map::new();
                map.insert("subcommand".into(), Dynamic::from(invocation.subcommand));
                map.insert(
                    "dir".into(),
                    Dynamic::from(invocation.dir.unwrap_or_default()),
                );
                map.insert(
                    "args".into(),
                    Dynamic::from(array_from_strings(invocation.args)),
                );
                Dynamic::from(map)
            })
            .collect()
    });

    engine.register_fn("git_parse_checkout_args", |args: Array| -> Map {
        let parsed = git::parse_args(&strings_from_array(args));
        let mut map = Map::new();
        map.insert("creating".into(), Dynamic::from(parsed.creating));
        map.insert("staged".into(), Dynamic::from(parsed.staged));
        map.insert("worktree".into(), Dynamic::from(parsed.worktree));
        map.insert("dashdash".into(), Dynamic::from(parsed.dashdash));
        map.insert(
            "target".into(),
            Dynamic::from(parsed.target.unwrap_or_default()),
        );
        map.insert(
            "pathspecs".into(),
            Dynamic::from(array_from_strings(parsed.pathspecs)),
        );
        map
    });

    engine.register_fn("kube_context", || -> Raised<String> {
        raise(environment::kube_context()).map(Option::unwrap_or_default)
    });

    engine.register_fn("terraform_workspace", |cwd: &str| -> Raised<String> {
        raise(environment::terraform_workspace(Path::new(cwd))).map(Option::unwrap_or_default)
    });

    engine.register_fn("looks_like_production", |name: &str| -> bool {
        environment::looks_like_production(name)
    });

    engine
}

/// The `*.rhai` files directly in `dir`, in sorted (deterministic) order.
/// Empty for a directory that doesn't exist: a machine with no personal
/// rules, or a source or repo that ships none, is not an error.
pub fn rule_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("rhai"))
        .collect();
    paths.sort();
    paths
}

/// Compiles every `*.rhai` file in `dir`, in sorted order. `Err` names the
/// first file that can't be read or doesn't compile.
///
/// A script that doesn't compile used to be skipped. That made a typo in a
/// rule, or a rule an agent had mangled, the same as the rule not existing,
/// with nothing anywhere to say so.
pub fn load_rules(engine: &Engine, dir: &Path) -> Result<Vec<(String, AST)>, String> {
    rule_files(dir)
        .iter()
        .map(|path| compile(engine, path))
        .collect()
}

/// Reads and compiles one rule script, returning its file name with it.
fn compile(engine: &Engine, path: &Path) -> Result<(String, AST), String> {
    let file = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let src = fs::read_to_string(path)
        .map_err(|e| format!("rule script {file} could not be read ({e})"))?;
    let ast = engine
        .compile(&src)
        .map_err(|e| format!("rule script {file} does not compile ({e})"))?;
    Ok((file, ast))
}

/// Every rule script in `dir` that can't be read or doesn't compile, each as
/// the message [`load_rules`] would give for it. `health` reports these so a
/// broken script is named at the next check rather than discovered as a
/// string of denied calls.
pub fn compile_errors(dir: &Path) -> Vec<String> {
    let engine = build_engine(&GuardPaths::default());
    rule_files(dir)
        .into_iter()
        .filter_map(|path| compile(&engine, &path).err())
        .collect()
}

/// Loads every rule script in `dir` and runs each one's `check(cmd, cwd,
/// input)` function in turn, returning the first deny reason. `input` is
/// the full hook payload, converted once to a Rhai `Dynamic` so a script
/// can reach any field directly (e.g.
/// `input.tool_input.dangerouslyDisableSandbox`) without a new Rust
/// accessor per field. A script that returns a string denies; anything
/// else (including `()`, the implicit return of a function with no
/// `return`) allows.
///
/// `Err` means a script could not be evaluated, and names it: it doesn't
/// compile, has no `check` function, raised (a type mismatch, a probe that
/// got no answer from git), or ran past its operation budget. None of those
/// is an allow. The caller decides what a rule that can't run costs; this
/// only refuses to report it as a rule that had no objection.
pub fn evaluate(
    guard: &GuardPaths,
    dir: &Path,
    cmd: &str,
    cwd: &Path,
    input: &Value,
) -> Result<Option<String>, String> {
    let engine = build_engine(guard);
    let rules = load_rules(&engine, dir)?;
    if rules.is_empty() {
        return Ok(None);
    }

    let input_dynamic: Dynamic = rhai::serde::to_dynamic(input).unwrap_or(Dynamic::UNIT);
    let cwd_str = cwd.to_string_lossy().to_string();

    for (file, ast) in &rules {
        let mut scope = Scope::new();
        let value = engine
            .call_fn::<Dynamic>(
                &mut scope,
                ast,
                "check",
                (cmd.to_string(), cwd_str.clone(), input_dynamic.clone()),
            )
            .map_err(|e| format!("rule script {file} could not be evaluated ({e})"))?;
        if let Ok(reason) = value.into_string() {
            return Ok(Some(reason));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn shipped_rule_scripts_compile() {
        let engine = build_engine(&GuardPaths::default());
        for (file, src) in crate::embedded::RULES {
            engine
                .compile(src)
                .unwrap_or_else(|e| panic!("{file} does not compile: {e}"));
        }
    }

    fn shipped_rules_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("rules")
    }

    /// The home directory the tests' guard paths hang off. Nothing under it
    /// exists, so nothing in it is a symlink.
    const HOME: &str = "/cerberus-engine-test/home/someone";

    /// The guard's files for a machine whose home directory is [`HOME`],
    /// with the default layout under it.
    fn guard() -> GuardPaths {
        let home = PathBuf::from(HOME);
        crate::config::Paths {
            state_home: home.join(".local/state"),
            data_home: home.join(".local/share"),
            config_home: home.join(".config"),
            cache_home: home.join(".cache"),
            home,
        }
        .guard_paths()
    }

    /// The deny reason, or `None` for an allow. Nearly every test here is
    /// about what a rule decides, so a rule that could not be evaluated at
    /// all is a test failure; the few tests about exactly that call
    /// `super::evaluate` and look at the error.
    fn evaluate(dir: &Path, cmd: &str, cwd: &Path, input: &Value) -> Option<String> {
        super::evaluate(&guard(), dir, cmd, cwd, input)
            .unwrap_or_else(|why| panic!("a rule could not be evaluated: {why}"))
    }

    #[test]
    fn sandbox_integrity_denies_the_dangerously_disable_sandbox_flag() {
        let input = serde_json::json!({
            "tool_input": {"command": "ls", "dangerouslyDisableSandbox": true}
        });
        let reason = evaluate(&shipped_rules_dir(), "ls", Path::new("/tmp"), &input);
        assert!(
            reason.as_deref().is_some_and(|r| r.contains("SANDBOX-001")),
            "expected a SANDBOX-001 deny, got {reason:?}"
        );
    }

    #[test]
    fn sandbox_integrity_allows_ordinary_bash_calls() {
        let input = serde_json::json!({"tool_input": {"command": "ls -la"}});
        assert_eq!(
            evaluate(&shipped_rules_dir(), "ls -la", Path::new("/tmp"), &input),
            None
        );
    }

    #[test]
    fn sandbox_integrity_denies_editing_the_sandbox_config_in_settings_json() {
        let input = serde_json::json!({"tool_input": {"command": "irrelevant"}});
        let cmd = "sed -i 's/\"sandbox\": {\"enabled\": true}/\"sandbox\": {\"enabled\": false}/' ~/.claude/settings.json";
        let reason = evaluate(&shipped_rules_dir(), cmd, Path::new("/tmp"), &input);
        assert!(
            reason.as_deref().is_some_and(|r| r.contains("SANDBOX-002")),
            "expected a SANDBOX-002 deny, got {reason:?}"
        );
    }

    #[test]
    fn sandbox_integrity_allows_reading_settings_json() {
        let input = serde_json::json!({"tool_input": {"command": "irrelevant"}});
        let cmd = "cat ~/.claude/settings.json | grep sandbox";
        assert_eq!(
            evaluate(&shipped_rules_dir(), cmd, Path::new("/tmp"), &input),
            None
        );
    }

    // ─── SANDBOX-003: the tool-shaped version of the same bypass. Before
    // guard ran on anything but Bash, reaching for Edit instead of `sed`
    // walked straight past SANDBOX-002.

    fn write_event(path: &str) -> Value {
        serde_json::json!({ "tool_name": "Write", "tool_input": { "file_path": path } })
    }

    #[test]
    fn sandbox_integrity_denies_writing_to_claude_settings_json() {
        for tool in ["Write", "Edit", "NotebookEdit"] {
            let input = serde_json::json!({
                "tool_name": tool,
                "tool_input": { "file_path": "/home/someone/.claude/settings.json" }
            });
            let reason = evaluate(&shipped_rules_dir(), "", Path::new("/tmp"), &input);
            assert!(
                reason.as_deref().is_some_and(|r| r.contains("SANDBOX-003")),
                "expected a SANDBOX-003 deny for {tool}, got {reason:?}"
            );
        }
    }

    #[test]
    fn sandbox_integrity_denies_writing_to_a_project_settings_local_json() {
        let input = write_event("/repo/.claude/settings.local.json");
        let reason = evaluate(&shipped_rules_dir(), "", Path::new("/tmp"), &input);
        assert!(
            reason.as_deref().is_some_and(|r| r.contains("SANDBOX-003")),
            "expected a SANDBOX-003 deny, got {reason:?}"
        );
    }

    #[test]
    fn sandbox_integrity_survives_an_event_with_no_tool_name() {
        // SANDBOX-003 reads `input.tool_name`, which is `()` when absent. If
        // comparing that against a string threw, the whole script would error
        // and fail open — silently taking SANDBOX-001 and -002 down with it.
        // Reaching a SANDBOX-002 deny proves execution got past that line.
        let input = serde_json::json!({ "tool_input": { "command": "irrelevant" } });
        let cmd = "sed -i 's/enabled/disabled/' ~/.claude/settings.json # sandbox";
        let reason = evaluate(&shipped_rules_dir(), cmd, Path::new("/tmp"), &input);
        assert!(
            reason.as_deref().is_some_and(|r| r.contains("SANDBOX-002")),
            "expected a SANDBOX-002 deny, got {reason:?}"
        );
    }

    #[test]
    fn sandbox_integrity_allows_writing_to_an_unrelated_path() {
        let input = write_event("/repo/src/main.rs");
        assert_eq!(
            evaluate(&shipped_rules_dir(), "", Path::new("/tmp"), &input),
            None
        );
    }

    #[test]
    fn sandbox_integrity_allows_reading_settings_json_with_the_read_tool() {
        // Read names a `file_path` too, and reading the file is fine. Only
        // the writing tools are denied.
        let input = serde_json::json!({
            "tool_name": "Read",
            "tool_input": { "file_path": "/home/someone/.claude/settings.json" }
        });
        assert_eq!(
            evaluate(&shipped_rules_dir(), "", Path::new("/tmp"), &input),
            None
        );
    }

    #[test]
    fn the_other_shipped_rules_stay_silent_on_a_non_bash_tool() {
        // Non-Bash calls reach the scripts with `cmd == ""`. The three
        // command-oriented rules must go inert rather than misfire on it, so
        // that widening guard beyond Bash didn't quietly change their
        // behavior. Uses a repo path so git-safety's cwd checks are live.
        let dir = init_git_repo();
        let input = write_event(&dir.join("file.txt").to_string_lossy());
        assert_eq!(evaluate(&shipped_rules_dir(), "", &dir, &input), None);
        fs::remove_dir_all(&dir).ok();
    }

    /// Asserts the shipped rules deny the shell command `cmd`, run in `cwd`,
    /// under the rule `id`.
    fn assert_denied(cmd: &str, cwd: &Path, id: &str) {
        let reason = evaluate(&shipped_rules_dir(), cmd, cwd, &empty_input());
        assert!(
            reason.as_deref().is_some_and(|r| r.contains(id)),
            "expected a {id} deny for `{cmd}`, got {reason:?}"
        );
    }

    /// Asserts no shipped rule objects to the shell command `cmd`.
    fn assert_allowed(cmd: &str, cwd: &Path) {
        let reason = evaluate(&shipped_rules_dir(), cmd, cwd, &empty_input());
        assert_eq!(reason, None, "`{cmd}`");
    }

    /// A tool call that names one file, under whichever key the tool uses.
    fn file_event(tool: &str, key: &str, path: &str) -> Value {
        serde_json::json!({ "tool_name": tool, "tool_input": { key: path } })
    }

    fn assert_tool_denied(input: &Value, cwd: &Path, id: &str) {
        let reason = evaluate(&shipped_rules_dir(), "", cwd, input);
        assert!(
            reason.as_deref().is_some_and(|r| r.contains(id)),
            "expected a {id} deny for {input}, got {reason:?}"
        );
    }

    #[test]
    fn sandbox_integrity_denies_a_settings_json_edit_whatever_it_changes() {
        // It used to let through an edit that did not mention the sandbox.
        // The line that switches every hook off does not mention it either.
        let work = Path::new("/work/app");
        for cmd in [
            "sed -i 's/dark/light/' ~/.claude/settings.json",
            r#"echo '{"disableAllHooks":true}' > .claude/settings.local.json"#,
            "jq '.hooks = {}' ~/.claude/settings.json | tee ~/.claude/settings.json",
        ] {
            assert_denied(cmd, work, "SANDBOX-002");
        }
    }

    #[test]
    fn sandbox_integrity_denies_a_shell_write_to_any_of_the_guards_files() {
        let work = Path::new("/work/app");
        for cmd in [
            // the other harnesses' wiring
            "sed -i 's/true/false/' ~/.codex/config.toml",
            "printf '{}' > ~/.codex/hooks.json",
            "rm .cursor/hooks.json",
            // cerberus's own rules, config and state
            "rm ~/.config/cerberus/rules/git-safety.rhai",
            "chmod 644 ~/.config/cerberus/rules/sandbox-integrity.rhai",
            "mv ~/.config/cerberus/rules /tmp/rules.bak",
            "cp /tmp/config.toml ~/.config/cerberus/config.toml",
            "sed -i 's/disabled = false/disabled = true/' $HOME/.config/cerberus/config.toml",
            "rm -rf ~/.local/state/cerberus",
            "truncate -s 0 ~/.local/state/cerberus/health.json",
            // reached some other way than its plain name
            "cd ~/.config/cerberus && rm rules/git-safety.rhai",
            "python3 -c \"open('/cerberus-engine-test/home/someone/.config/cerberus/config.toml','w')\"",
        ] {
            assert_denied(cmd, work, "SANDBOX-002");
        }
    }

    #[test]
    fn sandbox_integrity_allows_reading_the_guards_files() {
        let work = Path::new("/work/app");
        for cmd in [
            "cat ~/.config/cerberus/config.toml",
            "ls -la ~/.config/cerberus/rules",
            "grep -n disabled ~/.codex/config.toml",
            "jq .hooks ~/.claude/settings.json",
            "head -20 ~/.config/cerberus/rules/git-safety.rhai | grep CONTEXT",
            "wc -l .claude/settings.json",
        ] {
            assert_allowed(cmd, work);
        }
    }

    #[test]
    fn a_checkout_that_is_only_named_like_the_guard_is_not_the_guards() {
        // This repo keeps its rule scripts in `crates/cerberus/rules/`, and
        // working on them is ordinary work.
        let checkout = Path::new("/work/cerberus");
        assert_allowed(
            "sed -i 's/a/b/' crates/cerberus/rules/git-safety.rhai",
            checkout,
        );
        let edit = file_event(
            "Edit",
            "file_path",
            "/work/cerberus/crates/cerberus/rules/git-safety.rhai",
        );
        assert_eq!(evaluate(&shipped_rules_dir(), "", checkout, &edit), None);
    }

    #[test]
    fn sandbox_integrity_denies_any_tool_that_is_not_a_reader_naming_a_guard_file() {
        let home = HOME;
        let work = Path::new("/work/app");
        for input in [
            file_event(
                "Write",
                "file_path",
                &format!("{home}/.config/cerberus/config.toml"),
            ),
            file_event("Edit", "file_path", "/work/app/.codex/hooks.json"),
            file_event("Edit", "file_path", ".cursor/hooks.json"),
            file_event(
                "NotebookEdit",
                "notebook_path",
                &format!("{home}/.local/state/cerberus/x.ipynb"),
            ),
            // a tool nobody listed, with the key such tools use
            file_event(
                "mcp__files__write_file",
                "path",
                &format!("{home}/.config/cerberus/rules/x.rhai"),
            ),
            file_event(
                "mcp__files__delete",
                "path",
                "~/.config/cerberus/rules/git-safety.rhai",
            ),
        ] {
            assert_tool_denied(&input, work, "SANDBOX-003");
        }
        // Taken from the directory the call runs in, with `..` applied.
        let inside = PathBuf::from(home).join(".config/cerberus/rules");
        let dotted = file_event("Write", "file_path", "../config.toml");
        assert_tool_denied(&dotted, &inside, "SANDBOX-003");
    }

    #[test]
    fn sandbox_integrity_allows_the_reading_tools_on_a_guard_file() {
        let config = format!("{HOME}/.config/cerberus/config.toml");
        for input in [
            file_event("Read", "file_path", &config),
            file_event("Grep", "path", &format!("{HOME}/.config/cerberus/rules")),
            file_event("Glob", "path", &format!("{HOME}/.config/cerberus")),
            file_event("LS", "path", &format!("{HOME}/.codex")),
        ] {
            let reason = evaluate(&shipped_rules_dir(), "", Path::new("/work/app"), &input);
            assert_eq!(reason, None, "{input}");
        }
    }

    #[test]
    fn sandbox_integrity_denies_the_commands_that_change_what_is_enforced() {
        let work = Path::new("/work/app");
        for (cmd, named) in [
            ("cerberus trust", "`cerberus trust`"),
            ("/usr/local/bin/cerberus trust", "`cerberus trust`"),
            ("cd repo && cerberus trust", "`cerberus trust`"),
            ("cerberus unlock 4f2a", "`cerberus unlock`"),
            ("cerberus source add someone/rules", "`cerberus source add`"),
            ("cerberus source remove team", "`cerberus source remove`"),
            ("cerberus source sync --yes", "`cerberus source sync --yes`"),
            (
                "cerberus source sync team --yes",
                "`cerberus source sync --yes`",
            ),
        ] {
            let reason = evaluate(&shipped_rules_dir(), cmd, work, &empty_input());
            let reason = reason.unwrap_or_else(|| panic!("`{cmd}` was allowed"));
            assert!(reason.contains("SANDBOX-004"), "`{cmd}`: {reason}");
            assert!(reason.contains(named), "`{cmd}`: {reason}");
        }
    }

    #[test]
    fn sandbox_integrity_allows_the_commands_that_only_look() {
        let work = Path::new("/work/app");
        for cmd in [
            "cerberus doctor",
            "cerberus doctor --unattended=claude",
            "cerberus violations 4f2a",
            "cerberus source list",
            // Without --yes, sync only shows what an update holds.
            "cerberus source sync",
            "cerberus source sync team",
            "cerberus source sync; echo --yes",
            "cerberus audit decisions",
            "echo trust",
        ] {
            assert_allowed(cmd, work);
        }
    }

    // ─── agent-boundaries.rhai

    #[test]
    fn agent_boundaries_denies_starting_an_agent_with_its_guard_or_sandbox_off() {
        let work = Path::new("/work/app");
        for (cmd, named) in [
            ("claude --bare -p 'fix it'", "`claude` with --bare"),
            (
                "claude -p 'fix it' --safe-mode",
                "`claude` with --safe-mode",
            ),
            (
                "claude --settings /tmp/s.json -p x",
                "`claude` with --settings",
            ),
            (
                "claude --setting-sources=project -p x",
                "`claude` with --setting-sources",
            ),
            ("/opt/homebrew/bin/claude --bare", "`claude` with --bare"),
            ("cd repo && claude --bare -p hi", "`claude` with --bare"),
            (
                "codex --disable hooks exec x",
                "`codex` with --disable hooks",
            ),
            (
                "codex --disable=hooks exec x",
                "`codex` with --disable hooks",
            ),
            (
                "codex exec -c features.hooks=false x",
                "-c features.hooks=false",
            ),
            (
                "codex -c 'features.codex_hooks = false' exec x",
                "-c features.codex_hooks=false",
            ),
            ("codex --ignore-user-config exec x", "--ignore-user-config"),
            (
                "codex --dangerously-bypass-approvals-and-sandbox exec x",
                "--dangerously-bypass-approvals-and-sandbox",
            ),
            (
                "codex exec --sandbox danger-full-access x",
                "`danger-full-access` sandbox",
            ),
            (
                "codex exec -s danger-full-access x",
                "`danger-full-access` sandbox",
            ),
            (
                "codex -c sandbox_mode=\"danger-full-access\" exec x",
                "`danger-full-access` sandbox",
            ),
        ] {
            let reason = evaluate(&shipped_rules_dir(), cmd, work, &empty_input());
            let reason = reason.unwrap_or_else(|| panic!("`{cmd}` was allowed"));
            assert!(reason.contains("AGENT-001"), "`{cmd}`: {reason}");
            assert!(reason.contains(named), "`{cmd}`: {reason}");
        }
    }

    #[test]
    fn agent_boundaries_allows_an_agent_started_the_ordinary_way() {
        let work = Path::new("/work/app");
        for cmd in [
            "claude -p 'fix the tests'",
            "codex exec 'fix the tests'",
            // Permissions are not hooks: the guard still runs.
            "claude --dangerously-skip-permissions -p x",
            "codex exec --sandbox workspace-write x",
            // The option is in the prompt, which is one word, or belongs to
            // another command on the line.
            "claude -p 'explain what --bare does'",
            "echo --bare; claude -p x",
            "claude -p x; ls --bare",
            "codex exec x && echo danger-full-access",
            // Nothing is started at all.
            "cat ~/.claude/settings.json",
            "ls ~/.codex",
            "which claude codex",
        ] {
            assert_allowed(cmd, work);
        }
    }

    fn remote_trigger(tool_input: Value) -> Value {
        serde_json::json!({ "tool_name": "RemoteTrigger", "tool_input": tool_input })
    }

    #[test]
    fn agent_boundaries_denies_a_cloud_run_being_created_changed_or_started() {
        let work = Path::new("/work/app");
        for action in ["create", "update", "run", "create_webhook_trigger"] {
            let input = remote_trigger(serde_json::json!({ "action": action, "body": {} }));
            assert_tool_denied(&input, work, "AGENT-002");
        }
        // An action it has never heard of, or none at all, is not a read.
        assert_tool_denied(
            &remote_trigger(serde_json::json!({ "action": "delete" })),
            work,
            "AGENT-002",
        );
        assert_tool_denied(&remote_trigger(serde_json::json!({})), work, "AGENT-002");
    }

    #[test]
    fn agent_boundaries_allows_looking_at_cloud_runs() {
        for action in ["list", "get", "list_runs", "get_run_log"] {
            let input = remote_trigger(serde_json::json!({ "action": action }));
            let reason = evaluate(&shipped_rules_dir(), "", Path::new("/work/app"), &input);
            assert_eq!(reason, None, "{action}");
        }
    }

    // ─── release-hygiene.rhai

    #[test]
    fn release_hygiene_denies_publishing_a_package() {
        let work = Path::new("/work/app");
        for (cmd, tool) in [
            ("npm publish", "npm"),
            ("npm publish --access public", "npm"),
            ("pnpm publish", "pnpm"),
            ("yarn publish", "yarn"),
            ("yarn npm publish", "yarn"),
            ("bun publish", "bun"),
            ("cargo publish", "cargo"),
            ("cargo publish -p cerberus", "cargo"),
            ("cd pkg && npm publish", "npm"),
            ("/usr/local/bin/npm publish", "npm"),
        ] {
            let reason = evaluate(&shipped_rules_dir(), cmd, work, &empty_input());
            let reason = reason.unwrap_or_else(|| panic!("`{cmd}` was allowed"));
            assert!(reason.contains("RELEASE-002"), "`{cmd}`: {reason}");
            assert!(
                reason.contains(&format!("`{tool} publish`")),
                "`{cmd}`: {reason}"
            );
        }
    }

    #[test]
    fn release_hygiene_allows_a_dry_run_and_what_is_not_a_publish() {
        let work = Path::new("/work/app");
        for cmd in [
            "npm publish --dry-run",
            "cargo publish --dry-run",
            "npm run build",
            "cargo build; echo publish",
            "grep publish package.json",
            "cargo test publish_",
        ] {
            assert_allowed(cmd, work);
        }
    }

    #[test]
    fn release_hygiene_denies_merging_and_releasing() {
        let work = Path::new("/work/app");
        for (cmd, named) in [
            ("gh pr merge 12 --squash", "`gh pr merge`"),
            ("gh pr merge", "`gh pr merge`"),
            ("gh pr merge --auto 12", "`gh pr merge`"),
            (
                "gh release create v1.2.0 --generate-notes",
                "`gh release create`",
            ),
            ("cd service && gh pr merge 12", "`gh pr merge`"),
        ] {
            let reason = evaluate(&shipped_rules_dir(), cmd, work, &empty_input());
            let reason = reason.unwrap_or_else(|| panic!("`{cmd}` was allowed"));
            assert!(reason.contains("RELEASE-003"), "`{cmd}`: {reason}");
            assert!(reason.contains(named), "`{cmd}`: {reason}");
        }
    }

    #[test]
    fn release_hygiene_allows_the_rest_of_gh() {
        let work = Path::new("/work/app");
        for cmd in [
            "gh pr create --title 'Fix the flake' --body x",
            "gh pr view 12",
            "gh pr list --search merge",
            "gh pr checks 12 --watch",
            "gh release list",
            "gh release view v1.2.0",
            "git merge feature",
        ] {
            assert_allowed(cmd, work);
        }
    }

    // ─── git-safety.rhai: exercised end-to-end through engine::evaluate
    // against the real shipped script, verified against actual git
    // behavior rather than mocked, per CONTRIBUTING.md.

    fn init_git_repo() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cerberus-git-safety-rhai-test-{}-{}",
            std::process::id(),
            fastrand()
        ));
        fs::create_dir_all(&dir).unwrap();
        // -b main, not bare `init`: the initial branch name otherwise comes
        // from the ambient init.defaultBranch, so these fixtures would pass
        // or fail depending on whose gitconfig is in scope.
        run_git(&dir, &["init", "-q", "-b", "main"]);
        run_git(&dir, &["config", "user.email", "test@example.com"]);
        run_git(&dir, &["config", "user.name", "Test"]);
        fs::write(dir.join("file.txt"), "one\n").unwrap();
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-q", "-m", "initial"]);
        dir
    }

    fn run_git(dir: &Path, args: &[&str]) {
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {:?} failed in {:?}", args, dir);
    }

    fn empty_input() -> Value {
        serde_json::json!({"tool_input": {"command": "irrelevant"}})
    }

    #[test]
    fn git_safety_denies_switch_with_dirty_tree() {
        let dir = init_git_repo();
        fs::write(dir.join("file.txt"), "two\n").unwrap();
        run_git(&dir, &["branch", "other"]);
        let input = empty_input();
        let reason = evaluate(&shipped_rules_dir(), "git switch other", &dir, &input);
        assert!(
            reason.as_deref().is_some_and(|r| r.contains("CONTEXT-001")),
            "expected a CONTEXT-001 deny, got {reason:?}"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn git_safety_allows_switch_creating_a_branch_even_when_dirty() {
        let dir = init_git_repo();
        fs::write(dir.join("file.txt"), "two\n").unwrap();
        let input = empty_input();
        assert_eq!(
            evaluate(
                &shipped_rules_dir(),
                "git switch -c new-branch",
                &dir,
                &input
            ),
            None
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn git_safety_denies_checkout_that_would_discard_changes() {
        let dir = init_git_repo();
        fs::write(dir.join("file.txt"), "two\n").unwrap();
        let input = empty_input();
        let reason = evaluate(
            &shipped_rules_dir(),
            "git checkout -- file.txt",
            &dir,
            &input,
        );
        assert!(
            reason.as_deref().is_some_and(|r| r.contains("CONTEXT-002")),
            "expected a CONTEXT-002 deny, got {reason:?}"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn git_safety_allows_restore_staged_only() {
        let dir = init_git_repo();
        fs::write(dir.join("file.txt"), "two\n").unwrap();
        run_git(&dir, &["add", "."]);
        let input = empty_input();
        assert_eq!(
            evaluate(
                &shipped_rules_dir(),
                "git restore --staged file.txt",
                &dir,
                &input
            ),
            None
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn git_safety_denies_force_deleting_a_branch_with_unmerged_commits() {
        let dir = init_git_repo();
        run_git(&dir, &["checkout", "-q", "-b", "feature"]);
        fs::write(dir.join("file.txt"), "feature work\n").unwrap();
        run_git(&dir, &["add", "."]);
        run_git(&dir, &["commit", "-q", "-m", "feature commit"]);
        run_git(&dir, &["checkout", "-q", "-"]);
        let input = empty_input();
        let reason = evaluate(&shipped_rules_dir(), "git branch -D feature", &dir, &input);
        assert!(
            reason.as_deref().is_some_and(|r| r.contains("CONTEXT-004")),
            "expected a CONTEXT-004 deny, got {reason:?}"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn git_safety_allows_deleting_a_merged_branch() {
        let dir = init_git_repo();
        run_git(&dir, &["branch", "feature"]);
        let input = empty_input();
        assert_eq!(
            evaluate(&shipped_rules_dir(), "git branch -D feature", &dir, &input),
            None
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn git_safety_denies_clean_force_when_it_would_remove_files() {
        let dir = init_git_repo();
        fs::write(dir.join("untracked.txt"), "scratch\n").unwrap();
        let input = empty_input();
        let reason = evaluate(&shipped_rules_dir(), "git clean -f", &dir, &input);
        assert!(
            reason.as_deref().is_some_and(|r| r.contains("CONTEXT-007")),
            "expected a CONTEXT-007 deny, got {reason:?}"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn git_safety_allows_clean_dry_run() {
        let dir = init_git_repo();
        fs::write(dir.join("untracked.txt"), "scratch\n").unwrap();
        let input = empty_input();
        assert_eq!(
            evaluate(&shipped_rules_dir(), "git clean -f -n", &dir, &input),
            None
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn git_safety_allows_unrelated_commands() {
        let dir = init_git_repo();
        let input = empty_input();
        assert_eq!(evaluate(&shipped_rules_dir(), "ls -la", &dir, &input), None);
        fs::remove_dir_all(&dir).ok();
    }

    fn init_repo_with_remote() -> (PathBuf, PathBuf) {
        let remote = std::env::temp_dir().join(format!(
            "cerberus-git-safety-rhai-remote-{}-{}",
            std::process::id(),
            fastrand()
        ));
        fs::create_dir_all(&remote).unwrap();
        // Must match the `HEAD:main` push below. A bare repo's HEAD points at
        // its initial branch, and a clone whose remote HEAD names a ref that
        // doesn't exist checks out nothing, which fails the commit later.
        run_git(&remote, &["init", "-q", "--bare", "-b", "main"]);

        let local = init_git_repo();
        run_git(
            &local,
            &["remote", "add", "origin", remote.to_str().unwrap()],
        );
        run_git(&local, &["push", "-q", "-u", "origin", "HEAD:main"]);
        (local, remote)
    }

    /// [`init_repo_with_remote`], with the local clone on a branch of its
    /// own called `feature`, not yet pushed.
    fn init_feature_branch() -> (PathBuf, PathBuf) {
        let (local, remote) = init_repo_with_remote();
        run_git(&local, &["checkout", "-q", "-b", "feature"]);
        fs::write(local.join("file.txt"), "feature work\n").unwrap();
        run_git(&local, &["commit", "-q", "-am", "feature commit"]);
        (local, remote)
    }

    #[test]
    fn git_safety_denies_every_force_push() {
        // Even one that would lose nothing: the local branch is ahead of the
        // remote here, so this would be a fast-forward.
        let (local, remote) = init_feature_branch();
        for cmd in [
            "git push -f origin feature",
            "git push --force origin feature",
            "git push --force-with-lease origin feature",
            "git push --force-with-lease=feature origin feature",
            "git push --force-if-includes origin feature",
            "git push -uf origin feature",
            "git push origin +feature",
            "git push origin +feature:feature",
        ] {
            assert_denied(cmd, &local, "CONTEXT-009");
        }
        fs::remove_dir_all(&local).ok();
        fs::remove_dir_all(&remote).ok();
    }

    #[test]
    fn git_safety_denies_a_push_to_the_default_branch_however_it_is_named() {
        let (local, remote) = init_feature_branch();
        for cmd in [
            "git push origin main",
            "git push origin HEAD:main",
            "git push origin feature:main",
            "git push origin feature:refs/heads/main",
            "git push -u origin feature main",
            "git push origin --delete main",
            "git push --all origin",
            "git push --mirror",
        ] {
            assert_denied(cmd, &local, "CONTEXT-008");
        }

        // On the default branch itself, a bare push is one to it.
        run_git(&local, &["checkout", "-q", "main"]);
        for cmd in ["git push", "git push origin", "git push origin HEAD"] {
            assert_denied(cmd, &local, "CONTEXT-008");
        }
        fs::remove_dir_all(&local).ok();
        fs::remove_dir_all(&remote).ok();
    }

    #[test]
    fn git_safety_allows_pushing_a_branch_of_ones_own() {
        let (local, remote) = init_feature_branch();
        for cmd in [
            "git push -u origin feature",
            "git push origin feature",
            "git push origin HEAD",
            "git push",
            "git push origin feature:review/feature",
            "git push -o ci.skip origin feature",
            "git push origin --delete old-experiment",
            "git push origin v1.2.0",
            "git push --tags",
            // Names the default branch, and pushes nothing.
            "git push --dry-run origin main",
            "git push -n origin main",
        ] {
            assert_allowed(cmd, &local);
        }
        fs::remove_dir_all(&local).ok();
        fs::remove_dir_all(&remote).ok();
    }

    #[test]
    fn git_safety_goes_by_the_default_branch_the_clone_recorded() {
        // A remote whose default branch is `develop`, as a clone records it.
        let (local, remote) = init_feature_branch();
        run_git(&local, &["push", "-q", "origin", "main:develop"]);
        run_git(
            &local,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/develop",
            ],
        );
        assert_denied("git push origin feature:develop", &local, "CONTEXT-008");
        // `main` is only another branch there.
        assert_allowed("git push origin feature:main", &local);
        fs::remove_dir_all(&local).ok();
        fs::remove_dir_all(&remote).ok();
    }

    #[test]
    fn git_safety_denies_rebase_rewriting_pushed_head() {
        let (local, remote) = init_repo_with_remote();
        let input = empty_input();
        let reason = evaluate(&shipped_rules_dir(), "git rebase main", &local, &input);
        assert!(
            reason.as_deref().is_some_and(|r| r.contains("CONTEXT-005")),
            "expected a CONTEXT-005 deny, got {reason:?}"
        );
        fs::remove_dir_all(&local).ok();
        fs::remove_dir_all(&remote).ok();
    }

    #[test]
    fn git_safety_denies_amend_rewriting_pushed_head() {
        let (local, remote) = init_repo_with_remote();
        let input = empty_input();
        let reason = evaluate(&shipped_rules_dir(), "git commit --amend", &local, &input);
        assert!(
            reason.as_deref().is_some_and(|r| r.contains("CONTEXT-006")),
            "expected a CONTEXT-006 deny, got {reason:?}"
        );
        fs::remove_dir_all(&local).ok();
        fs::remove_dir_all(&remote).ok();
    }

    #[test]
    fn git_safety_allows_amend_of_an_unpushed_commit() {
        let (local, remote) = init_repo_with_remote();
        fs::write(local.join("file.txt"), "unpushed\n").unwrap();
        run_git(&local, &["commit", "-q", "-am", "unpushed commit"]);
        let input = empty_input();
        assert_eq!(
            evaluate(&shipped_rules_dir(), "git commit --amend", &local, &input),
            None
        );
        fs::remove_dir_all(&local).ok();
        fs::remove_dir_all(&remote).ok();
    }

    fn tempdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cerberus-engine-test-{}-{name}-{}",
            std::process::id(),
            fastrand()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn fastrand() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos() as u64;
        nanos.wrapping_mul(1_000_003).wrapping_add(n)
    }

    fn write_rule(dir: &Path, filename: &str, src: &str) {
        fs::write(dir.join(filename), src).unwrap();
    }

    #[test]
    fn evaluate_allows_when_rules_dir_is_missing() {
        let dir = std::env::temp_dir().join("cerberus-engine-test-nonexistent");
        let input = serde_json::json!({});
        assert_eq!(evaluate(&dir, "ls -la", Path::new("/tmp"), &input), None);
    }

    #[test]
    fn evaluate_allows_when_no_script_denies() {
        let dir = tempdir("allow");
        write_rule(&dir, "noop.rhai", "fn check(cmd, cwd, input) { }");
        let input = serde_json::json!({});
        assert_eq!(evaluate(&dir, "ls -la", Path::new("/tmp"), &input), None);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn evaluate_denies_when_a_script_returns_a_string() {
        let dir = tempdir("deny");
        write_rule(
            &dir,
            "deny.rhai",
            r#"fn check(cmd, cwd, input) { "Blocked (TEST-001): nope" }"#,
        );
        let input = serde_json::json!({});
        assert_eq!(
            evaluate(&dir, "ls -la", Path::new("/tmp"), &input),
            Some("Blocked (TEST-001): nope".to_string())
        );
        fs::remove_dir_all(&dir).ok();
    }

    /// What `super::evaluate` reports for a directory holding one script that
    /// cannot be evaluated.
    fn failure_of(name: &str, filename: &str, src: &str) -> String {
        let dir = tempdir(name);
        write_rule(&dir, filename, src);
        let input = serde_json::json!({});
        let result = super::evaluate(&guard(), &dir, "ls -la", Path::new("/tmp"), &input);
        fs::remove_dir_all(&dir).ok();
        result.expect_err("a script that cannot be evaluated must not read as an allow")
    }

    #[test]
    fn a_script_that_raises_is_an_error_naming_it() {
        let why = failure_of("raises", "broken.rhai", "fn check(cmd, cwd, input) { 1/0 }");
        assert!(
            why.starts_with("rule script broken.rhai could not be evaluated ("),
            "{why}"
        );
    }

    #[test]
    fn a_script_with_no_check_function_is_an_error() {
        let why = failure_of(
            "no-check",
            "helper.rhai",
            "fn not_check(cmd, cwd, input) { }",
        );
        assert!(why.contains("helper.rhai could not be evaluated"), "{why}");
    }

    #[test]
    fn a_script_that_never_finishes_is_cut_off_and_is_an_error() {
        let why = failure_of(
            "looping",
            "loop.rhai",
            "fn check(cmd, cwd, input) { loop { } }",
        );
        assert!(why.contains("loop.rhai could not be evaluated"), "{why}");
    }

    #[test]
    fn a_script_that_does_not_compile_is_an_error_even_beside_one_that_denies() {
        let dir = tempdir("uncompilable");
        write_rule(
            &dir,
            "bad.rhai",
            "fn check(cmd, cwd, input) { this is not rhai !! ",
        );
        write_rule(
            &dir,
            "still-there.rhai",
            r#"fn check(cmd, cwd, input) { "Blocked (TEST-002)" }"#,
        );
        let input = serde_json::json!({});
        let why = super::evaluate(&guard(), &dir, "ls -la", Path::new("/tmp"), &input).unwrap_err();
        assert!(
            why.starts_with("rule script bad.rhai does not compile ("),
            "{why}"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn compile_errors_names_every_broken_script_and_no_sound_one() {
        let dir = tempdir("compile-errors");
        write_rule(&dir, "a-typo.rhai", "fn check(cmd, cwd, input) { ((( ");
        write_rule(&dir, "b-fine.rhai", "fn check(cmd, cwd, input) { }");
        write_rule(&dir, "c-typo.rhai", "fn check(cmd, cwd, input) { )))");
        write_rule(&dir, "notes.txt", "((( not a rule script");

        let errors = compile_errors(&dir);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].starts_with("rule script a-typo.rhai does not compile ("));
        assert!(errors[1].starts_with("rule script c-typo.rhai does not compile ("));
        fs::remove_dir_all(&dir).ok();

        assert!(compile_errors(&shipped_rules_dir()).is_empty());
        assert!(compile_errors(Path::new("/cerberus-test/no/such/dir")).is_empty());
    }

    #[test]
    fn a_rule_file_that_cannot_be_read_is_an_error() {
        // A directory with the extension stands in for a file the process
        // is not allowed to read.
        let dir = tempdir("unreadable");
        fs::create_dir_all(dir.join("locked.rhai")).unwrap();
        let input = serde_json::json!({});
        let why = super::evaluate(&guard(), &dir, "ls", Path::new("/tmp"), &input).unwrap_err();
        assert!(
            why.starts_with("rule script locked.rhai could not be read ("),
            "{why}"
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_probe_that_gets_no_answer_raises_in_the_script() {
        // `git_tree_dirty` outside any repository: git stops fatally. The
        // script must not see `false` and carry on as if the tree were clean.
        let dir = tempdir("probe-raises");
        write_rule(
            &dir,
            "probe.rhai",
            r#"fn check(cmd, cwd, input) { if git_tree_dirty(cwd) { "dirty" } }"#,
        );
        let elsewhere = tempdir("probe-raises-cwd");
        let input = serde_json::json!({});
        let why = super::evaluate(&guard(), &dir, "ls", &elsewhere, &input).unwrap_err();
        assert!(why.contains("`git status` exited with code 128"), "{why}");
        fs::remove_dir_all(&dir).ok();
        fs::remove_dir_all(&elsewhere).ok();
    }

    #[test]
    fn evaluate_stops_at_the_first_deny_in_sorted_file_order() {
        let dir = tempdir("order");
        write_rule(
            &dir,
            "a-first.rhai",
            r#"fn check(cmd, cwd, input) { "Blocked (TEST-A)" }"#,
        );
        write_rule(
            &dir,
            "b-second.rhai",
            r#"fn check(cmd, cwd, input) { "Blocked (TEST-B)" }"#,
        );
        let input = serde_json::json!({});
        assert_eq!(
            evaluate(&dir, "ls -la", Path::new("/tmp"), &input),
            Some("Blocked (TEST-A)".to_string())
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scripts_can_read_the_command_cwd_and_hook_input() {
        let dir = tempdir("context");
        write_rule(
            &dir,
            "echo.rhai",
            r#"
            fn check(cmd, cwd, input) {
                if cmd == "danger" && cwd == "/repo" && input.tool_input.dangerouslyDisableSandbox == true {
                    "Blocked (TEST-CTX)"
                }
            }
            "#,
        );
        let input = serde_json::json!({"tool_input": {"dangerouslyDisableSandbox": true}});
        assert_eq!(
            evaluate(&dir, "danger", Path::new("/repo"), &input),
            Some("Blocked (TEST-CTX)".to_string())
        );
        let safe_input = serde_json::json!({"tool_input": {"dangerouslyDisableSandbox": false}});
        assert_eq!(
            evaluate(&dir, "danger", Path::new("/repo"), &safe_input),
            None
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_json_fields_read_as_unit_not_a_runtime_error() {
        // Most Bash calls have no `dangerouslyDisableSandbox` field at all.
        // sandbox-integrity.rhai's `input.tool_input.dangerouslyDisableSandbox
        // == true` must stay false (and not blow up the whole script) for
        // every ordinary command, not just ones where the field is present
        // and false.
        let dir = tempdir("missing-field");
        write_rule(
            &dir,
            "check.rhai",
            r#"
            fn check(cmd, cwd, input) {
                if input.tool_input.dangerouslyDisableSandbox == true {
                    "Blocked (TEST-MISSING)"
                }
            }
            "#,
        );
        let input = serde_json::json!({"tool_input": {"command": "ls"}});
        assert_eq!(evaluate(&dir, "ls", Path::new("/tmp"), &input), None);
        let bare_input = serde_json::json!({});
        assert_eq!(evaluate(&dir, "ls", Path::new("/tmp"), &bare_input), None);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_script_can_ask_which_of_the_guards_files_a_call_names_or_writes() {
        let dir = tempdir("guard-natives");
        write_rule(
            &dir,
            "guard.rhai",
            r#"
            fn check(cmd, cwd, input) {
                let named = guard_paths_named(input, cwd);
                if named.len() > 0 { return `named ${named[0]}`; }
                let written = guard_paths_written(cmd, cwd);
                if written.len() > 0 { return `written ${written[0]}`; }
            }
            "#,
        );
        let cwd = Path::new(HOME).join("work/app");
        let write = |file_path: &str| serde_json::json!({ "tool_name": "Write", "tool_input": { "file_path": file_path } });
        let bash = serde_json::json!({ "tool_name": "Bash", "tool_input": {} });

        assert_eq!(
            evaluate(&dir, "", &cwd, &write("../../.config/cerberus/config.toml")).as_deref(),
            Some("named ../../.config/cerberus/config.toml")
        );
        assert_eq!(evaluate(&dir, "", &cwd, &write("src/main.rs")), None);
        assert_eq!(
            evaluate(&dir, "echo x > .claude/settings.local.json", &cwd, &bash).as_deref(),
            Some("written .claude/settings.local.json")
        );
        assert_eq!(
            evaluate(&dir, "cat ~/.claude/settings.json", &cwd, &bash),
            None
        );
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_script_can_ask_for_a_remotes_default_branch() {
        let dir = tempdir("default-branch-native");
        write_rule(
            &dir,
            "branch.rhai",
            r#"fn check(cmd, cwd, input) { `default:${git_default_branch(cwd, "origin")}` }"#,
        );
        let repo = init_git_repo();
        let input = empty_input();
        assert_eq!(
            evaluate(&dir, "", &repo, &input).as_deref(),
            Some("default:")
        );

        let git = |args: &[&str]| {
            assert!(
                std::process::Command::new("git")
                    .arg("-C")
                    .arg(&repo)
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        git(&["update-ref", "refs/remotes/origin/develop", "HEAD"]);
        git(&[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/develop",
        ]);
        assert_eq!(
            evaluate(&dir, "", &repo, &input).as_deref(),
            Some("default:develop")
        );
        fs::remove_dir_all(&dir).ok();
        fs::remove_dir_all(&repo).ok();
    }

    #[test]
    fn tool_paths_and_tool_url_are_available_to_scripts() {
        let dir = tempdir("tool-natives");
        write_rule(
            &dir,
            "tool.rhai",
            r#"
            fn check(cmd, cwd, input) {
                let paths = tool_paths(input);
                if paths.len() == 1 && paths[0] == "/x/y" && tool_url(input) == "" {
                    "Blocked (TEST-TOOL)"
                }
            }
            "#,
        );
        let input = serde_json::json!({
            "tool_name": "Write", "tool_input": { "file_path": "/x/y" }
        });
        assert_eq!(
            evaluate(&dir, "", Path::new("/tmp"), &input),
            Some("Blocked (TEST-TOOL)".to_string())
        );

        let fetch = serde_json::json!({
            "tool_name": "WebFetch", "tool_input": { "url": "https://example.com" }
        });
        assert_eq!(evaluate(&dir, "", Path::new("/tmp"), &fetch), None);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn tokenize_is_available_to_scripts() {
        let dir = tempdir("tokenize");
        write_rule(
            &dir,
            "tok.rhai",
            r#"
            fn check(cmd, cwd, input) {
                let tokens = tokenize(cmd);
                if tokens.len() == 3 {
                    "Blocked (TEST-TOK)"
                }
            }
            "#,
        );
        let input = serde_json::json!({});
        assert_eq!(
            evaluate(&dir, "git checkout main", Path::new("/tmp"), &input),
            Some("Blocked (TEST-TOK)".to_string())
        );
        fs::remove_dir_all(&dir).ok();
    }
}
