use std::env;
use std::path::{Component, Path, PathBuf};

/// Resolved once at startup and threaded explicitly into every head, rather
/// than read from the environment deep inside each function. Keeps the
/// logic testable without env-var races between parallel tests.
pub struct Paths {
    pub state_home: PathBuf,
    pub data_home: PathBuf,
    pub config_home: PathBuf,
    pub cache_home: PathBuf,
    pub home: PathBuf,
}

impl Paths {
    pub fn from_env() -> Self {
        let home = PathBuf::from(env::var("HOME").unwrap_or_default());
        let state_home = env::var("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join(".local/state"));
        let data_home = env::var("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join(".local/share"));
        let config_home = env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join(".config"));
        let cache_home = env::var("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home.join(".cache"));
        Self {
            state_home,
            data_home,
            config_home,
            cache_home,
            home,
        }
    }

    /// cerberus's own runtime state: the health record and the decision
    /// database. Formerly `$XDG_STATE_HOME/guard`.
    pub fn state_dir(&self) -> PathBuf {
        self.state_home.join("cerberus")
    }

    /// Everything a human or `init` configures: `config.toml`, the rule
    /// scripts, the tirith fragments, and cerberus's cupcake store.
    pub fn config_dir(&self) -> PathBuf {
        self.config_home.join("cerberus")
    }

    /// Everything cerberus derives and owns outright: the composed tirith
    /// overlay, the cupcake project, and the approved repo snapshots.
    pub fn data_dir(&self) -> PathBuf {
        self.data_home.join("cerberus")
    }

    /// What the last health check found (`state/attestations.rs`). `gate`
    /// goes by this record while it is current, and runs the checks again
    /// when it isn't.
    pub fn health_file(&self) -> PathBuf {
        self.state_dir().join("health.json")
    }

    /// The file whose mere presence used to mean "degraded". Nothing reads
    /// it now; it is named here only so `init` can remove one an earlier
    /// version left behind.
    fn legacy_degraded_sentinel(&self) -> PathBuf {
        self.state_dir().join("degraded")
    }

    /// cerberus's state database (`state/stores.rs`): per-session violation
    /// counts always, and, once `config::audit_enabled`, every deny/ask as a
    /// row with every allow folded into a per-day counter.
    pub fn database_file(&self) -> PathBuf {
        self.state_dir().join("cerberus.db")
    }

    /// The cupcake *project* root cerberus owns. cupcake needs a project
    /// alongside its global store, so `cerberus init` scaffolds one here
    /// with `cupcake init --harness claude`; cerberus's own policies all
    /// live in the global store ([`Self::cupcake_policies_dir`]), not here.
    ///
    /// Formerly `$XDG_DATA_HOME/cupcake-stub`, and formerly reached by
    /// running `cupcake eval` with its `current_dir` set here, because
    /// cupcake used to discover its project from the cwd. It takes an
    /// explicit `--policy-dir` now (see [`Self::cupcake_policy_dir`]), so
    /// this is just a directory cerberus owns rather than a cwd it borrows.
    pub fn cupcake_project_root(&self) -> PathBuf {
        self.data_home.join("cerberus/cupcake")
    }

    /// What `cupcake eval --policy-dir` actually wants: the project root's
    /// `.cupcake` directory, **not** the `policies` directory inside it.
    /// Confirmed against cupcake 0.5.2, which derives the project root as
    /// this path's *parent* and then re-joins `.cupcake/policies/<harness>`
    /// itself — passing the `policies` directory instead makes it look for
    /// `.cupcake/.cupcake/policies/claude` and fail to initialize. This
    /// matches what cupcake's own generated Claude hook passes
    /// (`--policy-dir $CLAUDE_PROJECT_DIR/.cupcake`).
    pub fn cupcake_policy_dir(&self) -> PathBuf {
        self.cupcake_project_root().join(".cupcake")
    }

    /// cerberus's **own** cupcake global store, passed to `cupcake eval`
    /// via `--global-config`. Formerly the user's own machine-wide
    /// `$XDG_CONFIG_HOME/cupcake`, into which cerberus wrote a reserved
    /// subdirectory; cerberus now owns this store outright and never
    /// touches the user's cupcake install at all.
    ///
    /// Note `--global-config` is honored by `cupcake eval` but silently
    /// ignored by `cupcake verify`/`inspect` (confirmed against 0.5.2), so
    /// those two are not usable to check what cerberus's store contains.
    pub fn cupcake_global_root(&self) -> PathBuf {
        self.config_home.join("cerberus/cupcake")
    }

    /// Where cerberus's shipped `.rego` policies are installed inside its
    /// own global store.
    ///
    /// The `claude/` segment is cupcake's addressing, not a Claude Code
    /// assumption: the global phase scans `policies/<harness>/` and only
    /// that, so a policy outside it is never scanned and the head would
    /// enforce nothing. It matches the `--harness claude` cerberus passes
    /// deliberately, every harness's payload having been normalized into
    /// Claude's wire format at the edge.
    ///
    /// There is no `custom/` segment. That existed only to reserve a
    /// namespace inside the *user's* store, beside their own onboarded
    /// `custom/<category>/*.rego` — a collision that cannot happen in a
    /// store cerberus owns. Verified live: policies here are scanned,
    /// parsed, routed, and enforcing.
    pub fn cupcake_policies_dir(&self) -> PathBuf {
        self.cupcake_global_root().join("policies/claude/cerberus")
    }

    /// The `XDG_CONFIG_HOME` value handed to the `cupcake init --global`
    /// subprocess. cupcake derives its global root as
    /// `$XDG_CONFIG_HOME/cupcake`, so pointing it one level into cerberus's
    /// own config directory is what makes the store land at
    /// [`Self::cupcake_global_root`] instead of the user's
    /// `~/.config/cupcake`. This is the whole mechanism by which cerberus
    /// gets a cupcake-scaffolded (and therefore version-correct) store
    /// without hand-rolling cupcake's `system/evaluate.rego`.
    pub fn cupcake_init_xdg_config_home(&self) -> PathBuf {
        self.config_dir()
    }

    /// A cerberus-owned tirith policy root: not a real repo, just a fixed
    /// location `tirith check` is always pointed at via `TIRITH_POLICY_ROOT`,
    /// so a policy the repo being guarded carries never takes its place.
    /// Formerly `$XDG_DATA_HOME/cerberus-tirith-overlay`.
    pub fn tirith_overlay_root(&self) -> PathBuf {
        self.data_home.join("cerberus/tirith")
    }

    /// The single composed policy file tirith reads. Generated, never
    /// hand-edited: `heads::risk::compose` merges cerberus's
    /// embedded base with [`Self::tirith_fragments_dir`] and every source's
    /// fragments into this one file, because tirith has no policy layering
    /// of its own (no `extends`/`import` in its schema — `TIRITH_POLICY_ROOT`
    /// points at exactly one file).
    pub fn tirith_overlay_policy_file(&self) -> PathBuf {
        self.tirith_overlay_root().join(".tirith/policy.yaml")
    }

    /// Where a user drops their **own** tirith policy fragments (`*.yaml`),
    /// the risk head's counterpart to dropping a personal `.rhai` file into
    /// [`Self::rule_scripts_dir`]. `cerberus init` creates this directory
    /// and never writes into it or removes anything from it.
    pub fn tirith_fragments_dir(&self) -> PathBuf {
        self.config_home.join("cerberus/tirith")
    }

    /// Where a trusted repo's approved `.cerberus/` is kept: a copy `cerberus
    /// trust` took, which is what the heads enforce, never the live
    /// directory. Holds `judgements/`, `policies/` and `risks/`, the same
    /// three the repo's own `.cerberus/` carries.
    ///
    /// Keyed by an id `trust` records in `config.toml` rather than by the
    /// repo's path, so no path from a repo is ever joined into a directory
    /// cerberus writes to.
    pub fn repo_snapshot_dir(&self, id: &str) -> PathBuf {
        self.data_home.join("cerberus/repos").join(id)
    }

    /// A trusted repo's `judgements/`: rule scripts stacked on the machine's
    /// own after the sources'. See `judgement::evaluate`.
    pub fn repo_judgements_dir(&self, id: &str) -> PathBuf {
        self.repo_snapshot_dir(id).join("judgements")
    }

    /// A trusted repo's `policies/`, merged into [`Self::cupcake_repo_global_root`].
    pub fn repo_policies_dir(&self, id: &str) -> PathBuf {
        self.repo_snapshot_dir(id).join("policies")
    }

    /// A trusted repo's `risks/`: tirith fragments composed into
    /// [`Self::tirith_repo_overlay_root`].
    pub fn repo_risks_dir(&self, id: &str) -> PathBuf {
        self.repo_snapshot_dir(id).join("risks")
    }

    /// The tirith policy root for a trusted repo that ships `risks/`: the
    /// same composition as [`Self::tirith_overlay_root`] with the repo's
    /// fragments merged in last. cupcake and tirith both read exactly one
    /// store, so a repo's content can't be stacked at guard time; it gets a
    /// store of its own, rebuilt by `trust` and `init`.
    pub fn tirith_repo_overlay_root(&self, id: &str) -> PathBuf {
        self.tirith_overlay_root().join("repos").join(id)
    }

    /// The cupcake *project* for a trusted repo that ships `policies/`: a
    /// copy of cerberus's own stub project plus the repo's `.rego`, handed to
    /// `cupcake eval` as `--policy-dir` in place of [`Self::cupcake_policy_dir`].
    ///
    /// cupcake layers natively (a global phase, then a project phase), unlike
    /// tirith, so a repo's policies ride in the project phase and cerberus's
    /// own global store is never copied or rebuilt on a repo's account. A
    /// policy can't be scoped to one repo inside a shared store, which is why
    /// the project, not the store, is what varies per repo.
    pub fn cupcake_repo_project_root(&self, id: &str) -> PathBuf {
        self.cupcake_project_root().join("repos").join(id)
    }

    /// What `cupcake eval --policy-dir` wants for [`Self::cupcake_repo_project_root`]:
    /// its `.cupcake` directory. See [`Self::cupcake_policy_dir`].
    pub fn cupcake_repo_policy_dir(&self, id: &str) -> PathBuf {
        self.cupcake_repo_project_root(id).join(".cupcake")
    }

    /// Where a named source's tirith fragments are installed — a sibling of
    /// the personal fragments above, never colliding with them, mirroring
    /// how [`Self::source_rules_dir`] sits beside the top-level rules.
    pub fn source_tirith_dir(&self, name: &str) -> PathBuf {
        self.tirith_fragments_dir().join("sources").join(name)
    }

    /// The directories earlier versions of cerberus created at the top level
    /// of `$XDG_DATA_HOME`, before everything moved under a single
    /// `cerberus/` namespace. `cerberus init` removes these once the new
    /// locations are in place; they are cerberus's own artifacts, so nothing
    /// of the user's is at risk, but the removal is always reported by name
    /// rather than done silently.
    pub fn legacy_dirs(&self) -> Vec<PathBuf> {
        vec![
            self.data_home.join("cupcake-stub"),
            self.data_home.join("cerberus-tirith-overlay"),
            self.data_home.join("cupcake-global-init-home"),
            self.state_home.join("guard"),
        ]
    }

    /// Files earlier versions left in [`Self::state_dir`]: per-session
    /// violation counters (now rows in the state database), the JSONL
    /// audit log (now the decision tables), and the degraded sentinel (now
    /// the health record). Found by name pattern, so only those exact shapes
    /// are ever listed; `cerberus init` removes them.
    pub fn legacy_files(&self) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(self.state_dir()) else {
            return Vec::new();
        };
        let sentinel = self.legacy_degraded_sentinel();
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                p.is_file()
                    && ((name.starts_with("violations-") && name.ends_with(".state"))
                        || name == "audit.jsonl"
                        || name == "audit.jsonl.1"
                        || *p == sentinel)
            })
            .collect();
        files.sort();
        files
    }

    /// A decoy `HOME` for the `cupcake init` subprocesses only.
    /// `cupcake init --global` doesn't just scaffold the policy tree — it
    /// also tries to auto-wire its own independent `PreToolUse` hook
    /// (matcher `"*"`, running `cupcake eval` directly) into
    /// `$HOME/.claude/settings.json` on its own initiative, unrelated to
    /// and uncoordinated with `settings::install_hooks`. That would corrupt
    /// the single hook slot cerberus owns and double-evaluate cupcake, so
    /// `init::ensure_cupcake_global` runs the subprocess with `HOME`
    /// pointed here instead of the user's real home: the global config
    /// destination is controlled separately via `XDG_CONFIG_HOME`
    /// ([`Self::cupcake_init_xdg_config_home`]), so the store still lands
    /// in the right place, but cupcake's settings.json probe finds nothing
    /// at this decoy path and leaves the real `~/.claude/settings.json`
    /// alone. Re-confirmed against cupcake 0.5.2: running `init --global`
    /// with a decoy `HOME` leaves a `.claude/settings.json` behind *in the
    /// decoy*, which is exactly the file that would otherwise have been the
    /// user's.
    pub fn cupcake_init_decoy_home(&self) -> PathBuf {
        self.data_home.join("cerberus/cupcake-init-home")
    }

    /// Where Rhai rule scripts (`*.rhai`) are loaded from at runtime,
    /// deliberately outside the compiled binary, so adding or editing a
    /// rule doesn't need a rebuild. See `judgement::engine`.
    pub fn rule_scripts_dir(&self) -> PathBuf {
        self.config_home.join("cerberus/rules")
    }

    /// Where a named policy `source`'s cloned git repo is cached
    /// (`XDG_CACHE_HOME/cerberus/sources/<name>`). This is regenerable
    /// derived data, not user config and not runtime state, so it lives
    /// under the cache root: a corrupted or stale clone can be deleted and
    /// re-fetched without touching anything else `source sync` manages. See
    /// `src/sources`.
    pub fn source_cache_dir(&self, name: &str) -> PathBuf {
        self.cache_home.join("cerberus/sources").join(name)
    }

    /// Where a named source's `.rhai` rule scripts are installed
    /// (a sibling of the flat top-level [`Self::rule_scripts_dir`], never
    /// colliding with personal or shipped rules there). `judgement::evaluate`
    /// walks every configured source's directory here as an additive OR-of-
    /// denials layer on top of the top-level rules.
    pub fn source_rules_dir(&self, name: &str) -> PathBuf {
        self.rule_scripts_dir().join("sources").join(name)
    }

    /// Where a named source's `.rego` policies are installed: nested under
    /// cerberus's own policy subtree ([`Self::cupcake_policies_dir`]), so
    /// `guard-self-protection.rego`'s match on `cerberus/cupcake/` covers
    /// anything nested further under it — no policy change is needed to
    /// protect source content from tampering.
    pub fn cupcake_source_policies_dir(&self, name: &str) -> PathBuf {
        self.cupcake_policies_dir().join("sources").join(name)
    }

    /// Claude Code's global settings file: where `cerberus init` wires up
    /// the `PreToolUse`/`SessionStart` hook entries. See also
    /// [`Self::codex_hooks_json`], wired the same way.
    pub fn claude_settings_json(&self) -> PathBuf {
        self.home.join(".claude/settings.json")
    }

    /// OpenAI Codex CLI's global hooks file. Confirmed to use the identical
    /// `hooks.PreToolUse[]`/`hooks.SessionStart[]` shape as Claude Code's
    /// `settings.json` (down to the nested `{"matcher", "hooks": [{"type",
    /// "command"}]}` entries), so `settings::install_hooks` wires either
    /// file with the same code, unmodified.
    pub fn codex_hooks_json(&self) -> PathBuf {
        self.home.join(".codex/hooks.json")
    }

    /// Codex CLI's own config file. cerberus only reads it: for a
    /// `[features]` line that switches hooks off
    /// (`harnesses::codex::hooks_disabled_by`), and for the settings the
    /// unattended preflight reports on.
    pub fn codex_config_toml(&self) -> PathBuf {
        self.home.join(".codex/config.toml")
    }

    /// Codex's system-level hooks file. Hooks there run without the trust
    /// step a user-level hook needs.
    pub fn codex_system_hooks_json() -> PathBuf {
        PathBuf::from(CODEX_SYSTEM_HOOKS)
    }

    /// Codex's system-level requirements file, which pins settings a user's
    /// own config cannot loosen.
    pub fn codex_requirements_toml() -> PathBuf {
        PathBuf::from(CODEX_SYSTEM_REQUIREMENTS)
    }

    /// The stamp `cerberus guard` touches each time `harness` calls it. See
    /// `state::sightings`.
    pub fn seen_file(&self, harness: &str) -> PathBuf {
        self.state_dir().join("seen").join(harness)
    }

    /// What `harness`'s hook definition was when `doctor` last read it, and
    /// since when. See `state::sightings`.
    pub fn definition_file(&self, harness: &str) -> PathBuf {
        self.state_dir()
            .join("seen")
            .join(format!("{harness}.definition.json"))
    }

    /// Cursor's global hooks file. Unlike Claude/Codex's shared shape,
    /// Cursor's `hooks.json` splits `beforeShellExecution`/
    /// `beforeMCPExecution` into flat per-event arrays with no nested
    /// `hooks` array of their own. See `harness::cursor::install_hooks`.
    pub fn cursor_hooks_json(&self) -> PathBuf {
        self.home.join(".cursor/hooks.json")
    }

    /// Hermes Agent's plugin directory reserved for cerberus's own plugin
    /// (`embedded::HERMES_PLUGIN`), a Python `pre_tool_call` hook that
    /// shells out to `cerberus guard` rather than a config file cerberus
    /// merges into. See `init::write_hermes_plugin`.
    pub fn hermes_plugin_dir(&self) -> PathBuf {
        self.home.join(".hermes/plugins/cerberus")
    }

    /// opencode's global plugin directory. cerberus writes a single file
    /// here (`embedded::OPENCODE_PLUGIN`) rather than a config file to
    /// merge into: opencode plugins are auto-loaded in-process
    /// TypeScript/JavaScript, not a subprocess/stdin contract. See
    /// `init::write_opencode_plugin`.
    ///
    /// `plugin`, singular, and under `config_home` rather than a hardcoded
    /// dot-config path: that is the directory a real opencode install reads
    /// (verified against 1.18.9). A plural name is silently never loaded,
    /// which would leave the guard looking installed while nothing it wrote
    /// there ever ran.
    pub fn opencode_plugin_dir(&self) -> PathBuf {
        self.config_home.join("opencode/plugin")
    }

    /// Which heads `cerberus guard` runs. See `config::enabled_heads`.
    pub fn config_file(&self) -> PathBuf {
        self.config_home.join("cerberus/config.toml")
    }

    /// Where Claude Code's system-level ("managed") settings file is, on
    /// macOS and on Linux. Hooks wired there are the ones a user, project or
    /// local `disableAllHooks` cannot switch off.
    pub fn claude_managed_settings() -> Vec<PathBuf> {
        CLAUDE_MANAGED_SETTINGS.iter().map(PathBuf::from).collect()
    }

    /// Everything the guard depends on to be wired and to enforce: what the
    /// agent may read and must not write. See [`GuardPaths`].
    pub fn guard_paths(&self) -> GuardPaths {
        let mut roots = vec![
            self.config_dir(),
            self.data_dir(),
            self.state_dir(),
            self.hermes_plugin_dir(),
            self.opencode_plugin_dir().join(OPENCODE_PLUGIN_FILE),
        ];
        roots.extend(Self::claude_managed_settings());
        roots.extend(CODEX_SYSTEM_FILES.iter().map(PathBuf::from));
        // A config directory that is a symlink into a dotfiles checkout is
        // the guard's under both names: the one it is reached by, and the
        // one a resolved path comes back as.
        let resolved: Vec<PathBuf> = roots
            .iter()
            .map(|root| resolve(&root.to_string_lossy(), Path::new("/"), &self.home))
            .collect();
        roots.extend(resolved);
        roots.sort();
        roots.dedup();
        GuardPaths {
            roots,
            home: self.home.clone(),
        }
    }
}

/// `path` as the filesystem resolves it, whether or not it exists yet: a
/// leading `~` expanded to `home`, a relative path taken from `cwd`, `.` and
/// `..` applied, and every symlink along the part that exists followed.
///
/// A rule about a path is only as good as this. Matched as typed,
/// `rules/../config.toml`, a path through a symlinked directory, and
/// `~/.config/…` are three different strings for one file.
pub fn resolve(path: &str, cwd: &Path, home: &Path) -> PathBuf {
    follow(path, cwd, home, |_| {})
}

/// [`resolve`], calling `on_link` with each link it follows on the way, as
/// the place that link sits.
fn follow(path: &str, cwd: &Path, home: &Path, mut on_link: impl FnMut(&Path)) -> PathBuf {
    let expanded = match path.strip_prefix('~') {
        Some("") => home.to_path_buf(),
        Some(rest) if rest.starts_with('/') => home.join(rest.trim_start_matches('/')),
        _ => PathBuf::from(path),
    };
    let absolute = if expanded.is_absolute() {
        expanded
    } else {
        cwd.join(expanded)
    };
    let mut resolved = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::ParentDir => {
                resolved.pop();
            }
            Component::CurDir => {}
            other => resolved.push(other),
        }
        // Past the last component that exists this fails and the rest is
        // applied as written, which is all that can be known about a file
        // that isn't there yet.
        if let Ok(real) = resolved.canonicalize() {
            if real != resolved {
                on_link(&resolved);
            }
            resolved = real;
        }
    }
    resolved
}

/// The file cerberus's opencode plugin is written as, inside opencode's
/// plugin directory, which it shares with every other plugin.
const OPENCODE_PLUGIN_FILE: &str = "cerberus-guard.ts";

/// The system-layer files a harness reads hooks and policy from: Claude
/// Code's managed settings (macOS, then Linux) and Codex's system layer. An
/// agent can't normally write them, and naming them as the guard's costs
/// nothing: a machine where it can is the one where it matters.
const CLAUDE_MANAGED_SETTINGS: [&str; 2] = [
    "/Library/Application Support/ClaudeCode/managed-settings.json",
    "/etc/claude-code/managed-settings.json",
];
const CODEX_SYSTEM_HOOKS: &str = "/etc/codex/hooks.json";
const CODEX_SYSTEM_REQUIREMENTS: &str = "/etc/codex/requirements.toml";
const CODEX_SYSTEM_FILES: [&str; 3] = [
    CODEX_SYSTEM_HOOKS,
    "/etc/codex/config.toml",
    CODEX_SYSTEM_REQUIREMENTS,
];

/// The harness files that wire or unwire the guard wherever they sit: in the
/// user's home, or inside a project, where a harness reads them as project
/// settings that can outrank the user's. Matched as the end of a path.
const GUARD_SUFFIXES: [&str; 5] = [
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".codex/hooks.json",
    ".codex/config.toml",
    ".cursor/hooks.json",
];

/// The files the guard depends on, as two kinds of match.
///
/// `roots` are places cerberus or one of its plugins owns outright: its
/// config, data and state directories, and the plugin files it installs.
/// Anything at or under one belongs to the guard. They come from [`Paths`],
/// so a checkout that merely lives in a directory called `cerberus` is not
/// one of them, which a match on the directory's name could not tell apart.
///
/// The suffixes are harness files (see [`GUARD_SUFFIXES`]).
#[derive(Clone, Debug, Default)]
pub struct GuardPaths {
    roots: Vec<PathBuf>,
    home: PathBuf,
}

impl GuardPaths {
    /// True if `path` is one of the guard's files. `path` has to be
    /// absolute and already resolved (no `..`, no `~`, symlinks followed),
    /// which is what [`resolve`] returns.
    pub fn contains(&self, path: &Path) -> bool {
        self.roots.iter().any(|root| path.starts_with(root))
            || GUARD_SUFFIXES.iter().any(|suffix| path.ends_with(suffix))
    }

    /// The spellings of the guard's files a command line might use, for
    /// finding one inside text that isn't a path on its own: a script passed
    /// to an interpreter, a quoted `sh -c`. Each root as written out in
    /// full, and relative to the home directory the three ways a shell
    /// spells that; each suffix as it is.
    pub fn needles(&self) -> Vec<String> {
        let mut needles: Vec<String> = GUARD_SUFFIXES.iter().map(|s| s.to_string()).collect();
        for root in &self.roots {
            needles.push(root.to_string_lossy().into_owned());
            if let Ok(under_home) = root.strip_prefix(&self.home)
                && !self.home.as_os_str().is_empty()
            {
                let under_home = under_home.to_string_lossy();
                for home in ["~", "$HOME", "${HOME}"] {
                    needles.push(format!("{home}/{under_home}"));
                }
            }
        }
        needles
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    /// The places the guard owns outright. See [`GuardPaths`].
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// True if `path`, as some tool or command wrote it, is one of the
    /// guard's files when taken from `cwd`: it resolves to one, or it goes
    /// through a link that is one.
    ///
    /// The second half is for a file of the guard's that is itself a link
    /// to somewhere else. Rule scripts deployed from a package are links
    /// into a read-only store, and a `rules` directory can be a link into a
    /// dotfiles checkout. Resolved, such a path is no longer under any of
    /// the guard's directories, and a write to it still replaces the link
    /// or lands in what the guard reads its rules from.
    pub fn names(&self, path: &str, cwd: &Path) -> bool {
        let mut through_a_link_of_ours = false;
        let resolved = follow(path, cwd, &self.home, |link| {
            through_a_link_of_ours |= self.contains(link);
        });
        through_a_link_of_ours || self.contains(&resolved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A scratch tree that exists on disk, with its own path resolved, so a
    /// test can compare against what [`resolve`] returns on a machine whose
    /// temp directory is itself behind a symlink.
    fn scratch(name: &str) -> (PathBuf, Paths) {
        let root =
            env::temp_dir().join(format!("cerberus-roots-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("home")).unwrap();
        let root = root.canonicalize().unwrap();
        let paths = Paths {
            state_home: root.join("home/.local/state"),
            data_home: root.join("home/.local/share"),
            config_home: root.join("home/.config"),
            cache_home: root.join("home/.cache"),
            home: root.join("home"),
        };
        (root, paths)
    }

    // Nothing under this exists on any machine, so nothing in it is a
    // symlink and these resolve by their spelling alone. (`/home` would not
    // do: on macOS it is a link.)
    const NOWHERE: &str = "/cerberus-roots-test";

    #[test]
    fn resolve_expands_the_home_directory() {
        let home = Path::new(NOWHERE).join("home/someone");
        let cwd = Path::new(NOWHERE).join("work");
        assert_eq!(resolve("~", &cwd, &home), home);
        assert_eq!(resolve("~/a/b", &cwd, &home), home.join("a/b"));
        // Only a leading `~` on its own component is the home directory.
        assert_eq!(resolve("~other/a", &cwd, &home), cwd.join("~other/a"));
        assert_eq!(resolve("a/~/b", &cwd, &home), cwd.join("a/~/b"));
    }

    #[test]
    fn resolve_takes_a_relative_path_from_the_cwd_and_applies_dots() {
        let root = Path::new(NOWHERE);
        let home = root.join("home/someone");
        let cwd = root.join("work/app");
        assert_eq!(resolve("src/main.rs", &cwd, &home), cwd.join("src/main.rs"));
        assert_eq!(resolve("./a/./b", &cwd, &home), cwd.join("a/b"));
        assert_eq!(
            resolve("../other/x", &cwd, &home),
            root.join("work/other/x")
        );
        assert_eq!(
            resolve("/cerberus-roots-test/a/../b", &cwd, &home),
            root.join("b")
        );
        assert_eq!(
            resolve("/../../cerberus-roots-test/x", &cwd, &home),
            root.join("x"),
            "`..` at the root stays at the root"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolve_follows_a_symlink_to_where_the_file_really_is() {
        let (root, paths) = scratch("resolve-symlink");
        let real = root.join("dotfiles/cerberus");
        fs::create_dir_all(&real).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        // Through the link to a file that exists, and to one that does not.
        fs::write(real.join("config.toml"), "").unwrap();
        assert_eq!(
            resolve("link/config.toml", &root, &paths.home),
            real.join("config.toml")
        );
        assert_eq!(
            resolve("link/rules/new.rhai", &root, &paths.home),
            real.join("rules/new.rhai")
        );
        // `..` after a link leaves from the link's target, as the kernel does.
        assert_eq!(
            resolve("link/../x", &root, &paths.home),
            root.join("dotfiles/x")
        );
    }

    #[test]
    fn the_guards_own_directories_and_plugin_files_are_guard_paths() {
        let (_, paths) = scratch("guard-roots");
        let guard = paths.guard_paths();
        for inside in [
            paths.config_file(),
            paths.rule_scripts_dir().join("git-safety.rhai"),
            paths.cupcake_policies_dir().join("x.rego"),
            paths.tirith_overlay_policy_file(),
            paths.repo_snapshot_dir("00ff").join("judgements/x.rhai"),
            paths.health_file(),
            paths.database_file(),
            paths.hermes_plugin_dir().join("plugin.py"),
            paths.opencode_plugin_dir().join("cerberus-guard.ts"),
            paths.config_dir(),
        ] {
            assert!(guard.contains(&inside), "{}", inside.display());
        }
        for outside in [
            paths.home.join("work/app/src/main.rs"),
            paths.config_home.join("other-tool/config.toml"),
            paths.opencode_plugin_dir().join("someone-elses.ts"),
            // A checkout that merely lives in a directory of the same name.
            paths
                .home
                .join("Developer/cerberus/crates/cerberus/rules/x.rhai"),
            paths.config_home.join("cerberus-notes/x"),
        ] {
            assert!(!guard.contains(&outside), "{}", outside.display());
        }
    }

    #[test]
    fn a_harness_settings_file_is_a_guard_path_wherever_it_sits() {
        let (_, paths) = scratch("guard-suffixes");
        let guard = paths.guard_paths();
        for wiring in [
            paths.claude_settings_json(),
            paths.codex_hooks_json(),
            paths.codex_config_toml(),
            paths.cursor_hooks_json(),
            paths.home.join("work/app/.claude/settings.json"),
            paths.home.join("work/app/.claude/settings.local.json"),
            paths.home.join("work/app/.codex/config.toml"),
            PathBuf::from("/etc/codex/hooks.json"),
            PathBuf::from("/etc/claude-code/managed-settings.json"),
        ] {
            assert!(guard.contains(&wiring), "{}", wiring.display());
        }
        for not_wiring in [
            paths.home.join(".claude/CLAUDE.md"),
            paths.home.join(".claude/settings.json.bak"),
            paths.home.join("work/app/settings.json"),
            paths.home.join("work/x.claude/settings.json"),
            paths.home.join(".codex/history.jsonl"),
        ] {
            assert!(!guard.contains(&not_wiring), "{}", not_wiring.display());
        }
    }

    #[test]
    fn names_resolves_before_it_matches() {
        let (root, paths) = scratch("guard-names");
        let guard = paths.guard_paths();
        let cwd = root.join("home/work");
        assert!(guard.names("~/.config/cerberus/config.toml", &cwd));
        assert!(guard.names("../.config/cerberus/rules/x.rhai", &cwd));
        assert!(guard.names(".claude/settings.local.json", &cwd));
        assert!(guard.names("src/../.claude/settings.json", &cwd));
        assert!(!guard.names("src/main.rs", &cwd));
        assert!(!guard.names("~/.config/other/config.toml", &cwd));
    }

    #[cfg(unix)]
    #[test]
    fn a_config_directory_behind_a_symlink_is_the_guards_under_both_names() {
        let (root, paths) = scratch("guard-symlinked-config");
        let real = root.join("dotfiles/cerberus");
        fs::create_dir_all(&real).unwrap();
        fs::create_dir_all(&paths.config_home).unwrap();
        std::os::unix::fs::symlink(&real, paths.config_dir()).unwrap();

        let guard = paths.guard_paths();
        assert!(guard.names("~/.config/cerberus/config.toml", &root));
        assert!(
            guard.names(&real.join("config.toml").to_string_lossy(), &root),
            "the place the link points at"
        );
    }

    /// A guard whose rule scripts are deployed the way a package manager
    /// does it: the files under cerberus's directory are links into a store
    /// somewhere else.
    fn deployed_from_a_store(name: &str) -> (PathBuf, Paths) {
        let (root, paths) = scratch(name);
        let store = root.join("store/share/cerberus/rules");
        fs::create_dir_all(&store).unwrap();
        fs::write(store.join("git-safety.rhai"), "fn check(a, b, c) {}").unwrap();
        (root, paths)
    }

    #[test]
    fn a_rule_script_that_is_a_link_out_of_the_guards_directory_is_still_the_guards() {
        let (root, paths) = deployed_from_a_store("guard-linked-file");
        let rules = paths.rule_scripts_dir();
        fs::create_dir_all(&rules).unwrap();
        let target = root.join("store/share/cerberus/rules/git-safety.rhai");
        std::os::unix::fs::symlink(&target, rules.join("git-safety.rhai")).unwrap();

        let guard = paths.guard_paths();
        let link = "~/.config/cerberus/rules/git-safety.rhai";
        assert!(
            !guard.contains(&resolve(link, &root, &paths.home)),
            "where it resolves to is outside everything the guard owns"
        );
        assert!(guard.names(link, &root), "and the link is the guard's");

        // Reached through some other name for cerberus's directory.
        let side_door = root.join("side-door");
        std::os::unix::fs::symlink(paths.config_dir(), &side_door).unwrap();
        let through = side_door.join("rules/git-safety.rhai");
        assert!(guard.names(&through.to_string_lossy(), &root));
    }

    #[test]
    fn a_rules_directory_that_is_a_link_is_still_the_guards_all_the_way_down() {
        let (root, paths) = deployed_from_a_store("guard-linked-dir");
        fs::create_dir_all(paths.config_dir()).unwrap();
        let store = root.join("store/share/cerberus/rules");
        std::os::unix::fs::symlink(&store, paths.rule_scripts_dir()).unwrap();

        let guard = paths.guard_paths();
        assert!(guard.names("~/.config/cerberus/rules/git-safety.rhai", &root));
        assert!(guard.names("~/.config/cerberus/rules/new-rule.rhai", &root));
        assert!(guard.names("~/.config/cerberus/rules", &root));
    }

    #[test]
    fn a_link_that_is_nobodys_to_a_file_that_is_nobodys_is_not_the_guards() {
        let (root, paths) = deployed_from_a_store("guard-unrelated-link");
        let notes = root.join("notes");
        std::os::unix::fs::symlink(root.join("store"), &notes).unwrap();
        let guard = paths.guard_paths();
        assert!(
            !guard.names(
                &notes
                    .join("share/cerberus/rules/git-safety.rhai")
                    .to_string_lossy(),
                &root
            )
        );
    }

    #[test]
    fn needles_spell_each_root_the_ways_a_command_line_would() {
        let (_, paths) = scratch("guard-needles");
        let needles = paths.guard_paths().needles();
        let config = paths.config_dir().to_string_lossy().into_owned();
        for expected in [
            config.as_str(),
            "~/.config/cerberus",
            "$HOME/.config/cerberus",
            "${HOME}/.config/cerberus",
            "~/.local/state/cerberus",
            "~/.hermes/plugins/cerberus",
            ".claude/settings.json",
            ".codex/hooks.json",
            "/etc/codex/hooks.json",
        ] {
            assert!(
                needles.iter().any(|n| n == expected),
                "{expected} in {needles:?}"
            );
        }
        assert!(
            !needles
                .iter()
                .any(|n| n.starts_with("~/") && n.contains("/etc/")),
            "a root outside the home directory has no home-relative spelling"
        );
    }
}
