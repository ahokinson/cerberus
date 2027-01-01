use crate::config::Paths;
use crate::domain::Check;
use std::path::Path;

/// One agent harness cerberus can guard: how to tell it's present, how to
/// wire the guard into it, and how to verify that wiring later.
/// Implemented once per harness in `harnesses`; `init` loops over them
/// instead of repeating a detect-install-report block for each.
pub trait HarnessInstaller {
    /// What this harness is called on the command line: `cerberus wiring
    /// <name>`, `cerberus doctor --unattended=<name>`.
    fn name(&self) -> &'static str;

    /// Whether `init` should wire this harness: it's installed on this machine.
    fn detected(&self, paths: &Paths) -> bool;

    /// The line `init` prints when `detected` is false.
    fn skipped(&self) -> &'static str;

    /// Writes the wiring, printing one line per artifact as it goes.
    /// Returns the problems that should make `init` exit non-zero.
    fn install(&self, paths: &Paths) -> Vec<String>;

    /// Whether `doctor` should expect the wiring to exist. Defaults to
    /// [`HarnessInstaller::detected`]; a harness whose hooks matter even
    /// when its binary isn't on this shell's PATH overrides it.
    fn expected(&self, paths: &Paths) -> bool {
        self.detected(paths)
    }

    /// `doctor`'s verdicts on the existing wiring, for a session started in
    /// `cwd`. Never degrades the guard.
    fn checks(&self, paths: &Paths, cwd: &Path) -> Vec<Check>;

    /// What `doctor --unattended` also reads in this harness's own
    /// settings, for a session started in `cwd`: whether its sandbox is on,
    /// and the settings that close a path the guard cannot see.
    fn preflight(&self, _paths: &Paths, _cwd: &Path) -> Vec<Check> {
        Vec::new()
    }

    /// The hook entries that wire the guard into this harness, for someone
    /// who places them by hand or from a declarative config. `None` for a
    /// harness wired by a plugin file, which has no entries to place.
    fn wiring(&self) -> Option<String> {
        None
    }
}
