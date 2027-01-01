mod args;
mod audits;
mod sources;
mod trust;

use crate::config::Paths;
use crate::harnesses;
use crate::service::doctors::Unattended;
use crate::service::{changes, doctors, gates, guards, healths, inits};
use crate::state::violations;
use args::{AuditCommand, SourceCommand};
use clap::{Parser, Subcommand};
use std::io::IsTerminal;

/// A three-headed guard for Claude Code's tool calls
///
/// Each head catches a different kind of bad outcome: risk (general risk
/// avoidance), policy (governance policy), and judgement (contextual bad
/// decisions, where a call is only bad because of state nothing in the
/// payload reveals).
///
/// guard is the one command wired into PreToolUse, on every tool. A call
/// that only reads, or that ends the agent's own run, goes straight
/// through. Every other call meets the fail-closed gate first, then
/// whichever heads are enabled in
/// ${XDG_CONFIG_HOME:-~/.config}/cerberus/config.toml, stopping at the
/// first one that responds. gate and health can also be run directly for
/// debugging.
#[derive(Parser)]
#[command(name = "cerberus", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Judge one tool call (the PreToolUse hook)
    ///
    /// Reads the hook event JSON on stdin. Runs gate, then the enabled
    /// heads in order, stopping at the first that responds. Prints the
    /// PreToolUse hook JSON on a deny or ask, and nothing on an allow.
    Guard,
    /// Run the fail-closed backstop alone
    ///
    /// Denies every guarded tool while a head is degraded. It goes by the
    /// health record while that is recent and the guard's files are
    /// unchanged, and runs the health checks itself otherwise. Always runs
    /// first inside guard; running it directly is mainly for debugging.
    Gate,
    /// Check that the enabled heads are enforcing (the SessionStart hook)
    ///
    /// Verifies each enabled head is doing its job rather than merely
    /// installed, using a synthetic dangerous command per head, and stores
    /// the result as the health record gate goes by.
    Health,
    /// Vet a settings file Claude Code is about to reload (the ConfigChange hook)
    ///
    /// Reads the hook event JSON on stdin. Claude Code reloads its settings
    /// files live, hooks included, so one edit can take the guard out of a
    /// running session. This exits 2, which blocks the reload, when the
    /// changed file sets disableAllHooks, or when the user's settings file
    /// no longer runs cerberus guard and the system-level settings do not
    /// either. It exits 0 otherwise.
    ConfigChange,
    /// Diagnose a degraded guard, then retest it
    ///
    /// Run it in a terminal: while the guard is degraded, gate blocks the
    /// agent's own Bash tool. Runs every health probe independently, prints
    /// each result with the fix, and stores the result as the health record
    /// gate goes by. The record says healthy only when every check passes.
    /// Exits 1 while anything is still failing.
    ///
    /// With --unattended it also answers whether it is safe to leave an
    /// agent running with nobody watching: the harness is calling the guard
    /// for every tool, nothing switches its hook off, its sandbox is on,
    /// and the agent is not started on top of the guard's own files. Any of
    /// those failing exits 1 too, so this works as a preflight:
    ///
    ///   cerberus doctor --unattended=claude && claude ...
    Doctor {
        /// Print machine-readable JSON instead of text
        #[arg(long)]
        json: bool,
        /// Also check that it is safe to walk away, for every harness in
        /// use or for the one named (claude, codex, cursor, hermes, opencode)
        #[arg(
            long,
            value_name = "HARNESS",
            num_args = 0..=1,
            require_equals = true,
            default_missing_value = EVERY_HARNESS
        )]
        unattended: Option<String>,
    },
    /// Print the hook entries that wire the guard into a harness
    ///
    /// For placing them by hand or from a declarative config, and for the
    /// system-level file, which `cerberus init` does not write:
    /// /Library/Application Support/ClaudeCode/managed-settings.json or
    /// /etc/claude-code/managed-settings.json for Claude Code, and
    /// /etc/codex/hooks.json for Codex. Hooks there cannot be switched off
    /// by a user or project file, and Codex runs them without its trust
    /// step.
    Wiring {
        /// claude, codex or cursor
        harness: String,
    },
    /// Bootstrap config, rule scripts, and hook wiring
    ///
    /// Writes the shipped rule scripts, seeds a default config.toml,
    /// ensures cerberus's cupcake project and policy store exist, composes
    /// the tirith overlay, and wires the hook commands into Claude Code's
    /// settings.json. Safe to re-run.
    Init,
    /// Print a session's deny counts per head
    ///
    /// One `head=count` line each for risk, policy and judgement, zero for
    /// a head that never denied, then `gate=count` for the calls the guard
    /// itself stopped (while degraded, or while the session was locked).
    /// Counts are kept whether or not auditing is enabled. For a statusline
    /// or script to read.
    Violations {
        /// The session id from the hook event
        session: String,
    },
    /// Lift a session's lockout
    ///
    /// A session is locked once the heads have denied as many of its calls
    /// as `[guard] max_denies` in config.toml allows (20 when it doesn't
    /// say). Every call in it is then denied. This forgets that session's
    /// deny counts, which lifts the lock. It needs a terminal: the agent
    /// must not be the one to lift it. Look at what was denied first:
    /// `cerberus violations <session>` has the counts, and `cerberus audit
    /// decisions` has the calls when the decision record is on.
    Unlock {
        /// The session id, as the lockout message gives it
        session: String,
    },
    /// Manage layered policy sources (a team repo, cerberus-examples, ...)
    ///
    /// A source is a named, independently syncable git repo of
    /// rules/*.rhai and/or policies/*.rego that stacks on top of your
    /// personal rules. `add` clones and pins a commit; a plain `cerberus
    /// guard`/`cerberus init` never touches the network — only `sync` does.
    Source {
        #[command(subcommand)]
        action: SourceCommand,
    },
    /// Approve this repo's .cerberus/ directory
    ///
    /// A repo can carry its own judgements/*.rhai, policies/**/*.rego and
    /// risks/*.yaml in a .cerberus/ directory at its root. None of it
    /// enforces anything until a human runs this inside the repo: it
    /// validates the directory, shows what changed since the last approval,
    /// and snapshots it. cerberus enforces that snapshot, not the live
    /// directory, so later edits (by anyone, an agent included) change
    /// nothing until `trust` is run again. If the directory has been
    /// deleted, running it withdraws the approval.
    ///
    /// A repo's own .tirith/ and .cupcake/ are never read.
    Trust,
    /// Inspect the decision record (off by default; see config.toml)
    ///
    /// Once `[audit] enabled = true`, every deny/ask decision is recorded,
    /// and every allow is counted, in
    /// ${XDG_STATE_HOME:-~/.local/state}/cerberus/cerberus.db. These
    /// subcommands read it; they don't change whether it's kept.
    Audit {
        #[command(subcommand)]
        action: AuditCommand,
    },
}

/// True when a person is at both ends: stdin and stdout are a terminal.
///
/// This is the gate on every command that changes what the guard enforces
/// (`trust`, and the `source` commands that install or remove rules). An
/// agent's shell has no terminal, which is what actually keeps it from
/// running them; the rule that denies the command line is only the early,
/// best-effort version. No build, debug or release, has a way to claim a
/// terminal it does not have; the tests drive these commands through a real
/// pseudo-terminal instead.
fn at_a_terminal() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// `cerberus unlock`: forgets a session's deny counts, lifting its lockout.
///
/// The lockout exists because an agent kept being told no. If the agent
/// could lift it, it would be one more thing to try, so this refuses
/// without a terminal.
fn unlock(paths: &Paths, session: &str) -> i32 {
    if !at_a_terminal() {
        eprintln!(
            "cerberus unlock needs a terminal: lifting a session's lockout is a human's call. \
             Run it yourself, after looking at what was denied (`cerberus violations {session}`)."
        );
        return 1;
    }
    match violations::unlock(paths, session) {
        Ok(0) => {
            println!("session {session}: no denies on record, so nothing was locked");
            0
        }
        Ok(forgotten) => {
            println!("session {session}: forgot {forgotten} denied call(s); it is unlocked");
            0
        }
        Err(e) => {
            eprintln!("couldn't read the state database: {e}");
            1
        }
    }
}

/// What `--unattended` with no harness named stands for. Not a harness
/// name: it has no `=` to be given with.
const EVERY_HARNESS: &str = "";

/// The exit code for a command line that names something cerberus does not
/// know, the same one clap uses for a flag it does not know.
const USAGE_ERROR: i32 = 2;

/// What `doctor`'s `--unattended` flag asked for. `Err` is the message for
/// a harness nobody has heard of.
fn unattended(flag: Option<String>) -> Result<Unattended, String> {
    let Some(harness) = flag else {
        return Ok(Unattended::No);
    };
    if harness == EVERY_HARNESS {
        return Ok(Unattended::Every);
    }
    let known: Vec<&str> = harnesses::all().iter().map(|h| h.name()).collect();
    if known.contains(&harness.as_str()) {
        Ok(Unattended::Only(harness))
    } else {
        Err(format!(
            "unknown harness `{harness}`: --unattended takes one of {}",
            known.join(", ")
        ))
    }
}

/// `cerberus doctor`.
fn doctor(paths: &Paths, json: bool, flag: Option<String>) -> i32 {
    match unattended(flag) {
        Ok(unattended) => doctors::run(paths, json, &unattended),
        Err(message) => {
            eprintln!("{message}");
            USAGE_ERROR
        }
    }
}

/// `cerberus wiring`: prints the hook entries for `harness`.
fn wiring(harness: &str) -> i32 {
    let installers = harnesses::all();
    let entries = installers
        .iter()
        .find(|installer| installer.name() == harness)
        .and_then(|installer| installer.wiring());
    match entries {
        Some(entries) => {
            println!("{entries}");
            0
        }
        None => {
            let wired_by_hooks: Vec<&str> = installers
                .iter()
                .filter(|installer| installer.wiring().is_some())
                .map(|installer| installer.name())
                .collect();
            eprintln!(
                "no hook entries for `{harness}`: cerberus wiring takes one of {}",
                wired_by_hooks.join(", ")
            );
            USAGE_ERROR
        }
    }
}

pub fn run() {
    let cli = Cli::parse();
    let paths = Paths::from_env();
    match cli.command {
        Command::Guard => std::process::exit(guards::run(&paths)),
        Command::Gate => gates::run(&paths),
        Command::Health => healths::run(&paths),
        Command::ConfigChange => std::process::exit(changes::run(&paths)),
        Command::Doctor { json, unattended } => {
            std::process::exit(doctor(&paths, json, unattended))
        }
        Command::Wiring { harness } => std::process::exit(wiring(&harness)),
        Command::Init => std::process::exit(inits::run(&paths)),
        Command::Violations { session } => match violations::read_counts(&paths, &session) {
            Ok(c) => println!(
                "risk={}\npolicy={}\njudgement={}\ngate={}",
                c.risk, c.policy, c.judgement, c.gate
            ),
            Err(e) => {
                eprintln!("couldn't read the state database: {e}");
                std::process::exit(1);
            }
        },
        Command::Unlock { session } => std::process::exit(unlock(&paths, &session)),
        Command::Source { action } => std::process::exit(sources::run(&paths, action)),
        Command::Trust => std::process::exit(trust::run(&paths)),
        Command::Audit { action } => std::process::exit(audits::run(&paths, action)),
    }
}
