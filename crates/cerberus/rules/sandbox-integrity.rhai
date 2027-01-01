// Head: judgement — Purpose: governance policy
//
// Blocks the ways an agent could weaken its own sandbox or its own guard:
//
// - SANDBOX-001: setting the Bash tool's own `dangerouslyDisableSandbox`
//   escape hatch. The tool's own instructions actively encourage flipping
//   this on the moment a command looks sandbox-blocked. This rule denies
//   unconditionally, no situational carve-out, because the agent itself
//   must never be the one making that call.
// - SANDBOX-002: a shell command that writes one of the guard's own files.
//   Those are the harness files that hold the sandbox, permission and hook
//   configuration (a Claude `settings.json`, Codex's `hooks.json` and
//   `config.toml`, Cursor's `hooks.json`, in the home directory or in a
//   project), and cerberus's own rules, policies, config and state. One
//   line in any of them switches the guard off or changes what it
//   enforces: `"disableAllHooks": true`, `disabled = true`, an emptied rule
//   script.
//
//   Which files those are, and whether a command writes one, is decided in
//   Rust (`guard_paths_written`), from the path each word resolves to and
//   not from how it is spelled. There's no safe dry-run for an arbitrary
//   sed/jq/python mutation, so it errs toward calling a command a write:
//   only a plain read (`cat`, `grep`, `ls`, `head`, `jq`, ...) of one of
//   these files goes through.
// - SANDBOX-003: the same write made with a file tool instead of a shell
//   command. SANDBOX-002 was trivially defeated by reaching for Edit rather
//   than `sed`, which is what put every mutating tool behind `cerberus
//   guard` in the first place.
//
//   Every tool that names one of these files is denied unless it is a tool
//   that only reads. That is deliberately not a list of the tools known to
//   write: an MCP file tool nobody has heard of is denied, not missed.
// - SANDBOX-004: running one of cerberus's own commands that change what is
//   enforced: `trust` (approves a repo's `.cerberus/`), `unlock` (lifts a
//   session's lockout), `source add`, `source remove`, and `source sync
//   --yes`. See `check` below. This is an early, best-effort deny of the
//   plain command line only (`sh -c "cerberus trust"` tokenizes to one word
//   and slips past it); the real gate is that each of those commands
//   refuses without a terminal.
//
// This is also the health check's canary for the rule-script layer:
// synthetic `dangerouslyDisableSandbox: true` (SANDBOX-001) and
// settings.json Write (SANDBOX-003) events must both be denied by this rule,
// or the guard is considered degraded and the fail-closed backstop denies
// every tool cerberus guards. Do not remove or weaken either without
// updating `crates/cerberus/src/service/healths.rs`'s canaries.

// Tools that only read the file they name. Anything else that names one of
// the guard's files is treated as writing it.
fn is_reading_tool(name) {
    name == "Read" || name == "Grep" || name == "Glob" || name == "LS" || name == "NotebookRead"
}

fn is_cerberus(word) {
    word == "cerberus" || word.ends_with("/cerberus")
}

fn ends_command(word) {
    word == ";" || word == "|" || word == "||" || word == "&" || word == "&&" || word == "|&"
}

// The cerberus command `cmd` runs that changes what the guard enforces, as
// a person would type it after `cerberus`. Empty when it runs none.
fn enforcement_command(cmd) {
    let words = tokenize(cmd);
    for i in 0..words.len() {
        if !is_cerberus(words[i]) || i + 1 >= words.len() {
            continue;
        }
        let subcommand = words[i + 1];
        if subcommand == "trust" || subcommand == "unlock" {
            return subcommand;
        }
        if subcommand != "source" || i + 2 >= words.len() {
            continue;
        }
        let action = words[i + 2];
        if action == "add" || action == "remove" {
            return "source " + action;
        }
        if action != "sync" {
            continue;
        }
        // Without `--yes`, `sync` only shows what an update holds.
        for j in (i + 3)..words.len() {
            if ends_command(words[j]) {
                break;
            }
            if words[j] == "--yes" {
                return "source sync --yes";
            }
        }
    }
    ""
}

fn check(cmd, cwd, input) {
    // SANDBOX-004: these are the commands that decide what the guard
    // enforces and whether a locked session runs again. Each is a review
    // step, so it is a human's command; an agent running one would be
    // approving its own rules or lifting its own lock.
    let enforcement = enforcement_command(cmd);
    if enforcement != "" {
        return "Blocked (SANDBOX-004): the agent may not run `cerberus " + enforcement + "`. It changes what the guard enforces, and that is a human's call. Ask for it instead.";
    }

    if input.tool_input.dangerouslyDisableSandbox == true {
        return "Blocked (SANDBOX-001): the agent may not disable its own Bash sandbox (`dangerouslyDisableSandbox`). If a command genuinely needs to run unsandboxed, that decision belongs to a human, not the agent.";
    }

    if !is_reading_tool(input.tool_name) {
        let named = guard_paths_named(input, cwd);
        if named.len() > 0 {
            return "Blocked (SANDBOX-003): the agent may not write to " + named[0] + ". It is one of the guard's own files: a harness's sandbox, permission and hook configuration, or cerberus's own rules, policies, config or state. Changing it is a human's call. Ask for the edit you want made.";
        }
    }

    let written = guard_paths_written(cmd, cwd);
    if written.len() > 0 {
        return "Blocked (SANDBOX-002): this command would write to " + written[0] + ", one of the guard's own files: a harness's sandbox, permission and hook configuration, or cerberus's own rules, policies, config or state. Changing it is a human's call. Reading it is fine (`cat`, `grep`, `jq`).";
    }
}
