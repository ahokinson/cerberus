// Head: judgement — Purpose: governance policy
//
// Keeps an agent from starting another agent that the guard does not see.
// The guard judges the calls of the session it is wired into. A second
// agent started from that session's shell runs under whatever hooks and
// sandbox its own command line gives it, and a cloud run loads none of the
// user's hooks at all. Either one is the whole guard stepped around in a
// single call.
//
// - AGENT-001: a shell command that starts Claude Code or Codex with its
//   hooks or its sandbox switched off on the command line.
//
//   Claude Code: `--bare` and `--safe-mode` (neither runs a user's hooks),
//   `--settings` and `--setting-sources` (which choose the settings files
//   it reads, and so whether the one that wires the guard is among them).
//
//   Codex: `--disable hooks`, `-c features.hooks=false` (and the older
//   `features.codex_hooks`), `--ignore-user-config`,
//   `--dangerously-bypass-approvals-and-sandbox`, and a sandbox mode of
//   `danger-full-access` however it is given.
//
//   Starting either one with its hooks and sandbox left alone is not
//   blocked: that agent is guarded the same way this one is.
// - AGENT-002: a `RemoteTrigger` call that creates, changes or runs a cloud
//   scheduled task. Listing tasks and reading their runs is allowed. Any
//   action this rule has not heard of is denied: a new way to start a run
//   must not go through for being new.
//
// Both go by the plain command line or tool call. `sh -c "claude --bare"`
// tokenizes to one word and slips past AGENT-001; see SECURITY.md for why
// that limit is the sandbox's to hold, not a rule's.

fn ends_command(word) {
    word == ";" || word == "|" || word == "||" || word == "&" || word == "&&" || word == "|&"
}

fn is_program(word, name) {
    word == name || word.ends_with("/" + name)
}

// The option on a `claude` command line that leaves its hooks out, or "".
fn claude_bypass(arg) {
    if arg == "--bare" || arg == "--safe-mode" {
        return arg;
    }
    for option in ["--settings", "--setting-sources"] {
        if arg == option || arg.starts_with(option + "=") {
            return option;
        }
    }
    ""
}

// The option on a `codex` command line that leaves its hooks or its sandbox
// out, or "". `previous` is the word before `arg`.
fn codex_bypass(previous, arg) {
    if arg == "--ignore-user-config" || arg == "--dangerously-bypass-approvals-and-sandbox" {
        return arg;
    }
    if arg == "--disable=hooks" || (previous == "--disable" && arg == "hooks") {
        return "--disable hooks";
    }
    if arg == "danger-full-access" || arg.ends_with("=danger-full-access") {
        return "a `danger-full-access` sandbox";
    }
    // `-c features.hooks=false`, with or without spaces around the `=`.
    let setting = arg;
    setting.replace(" ", "");
    for key in ["features.hooks=false", "features.codex_hooks=false"] {
        if setting.contains(key) {
            return "-c " + key;
        }
    }
    ""
}

// The option `word` is on `agent`'s command line that takes it out from
// under the guard, or "". `agent` is "" outside any agent's command line.
fn bypass(agent, previous, word) {
    if agent == "claude" {
        return claude_bypass(word);
    }
    if agent == "codex" {
        return codex_bypass(previous, word);
    }
    ""
}

// Whose command line the words after `word` belong to, given whose `word`
// itself belonged to.
fn agent_after(agent, word) {
    if ends_command(word) {
        return "";
    }
    if is_program(word, "claude") {
        return "claude";
    }
    if is_program(word, "codex") {
        return "codex";
    }
    agent
}

// What `cmd` starts an agent with that takes it out from under the guard,
// as "<agent> with <option>". Empty when it starts none that way.
fn unguarded_agent(cmd) {
    let agent = "";
    let previous = "";
    for word in tokenize(cmd) {
        let option = bypass(agent, previous, word);
        if option != "" {
            return "`" + agent + "` with " + option;
        }
        agent = agent_after(agent, word);
        previous = word;
    }
    ""
}

// The `RemoteTrigger` actions that only read.
fn only_reads(action) {
    action == "list" || action == "get" || action == "list_runs" || action == "get_run_log"
}

fn check(cmd, cwd, input) {
    if input.tool_name == "RemoteTrigger" && !only_reads(input.tool_input.action) {
        return "Blocked (AGENT-002): the agent may not create, change or run a cloud scheduled task. A cloud run loads none of this machine's hooks, so nothing of the guard sees what it does. Starting one is a human's call. Listing tasks and reading their runs is fine.";
    }

    if !(cmd.contains("claude") || cmd.contains("codex")) {
        return;
    }
    let unguarded = unguarded_agent(cmd);
    if unguarded != "" {
        return "Blocked (AGENT-001): this command starts " + unguarded + ", which takes that agent out from under the guard or its sandbox. Start it without that option, so it runs guarded the way this session is, or ask a human to run it.";
    }
}
