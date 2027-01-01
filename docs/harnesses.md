# Harnesses

The three heads have no idea which harness triggered them. Each harness's
own wire format and hook-registration mechanism gets normalized at the
edge, in `cerberus guard` and `cerberus init`; the rules, the policies,
and the tirith overlay all run once, unmodified, no matter where the call
came from. `cerberus init` wires whichever of these are actually
installed, each behind its own detection check, so running it on a
machine without a given harness doesn't touch that harness's files at
all:

- **Claude Code** — `~/.claude/settings.json`, wired if `claude` is on
  `$PATH`. The first harness cerberus supported, and still the shape its
  internal payload is built around.
- **Codex CLI** — `~/.codex/hooks.json`, wired if `codex` is on `$PATH`.
  Codex's `PreToolUse`/`SessionStart` hooks use Claude's request/response
  shape, with four differences cerberus handles:
  - Codex runs a user-level hook only once a person has **trusted** that
    exact definition, and `codex exec` skips an untrusted one without
    saying so. `cerberus init` tells you when it has written or changed
    the hooks, and `cerberus doctor` reports a Codex that has not called
    the guard since. Hooks in `/etc/codex/hooks.json` need no trust.
  - A file edit arrives as `apply_patch`, with the patch as text and no
    `file_path`. `guard` takes the patch apart and judges one `Write` or
    `Edit` per file it names, so every path rule applies.
  - Codex reads an `ask` as output it does not support, and runs the call.
    For a Codex event an `ask` is a deny.
  - Its hooks are on by default (`[features] hooks`). cerberus no longer
    writes `codex_hooks = true`; an explicit `false` is reported.
- **Cursor** — `~/.cursor/hooks.json`, wired if a `~/.cursor` directory
  exists. `beforeShellExecution`/`beforeMCPExecution` send a real payload
  shape and expect a real response vocabulary (`permission`, not
  `permissionDecision`), so `guard` translates both directions through
  `crates/cerberus/src/harnesses/cursor.rs`, dispatched off the payload's own
  `hook_event_name`, no `--harness` flag needed. Cursor has no pre-write
  file hook, only the post-hoc `afterFileEdit`, so this covers Bash and
  MCP calls only; Write/Edit/NotebookEdit aren't guardable there yet.
- **Hermes Agent** — `~/.hermes/plugins/cerberus/`, wired if `hermes` is
  on `$PATH`. Hermes's best-documented integration point is an in-process
  Python `pre_tool_call` callback rather than a subprocess given JSON on
  stdin, so `cerberus init` writes a small Python plugin
  ([`templates/hermes/`](../crates/cerberus/templates/hermes/)) that shells
  out to the real `cerberus guard` binary instead. It allowlists the
  handful of Hermes's ~86 tools cerberus actually guards (`terminal`,
  `write_file`, `patch`), mapped to their `Bash`/`Write`/`Edit` names. Its
  manifest follows Hermes's documented plugin-discovery format but hasn't
  been checked against the real binary; `cerberus init` says so and
  points at `hermes doctor`.
- **opencode** — `~/.config/opencode/plugin/cerberus-guard.ts`, wired if
  `opencode` is on `$PATH`. Same problem as Hermes, same fix: an
  in-process `tool.execute.before` hook rather than a subprocess
  contract, so a plugin shells out to `cerberus guard` via Bun's `$`.
  opencode has no per-tool matcher at all, so the plugin allowlists
  `bash`/`edit`/`write`/`webfetch` itself, and remaps opencode's camelCase
  argument names (`filePath`) to the snake_case shape every rule expects.
  Checked end to end against the real `cerberus` binary: a fake `edit` on
  a Claude `settings.json` correctly tripped SANDBOX-003 through that
  remap.

More harnesses land as `cerberus init` learns to wire them.

## Scope

In Claude Code and Codex the hook fires on **every tool** (`"matcher":
"*"`). It used to list the tools known to change something:

```
Bash | Write | Edit | NotebookEdit | WebFetch | mcp__.*
```

A tool a harness added later was on nobody's list, so it ran unguarded:
`Agent`, `Workflow`, `Skill`, `PowerShell`, `CronCreate`, `RemoteTrigger`.
Which calls need no judging is now `guard`'s own decision, made after it
has seen the call. These go straight through, with no gate, no heads and no
record:

- tools that only read or keep the session's books: `Read`, `Grep`, `Glob`,
  `LS`, `LSP`, `NotebookRead`, `TodoWrite`, the `Task*` list tools,
  `ToolSearch`, `AskUserQuestion`, plan mode, `CronList`, and Codex's
  `update_plan` and `get_goal`
- the controls that end a run: `CronDelete`, `TaskStop`, `KillShell`,
  `ScheduleWakeup` with `stop: true`, and Codex's `update_goal`. A degraded
  or locked session has to be able to stop its own loop

Everything else is judged, a tool nobody has heard of included. One `guard`
launch costs about ten milliseconds, which is the price of not keeping a
list that goes stale.

The plugin harnesses (Hermes, opencode) still pick their own tools, and
Cursor has hooks for shell and MCP calls only.

Guarding more than Bash isn't cosmetic. `sandbox-integrity` has always
blocked a shell command that edits the sandbox configuration in a Claude
`settings.json`; while the hook was Bash-only, the agent could reach the
exact same outcome by using the Edit tool instead of `sed`, and the guard
never saw the call.

The heads are not equally general. `policy` is tool-agnostic: cupcake gets
the event, plus a note from cerberus of which paths in it are the guard's
own files. `judgement` sees every guarded tool. `risk` looks at shell
commands only, which is `Bash` and `Monitor`: tirith scans command strings,
and there's nothing meaningful to hand it for a `Write` or a `WebFetch`.

## What no hook sees

A few calls never reach a hook at all: input typed into a running shell in
Codex (`write_stdin`), Codex's hosted web search, and a cloud run, which
loads no user-level hooks. [Running unattended](unattended.md) lists them
with the harness setting that closes each.
