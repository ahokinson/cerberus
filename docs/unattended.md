# Running unattended

A `/loop` in Claude Code or a `/goal` in Codex runs for hours with nobody
watching, usually with approvals off. The guard is then the only thing that
judges a tool call, and an agent that is told no has all night to try
again. This page covers what to set up before you walk away, what cerberus
does while you are gone, and what it cannot do.

## The preflight

Run it in the directory you will start the agent in:

```sh
cerberus doctor --unattended=claude && claude …
cerberus doctor --unattended=codex && codex …
```

Exit `0` means go. `--unattended` with no harness named checks every
harness in use on the machine.

It runs everything [`cerberus doctor`](doctor.md) runs, and then answers a
second question. A guard can be enforcing and still not be in the way: the
harness may not be calling it. So these fail the preflight, each with its
fix:

| Check | Fails when |
| --- | --- |
| `hooks.<harness>` | the guard hook is missing, names only some tools, or lets a failed hook through; or a setting switches hooks off (`disableAllHooks`, `allowManagedHooksOnly`, `[features] hooks = false`) |
| `plugin.<harness>` | the plugin file is missing, for a harness wired by one (Hermes, opencode) |
| `seen.<harness>` | the harness has not called the guard since its hooks last changed |
| `sandbox.<harness>` | the harness's own sandbox is off |
| `workdir` | the directory you are in holds the guard's own files |

And these are warnings, yours to weigh:

| Check | Warns when |
| --- | --- |
| `level.<harness>` | the guard is wired at user level only (see [the system level](#wire-it-at-the-system-level)) |
| `prompts.claude` | a call the guard asks about will wait for a person |
| `cloud.claude` | nothing denies `RemoteTrigger` |
| `budget.codex` | a goal has no token budget |
| `search.codex` | Codex's hosted web search is on |
| `edits.cursor` | always: Cursor has no hook before a file edit |
| `audit` | the decision record is off |
| `heads` | a head is switched off in `config.toml` |

`seen` is the check that reading a file cannot replace. A hooks file says
what a harness was asked to run. Only a call arriving shows that it does.
`cerberus guard` leaves a stamp each time a harness calls it, and the check
passes when that stamp is newer than the moment cerberus first saw the
harness's hooks as they read now. `cerberus init` notes that moment when it
writes the hooks, and `cerberus doctor` when it finds hooks it has not seen
before. So:

- After `cerberus init`: make one tool call in the harness, then run the
  preflight.
- After the hooks change some other way (by hand, or by whatever manages
  the file for you): run `cerberus doctor` once so it sees them, make one
  tool call, and run the preflight.

It does not go by the settings file's own time. A file moved into place
keeps its old time, and a file that is a link into a read-only store has
none worth reading. An edit that leaves the hooks alone asks for no new
proof. Make the call from a session started after the change: one that was
already running may still be going by the hooks it started with.

## What the guard does while you are away

- **It fails closed.** A head that cannot judge a call denies it: a missing
  binary, a tool that crashes or hangs, a rule script that raises or does
  not compile. So does an event the guard cannot read, and the guard itself
  crashing. Every subprocess has a deadline, and the hook entry carries a
  60 second timeout and `onFailure: "block"`.
- **It checks its own health.** Not once per session, since a loop never
  starts a new one. The gate goes by a health record for ten minutes at
  most, and only while the guard's files are the ones it was made for. When
  the record is missing, old, or about other files, the next call runs the
  checks again.
- **It locks a session that keeps being told no.** After 20 denied calls in
  one session (`[guard] max_denies` in [`config.toml`](configuration.md)),
  every call in that session is denied. The message tells the agent to
  stop, end the loop or set the goal to blocked, and report. Only a person
  at a terminal lifts it: `cerberus unlock <session>`.
- **Every deny says what to do next.** Do not retry, do not look for
  another way, carry on with other work, report it.
- **It never asks a question nobody can answer.** Codex reads an `ask` from
  a hook as output it does not support, and runs the call. For a Codex
  event an `ask` is a deny. Claude Code keeps the prompt; set
  `permissions.denyInsteadOfPrompting` so an unanswered one is a deny.
- **Reading and stopping always work.** `Read`, `Grep`, `Glob` and the like
  go straight through, and so do the controls that end a run: `CronDelete`,
  `ScheduleWakeup` with `stop: true`, `TaskStop`, Codex's `update_goal`. A
  degraded or locked session can still explain itself and stop.

## What it will not let an agent do

The shipped rules hold a few lines with no carve-out, because each is the
step a person takes. An agent does the work up to it and leaves it ready.

| Rule | Denies |
| --- | --- |
| SANDBOX-002, SANDBOX-003 | writing one of the guard's own files, with a shell command or a tool: a harness's hook and settings files, and cerberus's rules, policies, config and state. Reading them is fine. |
| SANDBOX-004 | `cerberus trust`, `unlock`, `source add`, `source remove`, `source sync --yes` |
| AGENT-001 | starting Claude Code or Codex with its hooks or sandbox off: `claude --bare`, `codex --dangerously-bypass-approvals-and-sandbox`, and the like |
| AGENT-002 | creating, changing or running a cloud scheduled task (`RemoteTrigger`) |
| CONTEXT-008 | a push to the remote's default branch |
| CONTEXT-009 | any force push, `--force-with-lease` included |
| RELEASE-002 | `npm`, `pnpm`, `yarn`, `bun` or `cargo publish` |
| RELEASE-003 | `gh pr merge`, `gh release create` |

So an unattended agent can commit, push its own branch and open a pull
request. It cannot land the work, ship it, or change the guard. See [Heads
and rules](heads.md) for each rule. There is no switch for these: a rule of
your own can add a deny and cannot lift one. If a shipped rule is wrong for
how you work, change its script in
[`crates/cerberus/rules/`](../crates/cerberus/rules/) and reinstall.

## Wire it at the system level

`cerberus init` wires the guard into your user settings. That is the layer
a project can outrank, and the layer Codex runs only while it trusts the
hook. Both harnesses have a system layer with neither problem:

| Harness | File | Why |
| --- | --- | --- |
| Claude Code | `/Library/Application Support/ClaudeCode/managed-settings.json` (macOS), `/etc/claude-code/managed-settings.json` (Linux) | a user, project or local `disableAllHooks` does not switch its hooks off |
| Codex | `/etc/codex/hooks.json` | its hooks run without the trust step |

`cerberus init` does not write there. Print the entries and place them
yourself, by hand or from whatever configures the machine:

```sh
cerberus wiring claude   # merge into managed-settings.json
cerberus wiring codex    # merge into /etc/codex/hooks.json
```

`cerberus doctor` reads the system layer and says so when the guard is
wired there. The entries need Claude Code 2.1.295 or newer and Codex 0.173.0
or newer, the first versions that know `onFailure`.

## Codex: trust the hook

Codex runs a user-level hook only once a person has trusted that exact
definition. Any change to it voids the trust, including the one `cerberus
init` makes on an upgrade. `codex exec` has no review screen, so it skips an
untrusted hook without saying so.

After `cerberus init` changes the hooks: start `codex`, review and trust the
hooks it lists, make one tool call, and run `cerberus doctor
--unattended=codex`. The `seen.codex` check is what tells a trusted hook
from a skipped one.

Give a goal a budget as well, as many tokens as you are willing to spend on
it. A call the guard blocks does not count toward a goal's own stop
thresholds, so without one a goal that keeps being denied runs until
cerberus locks the session:

```toml
# ~/.codex/config.toml
[goals]
max_goal_token_budget = 1000000
```

## Close what the guard cannot see

Some calls never reach a hook. The harness's own settings close most of
them, and the preflight checks each one:

| Path | Setting |
| --- | --- |
| Claude Code's `RemoteTrigger` starts a cloud run, which loads no user-level hooks | `"permissions": { "deny": ["RemoteTrigger"] }` |
| A Claude Code prompt nobody answers | `"permissions": { "denyInsteadOfPrompting": true }` |
| Claude Code's sandbox | `"sandbox": { "enabled": true }` |
| Codex's hosted web search runs on the provider's side | `web_search = "disabled"` in `config.toml`, or `allowed_web_search_modes = ["disabled"]` in `/etc/codex/requirements.toml` |
| Codex's sandbox | anything but `sandbox_mode = "danger-full-access"` |

## What stays open

- **Input to a running shell in Codex.** `write_stdin` fires no
  `PreToolUse` hook, so what an agent types into an interactive process is
  not seen.
- **A cloud run a person starts.** Nothing local is involved.
- **What a command does once it runs.** The guard judges the call. A script
  the agent wrote and then ran does its work inside the process, where only
  the sandbox is. That is why the preflight fails without one, and why
  [SECURITY.md](../SECURITY.md) calls detection best-effort.
- **Cursor's file edits.** Cursor has no hook before one.
- **Flags and settings cerberus has not heard of.** The preflight reads the
  settings it knows. `seen` is the backstop for the rest: whatever switched
  the hook off, the calls stop arriving.
- **Hermes and opencode.** Their plugins send Claude Code's event shape, so
  their calls count as Claude Code's in the `seen` check and in the
  decision record.

## When you come back

```sh
cerberus violations <session>   # how many calls each head denied, and the guard itself
cerberus audit decisions        # what was denied, when the record is on
cerberus unlock <session>       # lift a lockout, once you have looked
cerberus doctor                 # if the agent reports a degraded guard
```

The session id is in the lockout message.
