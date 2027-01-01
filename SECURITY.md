# Security

## What cerberus is for

cerberus guards against an agent making a bad call: a destructive command it
didn't think through, a `terraform destroy` against the wrong workspace, a
force-push over someone else's commits. It is a seatbelt for an agent that
is trying to do the right thing.

That agent may be running with nobody watching, for hours, with approvals
off. The agent cerberus is built for there is the same one, with more time:
it means well, it makes mistakes, and when it is blocked it tries another
way, which can include "fixing" whatever blocked it. So cerberus also
guards itself against that agent: its own files, its own wiring, and the
commands that change what it enforces.

## What cerberus is not

It is not a sandbox, and it is not a boundary against an adversary who
already has shell access on the machine. Anyone or anything able to run
arbitrary commands can also edit `config.toml`, delete the rule scripts, or
replace the binary on `$PATH`. cerberus raises the cost of a mistake. It
does not contain an attacker. The harness's own sandbox is what holds a
process once it is running, and `cerberus doctor --unattended` fails when
that sandbox is off.

The limits worth knowing:

- **Detection is best-effort.** `heads::judgement::shell`'s tokenizer is
  quote-aware and splits on shell operators, but it is not a POSIX parser.
  A command obfuscated on purpose (base64, variable indirection, `eval`) can
  get past the pattern and rule checks, and so can a path that is never
  written out: held in a variable, built from pieces, or decoded. The checks
  are tuned to catch plausible mistakes, not deliberate evasion.
- **The guard judges the call, not what the call then does.** A script the
  agent wrote and runs does its work inside that process.
- **Some calls never reach a hook.** Input typed into a running shell in
  Codex, Codex's hosted web search, a cloud run, Cursor's file edits. See
  [Running unattended](docs/unattended.md) for each and for the harness
  setting that closes it.
- **A harness can be told not to run the hook.** A settings layer above the
  user's, a command-line flag, a Codex hook nobody has trusted. cerberus
  cannot enforce from inside a hook that is not called. What it does is
  notice: `cerberus doctor` reports a harness that has not called the guard
  since its hooks last changed.

## It fails closed

A call the guard could not judge is denied. That holds at every level:

- A head that cannot evaluate a call denies it: a missing binary, a tool
  that crashes, hangs past its deadline or prints nothing, a rule script
  that raises or does not compile, a git probe that gets no answer.
- An event `cerberus guard` cannot read is denied, and `guard` crashing is
  turned into a block.
- The hook entry carries a timeout and `onFailure: "block"`, so a `guard`
  that cannot start blocks the call as well.
- `cerberus gate` runs before any head and denies every guarded call while
  the guard is degraded. It decides from a health record that it trusts for
  ten minutes, and only while the guard's files are the ones the record was
  made for. Otherwise it runs the checks itself: each enabled head is
  verified to be enforcing, including a synthetic `rm -rf /` through cupcake
  and a synthetic `dangerouslyDisableSandbox: true` through the rule
  scripts. A missing, stale or unwritable record means more checking, never
  an open gate.

A guard that has quietly stopped working is treated as worse than no guard.
The cost is that a broken tool stops the agent, where it used to let the
agent carry on unguarded.

## Layered policy sources are a trust boundary

`cerberus source add`/`sync` (see [Layered policy sources](docs/sources.md)) clones
and runs a remote repo's `.rhai`/`.rego` content at the same trust level as
cerberus's own shipped rules — it executes against every guarded tool call,
the same as the content in this repo. A compromised or malicious source
repo is a real attack surface, not a hypothetical one: it can add an
always-allow rule, or a rule that exfiltrates data through its own logic.
Only add a source you'd trust to the same degree as cerberus itself. `add`
and `sync --yes` are both explicit, human-initiated actions specifically so
that never happens silently — a plain `cerberus init`/`cerberus guard`
never fetches anything, and `sync` without `--yes` only shows what would
change. `add`, `remove` and `sync --yes` refuse without a terminal, so an
agent cannot run them.

Before anything is installed, `.rego` content is run through `opa check`.
This is a syntax/compile gate, not a semantic one: it catches a source repo
that's broken or obviously malformed, and rejects the entire `add`/`sync`
if it fails — nothing is installed, `config.toml` isn't touched. It does
**not** catch a policy that parses cleanly but is deliberately malicious
(an intentional always-allow rule reads as perfectly valid Rego). If `opa`
isn't on `$PATH`, validation is skipped with a warning rather than blocking
the operation — cerberus doesn't require `opa` merely to accept a source,
only to enforce the `policy` head itself.

## The decision record persists command text to disk

`[audit] enabled = true` (see [Audit log](docs/audit.md)) writes each denied/asked
call's raw `tool_input` — which can include a full Bash command line — to
`${XDG_STATE_HOME:-$HOME/.local/state}/cerberus/cerberus.db` in plaintext.
Anything typed inline into a guarded command (a bearer token, a database
URL with embedded credentials) ends up in that file. It's off by default
for exactly this reason, is never transmitted anywhere by cerberus itself,
and treating that file with the same care as shell history is the right
mental model.

## Reporting a vulnerability

Open a [security advisory](https://github.com/ahokinson/cerberus/security/advisories/new)
rather than a public issue.

Things worth reporting: a way to get a command past a shipped rule that the
rule plainly intends to catch, a way to make `health` report healthy while a
head isn't enforcing, a way to make the health record say healthy without
repairing the underlying cause, a call that goes through because the guard
could not judge it, or a way for an agent to lift its own lockout or change
what is enforced. Obfuscated-command bypasses are interesting if the
obfuscation is something an agent would plausibly produce on its own.

## Supported versions

Only the latest release gets fixes. cerberus is pre-1.0 and there are no
maintained release branches.
