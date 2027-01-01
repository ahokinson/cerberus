# Heads and rules

Rule content is the one thing cerberus itself owns and ships, across all
three heads. Each head's content lives in its own canonical directory in
this repo, embedded into the binary at compile time, and `cerberus init`
writes it out to the right runtime location for that head.

## judgement

`judgement` runs every `*.rhai` script it finds in
`${XDG_CONFIG_HOME:-$HOME/.config}/cerberus/rules/`, calling each script's
`check(cmd, cwd, input)` function and denying on the first one that returns
a string. The canonical scripts live in this repo's [`rules/`](../crates/cerberus/rules/)
directory.

Five ship with cerberus. Every one of them runs through `judgement`, since
that's the only head that can see live process, git, and settings state, but
they serve different purposes. Each carries its purpose as a comment at the
top of its file:

- **git-safety** *(general risk avoidance)*. Protects against irreversible
  loss of work: branch switches or discards with uncommitted changes,
  force-deleting a branch with unmerged commits, rebasing or amending
  history already pushed upstream, and `git clean -f` actually removing
  files (it stays quiet on a no-op clean). And it blocks the two pushes
  that change what everyone else has, with no carve-out:
  - CONTEXT-008: a push to the remote's default branch, however the
    destination is spelled (`main`, `HEAD:main`, a bare `git push` while on
    it, `--all`). The default branch is what the clone recorded for that
    remote; a clone with no record falls back to `main` and `master`.
  - CONTEXT-009: any force push: `-f`, `--force`, `--force-with-lease`,
    `--force-if-includes`, or a `+refspec`.

  Pushing a branch of your own and opening a pull request is untouched.
- **environment-awareness** *(contextual bad decisions)*. Blocks
  `kubectl delete` or `terraform destroy`/`apply` while the active context
  or workspace name looks like production.
- **release-hygiene** *(governance policy)*. Blocks the calls that ship
  work and cannot be taken back: publishing a package with `npm`, `pnpm`,
  `yarn`, `bun` or `cargo` (RELEASE-002; a `--dry-run` is allowed), and `gh
  pr merge` and `gh release create` (RELEASE-003). An agent does everything
  up to that step; a person takes it.
- **sandbox-integrity** *(governance policy)*. Blocks the agent from
  weakening its own sandbox or its own guard:
  - SANDBOX-001: setting the Bash tool's `dangerouslyDisableSandbox` flag.
  - SANDBOX-002: a shell command that writes one of the guard's own files.
    Those are a harness's hook and settings files (a Claude
    `settings.json`, Codex's `hooks.json` and `config.toml`, Cursor's
    `hooks.json`, in the home directory or in a project) and cerberus's own
    rules, policies, config and state. Only a plain read of one (`cat`,
    `grep`, `ls`, `jq`, …) goes through; `rm`, `mv`, `chmod`, `sed -i`, a
    redirect, and an interpreter handed a script that names one do not.
  - SANDBOX-003: the same write made with a tool. Any tool that names one
    of those files is denied unless it only reads, so an MCP file tool
    nobody listed is covered.
  - SANDBOX-004: the cerberus commands that change what is enforced:
    `trust`, `unlock`, `source add`, `source remove`, `source sync --yes`.
    A best-effort early deny; each of them also refuses without a terminal.

  Which files are the guard's is decided from the path a word resolves to,
  not from how it is spelled, so `~`, `..` and a symlink are followed and a
  checkout with a directory named `cerberus/rules/` is left alone. Those
  decisions belong to a human. SANDBOX-001 and SANDBOX-003 double as
  `health`'s canaries for the judgement head.
- **agent-boundaries** *(governance policy)*. Keeps an agent from starting
  another one the guard does not see:
  - AGENT-001: a shell command that starts Claude Code or Codex with its
    hooks or sandbox switched off on the command line (`claude --bare`,
    `--safe-mode`, `--settings`, `--setting-sources`; `codex --disable
    hooks`, `-c features.hooks=false`, `--ignore-user-config`,
    `--dangerously-bypass-approvals-and-sandbox`, a `danger-full-access`
    sandbox). Starting either one the ordinary way is allowed: that agent
    is guarded like this one.
  - AGENT-002: a `RemoteTrigger` call that creates, changes or runs a cloud
    scheduled task. A cloud run loads none of the machine's hooks. Listing
    tasks and reading their runs is allowed.

To add a personal rule, drop a `.rhai` file into the runtime rules
directory. Nothing needs rebuilding, and re-running `init` leaves it alone,
since `init` only ever writes the five shipped filenames. See
[CONTRIBUTING.md](../CONTRIBUTING.md) for the native function API available to
scripts: git state, kubectl/terraform context, tokenizing.

## policy

`policy` hands cupcake the hook event with one addition: under a `cerberus`
key, which of the paths the call names are the guard's own files (see
CERB-POL-004). A Rego policy cannot resolve a path, so cerberus does it
first. It also completes the envelope. cupcake refuses an event whose
`session_id`, `transcript_path` or `cwd` is not a string, and Cursor, Hermes
and opencode have no transcript path to send, so cerberus fills those in
(empty, or the directory the call is judged in) where a harness left them
out. The event is evaluated against a store cerberus owns outright at
`${XDG_CONFIG_HOME:-$HOME/.config}/cerberus/cupcake/`, passed to
`cupcake eval` via `--global-config`. cerberus's own policies live in its
`policies/claude/cerberus/` directory there. The canonical `.rego` files
live in this repo's [`policies/cupcake/`](../crates/cerberus/policies/cupcake/) directory.

The `claude/` path segment is cupcake's addressing rather than a Claude Code
assumption: cupcake scans `policies/<harness>/` and only that, so a policy
outside it is never evaluated. It matches the `--harness claude` cerberus
passes deliberately, every harness's payload having been normalized into
Claude's wire format at the edge.

cerberus used to write into the user's own `~/.config/cupcake` instead,
behind a reserved `custom/cerberus/` subdirectory that existed purely to
avoid colliding with their onboarded policies. It owns its store now, so
that reservation is gone — and so is any chance of cerberus disturbing a
cupcake setup you maintain yourself.

Four ship with cerberus, all payload-only governance invariants: cupcake
never sees live git/process/settings state, so anything needing that stays
`judgement`'s job.

- **CERB-POL-001 sandbox-integrity**. Defense-in-depth mirror of
  judgement's SANDBOX-001 (`dangerouslyDisableSandbox`). Worth the overlap:
  `judgement` can be legitimately disabled in `config.toml` without
  `health` calling it degraded, so this keeps the single highest-value
  invariant enforced by an independent mechanism either way.
- **CERB-POL-002 webfetch-ssrf**. Denies a WebFetch targeting a cloud
  instance metadata endpoint (`169.254.169.254` and friends) — classic
  SSRF-to-credential-theft, and a gap `risk` structurally cannot cover
  since WebFetch never runs through Bash.
- **CERB-POL-003 ci-trust-boundary**. Denies a file-writing tool pointed at
  a CI/CD pipeline definition (`.github/workflows/`, `.gitlab-ci.yml`,
  `.circleci/config.yml`) or a git hook — the same trust-boundary shape as
  SANDBOX-003, applied to CI instead of Claude's own settings.
- **CERB-POL-004 guard-self-protection**. Denies a file-writing tool
  pointed at one of the guard's own files: cerberus's rules, policies,
  config and state, its plugins, and any harness's hook or settings file,
  in the home directory or in a project. It goes by the paths cerberus
  resolved, not by how a path is spelled, so `rules/../config.toml` and a
  path through a symlink are caught, and a checkout that merely has a
  directory named `cerberus/rules/` is not.
  This is `health`'s canary for the policy head's global-store content.

## risk

`risk` scans shell command strings via tirith: a `Bash` call, and a
`Monitor` call, which runs one too. tirith ships its own extensive built-in
detections that already apply with zero configuration. cerberus runs it
with every `TIRITH_*` variable removed from its environment but the one it
sets, so nothing inherited can tell tirith to fail open.
cerberus adds an overlay on top of those, applied via `TIRITH_POLICY_ROOT` in
**every** repo. A repo's own `.tirith/policy.yaml` is never read: cerberus
owns what the risk head enforces, the same way it owns the cupcake store, so
a repo can't swap cerberus's rules out for its own. What a repo may add goes
in its approved [`.cerberus/risks/`](repos.md), composed in as one more layer.

That overlay is **composed**, not copied. tirith reads exactly one policy
file and its schema has no `extends`/`import`, so natively a machine can
have cerberus's rules or its own or a team's — never all three. `cerberus
init` merges them:

1. [`policies/tirith/policy.yaml`](../crates/cerberus/policies/tirith/policy.yaml), cerberus's
   embedded base
2. `${XDG_CONFIG_HOME:-$HOME/.config}/cerberus/tirith/*.yaml` — your own
   fragments, the risk head's counterpart to dropping a `.rhai` file into
   the rules directory. No rebuild, and `init` never touches them
3. each configured source's `tirith/*.yaml`, with rule ids prefixed by the
   source name so two teams can both ship a `no-force-push`

**A layer can tighten the posture but never loosen it.** `fail_mode`,
`allow_bypass_env_noninteractive`, and `schema_version` come from cerberus's
base and nowhere else — a layer setting one is reported and ignored — and
`paranoia` merges as a maximum. A fragment that won't parse is skipped
rather than fatal, so cerberus's own rules keep enforcing regardless.

## Verifying an injected rule actually fires

This applies to **every** layer, not just cerberus's own, and it is the
thing most likely to bite you: a rule can validate cleanly, install
correctly, and still never run. A rule may therefore declare
`examples_bad:` — commands it is supposed to catch — and `cerberus source
add`/`sync` runs each through the real `tirith check` against the real
composed policy, warning about any rule that never fires:

```
warning: rule 'team-no-uninstalling-ripgrep' did not fire for any of its own
examples_bad. ... It is installed, but it is not enforcing anything.
```

Rules that declare no examples aren't reported — cerberus has no way to
guess a command that ought to trip them — so declaring one is the difference
between a rule you've checked and a rule you're hoping about.

Only one custom rule ships in cerberus's base, not several. That began as a
hard-won constraint, not a choice. Under tirith 0.3, `tirith check` (what
`risk` actually calls) only evaluates `custom_rules` once tirith's own
built-in tier-1 detections have already escalated analysis past tier 1; a
pattern with no overlap in tirith's own built-in categories (an early draft
targeted nested `--dangerously-skip-permissions` sessions and `git
--no-verify`) never gets evaluated in production at all, even though `tirith
rule test` reports it firing — that command tests a named rule directly,
bypassing tirith's own tiering entirely, and is not equivalent to what
`guard` actually runs.

tirith 0.5.5, the version cerberus pins, no longer has that trap: with any
custom rule in the policy every command is analysed through tier 3, and a
rule fires whenever its pattern matches. A machine may still run an older
tirith, and a rule can fail to fire for plainer reasons (a pattern that
does not match its own examples, a severity that only warns), so verify any
addition against real `tirith check` output, not just `tirith rule test`;
see [CONTRIBUTING.md](../CONTRIBUTING.md).

- **cerberus-guard-self-tamper**. Removing cerberus's, tirith's, or
  cupcake's own configuration, or uninstalling their binaries. It was
  chosen to survive tirith 0.3's tiering: `rm -rf`/`*-uninstall` commands
  already trip one of tirith's own built-in categories. Tirith-side
  counterpart to CERB-POL-004 — this is `health`'s canary for the risk
  head's overlay content.

What `risk` takes from tirith is its exit code, corroborated by the verdict
in its JSON. A block (exit 1) is a deny. A warning (exit 2) is let through,
unless tirith's policy wants it acknowledged (`requires_approval`, which
`strict_warn` and approval rules set), in which case it is put to a person.
Exit 2 with no verdict printed is what tirith does with a command line it
cannot parse, and that, like any other exit code, is a head that could not
evaluate: the call is denied. `tirith check` runs with `--no-daemon`, so a
verdict never depends on a tirith daemon that happens to be running.

## Counts, and the lockout

Per-session deny counts are kept in cerberus's state database whether or not
auditing is on (a count holds no command text). Read them with
`cerberus violations <session_id>`, which prints `risk=`, `policy=` and
`judgement=` lines, then `gate=` for the calls the guard itself stopped
(while degraded, or while the session was locked), for a statusline or
script to use.

Once the three heads' counts add up to `[guard] max_denies` (20 by
default), the session is locked: see [Configuration](configuration.md).
