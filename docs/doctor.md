# Diagnosing a degraded guard

When a guard is degraded, `gate` denies every guarded tool until it's fixed
(see [Design notes](design.md)). `cerberus doctor` says why, and retests.

Run it **in a terminal, not through the agent**. While the guard is degraded,
`gate` blocks the agent's own Bash tool, so the agent can't run it. The deny
message says the same.

```sh
$ cerberus doctor
health record: DEGRADED (checked 4m ago)
  recorded: policy (governance policy): opa (cupcake's Rego engine) not on PATH

ok   risk.tirith              tirith on PATH
ok   risk.overlay             tirith overlay blocks the canary
FAIL policy.opa               opa (cupcake's Rego engine) not on PATH
                             fix: install opa, or fix the PATH the hook runs under (the nix wrapper provides it)
ok   policy.cupcake           cupcake on PATH
skip policy.canary            opa, cupcake or its project missing
...

Still degraded (1 problem); the health record says so. Fix the above, then run `cerberus doctor` again.
```

## What it does

`doctor` runs every probe `health` runs, each one independently. A failure
never hides the next, and a canary whose prerequisite already failed is shown
as `skip` instead of failing a second time for the same reason. Each result is
one of:

| Status | Meaning |
| --- | --- |
| `ok` | The probe passed. |
| `FAIL` | The guard is degraded because of this. It carries the cause and a fix. |
| `warn` | Worth fixing, but not why the guard is degraded. |
| `skip` | Not probed: the head is disabled, or a prerequisite failed. |

It then stores the result as the health record, the same record `gate` goes
by. The record says healthy only when every probe passed, and the gate lets
the next tool call through without a restart. If anything failed, the record
lists what, and `doctor` exits `1`.

There is no flag that makes the record say healthy without the checks
passing. A way to do that would be a way to turn off the guard, which
[SECURITY.md](../SECURITY.md) treats as a vulnerability.

You rarely need `doctor` to clear a degraded guard. The gate runs the same
checks itself once its record is ten minutes old or the guard's files have
changed, so a repaired guard lifts its own block. `doctor` is for finding
out what to repair.

## Checks

| Id | Head | Passes when |
| --- | --- | --- |
| `risk.tirith` | risk | `tirith` is on `PATH` |
| `risk.overlay` | risk | the composed overlay blocks a known-dangerous command |
| `policy.opa`, `policy.cupcake` | policy | the binary is on `PATH` |
| `policy.project` | policy | cerberus's cupcake project exists |
| `policy.canary` | policy | cupcake blocks a halt command end to end |
| `policy.store` | policy | cerberus's own cupcake store exists |
| `policy.self_protection` | policy | cerberus's shipped policies block a write to the rule scripts |
| `judgement.rules` | judgement | rule scripts exist and still block both sandbox-weakening canaries |
| `judgement.compile` | judgement | every rule script compiles, in every layer |

Checks for a head that's disabled in `config.toml` don't run.

`doctor` also reports things the health checks can't see, because those
only run once the guard is being called. None of these degrades the guard:

| Id | Reports |
| --- | --- |
| `config` | `config.toml` doesn't parse. Defaults apply meanwhile, so every head stays enabled. |
| `hooks.claude`, `hooks.codex` | the guard hook is missing from that harness's hooks file, names only some tools, or does not block when the hook fails; or a setting in any layer switches hooks off. Read the way the harness reads them: the system layer, the user's file, and the project files in and above the directory you ran it in. |
| `hooks.cursor` | the guard hook is missing from either event cerberus wires |
| `plugin.hermes`, `plugin.opencode` | the plugin is missing, for a harness that's installed |
| `seen.claude`, `seen.codex`, `seen.cursor` | the harness has not called the guard since cerberus first saw its hooks as they read now. On Codex that is what a hook nobody has trusted looks like. To clear it, make one tool call in the harness and run `doctor` again. |
| `repo.cerberus` | the repo you ran it in has a `.cerberus/` that isn't approved, or has changed since it was (the approved copy still enforces). Reported `ok` when approved and current. See [repo-local rules](repos.md). |
| `repo.native` | the repo has its own `.tirith/policy.yaml` or `.cupcake/`, which cerberus deliberately doesn't read |

A guard that is wired wrong, or not called, is not degraded: it has nothing
to deny. So plain `doctor` shows those as `warn` and still exits `0`.

## `--unattended`

`cerberus doctor --unattended` asks the second question: is it safe to
leave an agent running with nobody watching? The wiring and `seen` checks
above become `FAIL`, along with a sandbox that is off and a working
directory that holds the guard's own files, and any one of them exits `1`.
It is meant as a preflight:

```sh
cerberus doctor --unattended=claude && claude …
```

`--unattended=<harness>` answers for one harness (`claude`, `codex`,
`cursor`, `hermes`, `opencode`); another harness's problems stay warnings.
Without a name it answers for every harness in use. See [Running
unattended](unattended.md) for each check and its fix.

## JSON

`cerberus doctor --json` prints the same result as one JSON object, with the
same exit code:

```json
{
  "healthy": false,
  "before": { "healthy": false, "problems": ["..."], "age_seconds": 240 },
  "unattended": null,
  "checks": [
    { "id": "policy.opa", "head": "policy", "status": "fail",
      "summary": "...", "detail": null, "fix": "install opa, ..." }
  ]
}
```

`before` is the health record `doctor` found, `null` when there was none.
`unattended` is `null` unless `--unattended` was given, and then
`{ "safe": false, "exposures": ["..."] }`. `healthy` is about the guard
alone: a guard can be healthy and not safe to leave.
