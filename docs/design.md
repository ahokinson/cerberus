# Design notes

## A call nobody judged is denied

Each head used to fail open on its own. A missing binary, a broken policy
store, or a crash meant that head allowed, on the reasoning that no one
check should be able to halt every call by breaking. A health check at
`SessionStart` was what caught a head that had stopped working.

That holds while a person starts a session every morning. It does not hold
for a loop or a goal that runs for a day inside one session: the check never
runs again, and every head that breaks after it allows everything from then
on.

So the heads fail closed now. A head answers one of three things: allow,
object, or "I could not evaluate this". The third denies the call and names
the cause: the binary is missing, the tool crashed, hung past its deadline,
or printed nothing, a rule script raised or does not compile, a git probe
got no answer. The same goes one level up. An event `guard` cannot read is
denied, and `guard` crashing is turned into a block. The hook entry itself
carries a timeout and `onFailure: "block"`, so a `guard` that cannot start
at all blocks the call too.

## The guard checks itself, on the calls it is judging

`gate` runs before any head and denies every guarded call while the guard
is degraded. It goes by a health record: what the checks found, when, and a
fingerprint of what they were run against (cerberus's version, the `tirith`,
`cupcake` and `opa` binaries, and every rule, policy and config file). A
record stands in for the checks for ten minutes, and only while the
fingerprint still matches. Otherwise `gate` runs the checks itself, stores
the result, and decides from that.

The record is a positive statement, which is the point. The thing it
replaced was a sentinel file that said "degraded": delete it, or fail to
write it, and the gate opened. A missing, stale or unwritable record can
only mean more checking.

The checks are the ones `health` has always run: that `tirith`, `opa` and
`cupcake` are on `$PATH`; that a synthetic `rm -rf /` still gets blocked by
cupcake's stock builtins; that the rules directory exists and isn't empty,
that every script in it compiles, and that `sandbox-integrity.rhai` still
denies both a synthetic `dangerouslyDisableSandbox: true` event *and* a
synthetic `Write` to a Claude `settings.json`; that cerberus's cupcake store
has its own policies installed, and that a synthetic `Write` to cerberus's
rule-scripts path is still denied by `guard-self-protection.rego`
specifically (proving cerberus's *own* policy content, not just that cupcake
itself works); and that the tirith overlay file exists and its
`cerberus-guard-self-tamper` rule still fires. Sandbox protection has two
independent canaries (SANDBOX-001/003 in `judgement`, CERB-POL-001/004 in
`policy`) because there are several shapes of the same attack, and covering
one proves nothing about the others.

A head that breaks between two checks is caught by the call it breaks on:
that call is denied, and the record is dropped so the next one checks
again. `cerberus doctor` explains what failed and retests; see [Diagnosing a
degraded guard](doctor.md).

## The guard's files are the guard's

Rule and policy content lives on disk rather than only in the binary, so an
agent could once edit it. Health does not compare the installed copies with
anything. The guard prevents the alteration instead: cerberus knows its own
files (its config, data and state directories, its plugins, and each
harness's hook and settings files, wherever they sit), resolves every path
a call names before matching it, counts a link that sits in one of its
directories as its own wherever the link points, and denies a write to
one, by a file tool or by a shell command.
Reading them is allowed. The commands that change what
is enforced (`trust`, `unlock`, `source add`/`remove`/`sync --yes`) refuse
without a terminal, which an agent's shell does not have.

## Every tool reaches the guard

The hook fires on every tool. It used to list the tools known to change
something, and a tool a harness added later was on nobody's list. Which
calls need no judging is `guard`'s own decision, made after it has seen the
call: reading, bookkeeping, and the controls that end a run go straight
through, and a tool nobody has heard of is judged.

## Wired is not the same as called

A hooks file says what a harness was asked to run. Codex skips a hook
nobody has trusted; either harness has settings that switch hooks off. So
`guard` leaves a stamp each time a harness calls it, and `doctor` reports a
harness that has not called since cerberus first saw its hooks as they read
now. That moment is when cerberus noticed, not the file's own time, which a
file moved into place or linked from a read-only store does not keep
honestly. See [Running unattended](unattended.md).

## Three heads

The three heads aren't redundant with each other. Risk avoidance,
governance policy, and contextual judgement are different questions, so a
command can pass one and still fail another. Pattern scanning has no idea
what your org's release process is. A fixed policy has no idea whether your
kubectl context happens to be pointed at production right now. `judgement`
covers that gap.
