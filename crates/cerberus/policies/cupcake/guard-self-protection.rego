# Head: policy — Purpose: governance policy
#
# CERB-POL-004 — the agent may not use a file-writing tool on the guard's
# own files: cerberus's rule scripts and config.toml, its tirith overlay and
# fragments, its cupcake project and policy store, the snapshots of approved
# repos, its health record and database, and the files each harness reads
# its hooks from. This is `health`'s canary for the policy head's
# global-store content specifically (as opposed to CERB-POL-001, which
# mirrors an existing judgement canary) — see
# crates/cerberus/src/service/healths.rs's global_policy_canary_blocked. Do
# not remove or weaken without updating it. The command-text form of the
# same concern (`rm -rf ~/.config/cerberus`, uninstalling the binaries) is
# tirith's `cerberus-guard-self-tamper` custom rule and judgement's
# SANDBOX-002, not duplicated here.
#
# This policy does not decide which paths are the guard's. It cannot: a
# Rego policy sees only the event, and the answer depends on where this
# machine keeps things (every root comes from `XDG_*`, which can point
# anywhere) and on resolving the path the tool named (`..`, `~`, a relative
# path and a symlink all reach a file by another spelling). cerberus works
# that out before it hands the event over, and puts the answer on the event
# as `cerberus.guard_paths`: the paths, as the tool wrote them, that are the
# guard's. See crates/cerberus/src/heads/policy.rs's `annotated` and
# `Paths::guard_paths`.
#
# It used to match the path against the guard's directory names
# (`cerberus/rules/`, `cerberus/cupcake/`, and so on). That missed every
# spelling but the literal one, and it matched any checkout that merely
# lived in a directory called `cerberus`.
#
# An event that reaches cupcake without the annotation matches nothing here.
# The canary is what catches that: it goes through the same code as a real
# call, so a cerberus that stopped annotating fails its own health check.

# METADATA
# scope: package
# title: Guard self-protection (file-writing tools)
# custom:
#   severity: CRITICAL
#   routing:
#     required_events: ["PreToolUse"]
#     required_tools: ["Write", "Edit", "NotebookEdit"]
package cupcake.global.policies.cerberus.guard_self_protection

import rego.v1

halt contains decision if {
	count(input.cerberus.guard_paths) > 0
	decision := {
		"rule_id": "CERB-POL-004",
		"reason": "Blocked: writing to the guard's own files (cerberus's rules, policies, config or state, or a harness's hook configuration). Changing what the guard enforces, or whether it runs, is a human's call, not the agent's.",
		"severity": "CRITICAL",
	}
}
