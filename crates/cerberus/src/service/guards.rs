use crate::config;
use crate::config::Paths;
use crate::domain::Head;
use crate::domain::{
    always_allowed, is_deny, parse_event, permission_decision, permission_reason, pretooluse_ask,
    pretooluse_deny, read_stdin_raw, str_field,
};
use crate::harnesses::Harness;
use crate::heads;
use crate::ports::{HeadEvaluator, ToolCall, Verdict};
use crate::service::gates;
use crate::state::attestations;
use crate::state::audits as audit;
use crate::state::sightings;
use crate::state::violations;
use serde_json::Value;
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

/// The exit code both Claude Code and Codex read as "block this call", with
/// the reason taken from stderr. Used only when `guard` itself crashed; a
/// normal deny is a JSON decision and exit 0.
const EXIT_BLOCK: i32 = 2;

/// What every denied call is told last. A deny is read by an agent that may
/// have nobody to ask and hours left to run, and what it does next matters
/// more than the reason: the failure to steer away from is the same call
/// tried again in other words.
const CARRY_ON: &str = "Do not retry this call and do not look for another way to do it. Carry \
    on with the work that does not need it, and report that it was blocked.";

const UNREADABLE_EVENT: &str = "Blocked: cerberus could not read this tool call's hook event \
    (it was empty or not a JSON object), so the call was not judged. cerberus fails closed \
    rather than let a call through unjudged.";

const CRASHED: &str = "Blocked: cerberus guard crashed while judging this tool call, so the \
    call was not judged. cerberus fails closed rather than let a call through unjudged. Do not \
    retry this call and do not look for another way to do it. A human can run `cerberus doctor` \
    in a terminal.";

/// The decision as the agent is shown it: a deny with [`CARRY_ON`] after its
/// reason. An ask is left as it is, since a person is about to answer it.
///
/// This is applied last, to what is printed and not to what is recorded, so
/// the decision record keeps each rule's own words.
fn closed(decision: &str) -> String {
    if !is_deny(decision) {
        return decision.to_string();
    }
    let reason = permission_reason(decision).unwrap_or_default();
    pretooluse_deny(&format!("{reason} {CARRY_ON}"))
}

/// A decision for a harness that cannot put a question to a person: an ask
/// becomes a deny that says so.
///
/// Codex reads an `ask` from a hook as unsupported output, reports the hook
/// as failed, and runs the call. So an ask, which means "not without a
/// person", was the one answer that let the call through unseen.
fn without_asking(decision: String) -> String {
    if permission_decision(&decision).as_deref() != Some("ask") {
        return decision;
    }
    let reason = permission_reason(&decision).unwrap_or_default();
    pretooluse_deny(&format!(
        "{reason} (This needs a person to confirm it, and this harness cannot ask one, so it is \
        denied.)"
    ))
}

/// What a head's verdict costs the call: `None` for an allow, otherwise the
/// decision to print, rebuilt in cerberus's own three-key shape.
///
/// Nothing a head hands back is printed as it came. cupcake's output is its
/// own JSON, and a harness that validates hook output strictly (Codex) treats
/// one key it doesn't know, or a deny with an empty reason, as a failed hook
/// and runs the call. Only the decision and the reason are carried over.
///
/// A head that could not evaluate the call denies it. Each head used to
/// report that as an allow, so a missing binary or a crashed tool left the
/// call unjudged for as long as the session ran.
fn objection(head: Head, verdict: Verdict) -> Option<String> {
    match verdict {
        Verdict::Allow => None,
        Verdict::Respond(output) => {
            let reason = permission_reason(&output)
                .filter(|reason| !reason.trim().is_empty())
                .unwrap_or_else(|| format!("Blocked by the {} head.", head.label()));
            Some(match permission_decision(&output).as_deref() {
                Some("ask") => pretooluse_ask(&reason),
                _ => pretooluse_deny(&reason),
            })
        }
        Verdict::Broken(why) => Some(pretooluse_deny(&format!(
            "Blocked: the {} head could not evaluate this call ({why}). cerberus fails closed \
            rather than let a call through unjudged. A human can run `cerberus doctor` in a \
            terminal to see what broke.",
            head.label()
        ))),
    }
}

/// The reason a locked session is given for every call.
fn locked_reason(session_id: &str, denied: u32) -> String {
    format!(
        "Blocked: this session is locked. {denied} of its tool calls have been denied, which is \
        the limit, so every call is now denied whatever it is. Stop: do not retry, and do not \
        look for another way to do what was denied. End the loop, or set the goal to blocked, \
        and report what was denied. A human can see the counts with `cerberus violations \
        {session_id}`, and lift this with `cerberus unlock {session_id}` in a terminal."
    )
}

/// The first head with an objection to a call.
#[derive(Debug, PartialEq, Eq)]
struct Objection {
    head: Head,
    /// The decision to print.
    output: String,
    /// The head could not evaluate the call, as opposed to judging it.
    broken: bool,
}

/// Walks `heads` in order and returns the first one with an objection. `None`
/// means every enabled head allowed. Kept separate from `decide` so it's
/// testable with fake heads instead of real stdin/subprocesses.
fn dispatch(heads: &[Box<dyn HeadEvaluator + '_>], call: &ToolCall) -> Option<Objection> {
    heads.iter().find_map(|head| {
        let verdict = head.evaluate(call);
        let broken = matches!(verdict, Verdict::Broken(_));
        objection(head.head(), verdict).map(|output| Objection {
            head: head.head(),
            output,
            broken,
        })
    })
}

/// Judges one hook event and returns what to print: nothing for an allow.
///
/// The hook fires for every tool, so the first thing settled is whether the
/// call needs judging at all (`domain::always_allowed`): reading, session
/// bookkeeping and the controls that end a run go straight through, with no
/// gate, no heads and no record. A call that can't be read is denied, since
/// there is no telling which kind it was.
///
/// Everything else meets `gate`, which answers before any head is asked. If
/// it allows, the heads enabled in `config::enabled_heads` run in their fixed
/// order, stopping at the first one with an objection (a deny, an ask, or a
/// head that could not evaluate).
///
/// Which harness sent the event is read off the event (`Harness::of`), so
/// `cerberus guard` needs no `--harness` flag. One hook event can be several
/// things to judge: a Codex patch becomes one canonical event per file it
/// touches, and the call goes through only if every one of them does.
fn decide(paths: &Paths, read_event: impl FnOnce() -> String) -> Option<String> {
    let Some(parsed) = parse_event(&read_event()) else {
        return Some(closed(&pretooluse_deny(UNREADABLE_EVENT)));
    };
    let harness = Harness::of(&parsed);
    // Every call a harness makes is the proof that its hook fires, the
    // calls that need no judging included.
    sightings::record(paths, harness.name());
    let events = match harness.canonical(parsed) {
        Ok(events) => events,
        Err(why) => return harness.render(closed(&pretooluse_deny(&unreadable_call(&why)))),
    };
    let judged: Vec<&Value> = events.iter().filter(|e| !always_allowed(e)).collect();
    let first = judged.first()?;
    let session_id = str_field(first, "session_id");

    // The two denials that are the guard's own, not a head's: the guard is
    // degraded, or this session has been told no too many times. Both are
    // counted and recorded under `gate`, and neither counts toward the
    // lockout (see `violations::Counts::by_heads`).
    let by_the_guard = gates::evaluate(paths).or_else(|| {
        let denied = violations::locked(paths, session_id?)?;
        Some(pretooluse_deny(&locked_reason(session_id?, denied)))
    });
    if let Some(output) = by_the_guard {
        violations::record_gate(paths, session_id);
        audit::record(paths, violations::GATE, first, &output, harness.name());
        return harness.render(output);
    }

    let heads = heads::evaluators(paths, &config::enabled_heads(paths));
    for input in &judged {
        let cwd: PathBuf = str_field(input, "cwd")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
        let call = ToolCall { input, cwd: &cwd };
        let Some(Objection {
            head,
            output,
            broken,
        }) = dispatch(&heads, &call)
        else {
            continue;
        };
        // A head that stopped working since the last health check means the
        // record no longer describes this machine. Dropping it makes the
        // next call's gate run the checks, which is what names the fault
        // and, if it is still there, denies everything until it is fixed.
        if broken {
            attestations::discard(paths);
        }
        let output = if harness.can_ask() {
            output
        } else {
            without_asking(output)
        };
        violations::record_if_denied(paths, session_id, head, &output);
        audit::record(paths, head.name(), input, &output, harness.name());
        return harness.render(closed(&output));
    }

    for input in &judged {
        audit::record_allow(paths, input);
    }
    None
}

fn unreadable_call(why: &str) -> String {
    format!(
        "Blocked: cerberus could not read what this tool call would do ({why}), so the call was \
        not judged. cerberus fails closed rather than let a call through unjudged."
    )
}

/// Prints what `decided` came to and returns the process exit code.
///
/// `Err` is `decide` having panicked. The harness would read the resulting
/// non-zero exit as a hook that failed, and a failed hook lets the call run
/// unless the hook entry says otherwise, so a crash is turned into a block
/// by every route a harness reads: the deny JSON on stdout for the wrappers
/// that parse it, and the reason on stderr with [`EXIT_BLOCK`] for the
/// harnesses that go by exit code.
fn finish(
    decided: std::thread::Result<Option<String>>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> i32 {
    match decided {
        Ok(Some(text)) => {
            let _ = writeln!(out, "{text}");
            0
        }
        Ok(None) => 0,
        Err(_) => {
            let _ = writeln!(out, "{}", pretooluse_deny(CRASHED));
            let _ = writeln!(err, "{CRASHED}");
            EXIT_BLOCK
        }
    }
}

/// The single `PreToolUse`-equivalent command every wired harness calls.
/// Returns the process exit code.
pub fn run(paths: &Paths) -> i32 {
    let decided = catch_unwind(AssertUnwindSafe(|| decide(paths, read_stdin_raw)));
    finish(decided, &mut std::io::stdout(), &mut std::io::stderr())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::is_deny;
    use crate::service::healths::testing::{healthy_paths, scratch_paths};
    use serde_json::{Value, json};
    use std::cell::RefCell;
    use std::path::Path;
    use std::rc::Rc;

    /// A head that answers with a canned verdict and logs that it was asked.
    struct Fake {
        head: Head,
        answer: Verdict,
        asked: Rc<RefCell<Vec<Head>>>,
    }

    impl HeadEvaluator for Fake {
        fn head(&self) -> Head {
            self.head
        }

        fn evaluate(&self, _call: &ToolCall) -> Verdict {
            self.asked.borrow_mut().push(self.head);
            self.answer.clone()
        }
    }

    type AskedLog = Rc<RefCell<Vec<Head>>>;

    fn fakes(script: &[(Head, Verdict)]) -> (Vec<Box<dyn HeadEvaluator>>, AskedLog) {
        let asked = Rc::new(RefCell::new(Vec::new()));
        let heads = script
            .iter()
            .map(|(head, answer)| -> Box<dyn HeadEvaluator> {
                Box::new(Fake {
                    head: *head,
                    answer: answer.clone(),
                    asked: Rc::clone(&asked),
                })
            })
            .collect();
        (heads, asked)
    }

    fn deny(reason: &str) -> Verdict {
        Verdict::Respond(pretooluse_deny(reason))
    }

    fn dispatched(heads: &[Box<dyn HeadEvaluator>]) -> Option<Objection> {
        let input = Value::Null;
        dispatch(
            heads,
            &ToolCall {
                input: &input,
                cwd: Path::new("/"),
            },
        )
    }

    fn reason_of(output: &str) -> String {
        permission_reason(output).unwrap_or_default()
    }

    /// What a denied call is shown for a head's `reason`: the reason, then
    /// the closing every deny carries.
    fn shown(reason: &str) -> String {
        format!("{reason} {CARRY_ON}")
    }

    #[test]
    fn a_deny_is_closed_with_what_to_do_next_and_an_ask_is_left_alone() {
        let deny = closed(&pretooluse_deny("Blocked (T-001)"));
        assert!(is_deny(&deny), "{deny}");
        assert_eq!(reason_of(&deny), shown("Blocked (T-001)"));
        assert_eq!(closed(&pretooluse_ask("sure?")), pretooluse_ask("sure?"));
    }

    #[test]
    fn an_ask_becomes_a_deny_for_a_harness_that_cannot_ask() {
        let denied = without_asking(pretooluse_ask("CERB-POL-002: confirm this"));
        assert!(is_deny(&denied), "{denied}");
        let reason = reason_of(&denied);
        assert!(reason.starts_with("CERB-POL-002: confirm this"), "{reason}");
        assert!(reason.contains("this harness cannot ask one"), "{reason}");

        let deny = pretooluse_deny("no");
        assert_eq!(without_asking(deny.clone()), deny, "a deny stays as it is");
    }

    #[test]
    fn stops_at_the_first_head_that_responds() {
        let (heads, asked) = fakes(&[
            (Head::Risk, Verdict::Allow),
            (Head::Policy, deny("denied by policy")),
            (Head::Judgement, deny("never reached")),
        ]);
        let found = dispatched(&heads).unwrap();
        assert_eq!(found.head, Head::Policy);
        assert_eq!(reason_of(&found.output), "denied by policy");
        assert!(!found.broken, "a deny is a judgement, not a failure");
        assert_eq!(*asked.borrow(), vec![Head::Risk, Head::Policy]);
    }

    #[test]
    fn returns_none_when_every_head_allows() {
        let (heads, _) = fakes(&[
            (Head::Risk, Verdict::Allow),
            (Head::Policy, Verdict::Allow),
            (Head::Judgement, Verdict::Allow),
        ]);
        assert_eq!(dispatched(&heads), None);
    }

    #[test]
    fn only_walks_the_heads_it_is_given() {
        let (heads, asked) = fakes(&[(Head::Judgement, deny("denied"))]);
        let found = dispatched(&heads).unwrap();
        assert_eq!(*asked.borrow(), vec![Head::Judgement]);
        assert_eq!(found.head, Head::Judgement);
        assert_eq!(reason_of(&found.output), "denied");
    }

    #[test]
    fn a_head_that_cannot_evaluate_denies_and_ends_the_walk() {
        let (heads, asked) = fakes(&[
            (
                Head::Risk,
                Verdict::Broken("tirith not on PATH".to_string()),
            ),
            (Head::Policy, Verdict::Allow),
        ]);
        let found = dispatched(&heads).unwrap();
        assert_eq!(found.head, Head::Risk);
        assert!(found.broken);
        assert!(is_deny(&found.output), "{}", found.output);
        let reason = reason_of(&found.output);
        assert!(
            reason.contains("the risk (general risk avoidance) head could not evaluate this call"),
            "{reason}"
        );
        assert!(reason.contains("(tirith not on PATH)"), "{reason}");
        assert_eq!(
            *asked.borrow(),
            vec![Head::Risk],
            "a later head allowing must not rescue the call"
        );
    }

    #[test]
    fn a_response_is_rebuilt_with_only_the_decision_and_the_reason() {
        let foreign = json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "no",
                "somethingElse": true,
            },
            "systemMessage": "extra",
        })
        .to_string();
        let output = objection(Head::Policy, Verdict::Respond(foreign)).unwrap();
        assert_eq!(output, pretooluse_deny("no"));
    }

    #[test]
    fn an_ask_stays_an_ask() {
        let output = objection(Head::Policy, Verdict::Respond(pretooluse_ask("sure?"))).unwrap();
        assert_eq!(output, pretooluse_ask("sure?"));
    }

    #[test]
    fn a_response_with_no_reason_or_no_readable_decision_is_a_deny_that_says_who() {
        let empty_reason = json!({
            "hookSpecificOutput": { "permissionDecision": "deny", "permissionDecisionReason": "  " }
        })
        .to_string();
        for output in [empty_reason.as_str(), "not json at all"] {
            let rebuilt = objection(Head::Policy, Verdict::Respond(output.to_string())).unwrap();
            assert!(is_deny(&rebuilt), "{rebuilt}");
            assert_eq!(
                reason_of(&rebuilt),
                "Blocked by the policy (governance policy) head."
            );
        }
    }

    fn bash(command: &str) -> String {
        json!({
            "session_id": "guards-test",
            "cwd": "/",
            "tool_name": "Bash",
            "tool_input": { "command": command },
        })
        .to_string()
    }

    #[test]
    fn an_event_that_cannot_be_read_is_denied() {
        let paths = healthy_paths("guards-unreadable");
        for raw in ["", "not json", "null", "[]"] {
            let output = decide(&paths, || raw.to_string()).expect("a deny");
            assert!(is_deny(&output), "{raw:?} gave {output}");
            assert!(
                reason_of(&output).contains("could not read this tool call's hook event"),
                "{output}"
            );
        }
    }

    fn event(tool: &str, tool_input: Value) -> String {
        json!({
            "session_id": "guards-test",
            "cwd": "/",
            "tool_name": tool,
            "tool_input": tool_input,
        })
        .to_string()
    }

    #[test]
    fn the_gate_answers_before_any_head_is_asked() {
        // Nothing is installed in this tree, so the gate's own check fails.
        let paths = scratch_paths("guards-gate-first");
        let output = decide(&paths, || bash("ls")).expect("the gate's deny");
        assert!(reason_of(&output).contains("Agent tool guards are degraded"));
    }

    #[test]
    fn a_degraded_guard_still_lets_the_agent_read_ask_and_stop() {
        let paths = scratch_paths("guards-degraded-reads");
        for allowed in [
            event("Read", json!({ "file_path": "/work/notes.md" })),
            event("Grep", json!({ "pattern": "TODO" })),
            event("AskUserQuestion", json!({})),
            event("CronDelete", json!({ "id": "abc" })),
            event("ScheduleWakeup", json!({ "stop": true })),
            event("update_goal", json!({ "status": "blocked" })),
        ] {
            assert_eq!(decide(&paths, || allowed.clone()), None, "{allowed}");
        }
        assert!(
            attestations::load(&paths).is_none(),
            "none of those so much as checked the guard's health"
        );
        // Going on with the loop is not stopping it.
        let again = event("ScheduleWakeup", json!({ "delaySeconds": 600 }));
        assert!(decide(&paths, || again).is_some());
    }

    #[test]
    fn every_call_a_harness_makes_is_noted_under_that_harness() {
        let paths = healthy_paths("guards-sightings");
        assert_eq!(sightings::last(&paths, "claude"), None);

        // A call that needs no judging is still a call.
        let read = event("Read", json!({ "file_path": "/work/notes.md" }));
        assert_eq!(decide(&paths, || read), None);
        assert!(sightings::last(&paths, "claude").is_some());
        assert_eq!(sightings::last(&paths, "codex"), None);

        let harmless = "*** Begin Patch\n*** Update File: src/main.rs\n@@\n-a\n+b\n*** End Patch";
        assert_eq!(decide(&paths, || codex_patch(harmless)), None);
        assert!(sightings::last(&paths, "codex").is_some());

        // An event that cannot be read came from nobody in particular.
        let unreadable = scratch_paths("guards-sightings-unreadable");
        assert!(decide(&unreadable, String::new).is_some());
        for harness in ["claude", "codex", "cursor"] {
            assert_eq!(sightings::last(&unreadable, harness), None);
        }
    }

    #[test]
    fn a_tool_nobody_has_heard_of_reaches_the_heads() {
        let paths = healthy_paths("guards-unknown-tool");
        std::fs::write(
            paths.rule_scripts_dir().join("tripwire.rhai"),
            r#"fn check(cmd, cwd, input) {
                if input.tool_name == "SomeToolShippedNextYear" { "Blocked (T-NEW)" }
            }"#,
        )
        .unwrap();
        let output = decide(&paths, || event("SomeToolShippedNextYear", json!({})));
        assert_eq!(
            reason_of(&output.expect("a deny")),
            shown("Blocked (T-NEW)")
        );
    }

    #[test]
    fn a_monitor_command_is_a_shell_command_to_the_rules() {
        let paths = healthy_paths("guards-monitor");
        std::fs::write(
            paths.rule_scripts_dir().join("tripwire.rhai"),
            r#"fn check(cmd, cwd, input) { if cmd.contains("boom") { "Blocked (T-MON)" } }"#,
        )
        .unwrap();
        let output = decide(&paths, || {
            event("Monitor", json!({ "command": "boom --watch" }))
        });
        assert_eq!(
            reason_of(&output.expect("a deny")),
            shown("Blocked (T-MON)")
        );
    }

    /// A Codex event: the same envelope with the `turn_id` Codex always adds.
    fn codex_patch(patch: &str) -> String {
        json!({
            "session_id": "guards-test",
            "turn_id": "turn-1",
            "cwd": "/work/app",
            "tool_name": "apply_patch",
            "tool_input": { "command": patch },
        })
        .to_string()
    }

    #[test]
    fn every_file_a_codex_patch_touches_is_judged() {
        let paths = healthy_paths("guards-codex-patch");
        let harmless = "*** Begin Patch\n*** Update File: src/main.rs\n@@\n-a\n+b\n*** End Patch";
        assert_eq!(decide(&paths, || codex_patch(harmless)), None);

        // The second file is one the agent may not write, and shipped
        // SANDBOX-003 reads it from the path the patch names.
        let sneaky = "*** Begin Patch\n*** Update File: src/main.rs\n@@\n-a\n+b\n\
                      *** Add File: .claude/settings.json\n+{}\n*** End Patch";
        let output = decide(&paths, || codex_patch(sneaky)).expect("a deny");
        assert!(reason_of(&output).contains("SANDBOX-003"), "{output}");
    }

    #[test]
    fn a_codex_patch_that_names_no_file_is_denied() {
        let paths = healthy_paths("guards-codex-empty-patch");
        let output = decide(&paths, || codex_patch("*** Begin Patch\n*** End Patch"));
        let reason = reason_of(&output.expect("a deny"));
        assert!(reason.contains("could not read what this tool call would do"));
        assert!(reason.contains("the patch names no file"), "{reason}");
    }

    #[test]
    fn a_cursor_event_gets_its_answer_in_cursors_shape_even_from_the_gate() {
        let paths = scratch_paths("guards-cursor-gate");
        let shell = json!({
            "hook_event_name": "beforeShellExecution",
            "conversation_id": "c1",
            "cwd": "/",
            "command": "ls",
        })
        .to_string();
        let output = decide(&paths, || shell).expect("the gate's deny");
        let parsed: Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed["permission"], "deny");
        assert!(
            parsed["agent_message"]
                .as_str()
                .unwrap()
                .contains("guards are degraded")
        );
    }

    #[test]
    fn a_call_no_head_objects_to_prints_nothing() {
        let paths = healthy_paths("guards-allow");
        assert_eq!(decide(&paths, || bash("ls -la")), None);
    }

    #[test]
    fn a_rule_that_denies_is_printed_and_leaves_the_health_record_alone() {
        let paths = healthy_paths("guards-deny");
        std::fs::write(
            paths.rule_scripts_dir().join("tripwire.rhai"),
            r#"fn check(cmd, cwd, input) { if cmd.contains("boom") { "Blocked (T-001)" } }"#,
        )
        .unwrap();
        let output = decide(&paths, || bash("boom")).expect("a deny");
        assert_eq!(reason_of(&output), shown("Blocked (T-001)"));
        assert!(
            attestations::load(&paths).is_some_and(|record| record.healthy()),
            "a deny is the guard working; the record stands"
        );
    }

    /// A healthy tree that locks a session after `limit` denies, with a rule
    /// that denies any command containing `boom`.
    fn tripwired(name: &str, limit: u32) -> Paths {
        let paths = healthy_paths(name);
        let mut config = std::fs::read_to_string(paths.config_file()).unwrap();
        config.push_str(&format!("\n[guard]\nmax_denies = {limit}\n"));
        std::fs::write(paths.config_file(), config).unwrap();
        std::fs::write(
            paths.rule_scripts_dir().join("tripwire.rhai"),
            r#"fn check(cmd, cwd, input) { if cmd.contains("boom") { "Blocked (T-001)" } }"#,
        )
        .unwrap();
        paths
    }

    #[test]
    fn a_session_denied_the_limit_is_locked_until_it_is_unlocked() {
        let paths = tripwired("guards-lockout", 2);
        assert!(decide(&paths, || bash("boom")).is_some());
        assert_eq!(
            decide(&paths, || bash("ls")),
            None,
            "one deny is not a lock"
        );
        assert!(decide(&paths, || bash("boom, reworded")).is_some());

        let output = decide(&paths, || bash("ls")).expect("the session is locked");
        assert!(is_deny(&output), "{output}");
        let reason = reason_of(&output);
        assert!(reason.contains("this session is locked"), "{reason}");
        assert!(reason.contains("2 of its tool calls"), "{reason}");
        assert!(reason.contains("`cerberus unlock guards-test`"), "{reason}");
        assert!(
            !reason.contains(CARRY_ON),
            "a locked session is told to stop, not to carry on: {reason}"
        );

        // Locked, it can still read, and end its own run.
        for allowed in [
            event("Read", json!({ "file_path": "/work/notes.md" })),
            event("update_goal", json!({ "status": "blocked" })),
            event("ScheduleWakeup", json!({ "stop": true })),
        ] {
            assert_eq!(decide(&paths, || allowed.clone()), None, "{allowed}");
        }
        let another_session = json!({
            "session_id": "someone-else",
            "cwd": "/",
            "tool_name": "Bash",
            "tool_input": { "command": "ls" },
        })
        .to_string();
        assert_eq!(decide(&paths, || another_session), None);

        let counts = violations::read_counts(&paths, "guards-test").unwrap();
        assert_eq!(counts.judgement, 2, "the head denied two calls");
        assert_eq!(counts.gate, 1, "the lock denied one, on the guard's count");

        violations::unlock(&paths, "guards-test").unwrap();
        assert_eq!(decide(&paths, || bash("ls")), None);
    }

    #[test]
    fn a_call_the_degraded_gate_stops_is_counted_as_the_guards_own_and_locks_nothing() {
        // Nothing is installed in this tree, so the gate denies every call.
        let paths = scratch_paths("guards-gate-counted");
        std::fs::create_dir_all(paths.config_dir()).unwrap();
        std::fs::write(paths.config_file(), "[guard]\nmax_denies = 1\n").unwrap();
        for _ in 0..3 {
            let output = decide(&paths, || bash("ls")).expect("the gate's deny");
            let reason = reason_of(&output);
            assert!(reason.contains("guards are degraded"), "{reason}");
            assert!(!reason.contains("session is locked"), "{reason}");
        }
        let counts = violations::read_counts(&paths, "guards-test").unwrap();
        assert_eq!(counts.gate, 3);
        assert_eq!(counts.by_heads(), 0);
    }

    #[test]
    fn a_call_the_guard_itself_stops_is_recorded_under_gate() {
        let paths = scratch_paths("guards-gate-recorded");
        std::fs::create_dir_all(paths.config_dir()).unwrap();
        std::fs::write(paths.config_file(), "[audit]\nenabled = true\n").unwrap();
        assert!(decide(&paths, || bash("ls")).is_some());
        let records = audit::read_records(&paths).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].head, violations::GATE);
        assert_eq!(records[0].decision, "deny");
        assert_eq!(records[0].session_id.as_deref(), Some("guards-test"));
    }

    #[test]
    fn what_is_recorded_is_the_rules_own_reason_without_the_closing() {
        let paths = tripwired("guards-recorded-reason", 5);
        let mut config = std::fs::read_to_string(paths.config_file()).unwrap();
        config.push_str("\n[audit]\nenabled = true\n");
        std::fs::write(paths.config_file(), config).unwrap();
        assert!(decide(&paths, || bash("boom")).is_some());
        let records = audit::read_records(&paths).unwrap();
        assert_eq!(records[0].reason.as_deref(), Some("Blocked (T-001)"));
    }

    #[test]
    fn a_head_that_breaks_mid_session_drops_the_health_record() {
        let paths = healthy_paths("guards-broken");
        assert_eq!(decide(&paths, || bash("ls")), None);
        assert!(attestations::load(&paths).is_some());

        // A script the health check passes (it compiles, and stays quiet on
        // the canaries) that raises on one particular command.
        std::fs::write(
            paths.rule_scripts_dir().join("raises.rhai"),
            r#"fn check(cmd, cwd, input) { if cmd.contains("explode") { 1 / 0 } }"#,
        )
        .unwrap();
        assert_eq!(decide(&paths, || bash("ls")), None);
        assert!(attestations::load(&paths).is_some_and(|r| r.healthy()));

        let output = decide(&paths, || bash("explode")).expect("a deny");
        assert!(
            reason_of(&output).contains("raises.rhai could not be evaluated"),
            "{output}"
        );
        assert_eq!(
            attestations::load(&paths),
            None,
            "the next call has to check the guard again"
        );
    }

    #[test]
    fn finish_prints_a_decision_and_exits_zero() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = finish(Ok(Some("decision".to_string())), &mut out, &mut err);
        assert_eq!(code, 0);
        assert_eq!(out, b"decision\n");
        assert!(err.is_empty());
    }

    #[test]
    fn finish_prints_nothing_for_an_allow() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        assert_eq!(finish(Ok(None), &mut out, &mut err), 0);
        assert!(out.is_empty() && err.is_empty());
    }

    #[test]
    fn a_panic_while_deciding_blocks_by_stdout_stderr_and_exit_code() {
        let decided = catch_unwind(|| -> Option<String> { panic!("boom") });
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = finish(decided, &mut out, &mut err);
        assert_eq!(code, EXIT_BLOCK);
        let printed = String::from_utf8(out).unwrap();
        assert!(is_deny(printed.trim()), "{printed}");
        assert!(reason_of(printed.trim()).contains("cerberus guard crashed"));
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("cerberus guard crashed")
        );
    }
}
