use crate::config;
use crate::config::Paths;
use crate::domain::Head;
use crate::domain::{
    always_allowed, parse_event, permission_decision, permission_reason, pretooluse_ask,
    pretooluse_deny, read_stdin_raw, str_field,
};
use crate::harnesses::Harness;
use crate::heads;
use crate::ports::{HeadEvaluator, ToolCall, Verdict};
use crate::service::gates;
use crate::state::attestations;
use crate::state::audits as audit;
use crate::state::violations;
use serde_json::Value;
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

/// The exit code both Claude Code and Codex read as "block this call", with
/// the reason taken from stderr. Used only when `guard` itself crashed; a
/// normal deny is a JSON decision and exit 0.
const EXIT_BLOCK: i32 = 2;

const UNREADABLE_EVENT: &str = "Blocked: cerberus could not read this tool call's hook event \
    (it was empty or not a JSON object), so the call was not judged. cerberus fails closed \
    rather than let a call through unjudged. Do not retry it or work around it.";

const CRASHED: &str = "Blocked: cerberus guard crashed while judging this tool call, so the \
    call was not judged. cerberus fails closed rather than let a call through unjudged. Do not \
    retry it or work around it; a human can run `cerberus doctor` in a terminal.";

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
            rather than let a call through unjudged. Do not retry it or work around it; a human \
            can run `cerberus doctor` in a terminal to see what broke.",
            head.label()
        ))),
    }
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
        return Some(pretooluse_deny(UNREADABLE_EVENT));
    };
    let harness = Harness::of(&parsed);
    let events = match harness.canonical(parsed) {
        Ok(events) => events,
        Err(why) => return harness.render(pretooluse_deny(&unreadable_call(&why))),
    };
    let judged: Vec<&Value> = events.iter().filter(|e| !always_allowed(e)).collect();
    if judged.is_empty() {
        return None;
    }

    if let Some(output) = gates::evaluate(paths) {
        return harness.render(output);
    }

    let heads = heads::evaluators(paths, &config::enabled_heads(paths));
    for input in &judged {
        let cwd: PathBuf = str_field(input, "cwd")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
        // What cupcake is handed is the canonical event, the only shape
        // cerberus's own Rego policies (and cupcake's `--harness claude`
        // store) understand.
        let call = ToolCall {
            input,
            raw: &input.to_string(),
            cwd: &cwd,
        };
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
        violations::record_if_denied(paths, str_field(input, "session_id"), head, &output);
        audit::record(paths, head, input, &output, harness.name());
        return harness.render(output);
    }

    for input in &judged {
        audit::record_allow(paths, input);
    }
    None
}

fn unreadable_call(why: &str) -> String {
    format!(
        "Blocked: cerberus could not read what this tool call would do ({why}), so the call was \
        not judged. cerberus fails closed rather than let a call through unjudged. Do not retry \
        it or work around it."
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
                raw: "",
                cwd: Path::new("/"),
            },
        )
    }

    fn reason_of(output: &str) -> String {
        permission_reason(output).unwrap_or_default()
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
        assert_eq!(reason_of(&output.expect("a deny")), "Blocked (T-NEW)");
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
        assert_eq!(reason_of(&output.expect("a deny")), "Blocked (T-MON)");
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
        assert_eq!(reason_of(&output), "Blocked (T-001)");
        assert!(
            attestations::load(&paths).is_some_and(|record| record.healthy()),
            "a deny is the guard working; the record stands"
        );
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
