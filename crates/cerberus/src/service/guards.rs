use crate::config;
use crate::config::Paths;
use crate::domain::Head;
use crate::domain::{
    parse_event, permission_decision, permission_reason, pretooluse_ask, pretooluse_deny,
    read_stdin_raw, str_field,
};
use crate::harnesses::cursor;
use crate::heads;
use crate::ports::{HeadEvaluator, ToolCall, Verdict};
use crate::service::gates;
use crate::state::audits as audit;
use crate::state::violations;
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

/// Walks `heads` in order and returns the first one with an objection, along
/// with the decision to print. `None` means every enabled head allowed. Kept
/// separate from `decide` so it's testable with fake heads instead of real
/// stdin/subprocesses.
fn dispatch(heads: &[Box<dyn HeadEvaluator + '_>], call: &ToolCall) -> Option<(Head, String)> {
    heads.iter().find_map(|head| {
        objection(head.head(), head.evaluate(call)).map(|output| (head.head(), output))
    })
}

/// Judges one hook event and returns what to print: nothing for an allow.
///
/// `gate` runs first, unconditionally, and before the event is read; if it
/// allows, the heads enabled in `config::enabled_heads` run in their fixed
/// order, stopping at the first one with an objection (a deny, an ask, or a
/// head that could not evaluate).
///
/// Cursor's payload shape differs enough from Claude/Codex's that it needs
/// translating into their shared envelope before anything downstream sees
/// it (`harness::cursor::to_canonical`). Every other harness takes today's
/// path completely unchanged, including Codex, whose shape already
/// matches Claude's byte-for-byte. Dispatch is self-describing from the
/// payload's own `hook_event_name`, so `cerberus guard` needs no
/// `--harness` flag: the identical command line works verbatim in every
/// harness's hook config.
fn decide(paths: &Paths, read_event: impl FnOnce() -> String) -> Option<String> {
    if let Some(output) = gates::evaluate(&paths.degraded_sentinel()) {
        return Some(output);
    }

    let raw = read_event();
    let Some(parsed) = parse_event(&raw) else {
        return Some(pretooluse_deny(UNREADABLE_EVENT));
    };

    let canonical = cursor::to_canonical(&parsed);
    let is_cursor = canonical.is_some();
    let input = canonical.unwrap_or(parsed);
    // cupcake forwards its input verbatim; for a translated payload
    // "verbatim" has to mean the canonical envelope, since that's the only
    // shape cerberus's own Rego policies (and cupcake's `--harness claude`
    // store) understand.
    let raw_for_policy = if is_cursor { input.to_string() } else { raw };

    let cwd: PathBuf = str_field(&input, "cwd")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
    let session_id = str_field(&input, "session_id");

    let heads = heads::evaluators(paths, &config::enabled_heads(paths));
    let call = ToolCall {
        input: &input,
        raw: &raw_for_policy,
        cwd: &cwd,
    };
    let Some((head, output)) = dispatch(&heads, &call) else {
        audit::record_allow(paths, &input);
        return None;
    };

    violations::record_if_denied(paths, session_id, head, &output);
    audit::record(paths, head, &input, &output, is_cursor);
    if is_cursor {
        cursor::from_decision(&output)
    } else {
        Some(output)
    }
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

    fn dispatched(heads: &[Box<dyn HeadEvaluator>]) -> Option<(Head, String)> {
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
        let (head, output) = dispatched(&heads).unwrap();
        assert_eq!(head, Head::Policy);
        assert_eq!(reason_of(&output), "denied by policy");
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
        let (head, output) = dispatched(&heads).unwrap();
        assert_eq!(*asked.borrow(), vec![Head::Judgement]);
        assert_eq!(head, Head::Judgement);
        assert_eq!(reason_of(&output), "denied");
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
        let (head, output) = dispatched(&heads).unwrap();
        assert_eq!(head, Head::Risk);
        assert!(is_deny(&output), "{output}");
        let reason = reason_of(&output);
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

    fn scratch_paths(name: &str) -> Paths {
        let root = std::env::temp_dir().join(format!(
            "cerberus-guards-test-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        Paths {
            state_home: root.join("state"),
            data_home: root.join("data"),
            config_home: root.join("config"),
            cache_home: root.join("cache"),
            home: root.join("home"),
        }
    }

    #[test]
    fn an_event_that_cannot_be_read_is_denied() {
        let paths = scratch_paths("unreadable");
        for raw in ["", "not json", "null", "[]"] {
            let output = decide(&paths, || raw.to_string()).expect("a deny");
            assert!(is_deny(&output), "{raw:?} gave {output}");
            assert!(
                reason_of(&output).contains("could not read this tool call's hook event"),
                "{output}"
            );
        }
    }

    #[test]
    fn the_gate_answers_before_the_event_is_read() {
        let paths = scratch_paths("gate-first");
        let sentinel = paths.degraded_sentinel();
        std::fs::create_dir_all(sentinel.parent().unwrap()).unwrap();
        std::fs::write(&sentinel, "tirith not on PATH").unwrap();
        let output = decide(&paths, || {
            panic!("the event must not be read while degraded")
        })
        .expect("the gate's deny");
        assert!(reason_of(&output).contains("Cause: tirith not on PATH."));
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
