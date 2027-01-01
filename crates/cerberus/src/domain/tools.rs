//! Which tool calls `guard` judges.
//!
//! The hook used to be wired to a list of tool names, the ones known to
//! change something. Every tool a harness added after that list was written
//! went straight past the guard: it was not on the list, so the hook never
//! fired. The hook now matches every tool, and the list kept here is the
//! other one, of tools known to be harmless. A tool that is on neither list
//! is judged, which is the safe way for a list to go stale.

use serde_json::Value;

use super::events::tool_name;

/// Tools that only read local state or manage the session's own
/// bookkeeping. They change nothing outside the session and reach nothing
/// over the network, so judging them would cost a policy evaluation per
/// file read and buy nothing.
///
/// They are also what a degraded guard must leave working: the agent has to
/// be able to read enough to explain what broke, and to ask its person.
const READ_ONLY: [&str; 17] = [
    "Read",
    "Grep",
    "Glob",
    "LS",
    "LSP",
    "NotebookRead",
    "TodoWrite",
    "TaskCreate",
    "TaskGet",
    "TaskList",
    "TaskUpdate",
    "TaskOutput",
    "ToolSearch",
    "AskUserQuestion",
    "EnterPlanMode",
    "ExitPlanMode",
    "CronList",
];

/// Codex's counterparts to [`READ_ONLY`]: the plan it keeps for the session,
/// and reading the goal it was given.
const CODEX_READ_ONLY: [&str; 2] = ["update_plan", "get_goal"];

/// Tools that end work rather than start it: cancelling a scheduled task,
/// stopping a background one, and Codex's goal update, which can only mark a
/// goal complete, blocked or paused.
///
/// These have to stay usable when every other call is denied. A loop whose
/// guard is degraded, or whose session is locked, must still be able to stop
/// itself; if the guard blocked the call that ends the loop, the loop would
/// keep waking up into the same wall.
const STOP_CONTROLS: [&str; 4] = ["CronDelete", "TaskStop", "KillShell", "update_goal"];

/// The tool that schedules a self-paced loop's next wakeup, and ends the
/// loop when called with `stop: true`. Only the second is a stop control.
const SCHEDULE_WAKEUP: &str = "ScheduleWakeup";

/// True for a call `guard` lets through without judging it: no gate, no
/// heads, no record. Everything else is judged, including a tool this has
/// never heard of and an event with no `tool_name` at all.
pub fn always_allowed(event: &Value) -> bool {
    let Some(tool) = tool_name(event) else {
        return false;
    };
    if tool == SCHEDULE_WAKEUP {
        return event
            .get("tool_input")
            .and_then(|input| input.get("stop"))
            .and_then(Value::as_bool)
            == Some(true);
    }
    READ_ONLY.contains(&tool) || CODEX_READ_ONLY.contains(&tool) || STOP_CONTROLS.contains(&tool)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(tool: &str) -> Value {
        json!({ "tool_name": tool, "tool_input": {} })
    }

    #[test]
    fn reading_and_session_bookkeeping_are_let_through() {
        for tool in READ_ONLY.iter().chain(&CODEX_READ_ONLY) {
            assert!(always_allowed(&call(tool)), "{tool}");
        }
    }

    #[test]
    fn the_controls_that_end_a_run_are_let_through() {
        for tool in STOP_CONTROLS {
            assert!(always_allowed(&call(tool)), "{tool}");
        }
    }

    #[test]
    fn scheduling_a_wakeup_is_judged_and_stopping_the_loop_is_not() {
        let stop = json!({ "tool_name": "ScheduleWakeup", "tool_input": { "stop": true } });
        assert!(always_allowed(&stop));

        let again = json!({
            "tool_name": "ScheduleWakeup",
            "tool_input": { "delaySeconds": 600, "prompt": "keep going" },
        });
        assert!(!always_allowed(&again));
        for not_a_stop in [json!(false), json!("true"), json!(null), json!(1)] {
            let event =
                json!({ "tool_name": "ScheduleWakeup", "tool_input": { "stop": not_a_stop } });
            assert!(!always_allowed(&event), "{event}");
        }
        assert!(!always_allowed(&json!({ "tool_name": "ScheduleWakeup" })));
    }

    #[test]
    fn everything_that_acts_is_judged() {
        for tool in [
            "Bash",
            "Monitor",
            "PowerShell",
            "Write",
            "Edit",
            "NotebookEdit",
            "WebFetch",
            "WebSearch",
            "Agent",
            "Skill",
            "Workflow",
            "SendMessage",
            "REPL",
            "CronCreate",
            "RemoteTrigger",
            "mcp__github__create_issue",
            "apply_patch",
            "create_goal",
            "spawn_agent",
        ] {
            assert!(!always_allowed(&call(tool)), "{tool}");
        }
    }

    #[test]
    fn a_tool_nobody_has_heard_of_is_judged() {
        assert!(!always_allowed(&call("SomeToolShippedNextYear")));
        // Names are matched whole and by case: nothing is let through for
        // resembling a read-only tool.
        for near_miss in ["read", "Reader", "ReadWrite", "mcp__x__Read", " Read"] {
            assert!(!always_allowed(&call(near_miss)), "{near_miss:?}");
        }
    }

    #[test]
    fn an_event_with_no_tool_name_is_judged() {
        assert!(!always_allowed(
            &json!({ "tool_input": { "command": "ls" } })
        ));
        assert!(!always_allowed(&json!({ "tool_name": "" })));
        assert!(!always_allowed(&json!({})));
    }
}
