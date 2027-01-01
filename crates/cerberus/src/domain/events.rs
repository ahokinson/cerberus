use serde_json::Value;
use std::io::Read;

/// Reads stdin to a raw string. `guard` needs this form (not just parsed
/// JSON) because `policy::evaluate` forwards the hook event to the
/// `cupcake` subprocess verbatim rather than re-serializing it.
pub fn read_stdin_raw() -> String {
    let mut buf = String::new();
    let _ = std::io::stdin().read_to_string(&mut buf);
    buf
}

/// Parses a raw hook event. Every harness sends a JSON object, so anything
/// else (empty input, text that isn't JSON, a bare string or array) is
/// `None`: there is no event to judge.
///
/// This used to hand back `Value::Null` for bad input, which every head then
/// read as an event with no fields and allowed. A call `guard` can't read is
/// not a call it has looked at.
pub fn parse_event(raw: &str) -> Option<Value> {
    serde_json::from_str::<Value>(raw)
        .ok()
        .filter(Value::is_object)
}

pub fn str_field<'a>(input: &'a Value, field: &str) -> Option<&'a str> {
    input
        .get(field)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

pub fn tool_input_command(input: &Value) -> Option<&str> {
    input
        .get("tool_input")
        .and_then(|t| t.get("command"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// The tool this hook event is about, e.g. `"Bash"`, `"Write"`,
/// `"mcp__foo__bar"`. cerberus is wired to more than Bash now, so heads that
/// only make sense for one tool have to say so rather than inferring it from
/// which `tool_input` fields happen to be present.
pub fn tool_name(input: &Value) -> Option<&str> {
    str_field(input, "tool_name")
}

/// The tools whose `tool_input.command` is a command line a shell runs.
/// `Monitor` starts a background command and streams its output back; the
/// command is as much a shell command as one the Bash tool runs, and used to
/// reach the heads as a call with nothing to scan.
const SHELL_TOOLS: [&str; 2] = ["Bash", "Monitor"];

/// `tool_input.command`, but only for a tool that hands it to a shell.
///
/// The `tool_name` gate is not cosmetic. An MCP tool may carry its own
/// `tool_input.command` meaning something entirely non-shell (`"deploy"`,
/// say); handing that to tirith's command-pattern scanner or to
/// `shell::tokenize` would invent findings out of a string that was never a
/// shell command. A missing `tool_name` is treated as a shell call so
/// hand-fed events and the synthetic health canaries keep working.
pub fn shell_command(input: &Value) -> Option<&str> {
    match tool_name(input) {
        None => tool_input_command(input),
        Some(tool) if SHELL_TOOLS.contains(&tool) => tool_input_command(input),
        Some(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_event_accepts_only_a_json_object() {
        assert_eq!(
            parse_event(r#"{"tool_name":"Bash"}"#),
            Some(json!({ "tool_name": "Bash" }))
        );
        assert_eq!(parse_event("{}"), Some(json!({})));
        for not_an_event in [
            "", "   ", "not json", "null", "\"Bash\"", "[1,2]", "42", "{",
        ] {
            assert_eq!(parse_event(not_an_event), None, "{not_an_event:?}");
        }
    }

    #[test]
    fn str_field_returns_none_for_missing_or_empty() {
        let v = json!({ "a": "", "b": "x" });
        assert_eq!(str_field(&v, "a"), None);
        assert_eq!(str_field(&v, "b"), Some("x"));
        assert_eq!(str_field(&v, "missing"), None);
    }

    #[test]
    fn tool_input_command_extraction() {
        assert_eq!(
            tool_input_command(&json!({ "tool_input": { "command": "ls" } })),
            Some("ls")
        );
        assert_eq!(tool_input_command(&json!({})), None);
        assert_eq!(
            tool_input_command(&json!({ "tool_input": { "command": "" } })),
            None
        );
    }

    #[test]
    fn shell_command_reads_the_command_for_the_tools_that_run_one() {
        for tool in ["Bash", "Monitor"] {
            let v = json!({ "tool_name": tool, "tool_input": { "command": "ls" } });
            assert_eq!(shell_command(&v), Some("ls"), "{tool}");
        }
    }

    #[test]
    fn shell_command_is_none_for_other_tools() {
        // A Write event has no command at all.
        let write = json!({ "tool_name": "Write", "tool_input": { "file_path": "/x" } });
        assert_eq!(shell_command(&write), None);
        // An MCP tool may have a `command` that isn't a shell command. It must
        // never reach tirith or the tokenizer.
        let mcp = json!({ "tool_name": "mcp__deploy__run", "tool_input": { "command": "deploy" } });
        assert_eq!(shell_command(&mcp), None);
        // Nor is a Codex patch a command line, though it arrives under the
        // same key.
        let patch =
            json!({ "tool_name": "apply_patch", "tool_input": { "command": "*** Begin Patch" } });
        assert_eq!(shell_command(&patch), None);
    }

    #[test]
    fn shell_command_treats_a_missing_tool_name_as_a_shell_call() {
        let v = json!({ "tool_input": { "command": "ls" } });
        assert_eq!(shell_command(&v), Some("ls"));
    }

    #[test]
    fn tool_name_extraction() {
        assert_eq!(tool_name(&json!({ "tool_name": "Write" })), Some("Write"));
        assert_eq!(tool_name(&json!({ "tool_name": "" })), None);
        assert_eq!(tool_name(&json!({})), None);
    }
}
