use crate::domain::Head;
use serde_json::Value;
use std::path::Path;

/// One tool call as the heads see it, after any harness translation.
pub struct ToolCall<'a> {
    /// The canonical (Claude-shaped) hook event.
    pub input: &'a Value,
    /// The event text cupcake gets verbatim; differs from `input` only for
    /// harnesses whose payload was translated.
    pub raw: &'a str,
    pub cwd: &'a Path,
}

/// A head's answer for one call.
///
/// `Broken` is what keeps "the head allows" apart from "the head could not
/// look". They used to be the same `None`, which made a missing binary, a
/// crashed tool or a rule script that raised indistinguishable from an
/// allow for as long as the session ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The head looked and has no objection.
    Allow,
    /// The hook output JSON the head wants the harness to see: a deny or an
    /// ask.
    Respond(String),
    /// The head could not evaluate the call. The text says why, without the
    /// head's name, which `guard` adds.
    Broken(String),
}

/// What `guard` asks of each head: look at a call and allow it, answer with
/// the hook output JSON (deny or ask), or say it could not evaluate.
/// Implemented by `risk`, `policy` and `judgement` in `heads`.
pub trait HeadEvaluator {
    fn head(&self) -> Head;
    fn evaluate(&self, call: &ToolCall) -> Verdict;
}
