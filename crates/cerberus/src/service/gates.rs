use crate::config::Paths;
use crate::domain::pretooluse_deny;
use crate::service::healths;
use std::io::Write;

/// `gate`, the fail-closed backstop. It lets a call through only while the
/// health record says the guard is enforcing, and denies every call that
/// reaches it while the record says otherwise: it can't cherry-pick "safe"
/// ones to allow, because judging that is the heads' job, and a head is the
/// thing that's broken. Runs first inside `guard`, ahead of every head, so
/// it wins.
///
/// The record is [`healths::current`]: the stored one while it is recent and
/// the guard's files are as they were when it was written, and otherwise
/// the result of running the health checks right here. So the guard's state
/// is re-examined from inside the session, on the call that first meets a
/// change, rather than once at `SessionStart`. A record that is missing,
/// unreadable or out of date can only send this back to the checks; there
/// is nothing to delete that makes it allow.
///
/// Which calls reach it is decided before it is asked, by
/// `domain::always_allowed` (see `guards::decide`): reading, the session's
/// own bookkeeping and the controls that end a run never get here. That's
/// deliberate. A degraded guard blocks everything that could change
/// something, while the agent can still read enough to explain what broke
/// and can still stop its own loop. It's also why the message doesn't name
/// the tool.
pub fn evaluate(paths: &Paths) -> Option<String> {
    let record = healths::current(paths);
    if record.healthy() {
        return None;
    }
    let message = format!(
        "Agent tool guards are degraded, so this tool is blocked fail-closed: the guards are \
        the only protection here and they are not currently enforcing. Cause: {}. Stop: do not \
        retry, and do not try to repair or work around the guard yourself. End the loop, or set \
        the goal to blocked, and report this. A human can run `cerberus doctor` in a terminal: \
        it names each failure and its fix, and this block lifts once the checks pass.",
        record.problems.join(" · ")
    );
    Some(pretooluse_deny(&message))
}

pub fn run(paths: &Paths) {
    print_result(paths, &mut std::io::stdout());
}

fn print_result(paths: &Paths, out: &mut impl Write) {
    if let Some(output) = evaluate(paths) {
        let _ = writeln!(out, "{output}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::healths::testing::{healthy_paths, scratch_paths};
    use crate::state::attestations::{self, Attestation, FRESH_FOR_SECS};
    use crate::state::audits::now_secs;
    use serde_json::Value;
    use std::fs;

    fn printed(paths: &Paths) -> String {
        let mut out = Vec::new();
        print_result(paths, &mut out);
        String::from_utf8(out).unwrap()
    }

    fn reason(printed: &str) -> String {
        let parsed: Value = serde_json::from_str(printed.trim()).unwrap();
        assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], "deny");
        parsed["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// A record saying the guard is degraded that is current for `paths`.
    fn plant_degraded(paths: &Paths, problem: &str, checked_at: u64) {
        attestations::store(
            paths,
            &Attestation {
                checked_at,
                fingerprint: healths::fingerprint(paths),
                problems: vec![problem.to_string()],
            },
        )
        .unwrap();
    }

    #[test]
    fn prints_nothing_while_the_guard_is_enforcing() {
        let paths = healthy_paths("gate-healthy");
        assert_eq!(printed(&paths), "");
        assert!(
            attestations::load(&paths).is_some_and(|record| record.healthy()),
            "the check it had to run is recorded"
        );
    }

    #[test]
    fn denies_with_the_recorded_cause_while_the_record_is_current() {
        let paths = healthy_paths("gate-recorded");
        plant_degraded(&paths, "tirith not on PATH", now_secs());
        let reason = reason(&printed(&paths));
        assert!(
            reason.contains("Cause: tirith not on PATH."),
            "reason was: {reason}"
        );
        assert!(reason.contains("cerberus doctor"), "{reason}");
    }

    #[test]
    fn with_no_record_it_runs_the_checks_rather_than_allowing() {
        // Every head enabled and nothing installed under this scratch tree.
        let paths = scratch_paths("gate-no-record");
        assert!(attestations::load(&paths).is_none());
        let reason = reason(&printed(&paths));
        assert!(reason.contains("Cause: "), "{reason}");
        let record = attestations::load(&paths).expect("the check is recorded");
        assert!(!record.healthy());
    }

    #[test]
    fn a_record_that_has_expired_is_checked_again() {
        let paths = healthy_paths("gate-expired");
        plant_degraded(
            &paths,
            "a problem that has since been fixed",
            now_secs() - FRESH_FOR_SECS,
        );
        assert_eq!(printed(&paths), "", "the fresh check finds a healthy guard");
    }

    #[test]
    fn a_record_written_for_other_files_is_checked_again() {
        let paths = healthy_paths("gate-changed");
        plant_degraded(&paths, "stale", now_secs());
        // Any change to a file the heads read makes the record describe a
        // machine that is no longer there.
        fs::write(
            paths.rule_scripts_dir().join("extra.rhai"),
            "fn check(cmd, cwd, input) { }",
        )
        .unwrap();
        assert_eq!(printed(&paths), "");
    }

    #[test]
    fn a_healthy_record_stops_standing_in_once_a_rule_file_breaks() {
        let paths = healthy_paths("gate-breaks");
        assert_eq!(printed(&paths), "");
        fs::write(
            paths.rule_scripts_dir().join("typo.rhai"),
            "fn check(cmd, cwd, input) { (((",
        )
        .unwrap();
        let reason = reason(&printed(&paths));
        assert!(reason.contains("typo.rhai does not compile"), "{reason}");
    }

    #[test]
    fn a_record_that_cannot_be_stored_still_decides_from_the_check() {
        let paths = healthy_paths("gate-unwritable");
        // A directory where the record should be: nothing can be stored, so
        // every call checks again, and a healthy guard still passes.
        fs::create_dir_all(paths.health_file().join("occupied")).unwrap();
        assert_eq!(printed(&paths), "");

        let degraded = scratch_paths("gate-unwritable-degraded");
        fs::create_dir_all(degraded.health_file().join("occupied")).unwrap();
        assert!(reason(&printed(&degraded)).contains("Cause: "));
    }
}
