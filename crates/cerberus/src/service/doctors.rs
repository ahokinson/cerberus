use crate::config;
use crate::config::Paths;
use crate::domain::{Check, Status};
use crate::harnesses;
use crate::repos;
use crate::service::healths;
use crate::state::attestations::{self, Attestation};
use crate::state::audits::now_secs;
use serde_json::json;
use std::io::Write;
use std::path::Path;

/// `cerberus doctor`: diagnose why the guards are (or would be) degraded,
/// then retest.
///
/// It runs every health probe, prints each outcome with the exact fix, and
/// records the result with [`healths::record`], the same record the gate
/// goes by. That record says "healthy" only when every probe passed, and
/// nothing else writes one. There is deliberately no way to make the gate
/// allow without the guards enforcing (see SECURITY.md).
///
/// A human runs this in a terminal: while degraded, `gate` blocks the agent's
/// own Bash tool.
pub fn run(paths: &Paths, json: bool) -> i32 {
    let before = attestations::load(paths);

    let mut checks = healths::collect_checks(paths, &healths::System(paths));
    checks.extend(extra_checks(paths));
    let problems = healths::problems_of(&checks);
    healths::record(paths, problems.clone());

    let mut out = std::io::stdout();
    if json {
        render_json(&before, now_secs(), &checks, &problems, &mut out);
    } else {
        render(&before, now_secs(), &checks, &problems, &mut out);
    }
    i32::from(!problems.is_empty())
}

fn human_age(secs: u64) -> String {
    match secs {
        0..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86400),
    }
}

/// Checks that never degrade the guard but explain a guard that isn't
/// reached at all: `health` can't notice any of these because it only runs
/// when the hooks are already wired.
fn extra_checks(paths: &Paths) -> Vec<Check> {
    let mut checks = Vec::new();

    checks.push(match config::parse_error(paths) {
        Some(e) => Check::warn(
            None,
            "config",
            "config.toml does not parse; defaults are in effect",
        )
        .detail(format!("{}: {e}", paths.config_file().display()))
        .fix("fix the TOML. Every head stays enabled meanwhile, so this never weakens the guard"),
        None => Check::ok(None, "config", "config.toml parses (or is absent)"),
    });

    checks.extend(harnesses::all().iter().map(|harness| harness.check(paths)));
    if let Ok(cwd) = std::env::current_dir() {
        checks.extend(repo_checks(paths, &cwd));
    }
    checks
}

/// What the repo the shell is in has that cerberus is, or isn't, enforcing.
/// Warnings only: an unapproved or drifted `.cerberus/` never weakens the
/// guard, since the heads enforce the approved snapshot or nothing, but it
/// is exactly the thing someone assumes is on.
fn repo_checks(paths: &Paths, cwd: &Path) -> Vec<Check> {
    let mut checks = Vec::new();

    let ignored = repos::ignored_native(cwd);
    if !ignored.is_empty() {
        checks.push(
            Check::warn(
                None,
                "repo.native",
                "this repo has its own tirith/cupcake config, which cerberus does not read",
            )
            .detail(format!("found {}", ignored.join(", ")))
            .fix(format!(
                "move what should apply into {}/ (risks/*.yaml, policies/**/*.rego) and run `cerberus trust`",
                repos::DIR
            )),
        );
    }

    match repos::status(paths, cwd) {
        repos::Status::Nothing => {}
        repos::Status::Current { root } => checks.push(Check::ok(
            None,
            "repo.cerberus",
            format!("{}/{} is approved and current", root.display(), repos::DIR),
        )),
        repos::Status::Unapproved { root } => checks.push(
            Check::warn(
                None,
                "repo.cerberus",
                format!("{}/{} is not approved, so it enforces nothing", root.display(), repos::DIR),
            )
            .fix("read it, then run `cerberus trust` in the repo"),
        ),
        repos::Status::Drifted { root, changes } => checks.push(
            Check::warn(
                None,
                "repo.cerberus",
                format!(
                    "{}/{} has changed since it was approved; the approved copy still enforces",
                    root.display(),
                    repos::DIR
                ),
            )
            .detail(changes.join(", "))
            .fix("review the changes, then run `cerberus trust` to approve them (or to withdraw, if the directory is gone)"),
        ),
    }
    checks
}

fn tag(status: Status) -> &'static str {
    match status {
        Status::Ok => "ok  ",
        Status::Fail => "FAIL",
        Status::Warn => "warn",
        Status::Skip => "skip",
    }
}

/// `before` is the health record as it stood when `doctor` started, `now` the
/// time it is read against.
fn render(
    before: &Option<Attestation>,
    now: u64,
    checks: &[Check],
    problems: &[String],
    out: &mut impl Write,
) {
    match before {
        Some(record) => {
            let state = if record.healthy() {
                "healthy"
            } else {
                "DEGRADED"
            };
            let when = human_age(now.saturating_sub(record.checked_at));
            let _ = writeln!(out, "health record: {state} (checked {when})");
            for problem in &record.problems {
                let _ = writeln!(out, "  recorded: {problem}");
            }
            let _ = writeln!(out);
        }
        None => {
            let _ = writeln!(out, "health record: none\n");
        }
    }

    for check in checks {
        let _ = writeln!(
            out,
            "{} {:<24} {}",
            tag(check.status),
            check.id,
            check.short_summary()
        );
        if matches!(check.status, Status::Fail | Status::Warn) {
            if let Some(detail) = &check.detail {
                let _ = writeln!(out, "{:29}{detail}", "");
            }
            if let Some(fix) = &check.fix {
                let _ = writeln!(out, "{:29}fix: {fix}", "");
            }
        }
    }

    let _ = writeln!(out);
    if problems.is_empty() {
        let _ = writeln!(
            out,
            "All guards enforcing; the health record says so. The gate lets the next tool call \
            through without a restart."
        );
    } else {
        let _ = writeln!(
            out,
            "Still degraded ({} problem{}); the health record says so. Fix the above, then run \
            `cerberus doctor` again.",
            problems.len(),
            if problems.len() == 1 { "" } else { "s" },
        );
    }
}

fn render_json(
    before: &Option<Attestation>,
    now: u64,
    checks: &[Check],
    problems: &[String],
    out: &mut impl Write,
) {
    let status = |s: Status| match s {
        Status::Ok => "ok",
        Status::Fail => "fail",
        Status::Warn => "warn",
        Status::Skip => "skip",
    };
    let value = json!({
        "healthy": problems.is_empty(),
        "before": before.as_ref().map(|record| json!({
            "healthy": record.healthy(),
            "problems": record.problems,
            "age_seconds": now.saturating_sub(record.checked_at),
        })),
        "checks": checks.iter().map(|c| json!({
            "id": c.id,
            "head": c.head.map(|h| h.name()),
            "status": status(c.status),
            "summary": c.summary,
            "detail": c.detail,
            "fix": c.fix,
        })).collect::<Vec<_>>(),
    });
    let _ = writeln!(out, "{value}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Head;

    const NOW: u64 = 1_000_000;

    /// A record checked `age` seconds before [`NOW`].
    fn record(age: u64, problems: &[&str]) -> Attestation {
        Attestation {
            checked_at: NOW - age,
            fingerprint: "f".to_string(),
            problems: problems.iter().map(|p| p.to_string()).collect(),
        }
    }

    fn rendered(before: Option<Attestation>, checks: &[Check]) -> String {
        let problems = healths::problems_of(checks);
        let mut out = Vec::new();
        render(&before, NOW, checks, &problems, &mut out);
        String::from_utf8(out).unwrap()
    }

    fn failing() -> Vec<Check> {
        vec![
            Check::ok(Some(Head::Risk), "risk.tirith", "tirith on PATH"),
            Check {
                head: Some(Head::Policy),
                id: "policy.opa",
                status: Status::Fail,
                summary: "policy (x): opa not on PATH".into(),
                detail: Some("looked on PATH".into()),
                fix: Some("install opa".into()),
            },
            Check::warn(None, "config", "config.toml does not parse"),
        ]
    }

    #[test]
    fn render_shows_each_failure_with_its_fix_and_says_still_degraded() {
        let before = record(120, &["old reason", "another"]);
        let text = rendered(Some(before), &failing());
        assert!(
            text.contains("health record: DEGRADED (checked 2m ago)"),
            "{text}"
        );
        assert!(text.contains("  recorded: old reason\n"), "{text}");
        assert!(text.contains("  recorded: another\n"), "{text}");
        assert!(text.contains("FAIL"), "{text}");
        assert!(text.contains("fix: install opa"), "{text}");
        assert!(text.contains("Still degraded (1 problem)"), "{text}");
    }

    #[test]
    fn render_says_when_there_was_no_record_or_a_healthy_one() {
        let text = rendered(None, &failing());
        assert!(text.starts_with("health record: none\n"), "{text}");

        let text = rendered(Some(record(5, &[])), &failing());
        assert!(
            text.starts_with("health record: healthy (checked 5s ago)\n"),
            "{text}"
        );
    }

    #[test]
    fn warnings_do_not_count_as_problems() {
        let checks = vec![Check::warn(None, "config", "bad toml")];
        let text = rendered(Some(record(0, &["old"])), &checks);
        assert!(text.contains("All guards enforcing"), "{text}");
        assert!(text.contains("without a restart"), "{text}");
    }

    #[test]
    fn json_output_reports_health_and_checks() {
        let checks = failing();
        let problems = healths::problems_of(&checks);
        let mut out = Vec::new();
        render_json(&None, NOW, &checks, &problems, &mut out);
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["healthy"], false);
        assert!(value["before"].is_null());
        assert_eq!(value["checks"][1]["status"], "fail");
        assert_eq!(value["checks"][1]["fix"], "install opa");
    }

    #[test]
    fn json_output_carries_the_record_doctor_found() {
        let before = Some(record(240, &["opa not on PATH"]));
        let mut out = Vec::new();
        render_json(&before, NOW, &[], &[], &mut out);
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["healthy"], true);
        assert_eq!(value["before"]["healthy"], false);
        assert_eq!(value["before"]["problems"][0], "opa not on PATH");
        assert_eq!(value["before"]["age_seconds"], 240);
    }

    #[test]
    fn a_run_records_what_it_found_for_the_gate_to_go_by() {
        use crate::service::healths::testing::{healthy_paths, scratch_paths};

        let degraded = scratch_paths("doctor-records-degraded");
        assert_eq!(run(&degraded, true), 1);
        assert!(attestations::load(&degraded).is_some_and(|record| !record.healthy()));

        let healthy = healthy_paths("doctor-records-healthy");
        healths::record(&healthy, vec!["left over from an earlier run".to_string()]);
        assert_eq!(run(&healthy, true), 0);
        assert!(attestations::load(&healthy).is_some_and(|record| record.healthy()));
    }
}
