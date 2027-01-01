use crate::config;
use crate::config::Paths;
use crate::domain::{Check, Head, Status};
use crate::harnesses;
use crate::repos;
use crate::service::healths;
use crate::state::attestations::{self, Attestation};
use crate::state::audits::now_secs;
use serde_json::json;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Whether `doctor` was asked the second question, "is it safe to walk
/// away?", and for which harness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unattended {
    /// Plain `doctor`: is the guard enforcing.
    No,
    /// `--unattended`: every harness in use on this machine.
    Every,
    /// `--unattended=<harness>`: that one, by its `HarnessInstaller::name`.
    Only(String),
}

impl Unattended {
    fn asked(&self) -> bool {
        *self != Unattended::No
    }

    /// True if the answer is wanted for `harness`.
    fn covers(&self, harness: &str) -> bool {
        match self {
            Unattended::No => false,
            Unattended::Every => true,
            Unattended::Only(name) => name == harness,
        }
    }
}

/// Everything one `doctor` run found.
struct Report {
    /// The health record as it stood when the run started.
    before: Option<Attestation>,
    checks: Vec<Check>,
    /// What degrades the guard: the health record's contents.
    problems: Vec<String>,
    /// What makes an unattended run unsafe with the guard enforcing. Empty
    /// when that was not asked.
    exposures: Vec<String>,
}

/// `cerberus doctor`: diagnose why the guards are (or would be) degraded,
/// then retest.
///
/// It runs every health probe, prints each outcome with the exact fix, and
/// records the result with [`healths::record`], the same record the gate
/// goes by. That record says "healthy" only when every probe passed, and
/// nothing else writes one. There is deliberately no way to make the gate
/// allow without the guards enforcing (see SECURITY.md).
///
/// With `--unattended` it answers a second question: whether it is safe to
/// leave an agent running with nobody watching. That needs more than a
/// guard that enforces. The harness has to be calling it, for every tool,
/// with nothing that switches the hook off, and the harness's own sandbox
/// has to be on. Those are [`Status::Exposed`] checks; any one of them makes
/// the run exit non-zero, the same as a degraded guard.
///
/// A human runs this in a terminal: while degraded, `gate` blocks the agent's
/// own Bash tool.
pub fn run(paths: &Paths, json: bool, unattended: &Unattended) -> i32 {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let report = examine(paths, &cwd, unattended);

    let mut out = std::io::stdout();
    if json {
        render_json(&report, now_secs(), unattended, &mut out);
    } else {
        render(&report, now_secs(), unattended, &mut out);
    }
    i32::from(!report.problems.is_empty() || !report.exposures.is_empty())
}

/// Runs the checks for an agent started in `cwd`, and records the guard's
/// health.
///
/// Only the health probes decide the health record. A harness that is not
/// calling the guard is not a degraded guard, and must not make the gate
/// deny every call in the harnesses that are.
fn examine(paths: &Paths, cwd: &Path, unattended: &Unattended) -> Report {
    let before = attestations::load(paths);
    let mut checks = healths::collect_checks(paths, &healths::System(paths));
    let problems = healths::problems_of(&checks);
    healths::record(paths, problems.clone());

    checks.extend(extra_checks(paths, cwd, unattended));
    let exposures = checks
        .iter()
        .filter(|check| unattended.asked() && check.status == Status::Exposed)
        .map(|check| check.summary.clone())
        .collect();
    Report {
        before,
        checks,
        problems,
        exposures,
    }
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
fn extra_checks(paths: &Paths, cwd: &Path, unattended: &Unattended) -> Vec<Check> {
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

    for harness in harnesses::all() {
        let mut found = harness.checks(paths, cwd);
        if unattended.covers(harness.name()) {
            found.extend(harness.preflight(paths, cwd));
        } else {
            // The question was about another harness: this one's way past
            // the guard is worth saying, and is not that run's to fail on.
            for check in &mut found {
                if unattended.asked() && check.status == Status::Exposed {
                    check.status = Status::Warn;
                }
            }
        }
        checks.extend(found);
    }
    if unattended.asked() {
        checks.extend(preflight_checks(paths, cwd));
    }
    checks.extend(repo_checks(paths, cwd));
    checks
}

/// What `doctor --unattended` looks at that is cerberus's own, whichever
/// harness runs.
fn preflight_checks(paths: &Paths, cwd: &Path) -> Vec<Check> {
    vec![
        workdir_check(paths, cwd),
        audit_check(paths),
        heads_check(paths),
    ]
}

/// Whether the agent would start in a directory that holds the guard's own
/// files. A harness sandbox lets a command write anywhere under the
/// directory the agent starts in, so from there it protects none of them:
/// the guard still denies the tool call that names one, and a script the
/// agent runs is not a tool call.
fn workdir_check(paths: &Paths, cwd: &Path) -> Check {
    const ID: &str = "workdir";
    // Both sides as the filesystem resolves them, so a directory reached
    // through a symlink is still seen to hold what is in it.
    let resolved =
        |path: &Path| config::resolve(&path.to_string_lossy(), Path::new("/"), &paths.home);
    let cwd = resolved(cwd);
    let guard = paths.guard_paths();
    let harness_files = [
        paths.claude_settings_json(),
        paths.codex_hooks_json(),
        paths.codex_config_toml(),
        paths.cursor_hooks_json(),
    ];
    let inside: Vec<PathBuf> = guard
        .roots()
        .iter()
        .chain(&harness_files)
        .map(|path| resolved(path))
        .filter(|path| path.starts_with(&cwd) && path.exists())
        .collect();
    let Some(first) = inside.first() else {
        return Check::ok(
            None,
            ID,
            "the working directory holds none of the guard's own files",
        );
    };
    Check::exposed(
        ID,
        format!(
            "the working directory holds the guard's own files ({})",
            cwd.display()
        ),
    )
    .detail(format!(
        "{}, for one. A harness sandbox lets a command write anywhere under the directory the \
        agent starts in",
        first.display()
    ))
    .fix("start the agent in a project directory, and run this there")
}

/// Whether there will be an account of what was denied while nobody was
/// there.
fn audit_check(paths: &Paths) -> Check {
    const ID: &str = "audit";
    if config::audit_enabled(paths) {
        return Check::ok(None, ID, "denied calls are recorded");
    }
    Check::warn(
        None,
        ID,
        "the decision record is off, so nothing will say what was denied",
    )
    .detail("the deny counts are kept either way: `cerberus violations <session>`")
    .fix(
        "set `enabled = true` under `[audit]` in config.toml. It stores the text of denied \
        commands: see SECURITY.md first",
    )
}

/// Whether every head is running.
fn heads_check(paths: &Paths) -> Check {
    const ID: &str = "heads";
    let enabled = config::enabled_heads(paths);
    let off: Vec<&str> = Head::ORDER
        .into_iter()
        .filter(|head| !enabled.contains(head))
        .map(Head::name)
        .collect();
    if off.is_empty() {
        return Check::ok(None, ID, "every head is switched on");
    }
    Check::warn(
        None,
        ID,
        format!("switched off in config.toml: {}", off.join(", ")),
    )
    .detail("what a head that is off would have caught goes through")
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

const FAIL: &str = "fail";
const WARN: &str = "warn";

/// The word for a check's outcome in this run. A way past the guard is a
/// failure when the question was whether to walk away, and a warning when
/// it was only whether the guard enforces.
fn word(status: Status, unattended: &Unattended) -> &'static str {
    match status {
        Status::Ok => "ok",
        Status::Fail => FAIL,
        Status::Exposed if unattended.asked() => FAIL,
        Status::Exposed | Status::Warn => WARN,
        Status::Skip => "skip",
    }
}

fn plural(count: usize) -> &'static str {
    if count == 1 { "" } else { "s" }
}

/// The closing line for `doctor --unattended`.
fn unattended_verdict(report: &Report, unattended: &Unattended) -> String {
    let warnings = report
        .checks
        .iter()
        .filter(|check| word(check.status, unattended) == WARN)
        .count();
    if !report.problems.is_empty() {
        return "Not safe to leave unattended: the guard is degraded.".to_string();
    }
    if report.exposures.is_empty() {
        let weigh = match warnings {
            0 => String::new(),
            n => format!(" The {n} warning{} above are yours to weigh.", plural(n)),
        };
        return format!(
            "Safe to leave unattended: the guard is enforcing, it is being called, and the \
            sandbox is on.{weigh}"
        );
    }
    let one_harness = match unattended {
        Unattended::Every => {
            " To answer for one harness only: `cerberus doctor --unattended=<harness>`."
        }
        _ => "",
    };
    format!(
        "Not safe to leave unattended ({} problem{} marked FAIL above).{one_harness}",
        report.exposures.len(),
        plural(report.exposures.len()),
    )
}

/// `now` is the time the health record `doctor` found is read against.
fn render(report: &Report, now: u64, unattended: &Unattended, out: &mut impl Write) {
    let Report {
        before,
        checks,
        problems,
        ..
    } = report;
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
        let outcome = word(check.status, unattended);
        let tag = if outcome == FAIL { "FAIL" } else { outcome };
        let _ = writeln!(out, "{tag:<4} {:<24} {}", check.id, check.short_summary());
        if outcome == FAIL || outcome == WARN {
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
            plural(problems.len()),
        );
    }
    if unattended.asked() {
        let _ = writeln!(out, "{}", unattended_verdict(report, unattended));
    }
}

fn render_json(report: &Report, now: u64, unattended: &Unattended, out: &mut impl Write) {
    let value = json!({
        "healthy": report.problems.is_empty(),
        "before": report.before.as_ref().map(|record| json!({
            "healthy": record.healthy(),
            "problems": record.problems,
            "age_seconds": now.saturating_sub(record.checked_at),
        })),
        // `null` when the run was not asked whether to walk away.
        "unattended": unattended.asked().then(|| json!({
            "safe": report.problems.is_empty() && report.exposures.is_empty(),
            "exposures": report.exposures,
        })),
        "checks": report.checks.iter().map(|c| json!({
            "id": c.id,
            "head": c.head.map(|h| h.name()),
            "status": word(c.status, unattended),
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

    /// What `examine` would hand back for these checks.
    fn report(before: Option<Attestation>, checks: &[Check], unattended: &Unattended) -> Report {
        Report {
            before,
            checks: checks.to_vec(),
            problems: healths::problems_of(checks),
            exposures: checks
                .iter()
                .filter(|check| unattended.asked() && check.status == Status::Exposed)
                .map(|check| check.summary.clone())
                .collect(),
        }
    }

    fn rendered_for(
        before: Option<Attestation>,
        checks: &[Check],
        unattended: &Unattended,
    ) -> String {
        let mut out = Vec::new();
        render(
            &report(before, checks, unattended),
            NOW,
            unattended,
            &mut out,
        );
        String::from_utf8(out).unwrap()
    }

    fn rendered(before: Option<Attestation>, checks: &[Check]) -> String {
        rendered_for(before, checks, &Unattended::No)
    }

    fn json_for(
        before: Option<Attestation>,
        checks: &[Check],
        unattended: &Unattended,
    ) -> serde_json::Value {
        let mut out = Vec::new();
        render_json(
            &report(before, checks, unattended),
            NOW,
            unattended,
            &mut out,
        );
        serde_json::from_slice(&out).unwrap()
    }

    /// A guard that enforces, with one way past it and one thing to weigh.
    fn exposed() -> Vec<Check> {
        vec![
            Check::ok(
                Some(Head::Judgement),
                "judgement.rules",
                "rule scripts load",
            ),
            Check::exposed("hooks.codex", "Codex has never called the guard").fix("trust the hook"),
            Check::warn(None, "audit", "the decision record is off"),
        ]
    }

    fn claude() -> Unattended {
        Unattended::Only("claude".to_string())
    }

    #[test]
    fn a_way_past_the_guard_is_a_warning_until_the_question_is_whether_to_walk_away() {
        let attended = rendered(None, &exposed());
        assert!(attended.contains("warn hooks.codex"), "{attended}");
        assert!(attended.contains("fix: trust the hook"), "{attended}");
        assert!(attended.contains("All guards enforcing"), "{attended}");
        assert!(!attended.contains("unattended"), "{attended}");

        let unattended = rendered_for(None, &exposed(), &Unattended::Every);
        assert!(unattended.contains("FAIL hooks.codex"), "{unattended}");
        assert!(
            unattended.contains("Not safe to leave unattended (1 problem marked FAIL above)."),
            "{unattended}"
        );
        assert!(
            unattended.contains("`cerberus doctor --unattended=<harness>`"),
            "{unattended}"
        );
        // Asked about one harness, there is no other to narrow it to.
        assert!(!rendered_for(None, &exposed(), &claude()).contains("--unattended=<harness>"));
    }

    #[test]
    fn with_no_way_past_it_says_safe_and_counts_what_is_left_to_weigh() {
        let checks = vec![
            Check::ok(None, "hooks.claude", "wired"),
            Check::warn(None, "audit", "the decision record is off"),
        ];
        let text = rendered_for(None, &checks, &claude());
        assert!(text.contains("Safe to leave unattended"), "{text}");
        assert!(
            text.contains("The 1 warning above are yours to weigh."),
            "{text}"
        );

        let clean = rendered_for(None, &checks[..1], &claude());
        assert!(clean.contains("Safe to leave unattended"), "{clean}");
        assert!(!clean.contains("yours to weigh"), "{clean}");
    }

    #[test]
    fn a_degraded_guard_is_never_safe_to_leave() {
        let text = rendered_for(None, &failing(), &Unattended::Every);
        assert!(text.contains("Still degraded (1 problem)"), "{text}");
        assert!(
            text.contains("Not safe to leave unattended: the guard is degraded."),
            "{text}"
        );
    }

    #[test]
    fn json_says_whether_it_is_safe_only_when_that_was_asked() {
        let attended = json_for(None, &exposed(), &Unattended::No);
        assert!(attended["unattended"].is_null());
        assert_eq!(attended["healthy"], true);
        assert_eq!(attended["checks"][1]["status"], "warn");

        let unattended = json_for(None, &exposed(), &Unattended::Every);
        assert_eq!(unattended["healthy"], true, "the guard itself enforces");
        assert_eq!(unattended["unattended"]["safe"], false);
        assert_eq!(
            unattended["unattended"]["exposures"][0],
            "Codex has never called the guard"
        );
        assert_eq!(unattended["checks"][1]["status"], "fail");

        let degraded = json_for(None, &failing(), &Unattended::Every);
        assert_eq!(degraded["unattended"]["safe"], false);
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
        let value = json_for(None, &failing(), &Unattended::No);
        assert_eq!(value["healthy"], false);
        assert!(value["before"].is_null());
        assert_eq!(value["checks"][1]["status"], "fail");
        assert_eq!(value["checks"][1]["fix"], "install opa");
    }

    #[test]
    fn json_output_carries_the_record_doctor_found() {
        let before = Some(record(240, &["opa not on PATH"]));
        let value = json_for(before, &[], &Unattended::No);
        assert_eq!(value["healthy"], true);
        assert_eq!(value["before"]["healthy"], false);
        assert_eq!(value["before"]["problems"][0], "opa not on PATH");
        assert_eq!(value["before"]["age_seconds"], 240);
    }

    use crate::service::healths::testing::{healthy_paths, scratch_paths};

    #[test]
    fn a_run_records_what_it_found_for_the_gate_to_go_by() {
        let degraded = scratch_paths("doctor-records-degraded");
        assert_eq!(run(&degraded, true, &Unattended::No), 1);
        assert!(attestations::load(&degraded).is_some_and(|record| !record.healthy()));

        let healthy = healthy_paths("doctor-records-healthy");
        healths::record(&healthy, vec!["left over from an earlier run".to_string()]);
        assert_eq!(run(&healthy, true, &Unattended::No), 0);
        assert!(attestations::load(&healthy).is_some_and(|record| record.healthy()));
    }

    fn ids(report: &Report) -> Vec<&'static str> {
        report.checks.iter().map(|check| check.id).collect()
    }

    const PREFLIGHT_IDS: [&str; 4] = ["workdir", "audit", "heads", "sandbox.claude"];

    #[test]
    fn the_preflight_runs_only_when_asked_and_only_for_the_harness_asked_about() {
        let paths = healthy_paths("doctor-preflight-scope");
        let cwd = Path::new("/");

        let plain = examine(&paths, cwd, &Unattended::No);
        for id in PREFLIGHT_IDS {
            assert!(!ids(&plain).contains(&id), "{id} ran unasked");
        }
        assert!(plain.exposures.is_empty(), "nobody asked");

        let for_claude = examine(&paths, cwd, &claude());
        for id in PREFLIGHT_IDS {
            assert!(ids(&for_claude).contains(&id), "{id} did not run");
        }
        let exposed: Vec<String> = for_claude
            .checks
            .iter()
            .filter(|check| check.status == Status::Exposed)
            .map(|check| check.summary.clone())
            .collect();
        assert_eq!(for_claude.exposures, exposed);

        // Asked about another harness, Claude Code's way past the guard is
        // said, and is not what the run fails on.
        let for_hermes = examine(&paths, cwd, &Unattended::Only("hermes".to_string()));
        assert!(!ids(&for_hermes).contains(&"sandbox.claude"));
        let claude_hooks = for_hermes
            .checks
            .iter()
            .find(|check| check.id == "hooks.claude")
            .unwrap();
        assert_ne!(claude_hooks.status, Status::Exposed);
        assert!(
            !for_hermes
                .exposures
                .iter()
                .any(|e| e.contains("Claude Code"))
        );
    }

    #[test]
    fn a_harness_that_is_not_called_does_not_degrade_the_guard() {
        // The guard enforces here, and no harness is wired to it.
        let paths = healthy_paths("doctor-exposed-not-degraded");
        let report = examine(&paths, Path::new("/"), &Unattended::Every);
        assert!(report.problems.is_empty(), "{:?}", report.problems);
        assert!(attestations::load(&paths).is_some_and(|record| record.healthy()));
    }

    #[test]
    fn starting_the_agent_where_the_guards_files_live_is_a_way_past() {
        let paths = healthy_paths("doctor-workdir");
        let tree = paths.config_home.parent().unwrap();

        let over_the_guard = workdir_check(&paths, tree);
        assert_eq!(over_the_guard.status, Status::Exposed);
        assert!(
            over_the_guard
                .detail
                .as_deref()
                .unwrap()
                .contains("cerberus"),
            "{:?}",
            over_the_guard.detail
        );

        let project = tree.join("work/app");
        std::fs::create_dir_all(&project).unwrap();
        assert_eq!(workdir_check(&paths, &project).status, Status::Ok);

        // A harness's own hooks file counts, once it exists.
        let home = paths.home.clone();
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        assert_eq!(workdir_check(&paths, &home).status, Status::Ok);
        std::fs::write(paths.codex_hooks_json(), "{}").unwrap();
        assert_eq!(workdir_check(&paths, &home).status, Status::Exposed);
    }

    #[test]
    fn the_record_and_the_heads_are_things_to_weigh() {
        let paths = healthy_paths("doctor-weigh");
        // `healthy_paths` runs the judgement head alone, with no record.
        assert_eq!(audit_check(&paths).status, Status::Warn);
        let heads = heads_check(&paths);
        assert_eq!(heads.status, Status::Warn);
        assert_eq!(heads.summary, "switched off in config.toml: risk, policy");

        std::fs::write(paths.config_file(), "[audit]\nenabled = true\n").unwrap();
        assert_eq!(audit_check(&paths).status, Status::Ok);
        assert_eq!(heads_check(&paths).status, Status::Ok);
    }
}
