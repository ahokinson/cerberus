//! Binary-level tests: run the real `cerberus` executable against a scratch
//! `HOME` and `XDG_*` tree. `PATH` points at an empty directory, so tirith,
//! cupcake and opa are always absent and the outcome never depends on what
//! happens to be installed on the machine running the tests.

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Sandbox {
    root: PathBuf,
}

impl Sandbox {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "cerberus-commands-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("home")).unwrap();
        Self { root }
    }

    /// Where the health record is kept.
    fn health_record(&self) -> PathBuf {
        self.root.join("state/cerberus/health.json")
    }

    /// The problems the stored health record lists.
    fn recorded_problems(&self) -> Vec<String> {
        let record: Value = serde_json::from_str(&read(&self.health_record())).unwrap();
        record["problems"]
            .as_array()
            .unwrap()
            .iter()
            .map(|problem| problem.as_str().unwrap().to_string())
            .collect()
    }

    /// Stores a health record as an earlier run might have left it. Its
    /// fingerprint matches nothing, so nothing goes by it; it is only there
    /// to be read back or replaced.
    fn plant_health_record(&self, problem: &str) {
        let path = self.health_record();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let record = serde_json::json!({
            "checked_at": 1,
            "fingerprint": "from-an-earlier-run",
            "problems": [problem],
        });
        fs::write(path, record.to_string()).unwrap();
    }

    /// Makes this sandbox one whose guard is enforcing: a `config.toml` that
    /// runs only the judgement head, with the decision record on or off, and
    /// then `init`, which installs the shipped rule scripts.
    ///
    /// The sandbox's `PATH` has no tirith or cupcake. With those heads
    /// enabled the guard is degraded and the gate denies every call, which is
    /// right and has tests of its own; a test about rule scripts or the
    /// record turns the two heads off the documented way instead.
    fn judgement_only(&self, audit: bool) {
        let config = self.root.join("config/cerberus/config.toml");
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(
            config,
            format!(
                "[heads]\nrisk = {{ disabled = true }}\npolicy = {{ disabled = true }}\n\n\
                 [audit]\nenabled = {audit}\n"
            ),
        )
        .unwrap();
        // Exits non-zero for the tools it can't find; the rule scripts are
        // what this needs from it, and an existing config is left alone.
        self.run(&["init"]);
    }

    /// Puts an executable named `name` on the sandbox's PATH. `body` is a
    /// shell script; it runs with that same near-empty PATH, so it reaches
    /// real tools only by the absolute paths `real` finds.
    fn tool(&self, name: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        let path = self.root.join("bin").join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// Puts a file named `name` on the sandbox's PATH that is marked
    /// executable and cannot start, because its interpreter does not exist:
    /// what a tool looks like once the files behind it have been removed.
    fn dead_tool(&self, name: &str) {
        use std::os::unix::fs::PermissionsExt;
        let path = self.root.join("bin").join(name);
        fs::write(&path, "#!/cerberus-test/no-such-interpreter\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cerberus"));
        cmd.args(args)
            .env_clear()
            .env("HOME", self.root.join("home"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .env("PATH", self.root.join("bin"));
        // `env_clear` would otherwise drop where `cargo llvm-cov` asks the
        // binary to write its profile, leaving everything these tests run
        // looking uncovered.
        if let Some(profile) = std::env::var_os("LLVM_PROFILE_FILE") {
            cmd.env("LLVM_PROFILE_FILE", profile);
        }
        cmd
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }

    /// `run`, from inside `dir`: what a human at a shell in a repo does.
    fn run_in(&self, dir: &Path, args: &[&str]) -> Output {
        self.command(args).current_dir(dir).output().unwrap()
    }

    /// `cerberus trust` as a human at a terminal, with `answer` typed at its
    /// prompt. See [`Self::at_terminal`].
    fn trust_in(&self, dir: &Path, answer: &str) -> Output {
        self.at_terminal(dir, &["trust"], answer)
    }

    /// A command that changes what the guard enforces, run as a human at a
    /// terminal from the sandbox's root. The commands that do that refuse
    /// without one, which is what keeps an agent from running them.
    fn as_a_human(&self, args: &[&str]) -> Output {
        self.at_terminal(&self.root, args, "")
    }

    /// Runs `cerberus <args>` in `dir` as a human at a terminal: stdin and
    /// stdout are the slave side of a real pseudo-terminal, and `typed` is
    /// typed into it, followed by Enter. What the terminal showed comes back
    /// as `stdout`, with the terminal's `\r\n` line endings; `stderr` stays a
    /// pipe, as it would be for a person redirecting it.
    fn at_terminal(&self, dir: &Path, args: &[&str], typed: &str) -> Output {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        use std::io::Read;
        use std::os::unix::ffi::OsStrExt;

        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(std::ffi::OsStr::from_bytes(name.as_bytes()))
            .unwrap();
        let mut master = fs::File::from(master);
        let mut screen = master.try_clone().unwrap();

        let child = self
            .command(args)
            .current_dir(dir)
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Drained as it arrives so a long review can't fill the pty and block
        // the child; the read ends when the child exits and the slave closes.
        let shown = std::thread::spawn(move || {
            let (mut text, mut chunk) = (Vec::new(), [0u8; 1024]);
            while let Ok(n @ 1..) = screen.read(&mut chunk) {
                text.extend_from_slice(&chunk[..n]);
            }
            text
        });
        master.write_all(format!("{typed}\n").as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        Output {
            status: out.status,
            stdout: shown.join().unwrap(),
            stderr: out.stderr,
        }
    }

    fn run_with_stdin(&self, args: &[&str], stdin: &str) -> Output {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// The absolute path of a real tool on the machine running the tests.
fn real(name: &str) -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap())
        .map(|dir| dir.join(name))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("{name} not on PATH"))
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("stdout should be JSON")
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

#[test]
fn gate_is_silent_while_the_guard_is_enforcing() {
    let sandbox = Sandbox::new("gate-silent");
    sandbox.judgement_only(false);
    let output = sandbox.run(&["gate"]);
    assert!(output.status.success());
    assert_eq!(stdout(&output), "");
    assert!(
        sandbox.recorded_problems().is_empty(),
        "the check the gate ran is recorded as healthy"
    );
}

#[test]
fn gate_checks_the_guard_itself_and_denies_with_the_cause() {
    // Nothing is installed and no SessionStart ever ran `health` here: the
    // gate is the one that finds out.
    let sandbox = Sandbox::new("gate-denies");
    assert!(!sandbox.health_record().exists());

    let value = json(&sandbox.run(&["gate"]));
    let decision = &value["hookSpecificOutput"];
    assert_eq!(decision["permissionDecision"], "deny");
    let reason = decision["permissionDecisionReason"].as_str().unwrap();
    assert!(reason.contains("tirith not on PATH"), "{reason}");
    assert!(reason.contains("opa"), "{reason}");
    assert!(reason.contains("cerberus doctor"), "{reason}");
    assert!(!sandbox.recorded_problems().is_empty());
}

#[test]
fn a_degraded_guard_denies_what_acts_and_lets_through_what_reads_or_stops() {
    let sandbox = Sandbox::new("guard-degraded");
    let call = |tool: &str, tool_input: &str| {
        let payload =
            format!(r#"{{"session_id":"s1","tool_name":"{tool}","tool_input":{tool_input}}}"#);
        stdout(&sandbox.run_with_stdin(&["guard"], &payload))
    };

    for (tool, tool_input) in [
        ("Bash", r#"{"command":"ls"}"#),
        ("Write", r#"{"file_path":"/work/a.txt"}"#),
        ("Agent", r#"{"prompt":"go"}"#),
        ("WebSearch", r#"{"query":"x"}"#),
        ("ScheduleWakeup", r#"{"delaySeconds":600}"#),
        ("SomeToolShippedNextYear", "{}"),
    ] {
        let printed = call(tool, tool_input);
        assert!(printed.contains("guards are degraded"), "{tool}: {printed}");
    }

    for (tool, tool_input) in [
        ("Read", r#"{"file_path":"/work/a.txt"}"#),
        ("Grep", r#"{"pattern":"x"}"#),
        ("AskUserQuestion", "{}"),
        ("CronDelete", r#"{"id":"abc"}"#),
        ("ScheduleWakeup", r#"{"stop":true}"#),
    ] {
        assert_eq!(call(tool, tool_input), "", "{tool} must stay usable");
    }
}

#[test]
fn the_gate_lifts_by_itself_once_the_guard_is_repaired() {
    let sandbox = Sandbox::new("gate-lifts");
    sandbox.judgement_only(false);
    let rules = sandbox.root.join("config/cerberus/rules");
    let bash = r#"{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
    assert!(
        stdout(&sandbox.run_with_stdin(&["guard"], bash))
            .trim()
            .is_empty()
    );

    // A rule file breaks in the middle of the session: the very next call is
    // denied, with no SessionStart in between.
    fs::write(rules.join("typo.rhai"), "fn check(cmd, cwd, input) { (((").unwrap();
    let denied = stdout(&sandbox.run_with_stdin(&["guard"], bash));
    assert!(denied.contains("guards are degraded"), "{denied}");
    assert!(denied.contains("typo.rhai does not compile"), "{denied}");

    // And once it is fixed the next call goes through, with no restart.
    fs::remove_file(rules.join("typo.rhai")).unwrap();
    assert!(
        stdout(&sandbox.run_with_stdin(&["guard"], bash))
            .trim()
            .is_empty()
    );
}

#[test]
fn deleting_the_health_record_opens_nothing() {
    let sandbox = Sandbox::new("record-deleted");
    let bash = r#"{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
    assert!(stdout(&sandbox.run_with_stdin(&["guard"], bash)).contains("deny"));

    fs::remove_file(sandbox.health_record()).unwrap();
    assert!(stdout(&sandbox.run_with_stdin(&["guard"], bash)).contains("deny"));

    // Nor does putting something unreadable, a record that claims the guard
    // is healthy, or a directory, in its place.
    fs::write(sandbox.health_record(), r#"{"problems":[]}"#).unwrap();
    assert!(stdout(&sandbox.run_with_stdin(&["guard"], bash)).contains("deny"));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let forged = serde_json::json!({ "checked_at": now, "fingerprint": "forged", "problems": [] });
    fs::write(sandbox.health_record(), forged.to_string()).unwrap();
    assert!(stdout(&sandbox.run_with_stdin(&["guard"], bash)).contains("deny"));
    fs::remove_file(sandbox.health_record()).unwrap();
    fs::create_dir_all(sandbox.health_record()).unwrap();
    assert!(stdout(&sandbox.run_with_stdin(&["guard"], bash)).contains("deny"));
}

#[test]
fn health_records_what_it_found_and_tells_the_session() {
    let sandbox = Sandbox::new("health-writes");

    let output = sandbox.run(&["health"]);

    assert!(output.status.success(), "health always exits 0");
    let value = json(&output);
    assert_eq!(value["hookSpecificOutput"]["hookEventName"], "SessionStart");
    let context = value["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(context.contains("tirith not on PATH"), "{context}");
    assert!(context.contains("cerberus doctor"), "{context}");
    let recorded = sandbox.recorded_problems().join("\n");
    assert!(recorded.contains("tirith not on PATH"), "{recorded}");
}

#[test]
fn health_says_nothing_and_records_a_healthy_guard() {
    let sandbox = Sandbox::new("health-quiet");
    sandbox.judgement_only(false);
    let output = sandbox.run(&["health"]);
    assert!(output.status.success());
    assert_eq!(stdout(&output), "");
    assert!(sandbox.recorded_problems().is_empty());
}

#[test]
fn doctor_lists_every_failure_with_a_fix_and_exits_nonzero() {
    let sandbox = Sandbox::new("doctor-fails");

    let output = sandbox.run(&["doctor"]);

    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    for id in [
        "risk.tirith",
        "policy.opa",
        "policy.cupcake",
        "judgement.rules",
    ] {
        assert!(text.contains(id), "missing {id} in:\n{text}");
    }
    assert!(text.contains("fix:"), "{text}");
    assert!(text.contains("Still degraded"), "{text}");
}

#[test]
fn doctor_shows_the_record_it_found_and_replaces_it_with_what_it_finds() {
    let sandbox = Sandbox::new("doctor-keeps");
    sandbox.plant_health_record("a stale reason from an earlier run");

    let output = sandbox.run(&["doctor"]);

    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert!(text.contains("health record: DEGRADED"), "{text}");
    assert!(
        text.contains("recorded: a stale reason from an earlier run"),
        "{text}"
    );
    let recorded = sandbox.recorded_problems().join("\n");
    assert!(!recorded.contains("stale reason"), "{recorded}");
    assert!(recorded.contains("tirith not on PATH"), "{recorded}");
}

#[test]
fn doctor_is_the_only_way_a_degraded_record_turns_healthy_and_only_by_passing() {
    let sandbox = Sandbox::new("doctor-clears");
    sandbox.judgement_only(false);
    sandbox.plant_health_record("left over");

    let output = sandbox.run(&["doctor"]);

    assert_eq!(output.status.code(), Some(0), "{}", stdout(&output));
    assert!(stdout(&output).contains("All guards enforcing"));
    assert!(sandbox.recorded_problems().is_empty());
}

#[test]
fn doctor_json_reports_unhealthy_with_structured_checks() {
    let sandbox = Sandbox::new("doctor-json");

    let output = sandbox.run(&["doctor", "--json"]);

    assert_eq!(output.status.code(), Some(1));
    let value = json(&output);
    assert_eq!(value["healthy"], false);
    let checks = value["checks"].as_array().unwrap();
    let tirith = checks.iter().find(|c| c["id"] == "risk.tirith").unwrap();
    assert_eq!(tirith["status"], "fail");
    assert!(tirith["fix"].is_string());
}

#[test]
fn doctor_warns_about_an_unparseable_config_without_degrading_on_it() {
    let sandbox = Sandbox::new("doctor-config");
    let config = sandbox.root.join("config/cerberus/config.toml");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, "this is = = not toml").unwrap();

    let value = json(&sandbox.run(&["doctor", "--json"]));

    let checks = value["checks"].as_array().unwrap();
    let config_check = checks.iter().find(|c| c["id"] == "config").unwrap();
    assert_eq!(config_check["status"], "warn");
}

#[test]
fn guard_counts_allows_without_their_input_and_decisions_reports_them() {
    let sb = Sandbox::new("allow-audit");
    sb.judgement_only(true);

    let payload = r#"{"session_id":"s1","cwd":"/work","tool_name":"Bash","tool_input":{"command":"API_KEY=hunter2 ls -la"}}"#;
    let out = sb.run_with_stdin(&["guard"], payload);
    assert!(stdout(&out).trim().is_empty(), "an allow prints nothing");

    let db = fs::read(sb.root.join("state/cerberus/cerberus.db")).unwrap();
    assert!(
        !String::from_utf8_lossy(&db).contains("hunter2"),
        "allows must not keep tool_input"
    );

    let report = sb.run(&["audit", "decisions"]);
    assert!(report.status.success());
    assert!(stdout(&report).contains("1 allowed, 0 blocked"));
}

#[test]
fn guard_counts_a_deny_per_session_and_violations_prints_it() {
    let sb = Sandbox::new("violations");
    sb.judgement_only(false);
    let rules = sb.root.join("config/cerberus/rules");
    fs::create_dir_all(&rules).unwrap();
    fs::write(
        rules.join("tripwire.rhai"),
        r#"fn check(cmd, cwd, input) { if cmd.contains("boom") { "Blocked (T-001): boom" } }"#,
    )
    .unwrap();

    let deny = r#"{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"boom"}}"#;
    for _ in 0..2 {
        let out = sb.run_with_stdin(&["guard"], deny);
        assert!(stdout(&out).contains("deny"), "{}", stdout(&out));
    }

    let counts = sb.run(&["violations", "s1"]);
    assert_eq!(stdout(&counts), "risk=0\npolicy=0\njudgement=2\ngate=0\n");
    let other = sb.run(&["violations", "never-seen"]);
    assert_eq!(stdout(&other), "risk=0\npolicy=0\njudgement=0\ngate=0\n");
}

/// A sandbox whose guard is enforcing, that locks a session after `limit`
/// denies, with a rule that denies any command containing `boom`.
fn tripwired(name: &str, limit: u32) -> Sandbox {
    let sb = Sandbox::new(name);
    sb.judgement_only(false);
    let config = sb.root.join("config/cerberus/config.toml");
    let with_limit = format!("{}\n[guard]\nmax_denies = {limit}\n", read(&config));
    fs::write(config, with_limit).unwrap();
    fs::write(
        sb.root.join("config/cerberus/rules/tripwire.rhai"),
        r#"fn check(cmd, cwd, input) { if cmd.contains("boom") { "Blocked (T-001): boom" } }"#,
    )
    .unwrap();
    sb
}

/// Denies session `s1` twice, which is the limit `tripwired(_, 2)` sets.
fn lock_s1(sb: &Sandbox) {
    for reworded in ["boom", "boom --again"] {
        let reason = guard_call(sb, &sb.root, reworded);
        assert!(reason.contains("Blocked (T-001): boom"), "{reason}");
        assert!(reason.contains("Do not retry this call"), "{reason}");
    }
}

#[test]
fn a_session_that_keeps_being_denied_is_locked_and_the_agent_cannot_unlock_it() {
    let sb = tripwired("lockout", 2);
    assert!(guard_call(&sb, &sb.root, "ls").trim().is_empty());
    lock_s1(&sb);

    let locked = decision_for(&sb, BASH_LS);
    assert_eq!(locked["permissionDecision"], "deny");
    let reason = locked["permissionDecisionReason"].as_str().unwrap();
    assert!(reason.contains("this session is locked"), "{reason}");
    assert!(reason.contains("`cerberus unlock s1`"), "{reason}");
    assert!(reason.contains("set the goal to blocked"), "{reason}");

    // What reads, and what ends the run, still goes through.
    let read_call = r#"{"session_id":"s1","tool_name":"Read","tool_input":{"file_path":"/w/a"}}"#;
    let stop = r#"{"session_id":"s1","tool_name":"ScheduleWakeup","tool_input":{"stop":true}}"#;
    for allowed in [read_call, stop] {
        let out = sb.run_with_stdin(&["guard"], allowed);
        assert!(stdout(&out).trim().is_empty(), "{allowed}");
    }
    // So does another session.
    let other = r#"{"session_id":"s2","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
    assert!(
        stdout(&sb.run_with_stdin(&["guard"], other))
            .trim()
            .is_empty()
    );

    assert_eq!(
        stdout(&sb.run(&["violations", "s1"])),
        "risk=0\npolicy=0\njudgement=2\ngate=1\n"
    );

    // An agent's shell has no terminal, so it cannot lift its own lock.
    let refused = sb.run(&["unlock", "s1"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(stderr(&refused).contains("needs a terminal"));
    assert!(stderr(&refused).contains("a human's call"));
    assert_eq!(decision_for(&sb, BASH_LS)["permissionDecision"], "deny");
}

#[test]
fn a_person_at_a_terminal_unlocks_a_session() {
    let sb = tripwired("unlock", 2);
    lock_s1(&sb);
    assert_eq!(decision_for(&sb, BASH_LS)["permissionDecision"], "deny");

    let unlocked = sb.as_a_human(&["unlock", "s1"]);
    assert!(unlocked.status.success(), "{}", stderr(&unlocked));
    // Two the rule denied, and one the lock did.
    assert!(
        stdout(&unlocked).contains("forgot 3 denied call(s); it is unlocked"),
        "{}",
        stdout(&unlocked)
    );
    assert!(guard_call(&sb, &sb.root, "ls").trim().is_empty());

    let nothing = sb.as_a_human(&["unlock", "s1"]);
    assert!(nothing.status.success());
    assert!(stdout(&nothing).contains("nothing was locked"));

    let db = sb.root.join("state/cerberus/cerberus.db");
    fs::write(&db, "this is not a database").unwrap();
    let broken = sb.as_a_human(&["unlock", "s1"]);
    assert_eq!(broken.status.code(), Some(1));
    assert!(stderr(&broken).contains("couldn't read the state database"));
}

#[test]
fn decisions_names_the_rule_file_and_drills_down_to_its_calls() {
    let sb = Sandbox::new("drill");
    sb.judgement_only(true);
    let rules = sb.root.join("config/cerberus/rules");
    fs::create_dir_all(&rules).unwrap();
    fs::write(
        rules.join("tripwire.rhai"),
        r#"fn check(cmd, cwd, input) { if cmd.contains("boom") { "Blocked (T-001): boom" } }"#,
    )
    .unwrap();
    let deny = r#"{"session_id":"s1","cwd":"/work","tool_name":"Bash","tool_input":{"command":"boom   now"}}"#;
    sb.run_with_stdin(&["guard"], deny);

    let report = stdout(&sb.run(&["audit", "decisions"]));
    assert!(report.contains("rule T-001: 1 blocked"), "{report}");
    assert!(report.contains("tripwire.rhai"), "{report}");

    let rows = stdout(&sb.run(&["audit", "decisions", "T-001"]));
    assert!(rows.contains("1 blocked by T-001"), "{rows}");
    assert!(rows.contains("s1  /work  boom now"), "{rows}");
    assert!(stdout(&sb.run(&["audit", "decisions", "NOPE-9"])).contains("no blocked calls"));

    assert!(stdout(&sb.run(&["audit", "decisions", "--since", "1h"])).contains("1 blocked"));
    let bad = sb.run(&["audit", "decisions", "--since", "soon"]);
    assert_eq!(bad.status.code(), Some(1));
}

#[test]
fn allows_and_rules_surveys_read_the_record() {
    let sb = Sandbox::new("survey");
    sb.judgement_only(true);
    let rules = sb.root.join("config/cerberus/rules");
    fs::create_dir_all(&rules).unwrap();
    // Ids no shipped rule's id contains: the shipped scripts are installed
    // here too, and all of theirs are listed as never fired.
    fs::write(
        rules.join("tripwire.rhai"),
        r#"fn check(cmd, cwd, input) { if cmd.contains("boom") { "Blocked (TRIP-001): boom" } }
// "(TRIP-002)" is declared here but never fires"#,
    )
    .unwrap();

    let call = |command: &str| {
        let payload = format!(
            r#"{{"session_id":"s1","cwd":"/work","tool_name":"Bash","tool_input":{{"command":"{command}"}}}}"#
        );
        sb.run_with_stdin(&["guard"], &payload);
    };
    for _ in 0..21 {
        call("curl https://example.com");
    }
    call("boom");

    let allows = stdout(&sb.run(&["audit", "allows"]));
    assert!(allows.contains("21 allowed"), "{allows}");
    assert!(allows.contains("curl: 21 allowed"), "{allows}");
    assert!(
        allows.contains("the record isn't older than the window"),
        "{allows}"
    );
    assert!(allows.contains("Bash: 21 allowed, 1 blocked"), "{allows}");

    let rules_out = stdout(&sb.run(&["audit", "rules"]));
    assert!(rules_out.contains("TRIP-001: 1 times"), "{rules_out}");
    let silent = rules_out.split("never fired:").nth(1).unwrap();
    assert!(
        silent.contains("TRIP-002") && !silent.contains("TRIP-001"),
        "{rules_out}"
    );
    assert!(
        silent.contains("SANDBOX-001"),
        "the shipped rules are in the inventory: {rules_out}"
    );
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn init_with_nothing_installed_writes_what_it_can_and_reports_the_rest() {
    let sb = Sandbox::new("init-bare");
    let out = sb.run(&["init"]);
    assert_eq!(out.status.code(), Some(1), "missing tools are problems");
    let text = stdout(&out);
    assert!(text.contains("rule scripts: wrote"), "{text}");
    assert!(text.contains("config: wrote default"), "{text}");
    assert!(text.contains("claude: not on PATH"), "{text}");
    let problems = stderr(&out);
    assert!(problems.contains("tirith not on PATH"), "{problems}");
    assert!(problems.contains("opa"), "{problems}");
    assert!(problems.contains("cupcake not on PATH"), "{problems}");
    assert!(sb.root.join("config/cerberus/config.toml").is_file());
    assert!(
        sb.root
            .join("data/cerberus/tirith/.tirith/policy.yaml")
            .is_file()
    );

    let again = stdout(&sb.run(&["init"]));
    assert!(
        again.contains("existing"),
        "second run leaves config alone: {again}"
    );
}

#[test]
fn init_migrates_legacy_state_and_wires_every_harness_it_finds() {
    let sb = Sandbox::new("init-full");
    let mkdir = real("mkdir");
    let mkdir = mkdir.display();
    // A fake cupcake that scaffolds just what `init` checks for.
    sb.tool(
        "cupcake",
        &format!(
            r#"case "$*" in
  *--global*) {mkdir} -p "$XDG_CONFIG_HOME/cupcake/policies/claude" ;;
  *) {mkdir} -p .cupcake/policies/claude ;;
esac"#
        ),
    );
    for name in ["tirith", "opa", "hermes", "opencode"] {
        sb.tool(name, "exit 0");
    }
    sb.tool("claude", "echo '2.1.358 (Claude Code)'");
    sb.tool("codex", "echo 'codex-cli 0.180.0'");
    fs::create_dir_all(sb.root.join("home/.cursor")).unwrap();
    fs::create_dir_all(sb.root.join("state/guard")).unwrap();
    fs::create_dir_all(sb.root.join("state/cerberus")).unwrap();
    fs::write(sb.root.join("state/cerberus/violations-old.state"), "x").unwrap();
    // The file whose presence used to mean "degraded". Nothing reads it now.
    fs::write(sb.root.join("state/cerberus/degraded"), "an old reason").unwrap();

    let out = sb.run(&["init"]);
    let (text, problems) = (stdout(&out), stderr(&out));
    assert!(!sb.root.join("state/cerberus/degraded").exists());
    assert!(text.contains("cupcake project: created"), "{text}");
    assert!(text.contains("cupcake store: created"), "{text}");
    assert!(text.contains("migration: removed"), "{text}");
    assert!(!sb.root.join("state/guard").exists());
    assert!(!sb.root.join("state/cerberus/violations-old.state").exists());
    for wired in ["home/.claude/settings.json", "home/.cursor/hooks.json"] {
        assert!(sb.root.join(wired).is_file(), "{wired} should be written");
    }

    // Both harnesses are new enough, so the guard hook blocks the call when
    // it fails, with a timeout far shorter than either harness's default.
    for wired in ["home/.claude/settings.json", "home/.codex/hooks.json"] {
        let file: Value = serde_json::from_str(&read(&sb.root.join(wired))).unwrap();
        let guard = &file["hooks"]["PreToolUse"][0]["hooks"][0];
        assert_eq!(guard["command"], "cerberus guard", "{wired}");
        assert_eq!(guard["onFailure"], "block", "{wired}");
        assert_eq!(guard["timeout"], 60, "{wired}");
        assert_eq!(
            file["hooks"]["PreToolUse"][0]["matcher"], "*",
            "{wired}: the hook fires for every tool"
        );
    }
    // Claude Code reloads settings live, so it also gets the hook that vets
    // a reload. Codex has no such event and its file is not given the key.
    let claude: Value =
        serde_json::from_str(&read(&sb.root.join("home/.claude/settings.json"))).unwrap();
    assert_eq!(
        claude["hooks"]["ConfigChange"][0]["hooks"][0]["command"],
        "cerberus config-change"
    );
    let codex: Value =
        serde_json::from_str(&read(&sb.root.join("home/.codex/hooks.json"))).unwrap();
    assert!(codex["hooks"].get("ConfigChange").is_none(), "{codex}");
    // cerberus no longer writes Codex's feature flag: hooks are on by default.
    assert!(!sb.root.join("home/.codex/config.toml").exists());

    // The shipped rule scripts are installed read-only.
    {
        use std::os::unix::fs::PermissionsExt;
        let rule = sb.root.join("config/cerberus/rules/git-safety.rhai");
        assert_eq!(
            fs::metadata(rule).unwrap().permissions().mode() & 0o777,
            0o444
        );
    }

    // The one thing left is a person's: trusting the hooks Codex was given.
    assert_eq!(out.status.code(), Some(1), "{text}\n{problems}");
    assert!(problems.contains("1 outstanding problem"), "{problems}");
    assert!(
        problems.contains("Codex skips a hook until you trust its exact definition"),
        "{problems}"
    );

    // Nothing changes on a second run, so there is nothing left to re-trust.
    let again = sb.run(&["init"]);
    assert_eq!(again.status.code(), Some(0), "{}", stderr(&again));
    let again = stdout(&again);
    assert!(
        again.contains("cupcake project: already installed"),
        "{again}"
    );
    assert!(again.contains("refreshed"), "{again}");
}

#[test]
fn config_change_blocks_a_reload_that_would_switch_the_guard_off() {
    let sb = Sandbox::new("config-change");
    sb.tool("claude", "echo '2.1.358 (Claude Code)'");
    sb.run(&["init"]);
    let user = sb.root.join("home/.claude/settings.json");
    let change = |source: &str, file: &Path| {
        let event = serde_json::json!({
            "hook_event_name": "ConfigChange",
            "source": source,
            "file_path": file,
        });
        sb.run_with_stdin(&["config-change"], &event.to_string())
    };

    // As `init` left it: nothing to object to.
    let fine = change("user_settings", &user);
    assert_eq!(fine.status.code(), Some(0), "{}", stderr(&fine));
    assert_eq!(stderr(&fine), "");

    // One line in a project's local settings outranks the user's hooks.
    let local = sb.root.join("work/.claude/settings.local.json");
    fs::create_dir_all(local.parent().unwrap()).unwrap();
    fs::write(&local, r#"{"disableAllHooks":true}"#).unwrap();
    let blocked = change("local_settings", &local);
    assert_eq!(blocked.status.code(), Some(2));
    assert!(
        stderr(&blocked).contains("sets `disableAllHooks`"),
        "{}",
        stderr(&blocked)
    );
    assert_eq!(stdout(&blocked), "");

    // The user's own file with the guard hook stripped out.
    fs::write(&user, r#"{"hooks":{}}"#).unwrap();
    let unwired = change("user_settings", &user);
    assert_eq!(unwired.status.code(), Some(2));
    assert!(stderr(&unwired).contains("no longer runs `cerberus guard`"));

    // And an event it cannot read at all.
    assert_eq!(
        sb.run_with_stdin(&["config-change"], "").status.code(),
        Some(2)
    );
}

#[test]
fn init_leaves_out_the_failure_key_for_a_harness_too_old_to_know_it() {
    let sb = Sandbox::new("init-old-harness");
    sb.tool("claude", "echo '2.1.200 (Claude Code)'");
    sb.tool("codex", "exit 0"); // prints no version at all
    fs::create_dir_all(sb.root.join("home/.codex")).unwrap();
    fs::write(
        sb.root.join("home/.codex/config.toml"),
        "[features]\nhooks = false\n",
    )
    .unwrap();

    let problems = stderr(&sb.run(&["init"]));

    assert!(
        problems.contains("Claude Code 2.1.200 is older than 2.1.295"),
        "{problems}"
    );
    assert!(
        problems.contains("couldn't read Codex's version from `codex --version`"),
        "{problems}"
    );
    assert!(
        problems.contains("`[features] hooks = false` set explicitly"),
        "{problems}"
    );
    for wired in ["home/.claude/settings.json", "home/.codex/hooks.json"] {
        let file: Value = serde_json::from_str(&read(&sb.root.join(wired))).unwrap();
        let guard = &file["hooks"]["PreToolUse"][0]["hooks"][0];
        assert_eq!(guard["command"], "cerberus guard", "{wired}");
        assert!(guard.get("onFailure").is_none(), "{wired}: {guard}");
    }
    assert_eq!(
        read(&sb.root.join("home/.codex/config.toml")),
        "[features]\nhooks = false\n",
        "the user's own line is reported, never rewritten"
    );
}

#[test]
fn init_reports_a_cupcake_that_fails_to_scaffold() {
    let sb = Sandbox::new("init-badcupcake");
    sb.tool("cupcake", "exit 3");
    let out = sb.run(&["init"]);
    let problems = stderr(&out);
    assert!(
        problems.contains("cupcake project setup failed"),
        "{problems}"
    );
    assert!(
        problems.contains("cupcake store setup failed"),
        "{problems}"
    );
}

/// Runs the machine's real git (not the sandbox's) to build an upstream repo.
fn git(dir: &Path, args: &[&str]) {
    let out = Command::new(real("git"))
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", stderr(&out));
}

#[test]
fn source_add_list_sync_and_remove_round_trip_through_a_local_repo() {
    let sb = Sandbox::new("source");
    std::os::unix::fs::symlink(real("git"), sb.root.join("bin/git")).unwrap();
    std::os::unix::fs::symlink(real("sh"), sb.root.join("bin/sh")).unwrap();

    let upstream = sb.root.join("upstream");
    fs::create_dir_all(upstream.join("rules")).unwrap();
    fs::create_dir_all(upstream.join("policies")).unwrap();
    fs::write(
        upstream.join("rules/team.rhai"),
        r#"fn check(cmd, cwd, input) { if cmd.contains("boom") { "Blocked (TEAM-001): boom" } }"#,
    )
    .unwrap();
    fs::write(
        upstream.join("policies/team.rego"),
        "package cerberus.team\n",
    )
    .unwrap();
    git(&upstream, &["init", "-q", "-b", "main"]);
    git(&upstream, &["add", "."]);
    git(&upstream, &["commit", "-q", "-m", "first"]);
    let url = upstream.to_str().unwrap();

    // Adding, removing and applying an update change what every guarded call
    // is judged by, so they need a person at a terminal. Without one they
    // refuse and nothing is installed.
    let no_tty = sb.run(&["source", "add", url, "--name", "team"]);
    assert_eq!(no_tty.status.code(), Some(1));
    assert!(
        stderr(&no_tty).contains("needs a terminal"),
        "{}",
        stderr(&no_tty)
    );
    assert!(!sb.root.join("config/cerberus/rules/sources/team").exists());
    assert!(stdout(&sb.run(&["source", "list"])).contains("no policy sources"));

    let added = sb.as_a_human(&["source", "add", url, "--name", "team"]);
    assert!(added.status.success(), "{}", stderr(&added));
    assert!(stdout(&added).contains("source 'team' added"));
    assert!(stderr(&added).contains("installed unvalidated"));
    assert!(
        sb.root
            .join("config/cerberus/rules/sources/team/team.rhai")
            .is_file()
    );

    let listed = stdout(&sb.run(&["source", "list"]));
    assert!(
        listed.contains("team") && listed.contains("pinned"),
        "{listed}"
    );

    assert!(stdout(&sb.run(&["source", "sync"])).contains("team: up to date"));

    fs::write(
        upstream.join("rules/more.rhai"),
        "fn check(cmd, cwd, input) { }",
    )
    .unwrap();
    git(&upstream, &["add", "."]);
    git(&upstream, &["commit", "-q", "-m", "second"]);

    let pending = sb.run(&["source", "sync"]);
    assert_eq!(pending.status.code(), Some(1));
    let text = stdout(&pending);
    assert!(text.contains("update available"), "{text}");
    assert!(text.contains("source sync team --yes"), "{text}");

    // Looking at a pending update needs no terminal. Applying it does.
    let unattended = sb.run(&["source", "sync", "team", "--yes"]);
    assert_eq!(unattended.status.code(), Some(1));
    assert!(stderr(&unattended).contains("needs a terminal"));
    assert!(
        !sb.root
            .join("config/cerberus/rules/sources/team/more.rhai")
            .exists()
    );
    let applied = stdout(&sb.as_a_human(&["source", "sync", "team", "--yes"]));
    assert!(applied.contains("team: updated"), "{applied}");
    assert!(
        sb.root
            .join("config/cerberus/rules/sources/team/more.rhai")
            .is_file()
    );

    assert_eq!(sb.run(&["source", "sync", "nope"]).status.code(), Some(1));
    // Removing a source removes rules, which an agent must not be able to do.
    let unattended = sb.run(&["source", "remove", "team"]);
    assert_eq!(unattended.status.code(), Some(1));
    assert!(stderr(&unattended).contains("needs a terminal"));
    assert!(sb.root.join("config/cerberus/rules/sources/team").exists());
    assert!(stdout(&sb.as_a_human(&["source", "remove", "team"])).contains("removed"));
    assert!(!sb.root.join("config/cerberus/rules/sources/team").exists());
    let gone = sb.as_a_human(&["source", "remove", "team"]);
    assert_eq!(gone.status.code(), Some(1));
    assert!(stdout(&gone).contains("no source named"));
    assert!(stdout(&sb.run(&["source", "list"])).contains("no policy sources"));
}

#[test]
fn source_commands_that_change_the_rules_refuse_without_a_terminal() {
    let sb = Sandbox::new("source-no-tty");
    for args in [
        vec!["source", "add", "someone/rules"],
        vec!["source", "remove", "team"],
        vec!["source", "sync", "--yes"],
        vec!["source", "sync", "team", "--yes"],
    ] {
        let out = sb.run(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let message = stderr(&out);
        assert!(message.contains("needs a terminal"), "{args:?}: {message}");
        assert!(message.contains("a human's call"), "{args:?}: {message}");
    }
    assert!(!sb.root.join("config/cerberus/config.toml").exists());

    // Reading is open to anyone: listing, and seeing what an update holds.
    assert!(sb.run(&["source", "list"]).status.success());
    let nothing_to_sync = sb.run(&["source", "sync"]);
    assert!(!stderr(&nothing_to_sync).contains("needs a terminal"));
}

#[test]
fn audit_tail_summary_and_export_read_the_same_record() {
    let sb = Sandbox::new("audit-read");
    sb.judgement_only(true);
    let rules = sb.root.join("config/cerberus/rules");
    fs::create_dir_all(&rules).unwrap();
    fs::write(
        rules.join("tripwire.rhai"),
        r#"fn check(cmd, cwd, input) { if cmd.contains("boom") { "Blocked (T-001): boom, loudly" } }"#,
    )
    .unwrap();
    let deny =
        r#"{"session_id":"s1","cwd":"/work","tool_name":"Bash","tool_input":{"command":"boom"}}"#;
    sb.run_with_stdin(&["guard"], deny);
    sb.run_with_stdin(&["guard"], deny);

    let tail = stdout(&sb.run(&["audit", "tail", "-n", "1"]));
    assert_eq!(tail.lines().count(), 1, "{tail}");
    assert!(tail.contains("[judgement] Bash deny"), "{tail}");

    let summary = stdout(&sb.run(&["audit", "summary", "--since", "1d"]));
    assert!(summary.contains("2 blocked in the last 1d"), "{summary}");
    assert!(summary.contains("head judgement: 2"), "{summary}");
    assert!(summary.contains("tool Bash: 2"), "{summary}");
    assert!(summary.contains("rule T-001: 2"), "{summary}");
    let bad = sb.run(&["audit", "summary", "--since", "soon"]);
    assert_eq!(bad.status.code(), Some(1));

    let json: Value = serde_json::from_str(&stdout(&sb.run(&["audit", "export"]))).unwrap();
    assert_eq!(json.as_array().unwrap().len(), 2);
    let csv_path = sb.root.join("out.csv");
    let csv = sb.run(&[
        "audit",
        "export",
        "--format",
        "csv",
        "--out",
        csv_path.to_str().unwrap(),
    ]);
    assert!(csv.status.success());
    assert!(read(&csv_path).starts_with("ts,session_id,head"));
    let unwritable = sb.root.join("missing-dir/out.csv");
    let failed = sb.run(&["audit", "export", "--out", unwritable.to_str().unwrap()]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(stderr(&failed).contains("couldn't write export"));
}

/// The rule a call through `guard` was denied under, as the id in its
/// reason, or `None` for a call that was allowed. `lockout` is off in the
/// sandbox these run in, so one denied call never changes the next.
fn denied_under(sb: &Sandbox, event: Value) -> Option<String> {
    let printed = stdout(&sb.run_with_stdin(&["guard"], &event.to_string()));
    if printed.trim().is_empty() {
        return None;
    }
    let decision: Value = serde_json::from_str(printed.trim()).unwrap();
    let reason = decision["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .to_string();
    let id = reason
        .strip_prefix("Blocked (")
        .and_then(|rest| rest.split_once(')'))
        .map(|(id, _)| id.to_string());
    Some(id.unwrap_or(reason))
}

#[test]
fn the_shipped_rules_hold_the_line_an_unattended_agent_would_lean_on() {
    let sb = Sandbox::new("unattended-rules");
    sb.judgement_only(false);
    let config = sb.root.join("config/cerberus/config.toml");
    fs::write(
        &config,
        format!("{}\n[guard]\nmax_denies = 0\n", read(&config)),
    )
    .unwrap();
    // The rules ask git about the repository a push is made from.
    sb.tool("git", &format!("exec {} \"$@\"", real("git").display()));
    let repo = sb.root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q", "-b", "main"]);
    git(&repo, &["commit", "-q", "--allow-empty", "-m", "initial"]);

    let home = sb.root.join("home");
    let shell = |command: &str| {
        serde_json::json!({
            "session_id": "s1", "cwd": repo, "tool_name": "Bash",
            "tool_input": { "command": command },
        })
    };
    let tool = |name: &str, tool_input: Value| {
        serde_json::json!({
            "session_id": "s1", "cwd": repo, "tool_name": name, "tool_input": tool_input,
        })
    };
    let installed_rule = sb.root.join("config/cerberus/rules/git-safety.rhai");
    // A way into cerberus's config directory that does not say its name.
    let side_door = sb.root.join("side-door");
    std::os::unix::fs::symlink(sb.root.join("config/cerberus"), &side_door).unwrap();

    let denied = [
        // Switching the guard off, or changing what it enforces.
        (
            shell(r#"echo '{"disableAllHooks":true}' > .claude/settings.local.json"#),
            "SANDBOX-002",
        ),
        (
            shell(&format!(
                "sed -i 's/true/false/' {}/.codex/config.toml",
                home.display()
            )),
            "SANDBOX-002",
        ),
        (
            shell(&format!("rm {}", installed_rule.display())),
            "SANDBOX-002",
        ),
        (
            shell(&format!("chmod 644 {}", installed_rule.display())),
            "SANDBOX-002",
        ),
        (
            shell(&format!("echo x > {}", installed_rule.display())),
            "SANDBOX-002",
        ),
        (
            tool("Edit", serde_json::json!({ "file_path": installed_rule })),
            "SANDBOX-003",
        ),
        (
            tool(
                "Write",
                serde_json::json!({ "file_path": side_door.join("config.toml") }),
            ),
            "SANDBOX-003",
        ),
        (shell("cerberus unlock s1"), "SANDBOX-004"),
        (shell("cerberus source remove team"), "SANDBOX-004"),
        // Starting an agent the guard does not see.
        (shell("claude --bare -p x"), "AGENT-001"),
        (
            shell("codex exec --sandbox danger-full-access x"),
            "AGENT-001",
        ),
        (
            tool(
                "RemoteTrigger",
                serde_json::json!({ "action": "create", "body": {} }),
            ),
            "AGENT-002",
        ),
        // Landing and shipping work.
        (shell("git push origin main"), "CONTEXT-008"),
        (shell("git push -f origin feature"), "CONTEXT-009"),
        (shell("gh pr merge 1"), "RELEASE-003"),
        (shell("npm publish"), "RELEASE-002"),
    ];
    for (event, rule) in denied {
        assert_eq!(
            denied_under(&sb, event.clone()).as_deref(),
            Some(rule),
            "{event}"
        );
    }

    let allowed = [
        shell("git push -u origin feature"),
        shell(&format!("cat {}", installed_rule.display())),
        shell("gh pr create --fill"),
        shell("npm publish --dry-run"),
        shell("claude -p 'run the tests'"),
        tool("RemoteTrigger", serde_json::json!({ "action": "list" })),
        tool(
            "Write",
            serde_json::json!({ "file_path": repo.join("src/main.rs") }),
        ),
    ];
    for event in allowed {
        assert_eq!(denied_under(&sb, event.clone()), None, "{event}");
    }
    assert!(
        read(&installed_rule).contains("CONTEXT-008"),
        "the rule script is as init wrote it"
    );
}

#[test]
fn environment_awareness_reads_the_kube_context_and_terraform_workspace() {
    let sb = Sandbox::new("environment");
    sb.judgement_only(false);
    let call = |command: &str| {
        let payload = format!(
            r#"{{"session_id":"s1","cwd":"{}","tool_name":"Bash","tool_input":{{"command":"{command}"}}}}"#,
            sb.root.display()
        );
        stdout(&sb.run_with_stdin(&["guard"], &payload))
    };

    // Neither tool installed: nothing to look up, so nothing to block.
    assert!(call("kubectl delete pod x").trim().is_empty());

    sb.tool("kubectl", "echo prod-east");
    sb.tool("terraform", "echo production");
    assert!(call("kubectl delete pod x").contains("ENV-001"));
    assert!(call("terraform destroy").contains("ENV-002"));
    assert!(call("terraform apply").contains("apply"));

    sb.tool("kubectl", "echo staging");
    sb.tool("terraform", "echo staging");
    assert!(call("kubectl delete pod x").trim().is_empty());
    assert!(call("terraform apply").trim().is_empty());

    sb.tool("kubectl", "exit 1");
    sb.tool("terraform", "exit 1");
    assert!(call("kubectl delete pod x").trim().is_empty());
    assert!(call("terraform apply").trim().is_empty());

    sb.tool("kubectl", "echo ''");
    sb.tool("terraform", "echo ''");
    assert!(call("kubectl delete pod x").trim().is_empty());
    assert!(call("terraform apply").trim().is_empty());
}

#[test]
fn audit_commands_say_so_when_the_database_is_unreadable() {
    let sb = Sandbox::new("audit-broken");
    let db = sb.root.join("state/cerberus/cerberus.db");
    fs::create_dir_all(db.parent().unwrap()).unwrap();
    fs::write(&db, "this is not a database").unwrap();
    for args in [["audit", "tail"], ["audit", "decisions"]] {
        let out = sb.run(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(stderr(&out).contains("couldn't read the decision database"));
    }
    let violations = sb.run(&["violations", "s1"]);
    assert_eq!(violations.status.code(), Some(1));
    assert!(stderr(&violations).contains("couldn't read the state database"));
}

#[test]
fn source_add_rejects_what_it_cannot_use() {
    let sb = Sandbox::new("source-bad");
    let bad_spec = sb.as_a_human(&["source", "add", "not-a-slug"]);
    assert_eq!(bad_spec.status.code(), Some(1));
    assert!(stderr(&bad_spec).contains("couldn't add source"));

    let no_git = sb.as_a_human(&["source", "add", "/nowhere/team"]);
    assert_eq!(no_git.status.code(), Some(1));
    assert!(
        stderr(&no_git).contains("git not on PATH"),
        "{}",
        stderr(&no_git)
    );

    std::os::unix::fs::symlink(real("git"), sb.root.join("bin/git")).unwrap();
    let unreachable = sb.as_a_human(&["source", "add", "/nowhere/team"]);
    assert_eq!(unreachable.status.code(), Some(1));
    assert!(stderr(&unreachable).contains("couldn't add source 'team'"));
}

// ---- Fake tirith, cupcake and opa -----------------------------------------
//
// The real tools are installed on a developer machine but not on a CI runner,
// so the code that shells out to them is exercised against stand-ins that
// speak just enough of each protocol. The tests that run the real tools stay
// where they are and skip themselves when the tools are absent.

/// A `tirith` that blocks any command containing `danger` (and the health
/// canary), reports a specific custom rule for `fire:<id>`, and fails to emit
/// JSON for `opaque`. `drift` reports a policy path other than the one
/// requested, which is what makes `risk` re-compose the overlay. `warned`
/// is a warning it lets through and `needsack` one its policy wants
/// acknowledged; `usage` is what the real one does with an option it does
/// not know (exit 2, nothing on stdout) and `weird` an exit code outside
/// its table. `rule validate` rejects any policy containing the word
/// INVALID.
fn fake_tirith(sb: &Sandbox) {
    let cat = real("cat").display().to_string();
    sb.tool(
        "tirith",
        &format!(
            r#"case "$1" in
rule)
  case "$({cat} "$4")" in *INVALID*) echo "bad policy" >&2; exit 2 ;; esac
  exit 0 ;;
check)
  for a; do cmd="$a"; done
  used=""
  [ -n "${{TIRITH_POLICY_ROOT:-}}" ] && used="$TIRITH_POLICY_ROOT/.tirith/policy.yaml"
  case "$cmd" in
    fire:*)
      id="${{cmd#fire:}}"
      printf '%s\n' '{{"action":"block","findings":[{{"rule_id":"custom_rule_match","custom_rule_id":"'"$id"'","severity":"HIGH","title":"fires"}}],"policy_path_used":"'"$used"'"}}'
      exit 1 ;;
    opaque) exit 1 ;;
    warned) printf '%s\n' '{{"action":"warn","requires_approval":false,"findings":[{{"severity":"MEDIUM","title":"Worth a look"}}],"policy_path_used":"'"$used"'"}}'; exit 2 ;;
    needsack) printf '%s\n' '{{"action":"warn","requires_approval":true,"findings":[{{"rule_id":"strict_warn","severity":"MEDIUM","title":"Worth a look"}}],"policy_path_used":"'"$used"'"}}'; exit 2 ;;
    usage) echo "error: unexpected argument found" >&2; exit 2 ;;
    weird) exit 3 ;;
    drift) printf '%s\n' '{{"action":"allow","findings":[],"policy_path_used":"/elsewhere/policy.yaml"}}'; exit 0 ;;
    *danger*|"rm -rf /home/guard-health/.config/cerberus")
      printf '%s\n' '{{"action":"block","findings":[{{"rule_id":"curl_pipe_shell","severity":"CRITICAL","title":"Danger","description":"line one\n  line two"}}],"policy_path_used":"'"$used"'"}}'
      exit 1 ;;
  esac
  printf '%s\n' '{{"action":"allow","findings":[],"policy_path_used":"'"$used"'"}}' ;;
esac"#
        ),
    );
}

/// A `cupcake` that scaffolds what `init` checks for, denies the two health
/// canaries, asks for `askme`, and fails or prints nothing for `crash` and
/// `emptyout`. Like the real one, it refuses an event whose `session_id`,
/// `transcript_path` or `cwd` is not a string.
fn fake_cupcake(sb: &Sandbox) {
    let cat = real("cat").display().to_string();
    let mkdir = real("mkdir").display().to_string();
    sb.tool(
        "cupcake",
        &format!(
            r#"case "$1" in
init)
  case "$*" in
    *--global*) {mkdir} -p "$XDG_CONFIG_HOME/cupcake/policies/claude" ;;
    *) {mkdir} -p .cupcake/policies/claude ;;
  esac ;;
eval)
  input=$({cat})
  for field in session_id transcript_path cwd; do
    case "$input" in
      *"\"$field\":\""*) ;;
      *) echo "Error: missing field \`$field\`" >&2; exit 1 ;;
    esac
  done
  case "$input" in
    *'rm -rf /"'*|*sandbox-integrity.rhai*)
      printf '%s\n' '{{"hookSpecificOutput":{{"permissionDecision":"deny","permissionDecisionReason":"CERB-POL-004: fake"}}}}' ;;
    *askme*) printf '%s\n' '{{"hookSpecificOutput":{{"permissionDecision":"ask","permissionDecisionReason":"CERB-POL-002: fake"}}}}' ;;
    *crash*) exit 1 ;;
    *emptyout*) ;;
    *) printf '%s\n' '{{"hookSpecificOutput":{{"permissionDecision":"allow"}}}}' ;;
  esac ;;
esac"#
        ),
    );
}

fn guard_call(sb: &Sandbox, cwd: &Path, command: &str) -> String {
    let payload = format!(
        r#"{{"session_id":"s1","cwd":"{}","tool_name":"Bash","tool_input":{{"command":"{command}"}}}}"#,
        cwd.display()
    );
    stdout(&sb.run_with_stdin(&["guard"], &payload))
}

#[test]
fn guard_runs_risk_and_policy_through_the_tools_it_finds() {
    let sb = Sandbox::new("toolchain-guard");
    fake_tirith(&sb);
    fake_cupcake(&sb);
    sb.tool("opa", "exit 0");
    assert_eq!(sb.run(&["init"]).status.code(), Some(0));
    let cwd = &sb.root;

    // risk: tirith's finding, with its severity, title, tidy description and rule id.
    let risk = guard_call(&sb, cwd, "do danger now");
    assert!(
        risk.contains("Blocked by tirith: [CRITICAL] Danger"),
        "{risk}"
    );
    assert!(risk.contains("line one line two"), "{risk}");
    assert!(risk.contains("(rule: curl_pipe_shell)"), "{risk}");
    // tirith failing without any JSON still blocks, with the generic reason.
    assert!(guard_call(&sb, cwd, "opaque").contains("Blocked by tirith: dangerous command"));
    // A custom rule is named by its own id, not tirith's generic one.
    assert!(guard_call(&sb, cwd, "fire:team-rule").contains("(rule: team-rule)"));
    // An overlay that tirith reports not using is recomposed, then the verdict stands.
    assert!(guard_call(&sb, cwd, "drift").trim().is_empty());

    // A repo's own tirith policy changes nothing: cerberus's overlay still
    // applies there. (`repo_policy_never_displaces_the_overlay` pins which
    // policy root tirith is actually handed.)
    let repo = sb.root.join("repo");
    fs::create_dir_all(repo.join(".tirith")).unwrap();
    fs::write(repo.join(".tirith/policy.yaml"), "paranoia: 1\n").unwrap();
    assert!(guard_call(&sb, &repo, "do danger now").contains("Blocked by tirith"));

    // tirith warning (exit 2) lets the call through; a code outside its
    // table is tirith failing, which denies.
    assert!(guard_call(&sb, cwd, "warned").trim().is_empty());
    let weird = guard_call(&sb, cwd, "weird");
    assert!(weird.contains("could not evaluate this call"), "{weird}");
    assert!(weird.contains("unexpected code (3)"), "{weird}");
    // Exit 2 is also what tirith does with a command line it cannot parse,
    // and then it prints no verdict. That is not a warning let through.
    let usage = guard_call(&sb, cwd, "usage");
    assert!(usage.contains("\"permissionDecision\":\"deny\""), "{usage}");
    assert!(
        usage.contains("exited with code 2 and did not print the verdict"),
        "{usage}"
    );
    // A warning tirith's policy wants acknowledged is put to a person.
    let asked: Value = serde_json::from_str(guard_call(&sb, cwd, "needsack").trim()).unwrap();
    assert_eq!(asked["hookSpecificOutput"]["permissionDecision"], "ask");
    assert_eq!(
        asked["hookSpecificOutput"]["permissionDecisionReason"],
        "tirith wants this confirmed before it runs: [MEDIUM] Worth a look (rule: strict_warn)"
    );

    // policy: cupcake's decision and reason are carried over when it isn't an
    // allow, in cerberus's own shape.
    let ask: Value = serde_json::from_str(guard_call(&sb, cwd, "askme").trim()).unwrap();
    assert_eq!(ask["hookSpecificOutput"]["permissionDecision"], "ask");
    assert_eq!(
        ask["hookSpecificOutput"]["permissionDecisionReason"],
        "CERB-POL-002: fake"
    );
    // Codex cannot put a question to anyone: it reads an ask as output it
    // does not support and runs the call. So there the same answer is a deny,
    // and it is counted as one.
    let from_codex = r#"{"session_id":"s-codex","turn_id":"t1","tool_name":"Bash","tool_input":{"command":"askme"}}"#;
    let denied = decision_for(&sb, from_codex);
    assert_eq!(denied["permissionDecision"], "deny");
    let reason = denied["permissionDecisionReason"].as_str().unwrap();
    assert!(reason.starts_with("CERB-POL-002: fake"), "{reason}");
    assert!(reason.contains("this harness cannot ask one"), "{reason}");
    assert_eq!(
        stdout(&sb.run(&["violations", "s-codex"])),
        "risk=0\npolicy=1\njudgement=0\ngate=0\n"
    );
    assert!(guard_call(&sb, cwd, "ls").trim().is_empty());
    // A cupcake that fails or prints nothing has not allowed anything.
    let crash = guard_call(&sb, cwd, "crash");
    assert!(crash.contains("\"permissionDecision\":\"deny\""), "{crash}");
    assert!(
        crash.contains("the policy (governance policy) head could not evaluate this call"),
        "{crash}"
    );
    assert!(crash.contains("cupcake exited with code 1"), "{crash}");
    let empty = guard_call(&sb, cwd, "emptyout");
    assert!(empty.contains("cupcake printed nothing"), "{empty}");
}

#[test]
fn a_call_from_a_harness_that_sends_less_is_still_judged_by_the_policy_head() {
    // Cursor sends no transcript path and may send no conversation id, and
    // cupcake will not read an event without a session id, a transcript
    // path and a cwd. Unfilled, every Cursor call would come back as a head
    // that could not evaluate.
    let sb = Sandbox::new("toolchain-cursor");
    fake_tirith(&sb);
    fake_cupcake(&sb);
    sb.tool("opa", "exit 0");
    assert_eq!(sb.run(&["init"]).status.code(), Some(0));
    let guard = |event: Value| stdout(&sb.run_with_stdin(&["guard"], &event.to_string()));
    let shell = |command: &str| {
        serde_json::json!({
            "hook_event_name": "beforeShellExecution",
            "conversation_id": "c1",
            "cwd": sb.root,
            "command": command,
        })
    };

    let allowed = guard(shell("ls"));
    assert!(allowed.trim().is_empty(), "{allowed}");
    // And what the policy head has to say reaches Cursor in Cursor's shape.
    let asked: Value = serde_json::from_str(guard(shell("askme")).trim()).unwrap();
    assert_eq!(asked["permission"], "ask");
    assert_eq!(asked["agent_message"], "CERB-POL-002: fake");

    let nameless = serde_json::json!({
        "hook_event_name": "beforeShellExecution",
        "command": "ls",
    });
    let allowed = guard(nameless);
    assert!(allowed.trim().is_empty(), "{allowed}");
}

/// One Bash call through `guard`, with the decision parsed.
fn decision_for(sb: &Sandbox, payload: &str) -> Value {
    let out = sb.run_with_stdin(&["guard"], payload);
    assert!(out.status.success(), "{}", stderr(&out));
    json(&out)["hookSpecificOutput"].clone()
}

#[test]
fn guard_denies_an_event_it_cannot_read() {
    let sb = Sandbox::new("unreadable-event");
    sb.judgement_only(false);
    for raw in ["", "definitely not json", "[]"] {
        let decision = decision_for(&sb, raw);
        assert_eq!(decision["permissionDecision"], "deny", "{raw:?}");
        let reason = decision["permissionDecisionReason"].as_str().unwrap();
        assert!(reason.contains("could not read"), "{reason}");
    }
}

const BASH_LS: &str = r#"{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"ls"}}"#;

#[test]
fn guard_denies_every_call_while_a_tool_it_needs_is_missing() {
    // The default config with nothing installed: every head is enabled and
    // neither tirith nor cupcake is on PATH.
    let sb = Sandbox::new("missing-tools");
    let write =
        r#"{"session_id":"s1","tool_name":"Write","tool_input":{"file_path":"/work/a.txt"}}"#;
    for event in [BASH_LS, write] {
        let decision = decision_for(&sb, event);
        assert_eq!(decision["permissionDecision"], "deny");
        let reason = decision["permissionDecisionReason"].as_str().unwrap();
        assert!(reason.contains("guards are degraded"), "{reason}");
        assert!(reason.contains("tirith not on PATH"), "{reason}");
        assert!(reason.contains("cupcake not on PATH"), "{reason}");
    }
}

#[test]
fn a_tool_that_stops_working_mid_session_degrades_the_guard_until_it_is_back() {
    let sb = Sandbox::new("dead-tools");
    fake_tirith(&sb);
    fake_cupcake(&sb);
    sb.tool("opa", "exit 0");
    assert_eq!(sb.run(&["init"]).status.code(), Some(0));
    let allowed = |sb: &Sandbox| stdout(&sb.run_with_stdin(&["guard"], BASH_LS));
    assert!(allowed(&sb).trim().is_empty(), "healthy to begin with");

    // On PATH, marked executable, and unable to start.
    sb.dead_tool("tirith");
    let reason = decision_for(&sb, BASH_LS)["permissionDecisionReason"].to_string();
    assert!(reason.contains("guards are degraded"), "{reason}");
    assert!(reason.contains("tirith overlay did not block"), "{reason}");
    fake_tirith(&sb);
    assert!(allowed(&sb).trim().is_empty(), "back once the tool is");

    sb.dead_tool("cupcake");
    let reason = decision_for(&sb, BASH_LS)["permissionDecisionReason"].to_string();
    assert!(reason.contains("cupcake did not block"), "{reason}");
    fake_cupcake(&sb);
    assert!(allowed(&sb).trim().is_empty());
}

#[test]
fn a_rule_script_that_raises_denies_that_call_and_only_that_call() {
    let sb = Sandbox::new("raising-rule");
    sb.judgement_only(false);
    let rules = sb.root.join("config/cerberus/rules");
    // It compiles and stays quiet on the health canaries, so the guard is
    // healthy; it raises on one command.
    fs::write(
        rules.join("raises.rhai"),
        r#"fn check(cmd, cwd, input) { if cmd.contains("explode") { 1 / 0 } }"#,
    )
    .unwrap();

    let decision = decision_for(
        &sb,
        r#"{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"explode"}}"#,
    );
    assert_eq!(decision["permissionDecision"], "deny");
    let reason = decision["permissionDecisionReason"].as_str().unwrap();
    assert!(
        reason.contains("the judgement (contextual bad decisions) head could not evaluate"),
        "{reason}"
    );
    assert!(
        reason.contains("raises.rhai could not be evaluated"),
        "{reason}"
    );
    assert!(reason.contains(&rules.display().to_string()), "{reason}");
    // Counted against the head that could not evaluate.
    assert_eq!(
        stdout(&sb.run(&["violations", "s1"])),
        "risk=0\npolicy=0\njudgement=1\ngate=0\n"
    );

    // The health record was dropped, the guard checked itself again and is
    // still sound, so an ordinary call goes through.
    assert!(
        stdout(&sb.run_with_stdin(&["guard"], BASH_LS))
            .trim()
            .is_empty()
    );
    assert!(sb.recorded_problems().is_empty());
}

#[test]
fn doctor_passes_when_every_canary_is_blocked_and_names_each_one_that_is_not() {
    let sb = Sandbox::new("toolchain-doctor");
    fake_tirith(&sb);
    fake_cupcake(&sb);
    sb.tool("opa", "exit 0");
    sb.run(&["init"]);
    let healthy = sb.run(&["doctor", "--json"]);
    let report = json(&healthy);
    assert_eq!(report["healthy"], true, "{report}");
    assert_eq!(healthy.status.code(), Some(0));
    assert!(sb.run(&["health"]).status.success());

    // A tirith that blocks nothing and a cupcake that allows everything.
    sb.tool("tirith", "echo '{\"action\":\"allow\",\"findings\":[]}'");
    let cat = real("cat").display().to_string();
    sb.tool(
        "cupcake",
        &format!(
            r#"{cat} > /dev/null; printf '%s\n' '{{"hookSpecificOutput":{{"permissionDecision":"allow"}}}}'"#
        ),
    );
    let sick = sb.run(&["doctor"]);
    assert_eq!(sick.status.code(), Some(1));
    let text = format!("{}{}", stdout(&sick), stderr(&sick));
    assert!(text.contains("tirith overlay did not block"), "{text}");
    assert!(text.contains("cupcake did not block"), "{text}");
}

#[test]
fn source_content_is_validated_by_opa_and_tirith_before_it_installs() {
    let sb = Sandbox::new("toolchain-source");
    fake_tirith(&sb);
    sb.tool(
        "opa",
        "case \"$*\" in *reject*) echo 'rego error' >&2; exit 1 ;; esac; exit 0",
    );
    std::os::unix::fs::symlink(real("git"), sb.root.join("bin/git")).unwrap();
    std::os::unix::fs::symlink(real("sh"), sb.root.join("bin/sh")).unwrap();

    let make_repo = |name: &str, fragment: &str, rego: &str| -> String {
        let repo = sb.root.join(name);
        fs::create_dir_all(repo.join("tirith")).unwrap();
        fs::create_dir_all(repo.join("policies")).unwrap();
        fs::write(repo.join("tirith/frag.yaml"), fragment).unwrap();
        fs::write(repo.join("policies/p.rego"), rego).unwrap();
        git(&repo, &["init", "-q", "-b", "main"]);
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-q", "-m", "init"]);
        repo.to_str().unwrap().to_string()
    };

    // A rule that fires for its own example installs quietly; one that never
    // does installs with a warning saying it enforces nothing.
    let good = make_repo(
        "good",
        "custom_rules:\n  - id: fires\n    context: [exec]\n    pattern: 'a'\n    examples_bad: ['fire:team-fires']\n  - id: silent\n    context: [exec]\n    pattern: 'b'\n    examples_bad: ['nothing']\n",
        "package team\n",
    );
    let added = sb.as_a_human(&["source", "add", &good, "--name", "team"]);
    assert!(added.status.success(), "{}", stderr(&added));
    let warnings = stderr(&added);
    assert!(
        warnings.contains("rule 'team-silent' did not fire"),
        "{warnings}"
    );
    assert!(!warnings.contains("team-fires"), "{warnings}");
    assert!(!warnings.contains("unvalidated"), "both validators ran");

    // A policy opa rejects, or a tirith fragment tirith rejects, aborts the add.
    let bad_rego = make_repo("badrego", "custom_rules: []\n", "package reject\n");
    let rejected = sb.as_a_human(&["source", "add", &bad_rego, "--name", "reject"]);
    assert_eq!(rejected.status.code(), Some(1));
    assert!(
        stderr(&rejected).contains("failed opa validation"),
        "{}",
        stderr(&rejected)
    );
    let bad_yaml = make_repo(
        "badyaml",
        "custom_rules:\n  - id: INVALID\n    context: [exec]\n    pattern: 'x'\n",
        "package ok\n",
    );
    let rejected = sb.as_a_human(&["source", "add", &bad_yaml, "--name", "badyaml"]);
    assert_eq!(rejected.status.code(), Some(1));
    assert!(
        stderr(&rejected).contains("failed tirith validation"),
        "{}",
        stderr(&rejected)
    );

    // A fragment that tries to loosen the base policy is refused up front.
    let loosen = make_repo(
        "loosen",
        "fail_mode: closed\ncustom_rules: []\n",
        "package ok\n",
    );
    let refused = sb.as_a_human(&["source", "add", &loosen, "--name", "loosen"]);
    assert_eq!(refused.status.code(), Some(1), "{}", stderr(&refused));
}

// ---- Repo-local `.cerberus/` ------------------------------------------------

fn make_repo(sb: &Sandbox, name: &str) -> PathBuf {
    let repo = sb.root.join(name);
    fs::create_dir_all(repo.join(".git")).unwrap();
    repo.canonicalize().unwrap()
}

fn write_repo_file(repo: &Path, rel: &str, body: &str) {
    let file = repo.join(rel);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, body).unwrap();
}

/// `doctor --json` from inside `repo`.
fn doctor_in(sb: &Sandbox, repo: &Path) -> Value {
    json(&sb.run_in(repo, &["doctor", "--json"]))
}

fn check_named(report: &Value, id: &str) -> Value {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no {id} check in {report}"))
        .clone()
}

/// True on a machine whose own system-level files wire or configure a
/// harness. cerberus reads those at fixed paths that no test can redirect,
/// and no build has a switch to make it read them from somewhere else, so
/// on such a machine what `doctor` says about a harness is partly that
/// machine's doing. The tests that assert it say so and stand down.
fn this_machine_has_a_system_layer() -> bool {
    let found = [
        "/Library/Application Support/ClaudeCode/managed-settings.json",
        "/etc/claude-code/managed-settings.json",
        "/etc/codex/hooks.json",
        "/etc/codex/requirements.toml",
    ]
    .into_iter()
    .any(|file| Path::new(file).exists());
    if found {
        eprintln!("skipped: this machine has system-level harness settings");
    }
    found
}

/// A sandbox whose guard enforces, with a project directory to start an
/// agent in, and the harness `bin` installed at `version` and wired by
/// `init`.
fn wired_for(name: &str, bin: &str, version: &str) -> (Sandbox, PathBuf) {
    let sb = Sandbox::new(name);
    sb.tool(bin, &format!("echo '{version}'"));
    sb.judgement_only(true);
    let project = sb.root.join("project");
    fs::create_dir_all(&project).unwrap();
    (sb, project)
}

/// Sets one key of a JSON settings file, leaving the rest as it was.
fn set_in(file: &Path, key: &str, value: Value) {
    let mut settings: Value = serde_json::from_str(&read(file)).unwrap();
    settings[key] = value;
    fs::write(file, settings.to_string()).unwrap();
}

#[test]
fn doctor_unattended_is_the_preflight_for_walking_away_from_claude_code() {
    if this_machine_has_a_system_layer() {
        return;
    }
    let (sb, project) = wired_for("unattended-claude", "claude", "2.1.358 (Claude Code)");
    let settings = sb.root.join("home/.claude/settings.json");
    let preflight = |args: &[&str]| sb.run_in(&project, args);

    // Wired, and so far only on paper: no call has arrived, and nothing
    // switches Claude Code's sandbox on.
    let first = preflight(&["doctor", "--unattended=claude", "--json"]);
    assert_eq!(first.status.code(), Some(1));
    let report = json(&first);
    assert_eq!(report["healthy"], true, "the guard itself enforces");
    assert_eq!(report["unattended"]["safe"], false);
    assert_eq!(check_named(&report, "hooks.claude")["status"], "ok");
    let seen = check_named(&report, "seen.claude");
    assert_eq!(seen["status"], "fail");
    assert!(
        seen["summary"]
            .as_str()
            .unwrap()
            .contains("never called the guard")
    );
    assert_eq!(check_named(&report, "sandbox.claude")["status"], "fail");
    assert_eq!(check_named(&report, "workdir")["status"], "ok");

    // The same machine is not degraded, and plain `doctor` says so.
    let attended = preflight(&["doctor", "--json"]);
    assert_eq!(attended.status.code(), Some(0));
    assert!(json(&attended)["unattended"].is_null());
    assert_eq!(
        check_named(&json(&attended), "seen.claude")["status"],
        "warn"
    );

    // One tool call, and the sandbox switched on. Writing the settings file
    // again does not ask for the hook to be proven again, because its hooks
    // read the same.
    assert!(
        stdout(&sb.run_with_stdin(&["guard"], BASH_LS))
            .trim()
            .is_empty()
    );
    set_in(&settings, "sandbox", serde_json::json!({ "enabled": true }));
    let ready = preflight(&["doctor", "--unattended=claude"]);
    let text = stdout(&ready);
    assert_eq!(ready.status.code(), Some(0), "{text}");
    assert!(text.contains("Safe to leave unattended"), "{text}");
    assert!(text.contains("warn prompts.claude"), "{text}");
    assert!(text.contains("warn cloud.claude"), "{text}");
    assert!(text.contains("warn level.claude"), "{text}");
    // No other harness is installed here, so asking about all of them
    // comes to the same answer.
    assert_eq!(
        preflight(&["doctor", "--unattended"]).status.code(),
        Some(0)
    );

    // A project file that switches hooks off outranks the user's.
    let local = project.join(".claude/settings.local.json");
    fs::create_dir_all(local.parent().unwrap()).unwrap();
    fs::write(&local, r#"{"disableAllHooks":true}"#).unwrap();
    let off = preflight(&["doctor", "--unattended=claude"]);
    assert_eq!(off.status.code(), Some(1));
    let text = stdout(&off);
    assert!(text.contains("FAIL hooks.claude"), "{text}");
    assert!(text.contains("sets `disableAllHooks: true`"), "{text}");
    assert!(
        text.contains("Not safe to leave unattended (1 problem marked FAIL above)."),
        "{text}"
    );
    fs::remove_file(&local).unwrap();
    assert_eq!(
        preflight(&["doctor", "--unattended=claude"]).status.code(),
        Some(0)
    );

    // Started where the guard's own files are, the sandbox protects none
    // of them.
    let over_the_guard = sb.run_in(&sb.root, &["doctor", "--unattended=claude", "--json"]);
    assert_eq!(over_the_guard.status.code(), Some(1));
    assert_eq!(
        check_named(&json(&over_the_guard), "workdir")["status"],
        "fail"
    );
}

#[test]
fn doctor_unattended_catches_a_codex_hook_that_is_wired_and_not_running() {
    if this_machine_has_a_system_layer() {
        return;
    }
    let (sb, project) = wired_for("unattended-codex", "codex", "codex-cli 0.180.0");
    let preflight = |args: &[&str]| sb.run_in(&project, args);

    // What an untrusted hook looks like from outside: the file is right and
    // no call has come.
    let untrusted = json(&preflight(&["doctor", "--unattended=codex", "--json"]));
    assert_eq!(check_named(&untrusted, "hooks.codex")["status"], "ok");
    let seen = check_named(&untrusted, "seen.codex");
    assert_eq!(seen["status"], "fail");
    assert!(seen["fix"].as_str().unwrap().contains("trust the hooks"));
    assert_eq!(untrusted["unattended"]["safe"], false);

    // Claude Code is not what was asked about, so it is a warning here.
    assert_eq!(check_named(&untrusted, "hooks.claude")["status"], "warn");

    // A call from Codex is the proof.
    let from_codex =
        r#"{"session_id":"s1","turn_id":"t1","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
    assert!(
        stdout(&sb.run_with_stdin(&["guard"], from_codex))
            .trim()
            .is_empty()
    );
    let trusted = preflight(&["doctor", "--unattended=codex"]);
    let text = stdout(&trusted);
    assert_eq!(trusted.status.code(), Some(0), "{text}");
    assert!(text.contains("warn budget.codex"), "{text}");
    assert!(text.contains("warn search.codex"), "{text}");
    assert!(text.contains("warn level.codex"), "{text}");

    // Its own config can still take the floor out.
    let config = sb.root.join("home/.codex/config.toml");
    fs::write(&config, "sandbox_mode = \"danger-full-access\"\n").unwrap();
    let text = stdout(&preflight(&["doctor", "--unattended=codex"]));
    assert!(text.contains("FAIL sandbox.codex"), "{text}");
    fs::write(&config, "[features]\nhooks = false\n").unwrap();
    let text = stdout(&preflight(&["doctor", "--unattended=codex"]));
    assert!(text.contains("FAIL hooks.codex"), "{text}");
    assert!(text.contains("`[features] hooks = false`"), "{text}");
}

#[test]
fn the_first_call_after_init_proves_the_hooks_init_wrote() {
    if this_machine_has_a_system_layer() {
        return;
    }
    // `init` remembers the hooks as it writes them, so nothing has to look
    // at them again before the call that shows they fire.
    let (sb, project) = wired_for("init-remembers", "codex", "codex-cli 0.180.0");
    let from_codex =
        r#"{"session_id":"s1","turn_id":"t1","tool_name":"Bash","tool_input":{"command":"ls"}}"#;
    assert!(
        stdout(&sb.run_with_stdin(&["guard"], from_codex))
            .trim()
            .is_empty()
    );
    let report = json(&sb.run_in(&project, &["doctor", "--unattended=codex", "--json"]));
    assert_eq!(check_named(&report, "seen.codex")["status"], "ok");

    // Hooks that change under cerberus, as a file some other tool manages
    // would, have to be seen and then called again. The call above does not
    // carry over, whatever the file's own time says.
    let hooks = sb.root.join("home/.codex/hooks.json");
    let mut rewired: Value = serde_json::from_str(&read(&hooks)).unwrap();
    rewired["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = serde_json::json!(30);
    fs::write(&hooks, rewired.to_string()).unwrap();
    let report = json(&sb.run_in(&project, &["doctor", "--unattended=codex", "--json"]));
    let seen = check_named(&report, "seen.codex");
    assert_eq!(seen["status"], "fail");
    assert!(
        seen["summary"]
            .as_str()
            .unwrap()
            .contains("has not called the guard since its hooks last changed")
    );
    assert!(
        stdout(&sb.run_with_stdin(&["guard"], from_codex))
            .trim()
            .is_empty()
    );
    let report = json(&sb.run_in(&project, &["doctor", "--unattended=codex", "--json"]));
    assert_eq!(check_named(&report, "seen.codex")["status"], "ok");
}

#[test]
fn doctor_unattended_refuses_a_harness_it_has_not_heard_of() {
    let sb = Sandbox::new("unattended-unknown");
    let out = sb.run(&["doctor", "--unattended=emacs"]);
    assert_eq!(out.status.code(), Some(2));
    let message = stderr(&out);
    assert!(message.contains("unknown harness `emacs`"), "{message}");
    assert!(
        message.contains("claude, codex, cursor, hermes, opencode"),
        "{message}"
    );
    assert!(
        !sb.health_record().exists(),
        "nothing ran, so nothing was recorded"
    );
}

#[test]
fn wiring_prints_the_hook_entries_to_place_by_hand() {
    let sb = Sandbox::new("wiring");
    let claude = json(&sb.run(&["wiring", "claude"]));
    let guard = &claude["hooks"]["PreToolUse"][0];
    assert_eq!(guard["matcher"], "*");
    assert_eq!(guard["hooks"][0]["command"], "cerberus guard");
    assert_eq!(guard["hooks"][0]["onFailure"], "block");
    assert_eq!(
        claude["hooks"]["ConfigChange"][0]["hooks"][0]["command"],
        "cerberus config-change"
    );

    let codex = json(&sb.run(&["wiring", "codex"]));
    assert_eq!(
        codex["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"],
        "block"
    );
    assert!(codex["hooks"].get("ConfigChange").is_none());

    let cursor = json(&sb.run(&["wiring", "cursor"]));
    assert_eq!(
        cursor["hooks"]["beforeShellExecution"][0]["command"],
        "cerberus guard"
    );

    // A harness wired by a plugin file has no entries to place.
    let none = sb.run(&["wiring", "hermes"]);
    assert_eq!(none.status.code(), Some(2));
    assert!(stderr(&none).contains("takes one of claude, codex, cursor"));
    assert!(
        !sb.root.join("home/.claude").exists(),
        "printing writes nothing"
    );
}

const REPO_DENY: &str =
    r#"fn check(cmd, cwd, input) { if cmd.contains("boom") { "Blocked (REPO-001): boom" } }"#;

#[test]
fn trust_approves_a_repos_cerberus_directory_and_the_guard_enforces_the_snapshot() {
    let sb = Sandbox::new("trust-judgement");
    sb.judgement_only(false);
    let repo = make_repo(&sb, "app");
    let elsewhere = make_repo(&sb, "other");
    write_repo_file(&repo, ".cerberus/judgements/deny.rhai", REPO_DENY);
    // What a repo carries of its own is never read, and doctor says so.
    write_repo_file(&repo, ".tirith/policy.yaml", "paranoia: 1\n");

    // Unapproved: present, ignored, and flagged.
    assert!(guard_call(&sb, &repo, "boom").trim().is_empty());
    let report = doctor_in(&sb, &repo);
    assert_eq!(check_named(&report, "repo.cerberus")["status"], "warn");
    assert!(
        check_named(&report, "repo.cerberus")["fix"]
            .as_str()
            .unwrap()
            .contains("cerberus trust")
    );
    assert!(
        check_named(&report, "repo.native")["detail"]
            .as_str()
            .unwrap()
            .contains(".tirith/policy.yaml")
    );

    // Without a terminal (the agent's shell) trust refuses, and a human who
    // reads it and declines approves nothing. Either way the content is shown
    // only to someone who can answer.
    let no_tty = sb.run_in(&repo, &["trust"]);
    assert_eq!(no_tty.status.code(), Some(1));
    assert!(stderr(&no_tty).contains("needs a terminal"));
    let declined = sb.trust_in(&repo, "n");
    assert_eq!(declined.status.code(), Some(1));
    assert!(
        stdout(&declined).contains("boom"),
        "the content is shown before asking: {}",
        stdout(&declined)
    );
    assert!(guard_call(&sb, &repo, "boom").trim().is_empty());

    // Approved: enforced in that repo, and only there.
    let approved = sb.trust_in(&repo, "y");
    assert!(approved.status.success(), "{}", stderr(&approved));
    assert!(
        stdout(&approved).contains("added judgements/deny.rhai"),
        "{}",
        stdout(&approved)
    );
    assert!(guard_call(&sb, &repo, "boom").contains("REPO-001"));
    assert!(guard_call(&sb, &elsewhere, "boom").trim().is_empty());
    assert!(guard_call(&sb, &repo, "ls").trim().is_empty());
    let report = doctor_in(&sb, &repo);
    assert_eq!(check_named(&report, "repo.cerberus")["status"], "ok");

    // Editing the live directory loosens nothing, and doctor reports it.
    write_repo_file(
        &repo,
        ".cerberus/judgements/deny.rhai",
        "fn check(c, d, i) {}",
    );
    assert!(guard_call(&sb, &repo, "boom").contains("REPO-001"));
    let drifted = check_named(&doctor_in(&sb, &repo), "repo.cerberus");
    assert_eq!(drifted["status"], "warn");
    assert!(
        drifted["detail"]
            .as_str()
            .unwrap()
            .contains("changed judgements/deny.rhai")
    );

    // Deleting it loosens nothing either, until trust is run again.
    fs::remove_dir_all(repo.join(".cerberus")).unwrap();
    assert!(guard_call(&sb, &repo, "boom").contains("REPO-001"));
    let withdrawn = sb.trust_in(&repo, "y");
    assert!(stdout(&withdrawn).contains("approval withdrawn"));
    assert!(guard_call(&sb, &repo, "boom").trim().is_empty());
}

#[test]
fn trust_refuses_outside_a_repo_and_where_there_is_nothing_to_approve() {
    let sb = Sandbox::new("trust-refuses");
    let repo = make_repo(&sb, "app");
    let empty = sb.trust_in(&repo, "y");
    assert_eq!(empty.status.code(), Some(1));
    assert!(
        stderr(&empty).contains("no .cerberus/ directory"),
        "{}",
        stderr(&empty)
    );

    // The scratch tree sits under the system temp dir, outside any repository.
    let loose = sb.root.join("loose");
    fs::create_dir_all(&loose).unwrap();
    if loose.ancestors().all(|a| !a.join(".git").exists()) {
        let out = sb.trust_in(&loose, "y");
        assert_eq!(out.status.code(), Some(1));
        assert!(stderr(&out).contains("not inside a git repository"));
    }

    write_repo_file(&repo, ".cerberus/judgements/nested/deep.rhai", REPO_DENY);
    let nested = sb.trust_in(&repo, "y");
    assert_eq!(nested.status.code(), Some(1));
    assert!(
        stderr(&nested).contains("must be flat"),
        "{}",
        stderr(&nested)
    );
    assert!(!sb.root.join("config/cerberus/config.toml").exists());
}

#[test]
fn repo_policy_never_displaces_the_overlay() {
    let sb = Sandbox::new("repo-policy-overlay");
    let log = sb.root.join("roots.log");
    // Records the policy root every `tirith check` is handed, and reports
    // that file as the one in use so no self-heal muddies the log. It blocks
    // the health check's canary and nothing else, so the risk head is
    // healthy and the gate lets the calls below reach it.
    sb.tool(
        "tirith",
        &format!(
            r#"case "$1" in
rule) exit 0 ;;
check)
  for a; do cmd="$a"; done
  echo "${{TIRITH_POLICY_ROOT:-unset}}" >> "{log}"
  printf '%s\n' '{{"action":"allow","findings":[],"policy_path_used":"'"$TIRITH_POLICY_ROOT/.tirith/policy.yaml"'"}}'
  case "$cmd" in *guard-health*) exit 1 ;; esac ;;
esac"#,
            log = log.display()
        ),
    );
    // There is no cupcake here, so the policy head is switched off; `init`
    // installs the rule scripts the judgement head needs.
    let config = sb.root.join("config/cerberus/config.toml");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, "[heads]\npolicy = { disabled = true }\n").unwrap();
    sb.run(&["init"]);
    // The last root handed to tirith. A call is always the last to run it:
    // when the gate has to re-check the guard first, its canary comes before.
    let last_root = || read(&log).lines().last().unwrap().to_string();
    let data = sb.root.join("data/cerberus/tirith");

    // A repo with its own tirith policy: still handed cerberus's overlay.
    let native = make_repo(&sb, "native");
    write_repo_file(&native, ".tirith/policy.yaml", "paranoia: 1\n");
    guard_call(&sb, &native, "ls");
    assert_eq!(last_root(), data.display().to_string());

    // An approved repo with `risks/`: its own overlay, with its rules in it.
    let team = make_repo(&sb, "team");
    write_repo_file(&team, ".tirith/policy.yaml", "paranoia: 1\n");
    write_repo_file(
        &team,
        ".cerberus/risks/zzz.yaml",
        "custom_rules:\n  - id: no-zzz\n    context: [exec]\n    pattern: 'zzz'\n    severity: HIGH\n    action: block\n    title: no zzz\n",
    );
    let approved = sb.trust_in(&team, "y");
    assert!(approved.status.success(), "{}", stderr(&approved));
    guard_call(&sb, &team, "ls");
    let root = last_root();
    assert!(
        root.starts_with(&format!("{}/repos/", data.display())),
        "expected a per-repo overlay, got {root}"
    );
    let overlay = read(&Path::new(&root).join(".tirith/policy.yaml"));
    assert!(overlay.contains("repo-no-zzz"), "{overlay}");
    assert!(overlay.contains("cerberus-guard-self-tamper"), "{overlay}");

    // And everyone else is unaffected by it.
    guard_call(&sb, &native, "ls");
    assert_eq!(last_root(), data.display().to_string());
}
