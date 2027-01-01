use std::env;
use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// How long a head's own tool (`tirith`, `cupcake`) may take on one call.
pub const HEAD_DEADLINE: Duration = Duration::from_secs(10);
/// How long a state probe (`git`, `kubectl`, `terraform`) may take.
pub const PROBE_DEADLINE: Duration = Duration::from_secs(5);
/// How often [`run_with_deadline`] looks at the child while it waits.
const POLL_INTERVAL: Duration = Duration::from_millis(2);

/// The file `bin` resolves to: the first executable of that name on `PATH`.
pub fn resolve(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    env::split_paths(&path_var)
        .map(|dir| dir.join(bin))
        .find(|candidate| is_executable(candidate))
}

pub fn command_exists(bin: &str) -> bool {
    resolve(bin).is_some()
}

/// A subprocess that ran to the end: how it exited and what it printed.
#[derive(Debug)]
pub struct Ran {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
}

/// Why [`run_with_deadline`] has no result to give. Either way the caller
/// learned nothing from the subprocess, which is different from the
/// subprocess answering "no".
#[derive(Debug, PartialEq, Eq)]
pub enum RunError {
    /// The process never started, or could not be waited on.
    Failed(String),
    /// It was still running at the deadline and was killed.
    TimedOut(Duration),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RunError::Failed(why) => write!(f, "could not run ({why})"),
            RunError::TimedOut(after) => write!(f, "timed out after {}s", after.as_secs()),
        }
    }
}

/// Runs `cmd` to completion, feeding it `stdin` and collecting its stdout,
/// and kills it if it is still going at `deadline`.
///
/// Every subprocess on the guard's path goes through here. A hook that hangs
/// is a tool call that never gets judged, and the harness's own hook timeout
/// is minutes long, so each call carries a deadline of its own and a timeout
/// is reported as a failure rather than waited out.
///
/// stdin is written and stdout is read on their own threads, so a child that
/// fills one pipe before draining the other cannot deadlock the wait. stderr
/// is discarded.
pub fn run_with_deadline(
    mut cmd: Command,
    stdin: Option<&[u8]>,
    deadline: Duration,
) -> Result<Ran, RunError> {
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|e| RunError::Failed(e.to_string()))?;

    if let (Some(bytes), Some(mut pipe)) = (stdin, child.stdin.take()) {
        let bytes = bytes.to_vec();
        thread::spawn(move || {
            let _ = pipe.write_all(&bytes);
        });
    }
    let (sender, receiver) = mpsc::channel();
    if let Some(mut pipe) = child.stdout.take() {
        thread::spawn(move || {
            let mut out = Vec::new();
            let _ = pipe.read_to_end(&mut out);
            let _ = sender.send(out);
        });
    }

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RunError::TimedOut(deadline));
            }
            Ok(None) => thread::sleep(POLL_INTERVAL),
            Err(e) => {
                let _ = child.kill();
                return Err(RunError::Failed(e.to_string()));
            }
        }
    };
    // The child is gone, but something it started may still hold the pipe
    // open. Its output is owed within what is left of the deadline.
    let remaining = deadline.saturating_sub(started.elapsed());
    let stdout = receiver
        .recv_timeout(remaining.max(POLL_INTERVAL))
        .map_err(|_| RunError::TimedOut(deadline))?;
    Ok(Ran { status, stdout })
}

/// [`run_with_deadline`] for a caller that wants the exit code and the
/// output as text. `label` is how the command is named in the error: the
/// error is what a deny reason quotes, so it has to say which tool failed.
///
/// A process ended by a signal has no exit code and is an error here, the
/// same as one that never started: neither gave an answer.
pub fn run_to_exit(
    label: &str,
    cmd: Command,
    stdin: Option<&[u8]>,
    deadline: Duration,
) -> Result<(i32, String), String> {
    let ran = run_with_deadline(cmd, stdin, deadline).map_err(|e| format!("{label} {e}"))?;
    let code = ran
        .status
        .code()
        .ok_or_else(|| format!("{label} was ended by a signal"))?;
    Ok((code, String::from_utf8_lossy(&ran.stdout).into_owned()))
}

/// Builds `git -C <dir> <args>` — the one shared primitive `judgement::git`
/// (read-only introspection of the repo being edited) and `sources::repo`
/// (cloning/mutating a cerberus-owned cache of a different, remote repo)
/// both invoke git through, rather than each constructing the same
/// `Command` independently.
pub fn git_cmd(dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(dir).args(args);
    cmd
}

/// Runs `git_cmd(dir, args)` and returns stdout as a string, empty on any
/// failure (missing repo, bad ref, git not installed) — an empty result is
/// the caller's signal to interpret, not this function's to report.
pub fn git_stdout(dir: &Path, args: &[&str]) -> String {
    git_cmd(dir, args)
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .unwrap_or_default()
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str) -> Command {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", script]);
        cmd
    }

    #[test]
    fn resolve_finds_what_is_on_path_and_nothing_else() {
        let found = resolve("sh").expect("sh is on PATH wherever tests run");
        assert!(found.is_absolute() && found.ends_with("sh"), "{found:?}");
        assert!(command_exists("sh"));
        assert_eq!(resolve("cerberus-test-binary-that-does-not-exist"), None);
        assert!(!command_exists("cerberus-test-binary-that-does-not-exist"));
    }

    #[test]
    fn returns_the_exit_status_and_stdout() {
        let ran = run_with_deadline(sh("echo out; exit 3"), None, PROBE_DEADLINE).unwrap();
        assert_eq!(ran.status.code(), Some(3));
        assert_eq!(ran.stdout, b"out\n");
    }

    #[test]
    fn feeds_stdin_to_the_child() {
        let ran = run_with_deadline(sh("cat"), Some(b"payload"), PROBE_DEADLINE).unwrap();
        assert_eq!(ran.stdout, b"payload");
    }

    #[test]
    fn a_child_that_ignores_a_large_stdin_does_not_deadlock() {
        let big = vec![b'x'; 1 << 20];
        let ran = run_with_deadline(sh("echo done"), Some(&big), PROBE_DEADLINE).unwrap();
        assert_eq!(ran.stdout, b"done\n");
    }

    #[test]
    fn kills_a_child_still_running_at_the_deadline() {
        let deadline = Duration::from_millis(100);
        let started = Instant::now();
        let result = run_with_deadline(sh("sleep 30"), None, deadline);
        assert_eq!(result.unwrap_err(), RunError::TimedOut(deadline));
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the wait must end at the deadline, not when the child would have"
        );
    }

    #[test]
    fn times_out_when_a_grandchild_keeps_the_pipe_open() {
        let deadline = Duration::from_millis(200);
        let result = run_with_deadline(sh("sleep 30 & exit 0"), None, deadline);
        assert_eq!(result.unwrap_err(), RunError::TimedOut(deadline));
    }

    #[test]
    fn reports_a_binary_that_cannot_start() {
        let cmd = Command::new("cerberus-test-binary-that-does-not-exist");
        let err = run_with_deadline(cmd, None, PROBE_DEADLINE).unwrap_err();
        assert!(matches!(err, RunError::Failed(_)), "{err:?}");
        assert!(err.to_string().starts_with("could not run ("), "{err}");
    }

    #[test]
    fn run_to_exit_gives_the_code_and_the_output_as_text() {
        let result = run_to_exit("tool", sh("echo hi; exit 7"), None, PROBE_DEADLINE);
        assert_eq!(result, Ok((7, "hi\n".to_string())));
    }

    #[test]
    fn run_to_exit_names_the_command_that_could_not_start() {
        let cmd = Command::new("cerberus-test-binary-that-does-not-exist");
        let err = run_to_exit("`git status`", cmd, None, PROBE_DEADLINE).unwrap_err();
        assert!(err.starts_with("`git status` could not run ("), "{err}");
    }

    #[test]
    fn run_to_exit_names_the_command_that_timed_out() {
        let err = run_to_exit("cupcake", sh("sleep 30"), None, Duration::from_millis(100));
        assert_eq!(err, Err("cupcake timed out after 0s".to_string()));
    }

    #[test]
    fn a_process_ended_by_a_signal_is_an_error_not_an_exit_code() {
        let err = run_to_exit("tirith", sh("kill -9 $$"), None, PROBE_DEADLINE);
        assert_eq!(err, Err("tirith was ended by a signal".to_string()));
    }

    #[test]
    fn a_timeout_says_how_long_it_waited() {
        let err = RunError::TimedOut(Duration::from_secs(10));
        assert_eq!(err.to_string(), "timed out after 10s");
    }
}
