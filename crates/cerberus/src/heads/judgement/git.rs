use super::shell::OPERATORS;
use crate::process::{PROBE_DEADLINE, git_cmd, run_to_exit};
use std::path::Path;

const GLOBAL_FLAGS_WITH_VALUE: [&str; 6] = [
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--exec-path",
];
const TARGET_SUBCOMMANDS: [&str; 8] = [
    "checkout", "switch", "restore", "push", "branch", "rebase", "commit", "clean",
];

/// One `git` invocation found in a tokenized command line: its subcommand,
/// the args up to the next shell operator, and the directory it actually
/// runs in.
pub(super) struct GitInvocation {
    pub(super) subcommand: String,
    pub(super) args: Vec<String>,
    /// `-C`'s value, or the target of a `cd` earlier in the same command
    /// line, if either is present. Relative to the hook's cwd; `None` means
    /// the invocation runs in the hook's cwd unchanged.
    pub(super) dir: Option<String>,
}

/// Walks every `git` token, skips its global flags to find the subcommand,
/// and collects that invocation's args up to the next shell operator, for
/// the subcommands `git-safety.rhai` and other callers care about.
///
/// The scanning is deliberately loose: it checks every token position
/// rather than only command starts, so `echo git checkout` is treated the
/// same as a real invocation. Erring toward more scrutiny matches the
/// guard's intent.
pub(super) fn find_git_invocations(tokens: &[String]) -> Vec<GitInvocation> {
    let mut result = Vec::new();
    let mut index = 0;
    // Tracks `cd <dir>` seen earlier on the same line, since it changes the
    // directory every later invocation runs in. Reset by a shell operator
    // that starts a new command context.
    let mut cd_dir: Option<String> = None;
    while index < tokens.len() {
        if tokens[index] == "cd" && index + 1 < tokens.len() {
            let target = tokens[index + 1].as_str();
            if !target.starts_with('-') && !OPERATORS.contains(&target) {
                cd_dir = Some(target.to_string());
            }
            index += 1;
            continue;
        }
        if tokens[index] != "git" {
            index += 1;
            continue;
        }
        let mut dash_c: Option<String> = None;
        let mut sub_index = index + 1;
        while sub_index < tokens.len() {
            let t = tokens[sub_index].as_str();
            if GLOBAL_FLAGS_WITH_VALUE.contains(&t) {
                if t == "-C" && sub_index + 1 < tokens.len() {
                    dash_c = Some(tokens[sub_index + 1].clone());
                }
                sub_index += 2;
            } else if t.starts_with('-') {
                sub_index += 1;
            } else {
                break;
            }
        }
        index += 1;
        if sub_index >= tokens.len() {
            continue;
        }
        let subcommand = tokens[sub_index].clone();
        if !TARGET_SUBCOMMANDS.contains(&subcommand.as_str()) {
            continue;
        }
        let mut args = Vec::new();
        let mut arg_index = sub_index + 1;
        while arg_index < tokens.len() && !OPERATORS.contains(&tokens[arg_index].as_str()) {
            args.push(tokens[arg_index].clone());
            arg_index += 1;
        }
        // -C wins over cd: it is applied by git itself, after the shell has
        // already chdir'd.
        let dir = dash_c.or_else(|| cd_dir.clone());
        result.push(GitInvocation {
            subcommand,
            args,
            dir,
        });
    }
    result
}

/// Already-classified flags for `checkout`/`switch`/`restore` args. See
/// [`parse_args`].
#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct ParsedArgs {
    pub(super) creating: bool,
    pub(super) staged: bool,
    pub(super) worktree: bool,
    pub(super) dashdash: bool,
    pub(super) target: Option<String>,
    pub(super) pathspecs: Vec<String>,
}

pub(super) fn parse_args(args: &[String]) -> ParsedArgs {
    let mut parsed = ParsedArgs::default();
    let mut after_dashdash = false;
    let mut i = 0;
    while i < args.len() {
        let word = &args[i];
        if after_dashdash {
            parsed.pathspecs.push(word.clone());
            i += 1;
            continue;
        }
        match word.as_str() {
            "--" => {
                parsed.dashdash = true;
                after_dashdash = true;
            }
            "-b" | "-B" | "-c" | "-C" | "--create" | "--orphan" => parsed.creating = true,
            "--staged" | "-S" => parsed.staged = true,
            "--worktree" | "-W" => parsed.worktree = true,
            "--source" | "-s" => i += 1, // takes a value; skip it
            w if w.starts_with('-') => {}
            _ => {
                if parsed.target.is_none() {
                    parsed.target = Some(word.clone());
                }
                parsed.pathspecs.push(word.clone());
            }
        }
        i += 1;
    }
    parsed
}

/// A probe's answer, or why there isn't one.
///
/// These used to return a bare `bool` or an empty string, which folded "git
/// said no" and "git could not be asked" into one value, and the rules read
/// that value as permission: a `git status` that failed looked like a clean
/// tree. `Err` now travels up into the rule script as a raised error, which
/// `engine::evaluate` reports as a rule that could not evaluate.
pub(super) type Probe<T> = Result<T, String>;

/// git's exit code when it stops on a fatal error. For some of the probes
/// below that is how an ordinary "no" arrives: not a repository, no upstream
/// configured, no commit yet.
const GIT_FATAL: i32 = 128;

/// Runs one read-only git command under the probe deadline and returns its
/// exit code and stdout. A git that can't start, runs past the deadline, or
/// dies on a signal is an error, never an answer.
fn run(cwd: &Path, args: &[&str]) -> Probe<(i32, String)> {
    let name = args.first().copied().unwrap_or_default();
    run_to_exit(
        &format!("`git {name}`"),
        git_cmd(cwd, args),
        None,
        PROBE_DEADLINE,
    )
}

fn unexpected(args: &[&str], code: i32) -> String {
    let name = args.first().copied().unwrap_or_default();
    format!("`git {name}` exited with code {code}")
}

/// For the commands whose exit code is the answer: 0 is yes, 1 is no.
fn yes_or_no(cwd: &Path, args: &[&str]) -> Probe<bool> {
    match run(cwd, args)?.0 {
        0 => Ok(true),
        1 => Ok(false),
        code => Err(unexpected(args, code)),
    }
}

/// stdout of a command that has to succeed to mean anything.
fn output(cwd: &Path, args: &[&str]) -> Probe<String> {
    match run(cwd, args)? {
        (0, out) => Ok(out),
        (code, _) => Err(unexpected(args, code)),
    }
}

/// stdout of a command that stops fatally when there is simply nothing to
/// report, trimmed; `None` for that case and for empty output.
fn optional_output(cwd: &Path, args: &[&str]) -> Probe<Option<String>> {
    match run(cwd, args)? {
        (0, out) => Ok(Some(out.trim().to_string()).filter(|s| !s.is_empty())),
        (GIT_FATAL, _) => Ok(None),
        (code, _) => Err(unexpected(args, code)),
    }
}

/// True if `name` is an existing local branch.
pub(super) fn ref_exists_as_branch(cwd: &Path, name: &str) -> Probe<bool> {
    ref_exists(cwd, &format!("refs/heads/{name}"))
}

pub(super) fn is_inside_work_tree(cwd: &Path) -> Probe<bool> {
    let args = ["rev-parse", "--is-inside-work-tree"];
    match run(cwd, &args)?.0 {
        0 => Ok(true),
        GIT_FATAL => Ok(false),
        code => Err(unexpected(&args, code)),
    }
}

pub(super) fn ref_exists(cwd: &Path, refname: &str) -> Probe<bool> {
    yes_or_no(cwd, &["show-ref", "--verify", "--quiet", refname])
}

/// True if there are staged or unstaged changes to tracked files. Untracked
/// files are ignored: they carry over across a checkout or switch anyway.
pub(super) fn tree_is_dirty(cwd: &Path) -> Probe<bool> {
    let status = output(cwd, &["status", "--porcelain", "--untracked-files=no"])?;
    Ok(!status.trim().is_empty())
}

/// True if the given pathspecs have unstaged changes that a restore or
/// checkout would discard.
pub(super) fn would_discard(cwd: &Path, pathspecs: &[String]) -> Probe<bool> {
    let mut args = vec!["diff", "--name-only", "--"];
    if pathspecs.is_empty() {
        args.push(".");
    } else {
        args.extend(pathspecs.iter().map(String::as_str));
    }
    Ok(!output(cwd, &args)?.trim().is_empty())
}

/// True if `ancestor` is an ancestor of, or equal to, `descendant`.
pub(super) fn is_ancestor(cwd: &Path, ancestor: &str, descendant: &str) -> Probe<bool> {
    yes_or_no(cwd, &["merge-base", "--is-ancestor", ancestor, descendant])
}

/// The current branch's configured upstream (e.g. "origin/main"), or `None`
/// if there isn't one.
pub(super) fn upstream_ref(cwd: &Path) -> Probe<Option<String>> {
    optional_output(
        cwd,
        &[
            "rev-parse",
            "--abbrev-ref",
            "--symbolic-full-name",
            "@{upstream}",
        ],
    )
}

/// The current branch name, or `None` for a detached HEAD.
pub(super) fn current_branch(cwd: &Path) -> Probe<Option<String>> {
    let branch = optional_output(cwd, &["rev-parse", "--abbrev-ref", "HEAD"])?;
    Ok(branch.filter(|name| name != "HEAD"))
}

/// The branch `remote` treats as its default (`develop`, `main`), as this
/// clone last learned it, or `None` when the clone has no record of one.
///
/// This is `refs/remotes/<remote>/HEAD`, which `git clone` sets and `git
/// remote set-head` updates. It is read from the local clone only: a probe
/// on the guard's path never reaches the network.
pub(super) fn default_branch(cwd: &Path, remote: &str) -> Probe<Option<String>> {
    let head = format!("refs/remotes/{remote}/HEAD");
    let args = ["symbolic-ref", "--quiet", "--short", head.as_str()];
    match run(cwd, &args)? {
        (0, out) => {
            let branch = out.trim();
            let branch = branch.strip_prefix(&format!("{remote}/")).unwrap_or(branch);
            Ok(Some(branch.to_string()).filter(|name| !name.is_empty()))
        }
        // 1: the ref is not set. Fatal: not a repository.
        (1 | GIT_FATAL, _) => Ok(None),
        (code, _) => Err(unexpected(&args, code)),
    }
}

/// Output of a dry-run `git clean` with the given (non-force) args, used to
/// check whether a forced clean would actually remove anything.
pub(super) fn clean_dry_run(cwd: &Path, extra_args: &[String]) -> Probe<String> {
    let mut args = vec!["clean", "-n"];
    args.extend(extra_args.iter().map(String::as_str));
    output(cwd, &args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::heads::judgement::shell::tokenize;
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command as StdCommand;

    fn init_repo() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cerberus-git-test-{}-{}",
            std::process::id(),
            fastrand()
        ));
        fs::create_dir_all(&dir).unwrap();
        run(&dir, &["init", "-q"]);
        run(&dir, &["config", "user.email", "test@example.com"]);
        run(&dir, &["config", "user.name", "Test"]);
        fs::write(dir.join("file.txt"), "one\n").unwrap();
        run(&dir, &["add", "."]);
        run(&dir, &["commit", "-q", "-m", "initial"]);
        dir
    }

    fn run(dir: &Path, args: &[&str]) {
        let status = StdCommand::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success(), "git {:?} failed in {:?}", args, dir);
    }

    // subsec_nanos() alone can collide between parallel test threads
    // scheduled within the same nanosecond window; an atomic counter
    // guarantees uniqueness regardless of timing.
    fn fastrand() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .subsec_nanos() as u64;
        nanos.wrapping_mul(1_000_003).wrapping_add(n)
    }

    #[test]
    fn tree_is_dirty_false_on_clean_repo() {
        let dir = init_repo();
        assert_eq!(tree_is_dirty(&dir), Ok(false));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn tree_is_dirty_true_with_unstaged_edit() {
        let dir = init_repo();
        fs::write(dir.join("file.txt"), "two\n").unwrap();
        assert_eq!(tree_is_dirty(&dir), Ok(true));
        fs::remove_dir_all(&dir).ok();
    }

    /// A directory that exists and is not inside any repository.
    fn not_a_repo() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cerberus-git-test-{}-{}-plain",
            std::process::id(),
            fastrand()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_probe_git_cannot_answer_is_an_error_not_a_no() {
        // Outside a repository `git status` stops fatally. That used to come
        // back as empty output, which read as "clean tree".
        let dir = not_a_repo();
        let err = tree_is_dirty(&dir).unwrap_err();
        assert!(err.contains("`git status` exited with code 128"), "{err}");
        assert!(would_discard(&dir, &[]).is_err());
        assert!(clean_dry_run(&dir, &[]).is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_probes_whose_fatal_exit_means_no_still_say_no() {
        let dir = not_a_repo();
        assert_eq!(is_inside_work_tree(&dir), Ok(false));
        assert_eq!(upstream_ref(&dir), Ok(None));
        assert_eq!(current_branch(&dir), Ok(None));
        fs::remove_dir_all(&dir).ok();

        let repo = init_repo();
        assert_eq!(is_inside_work_tree(&repo), Ok(true));
        assert_eq!(upstream_ref(&repo), Ok(None), "no upstream configured");
        assert!(current_branch(&repo).unwrap().is_some());
        assert_eq!(ref_exists_as_branch(&repo, "no-such-branch"), Ok(false));
        assert_eq!(is_ancestor(&repo, "HEAD", "HEAD"), Ok(true));
        fs::remove_dir_all(&repo).ok();
    }

    #[test]
    fn default_branch_is_what_the_clone_recorded_for_that_remote() {
        let repo = init_repo();
        assert_eq!(default_branch(&repo, "origin"), Ok(None), "never recorded");

        run(
            &repo,
            &["update-ref", "refs/remotes/origin/develop", "HEAD"],
        );
        run(
            &repo,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/develop",
            ],
        );
        assert_eq!(
            default_branch(&repo, "origin"),
            Ok(Some("develop".to_string()))
        );
        assert_eq!(
            default_branch(&repo, "upstream"),
            Ok(None),
            "another remote"
        );
        fs::remove_dir_all(&repo).ok();

        let plain = not_a_repo();
        assert_eq!(default_branch(&plain, "origin"), Ok(None));
        fs::remove_dir_all(&plain).ok();
    }

    #[test]
    fn an_ancestry_question_about_a_ref_that_does_not_exist_is_an_error() {
        let repo = init_repo();
        let err = is_ancestor(&repo, "HEAD", "no-such-ref").unwrap_err();
        assert!(
            err.contains("`git merge-base` exited with code 128"),
            "{err}"
        );
        fs::remove_dir_all(&repo).ok();
    }

    #[test]
    fn a_probe_in_a_directory_that_does_not_exist_is_an_error() {
        let gone = Path::new("/cerberus-test/no/such/directory");
        assert!(tree_is_dirty(gone).is_err());
        assert!(ref_exists(gone, "refs/heads/main").is_err());
    }

    #[test]
    fn find_git_invocations_skips_global_flags_to_reach_subcommand() {
        let tokens = tokenize("git -C /some/path --git-dir foo checkout main");
        let found = find_git_invocations(&tokens);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].subcommand, "checkout");
        assert_eq!(found[0].args, vec!["main"]);
    }

    #[test]
    fn find_git_invocations_captures_dash_c_as_the_invocation_dir() {
        let tokens = tokenize("git -C /some/path checkout main");
        let found = find_git_invocations(&tokens);
        assert_eq!(found[0].dir.as_deref(), Some("/some/path"));
    }

    #[test]
    fn find_git_invocations_dir_is_none_without_dash_c_or_cd() {
        let tokens = tokenize("git checkout main");
        assert_eq!(find_git_invocations(&tokens)[0].dir, None);
    }

    #[test]
    fn find_git_invocations_carries_a_leading_cd_into_the_invocation() {
        let tokens = tokenize("cd /repo && git switch main");
        let found = find_git_invocations(&tokens);
        assert_eq!(found[0].dir.as_deref(), Some("/repo"));
    }

    #[test]
    fn find_git_invocations_prefers_dash_c_over_an_earlier_cd() {
        // git applies -C itself, after the shell has already chdir'd.
        let tokens = tokenize("cd /repo && git -C /other switch main");
        let found = find_git_invocations(&tokens);
        assert_eq!(found[0].dir.as_deref(), Some("/other"));
    }

    #[test]
    fn find_git_invocations_gives_each_invocation_its_own_dir() {
        let tokens = tokenize("git -C /a switch main && git -C /b clean -f");
        let found = find_git_invocations(&tokens);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].dir.as_deref(), Some("/a"));
        assert_eq!(found[1].dir.as_deref(), Some("/b"));
    }

    #[test]
    fn find_git_invocations_ignores_non_target_subcommands() {
        let tokens = tokenize("git status");
        assert!(find_git_invocations(&tokens).is_empty());
    }

    #[test]
    fn find_git_invocations_stops_args_at_the_next_operator() {
        let tokens = tokenize("git checkout main && echo done");
        let found = find_git_invocations(&tokens);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].args, vec!["main"]);
    }

    #[test]
    fn find_git_invocations_finds_multiple_in_one_command() {
        let tokens = tokenize("git checkout main && git restore file.txt");
        let found = find_git_invocations(&tokens);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].subcommand, "checkout");
        assert_eq!(found[1].subcommand, "restore");
    }

    #[test]
    fn parse_args_detects_branch_creation_flags() {
        assert!(parse_args(&["-b".to_string(), "new-branch".to_string()]).creating);
        assert!(parse_args(&["--orphan".to_string()]).creating);
        assert!(!parse_args(&["main".to_string()]).creating);
    }

    #[test]
    fn parse_args_source_flag_skips_its_value() {
        let parsed = parse_args(&[
            "--source".to_string(),
            "main".to_string(),
            "file.txt".to_string(),
        ]);
        assert_eq!(parsed.target, Some("file.txt".to_string()));
        assert_eq!(parsed.pathspecs, vec!["file.txt".to_string()]);
    }

    #[test]
    fn parse_args_dashdash_treats_everything_after_as_pathspec() {
        let parsed = parse_args(&["--".to_string(), "-weird-file".to_string()]);
        assert!(parsed.dashdash);
        assert_eq!(parsed.pathspecs, vec!["-weird-file".to_string()]);
        assert_eq!(parsed.target, None);
    }

    #[test]
    fn parse_args_staged_and_worktree_flags() {
        let parsed = parse_args(&["--staged".to_string(), "-W".to_string()]);
        assert!(parsed.staged);
        assert!(parsed.worktree);
    }
}
