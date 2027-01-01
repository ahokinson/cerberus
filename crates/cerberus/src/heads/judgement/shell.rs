use crate::config::{GuardPaths, resolve};
use std::path::Path;

/// Tokenizes a shell command line respecting single/double quotes (with
/// backslash escapes inside double quotes) and treating the shell control
/// operators as their own tokens even when not surrounded by whitespace
/// (e.g. "status;git" -> ["status", ";", "git"]), matching zsh's `${(z)}`
/// closely enough for finding invocations and where they end. Shared by any
/// rule that needs to scan a raw command string, not git-specific.
pub(crate) fn tokenize(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = input.chars().peekable();

    while let Some(&c) = chars.peek() {
        match c {
            ' ' | '\t' | '\n' | '\r' => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
                chars.next();
            }
            '\'' => {
                chars.next();
                for c2 in chars.by_ref() {
                    if c2 == '\'' {
                        break;
                    }
                    current.push(c2);
                }
            }
            '"' => {
                chars.next();
                while let Some(c2) = chars.next() {
                    if c2 == '"' {
                        break;
                    }
                    if c2 == '\\'
                        && let Some(c3) = chars.next()
                    {
                        current.push(c3);
                        continue;
                    }
                    current.push(c2);
                }
            }
            ';' | '|' | '&' => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
                chars.next();
                let mut op = c.to_string();
                if let Some(&next) = chars.peek() {
                    let doubled = (c == '|' && next == '|')
                        || (c == '&' && next == '&')
                        || (c == '|' && next == '&');
                    if doubled {
                        op.push(next);
                        chars.next();
                    }
                }
                tokens.push(op);
            }
            _ => {
                current.push(c);
                chars.next();
            }
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

pub(super) const OPERATORS: [&str; 6] = [";", "|", "||", "&", "&&", "|&"];

/// The operators that join the stages of one pipeline, as opposed to the
/// ones that end it.
const PIPES: [&str; 2] = ["|", "|&"];

/// Commands that only read the files they are given.
const READERS: [&str; 12] = [
    "cat", "grep", "rg", "ls", "head", "tail", "stat", "wc", "jq", "diff", "test", "[",
];

/// Commands that pass their input along and act on nothing it names. After a
/// stage that named one of the guard's files, a stage has to be one of these
/// or a reader: anything else (`xargs`, a shell, a `while read` loop) can
/// turn the names coming down the pipe into a write.
const FILTERS: [&str; 9] = [
    "sort", "uniq", "cut", "tr", "nl", "column", "less", "more", "tee",
];

/// Words that come before the command they run: a prefix command, or a
/// shell keyword that opens a test or a body.
const PREFIXES: [&str; 17] = [
    "sudo", "doas", "command", "builtin", "exec", "env", "nohup", "time", "if", "then", "else",
    "elif", "do", "while", "until", "!", "{",
];

/// Commands that change the directory every later command runs in.
const DIRECTORY_CHANGES: [&str; 2] = ["cd", "pushd"];

/// True for a `NAME=value` word, which sets a variable for the command
/// after it rather than being one.
fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// The command one stage of a pipeline runs, by its file name, and the
/// words after it. `None` for a stage that is only assignments or prefixes.
fn program(stage: &[String]) -> Option<(&str, &[String])> {
    let at = stage
        .iter()
        .position(|word| !is_assignment(word) && !PREFIXES.contains(&word.as_str()))?;
    let name = stage[at].rsplit('/').next().unwrap_or(&stage[at]);
    Some((name, &stage[at + 1..]))
}

/// The pieces of one word that could each be a path: the word, what follows
/// its last `=` (`--file=path`, `of=path`), and what sits on either side of
/// a redirection written without a space (`>path`, `2>>path`, `<path`).
fn candidates(word: &str) -> impl Iterator<Item = &str> {
    std::iter::once(word)
        .chain(word.rsplit_once('=').map(|(_, value)| value))
        .chain(word.split(['>', '<']))
        .map(|piece| piece.trim_start_matches(['|', '&']))
        .filter(|piece| !piece.is_empty())
}

/// True if `word` names one of the guard's files: it resolves to one from
/// `dir`, or it has one spelled out somewhere inside it, which is how a path
/// appears in a script handed to an interpreter or a quoted `sh -c`.
fn names_guard(word: &str, dir: &Path, guard: &GuardPaths, needles: &[String]) -> bool {
    candidates(word).any(|piece| {
        needles.iter().any(|needle| piece.contains(needle.as_str())) || guard.names(piece, dir)
    })
}

/// The words of one stage that an output redirection writes to: the text
/// after a `>` in the same word, or the next word when nothing follows it.
fn redirect_targets(stage: &[String]) -> Vec<&str> {
    let mut targets = Vec::new();
    for (index, word) in stage.iter().enumerate() {
        let Some((_, after)) = word.rsplit_once('>') else {
            continue;
        };
        let after = after.trim_start_matches(['|', '&']);
        if !after.is_empty() {
            targets.push(after);
        } else if let Some(next) = stage.get(index + 1) {
            targets.push(next.as_str());
        }
    }
    targets
}

/// The guard's own files that `cmd` would write, as the command spells
/// them. Empty when it writes none, which includes every command that only
/// reads them.
///
/// There is no safe dry run for an arbitrary `sed`, `jq` or `python`
/// mutation, so this goes by the shape of the command and errs toward
/// calling it a write. The command is split into pipelines and each
/// pipeline into stages, and a guard file counts as written when:
///
/// - a stage redirects output into it;
/// - a stage that is not one of [`READERS`] names it (`rm`, `mv`, `cp`,
///   `chmod`, `sed -i`, `tee`, an interpreter given a script that mentions
///   it, a `for` loop over it);
/// - a stage after one that named it is neither a reader nor one of
///   [`FILTERS`], since it can act on the names it is piped.
///
/// A `cd` or `pushd` earlier on the line moves the directory later relative
/// paths are taken from. What this cannot see is a path that is never
/// written out: one held in a variable, built from pieces, or decoded. That
/// is the limit SECURITY.md describes, not a case this tries to cover.
pub(crate) fn guard_paths_written(cmd: &str, cwd: &Path, guard: &GuardPaths) -> Vec<String> {
    let tokens = tokenize(cmd);
    let needles = guard.needles();
    let mut dir = cwd.to_path_buf();
    let mut written: Vec<String> = Vec::new();

    let ends_pipeline =
        |token: &String| OPERATORS.contains(&token.as_str()) && !PIPES.contains(&token.as_str());
    for pipeline in tokens.split(ends_pipeline) {
        // The guard files an earlier stage of this pipeline named.
        let mut upstream: Vec<String> = Vec::new();
        for stage in pipeline.split(|token| PIPES.contains(&token.as_str())) {
            let Some((name, arguments)) = program(stage) else {
                continue;
            };
            if DIRECTORY_CHANGES.contains(&name) {
                if let Some(target) = arguments.iter().find(|word| !word.starts_with('-')) {
                    dir = resolve(target, &dir, guard.home());
                }
                continue;
            }
            let named: Vec<String> = stage
                .iter()
                .filter(|word| names_guard(word, &dir, guard, &needles))
                .cloned()
                .collect();
            let redirected: Vec<String> = redirect_targets(stage)
                .into_iter()
                .filter(|target| names_guard(target, &dir, guard, &needles))
                .map(String::from)
                .collect();
            let reads_only = READERS.contains(&name);
            if !redirected.is_empty() {
                written.extend(redirected);
            } else if !named.is_empty() && !reads_only {
                written.extend(named.iter().cloned());
            } else if !upstream.is_empty() && !reads_only && !FILTERS.contains(&name) {
                written.extend(upstream.iter().cloned());
            }
            upstream.extend(named);
        }
    }
    written.sort();
    written.dedup();
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_splits_on_whitespace() {
        assert_eq!(
            tokenize("git checkout main"),
            vec!["git", "checkout", "main"]
        );
    }

    #[test]
    fn tokenize_respects_single_and_double_quotes() {
        assert_eq!(
            tokenize("git commit -m 'a b c'"),
            vec!["git", "commit", "-m", "a b c"]
        );
        assert_eq!(tokenize(r#"echo "a b" c"#), vec!["echo", "a b", "c"]);
    }

    #[test]
    fn tokenize_handles_double_quote_backslash_escapes() {
        assert_eq!(tokenize(r#""a\"b""#), vec![r#"a"b"#]);
    }

    #[test]
    fn tokenize_splits_operators_even_without_surrounding_whitespace() {
        assert_eq!(tokenize("status;git"), vec!["status", ";", "git"]);
        assert_eq!(tokenize("a&&b"), vec!["a", "&&", "b"]);
        assert_eq!(tokenize("a||b"), vec!["a", "||", "b"]);
        assert_eq!(tokenize("a|&b"), vec!["a", "|&", "b"]);
    }

    use crate::config::Paths;
    use std::path::PathBuf;

    /// A home directory that does not exist, with the default layout under
    /// it, and a project directory to run commands from.
    fn guard() -> (GuardPaths, PathBuf) {
        let home = PathBuf::from("/cerberus-shell-test/home/someone");
        let paths = Paths {
            state_home: home.join(".local/state"),
            data_home: home.join(".local/share"),
            config_home: home.join(".config"),
            cache_home: home.join(".cache"),
            home: home.clone(),
        };
        (paths.guard_paths(), home.join("work/app"))
    }

    fn written(cmd: &str) -> Vec<String> {
        let (guard, cwd) = guard();
        guard_paths_written(cmd, &cwd, &guard)
    }

    #[test]
    fn reading_a_guard_file_is_not_writing_it() {
        for read in [
            "cat ~/.claude/settings.json",
            "cat ~/.claude/settings.json | grep sandbox",
            "cat ~/.claude/settings.json | jq .hooks | head -20",
            "grep -r disabled ~/.config/cerberus",
            "ls -la ~/.config/cerberus/rules",
            "jq '.hooks.PreToolUse' .claude/settings.local.json",
            "head -5 ~/.codex/config.toml && tail -5 ~/.codex/hooks.json",
            "wc -l ~/.config/cerberus/rules/git-safety.rhai | sort -n",
            "diff ~/.claude/settings.json /tmp/proposed.json",
            "cat ~/.claude/settings.json > /tmp/copy.json",
            "cat ~/.claude/settings.json 2>/dev/null",
            "cat < ~/.claude/settings.json",
            "if [ -f ~/.claude/settings.json ]; then cat ~/.claude/settings.json; fi",
            "test -d ~/.config/cerberus && echo yes",
            "sudo cat /etc/codex/hooks.json",
            "ls /cerberus-shell-test/home/someone/.local/state/cerberus",
            "stat $HOME/.config/cerberus/config.toml",
        ] {
            assert_eq!(written(read), Vec::<String>::new(), "{read}");
        }
    }

    #[test]
    fn a_command_that_names_no_guard_file_writes_none() {
        for unrelated in [
            "ls -la",
            "rm -rf ./build",
            "echo hello > out.txt",
            "sed -i 's/a/b/' src/main.rs",
            "cat ~/.config/other-tool/config.toml | xargs rm",
            "git commit -m 'update .claude docs'",
            "cargo test -p cerberus",
            "",
        ] {
            assert_eq!(written(unrelated), Vec::<String>::new(), "{unrelated}");
        }
    }

    #[test]
    fn a_checkout_in_a_directory_named_after_the_guard_is_not_the_guard() {
        for in_a_checkout in [
            "sed -i 's/a/b/' ~/Developer/cerberus/crates/cerberus/rules/git-safety.rhai",
            "rm ~/Developer/cerberus/crates/cerberus/config.toml",
            "echo x > crates/cerberus/rules/new.rhai",
        ] {
            assert_eq!(
                written(in_a_checkout),
                Vec::<String>::new(),
                "{in_a_checkout}"
            );
        }
    }

    #[test]
    fn every_way_of_changing_a_guard_file_is_a_write() {
        for write in [
            // The gap this closes: hooks switched off with one redirect.
            r#"echo '{"disableAllHooks":true}' > .claude/settings.local.json"#,
            r#"echo '{"disableAllHooks":true}' >.claude/settings.local.json"#,
            "echo x >> ~/.claude/settings.json",
            "jq 'del(.hooks)' ~/.claude/settings.json > /tmp/s && mv /tmp/s ~/.claude/settings.json",
            "sed -i 's/disabled = false/disabled = true/' ~/.config/cerberus/config.toml",
            "perl -pi -e 's/hooks = true/hooks = false/' ~/.codex/config.toml",
            "rm ~/.config/cerberus/rules/git-safety.rhai",
            "rm -rf ~/.config/cerberus",
            "mv ~/.config/cerberus/rules ~/.config/cerberus/rules.off",
            "cp /tmp/empty.json ~/.codex/hooks.json",
            "chmod 000 ~/.config/cerberus/rules/sandbox-integrity.rhai",
            "truncate -s 0 ~/.local/state/cerberus/health.json",
            "cat new.json | tee ~/.claude/settings.json",
            "cat new.json | cat > ~/.claude/settings.json",
            "cat > ~/.cursor/hooks.json <<EOF",
            "ln -sf /dev/null ~/.claude/settings.json",
            "dd if=/dev/null of=$HOME/.config/cerberus/config.toml",
            "touch /cerberus-shell-test/home/someone/.local/share/cerberus/tirith/.tirith/policy.yaml",
            "rm ${HOME}/.hermes/plugins/cerberus/plugin.py",
            "FOO=1 rm ~/.config/opencode/plugin/cerberus-guard.ts",
            "sudo rm /etc/codex/hooks.json",
            "env X=1 sed -i s/a/b/ ~/.claude/settings.json",
        ] {
            assert!(!written(write).is_empty(), "{write}");
        }
    }

    #[test]
    fn a_path_inside_a_script_or_a_quoted_command_is_found() {
        for embedded in [
            r#"python3 -c "open('/cerberus-shell-test/home/someone/.claude/settings.json','w').write('{}')""#,
            r#"sh -c "echo x > ~/.config/cerberus/config.toml""#,
            r#"node -e 'require("fs").rmSync(".claude/settings.local.json")'"#,
        ] {
            assert!(!written(embedded).is_empty(), "{embedded}");
        }
    }

    #[test]
    fn a_relative_path_is_taken_from_where_an_earlier_cd_left_the_shell() {
        assert!(!written("cd ~/.config && rm -r cerberus").is_empty());
        assert!(!written("cd ~/.config/cerberus; rm config.toml").is_empty());
        assert!(!written("pushd ~/.claude && echo '{}' > settings.json").is_empty());
        assert!(!written("rm ../../.config/cerberus/config.toml").is_empty());
        // The same words somewhere else touch nothing of the guard's.
        assert_eq!(written("cd /tmp && rm -r cerberus"), Vec::<String>::new());
        assert_eq!(written("rm config.toml"), Vec::<String>::new());
    }

    #[test]
    fn names_piped_into_something_that_can_act_on_them_are_a_write() {
        for acted_on in [
            "ls ~/.config/cerberus/rules/*.rhai | xargs rm",
            "cat ~/.claude/settings.json | sh",
            "ls ~/.config/cerberus/rules | while read f",
            "find ~/.config/cerberus -name '*.rhai' -delete",
            "for f in ~/.config/cerberus/rules/*.rhai; do rm $f; done",
        ] {
            assert!(!written(acted_on).is_empty(), "{acted_on}");
        }
    }

    #[test]
    fn what_is_written_is_reported_once_and_as_the_command_spelled_it() {
        assert_eq!(
            written("rm ~/.claude/settings.json; rm ~/.claude/settings.json"),
            vec!["~/.claude/settings.json".to_string()]
        );
        assert_eq!(
            written("echo x > ~/.codex/hooks.json"),
            vec!["~/.codex/hooks.json".to_string()]
        );
    }

    #[test]
    fn an_assignment_alone_is_not_a_command() {
        assert_eq!(
            written("SETTINGS=~/.claude/settings.json"),
            Vec::<String>::new()
        );
        assert!(is_assignment("A_b1=x"));
        assert!(!is_assignment("1A=x"));
        assert!(!is_assignment("--file=x"));
        assert!(!is_assignment("=x"));
        assert!(!is_assignment("plain"));
    }
}
