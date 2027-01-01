// Head: judgement — Purpose: general risk avoidance
//
// Guards against irreversible loss of work: branch switches or discards
// with uncommitted changes (CONTEXT-001/002), force-deleting unmerged
// branches, rewriting already-pushed history (rebase/amend), and `git clean
// -f` actually removing files. And against the two pushes that change what
// everyone else has: a push to the remote's default branch (CONTEXT-008)
// and a force push (CONTEXT-009).
//
// All the fiddly parsing (tokenizing, walking git's global flags to find
// the subcommand, classifying checkout/switch/restore flags) happens in
// Rust and is exposed here already-structured via git_invocations() and
// git_parse_checkout_args(). See CONTRIBUTING.md for the full native
// function API. This script only does the situational judgement.

fn has_trigger_word(cmd) {
    for word in ["checkout", "switch", "restore", "push", "branch", "rebase", "commit", "clean"] {
        if cmd.contains(word) {
            return true;
        }
    }
    false
}

fn is_deny(result) {
    type_of(result) == "string"
}

// ─── checkout / switch / restore (original CONTEXT-001/002 checks) ─────────

fn analyze_switch(cwd, args) {
    let parsed = git_parse_checkout_args(args);
    if parsed.creating {
        return;
    }
    if parsed.target == "" {
        return;
    }
    if git_tree_dirty(cwd) {
        return "Blocked (CONTEXT-001): switching branches with uncommitted changes to tracked files. Commit or `git stash` first, then switch.";
    }
}

fn analyze_checkout(cwd, args) {
    let parsed = git_parse_checkout_args(args);
    if parsed.creating {
        return;
    }
    let is_branch_switch = !parsed.dashdash && parsed.target != "" &&
        (parsed.target == "-" || git_ref_exists_as_branch(cwd, parsed.target));
    if is_branch_switch {
        if git_tree_dirty(cwd) {
            return "Blocked (CONTEXT-001): switching branches with uncommitted changes to tracked files. Commit or `git stash` first, then switch.";
        }
        return;
    }
    if git_would_discard(cwd, parsed.pathspecs) {
        return "Blocked (CONTEXT-002): `git checkout` would discard unstaged changes to those files. Commit or `git stash` first if you want to keep them.";
    }
}

fn analyze_restore(cwd, args) {
    let parsed = git_parse_checkout_args(args);
    if parsed.staged && !parsed.worktree {
        return;
    }
    if git_would_discard(cwd, parsed.pathspecs) {
        return "Blocked (CONTEXT-002): `git restore` would discard unstaged changes to those files. Commit or `git stash` first if you want to keep them.";
    }
}

// ─── push: a force push, or a push to the remote's default branch ──────────
//
// Both are unconditional. There used to be a CONTEXT-003 that allowed a
// force push when the remote had nothing the local history lacked, and let
// `--force-with-lease` through. That judged whether a force push would lose
// commits as of the last fetch. Whether to replace what is on a remote at
// all is the question, and it is a person's.

fn force_push_reason() {
    "Blocked (CONTEXT-009): a force push replaces what is on the remote. Push without forcing (fetch and merge first if the remote has moved), or ask a human to force it."
}

// Options to `git push` whose value is the next word.
fn takes_a_value(option) {
    option == "-o" || option == "--push-option" || option == "--repo" ||
        option == "--receive-pack" || option == "--exec"
}

// True for an option that forces: `--force`, `--force-with-lease` (with or
// without its `=<ref>`), `--force-if-includes`, and any cluster of short
// options with `f` in it (`-f`, `-uf`).
fn forces(option) {
    if option.starts_with("--") {
        return option.starts_with("--force");
    }
    option.contains("f")
}

// A ref as the branch it names: without `refs/heads/`.
fn branch_of(refname) {
    let prefix = "refs/heads/";
    if refname.starts_with(prefix) {
        return refname.sub_string(prefix.len());
    }
    refname
}

fn analyze_push(cwd, args) {
    let positional = [];
    let every_branch = false;
    let skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "-n" || arg == "--dry-run" {
            // pushes nothing
            return;
        }
        if takes_a_value(arg) {
            skip_next = true;
            continue;
        }
        if !arg.starts_with("-") {
            positional.push(arg);
            continue;
        }
        if forces(arg) {
            return force_push_reason();
        }
        if arg == "--all" || arg == "--mirror" || arg == "--branches" {
            every_branch = true;
        }
    }

    // `git push [<remote> [<refspec>...]]`. With no remote named, git uses
    // the current branch's upstream remote, and `origin` when it has none.
    let upstream = git_upstream_ref(cwd);
    let upstream_remote = "";
    let upstream_branch = "";
    if upstream.contains("/") {
        let parts = upstream.split("/", 2);
        upstream_remote = parts[0];
        upstream_branch = parts[1];
    }
    let remote = if positional.len() > 0 {
        positional[0]
    } else if upstream_remote != "" {
        upstream_remote
    } else {
        "origin"
    };

    // The remote branches this push would write.
    let destinations = [];
    if positional.len() < 2 {
        // No refspec: the current branch, to its upstream if it has one.
        let current = git_current_branch(cwd);
        if current != "" {
            destinations.push(current);
        }
        if upstream_branch != "" {
            destinations.push(upstream_branch);
        }
    }
    for i in 1..positional.len() {
        let refspec = positional[i];
        if refspec.starts_with("+") {
            // `+<src>:<dst>` forces that one ref
            return force_push_reason();
        }
        let destination = refspec;
        if refspec.contains(":") {
            let sides = refspec.split(":", 2);
            destination = sides[1];
        }
        if destination == "HEAD" || destination == "@" {
            destination = git_current_branch(cwd);
        }
        destinations.push(branch_of(destination));
    }

    // What the clone last recorded as the remote's default branch. A clone
    // with no record (a remote added by hand) falls back to the two names
    // it nearly always is.
    let recorded = git_default_branch(cwd, remote);
    let defaults = if recorded != "" { [recorded] } else { ["main", "master"] };

    if every_branch {
        return `Blocked (CONTEXT-008): this pushes every branch to ${remote}, its default branch included. Push the branch you are working on and open a pull request; what lands on the default branch is a human's call.`;
    }
    for destination in destinations {
        if defaults.contains(destination) {
            return `Blocked (CONTEXT-008): pushing to ${remote}/${destination}, the remote's default branch. Push a branch and open a pull request instead; what lands on ${destination} is a human's call.`;
        }
    }
}

// ─── branch -D: force-deleting a branch with unmerged commits ──────────────

fn analyze_branch_delete(cwd, args) {
    let forced = args.contains("-D") ||
        (args.contains("--delete") && (args.contains("--force") || args.contains("-f")));
    if !forced {
        return;
    }
    let target = args.find(|a| !a.starts_with("-"));
    if type_of(target) != "string" {
        return;
    }
    let branch_ref = `refs/heads/${target}`;
    if !git_ref_exists(cwd, branch_ref) {
        return;
    }
    if git_is_ancestor(cwd, branch_ref, "HEAD") {
        // fully merged into HEAD: the same case plain `-d` would already allow
        return;
    }
    `Blocked (CONTEXT-004): force-deleting branch '${target}', which has commits not merged into HEAD. They'll become unreachable. Merge first, or confirm you really want to lose them.`
}

// ─── rebase / commit --amend: rewriting already-pushed history ─────────────

fn analyze_rebase(cwd, args) {
    if args.contains("--continue") || args.contains("--abort") || args.contains("--skip") {
        // these don't create new rewrites beyond what's already in progress
        return;
    }
    let upstream = git_upstream_ref(cwd);
    if upstream == "" {
        return;
    }
    if git_is_ancestor(cwd, "HEAD", upstream) {
        return `Blocked (CONTEXT-005): rebasing would rewrite commits already pushed to ${upstream}. Coordinate with anyone who might have that history, or use a merge instead.`;
    }
}

fn analyze_amend(cwd, args) {
    if !args.contains("--amend") {
        return;
    }
    let upstream = git_upstream_ref(cwd);
    if upstream == "" {
        return;
    }
    if git_is_ancestor(cwd, "HEAD", upstream) {
        return `Blocked (CONTEXT-006): amending HEAD, which is already pushed to ${upstream}. This rewrites a commit others may already have.`;
    }
}

// ─── clean -f: only deny if it would actually remove something ────────────

fn analyze_clean(cwd, args) {
    let forced = args.contains("-f") || args.contains("--force");
    if !forced || args.contains("-n") || args.contains("--dry-run") {
        return;
    }
    let dry_run_args = args.filter(|a| a != "-f" && a != "--force");
    let output = git_clean_dry_run(cwd, dry_run_args);
    if output.trim() == "" {
        // nothing would actually be removed
        return;
    }
    "Blocked (CONTEXT-007): `git clean -f` would permanently delete untracked files. Review with `git clean -n` first if you want to proceed."
}

// ─── dispatch ────────────────────────────────────────────────────────────

fn analyze(cwd, subcommand, args) {
    if subcommand == "switch" {
        return analyze_switch(cwd, args);
    }
    if subcommand == "checkout" {
        return analyze_checkout(cwd, args);
    }
    if subcommand == "restore" {
        return analyze_restore(cwd, args);
    }
    if subcommand == "push" {
        return analyze_push(cwd, args);
    }
    if subcommand == "branch" {
        return analyze_branch_delete(cwd, args);
    }
    if subcommand == "rebase" {
        return analyze_rebase(cwd, args);
    }
    if subcommand == "commit" {
        return analyze_amend(cwd, args);
    }
    if subcommand == "clean" {
        return analyze_clean(cwd, args);
    }
}

fn check(cmd, cwd, input) {
    // Cheap gate: nothing to do unless the command touches one of the
    // subcommands this rule cares about.
    if !has_trigger_word(cmd) {
        return;
    }
    if !command_exists("git") {
        return;
    }

    // Each invocation is judged against the directory it actually runs in:
    // `git -C <dir>` or a `cd` earlier on the line, not the hook's cwd. Two
    // different repos on one command line get judged separately, and the
    // work-tree check has to be per-invocation for the same reason.
    for invocation in git_invocations(cmd) {
        let dir = resolve_dir(cwd, invocation.dir);
        if !git_is_inside_work_tree(dir) {
            continue;
        }
        let result = analyze(dir, invocation.subcommand, invocation.args);
        if is_deny(result) {
            return result;
        }
    }
}
