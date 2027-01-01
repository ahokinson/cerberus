// Head: judgement — Purpose: governance policy
//
// Blocks the calls that put something out where other people get it, and
// cannot be taken back: publishing a package, merging a pull request,
// cutting a release. Each is the last step of a piece of work, and the
// one a person signs off on. An agent does everything up to it.
//
// - RELEASE-002: `npm publish`, `pnpm publish`, `yarn publish`, `bun
//   publish` and `cargo publish`. A published version cannot be replaced,
//   only followed by another. A `--dry-run` publishes nothing and is
//   allowed.
// - RELEASE-003: `gh pr merge` and `gh release create`.
//
// Both are unconditional. There used to be a RELEASE-001 that allowed a
// publish from a clean working tree; a clean tree says the artifact
// matches a commit, not that anyone decided to ship it.
//
// These go by the plain command line. A publish or a merge made some other
// way (a script, an API call, a CI job the agent starts) is not seen here.

fn ends_command(word) {
    word == ";" || word == "|" || word == "||" || word == "&" || word == "&&" || word == "|&"
}

fn is_program(word, name) {
    word == name || word.ends_with("/" + name)
}

// The words of the command that starts at `words[start]`, up to the
// operator that ends it.
fn command_at(words, start) {
    let command = [];
    for i in start..words.len() {
        if ends_command(words[i]) {
            break;
        }
        command.push(words[i]);
    }
    command
}

// The package manager `word` runs, or "" when it runs none.
fn package_manager(word) {
    for tool in ["npm", "pnpm", "yarn", "bun", "cargo"] {
        if is_program(word, tool) {
            return tool;
        }
    }
    ""
}

// True for a command that publishes, and not as a dry run.
fn publishes(command) {
    command.contains("publish") && !command.contains("--dry-run")
}

// The package manager `cmd` publishes with, or "" when it publishes nothing.
fn publishes_with(cmd) {
    let words = tokenize(cmd);
    for i in 0..words.len() {
        let tool = package_manager(words[i]);
        if tool != "" && publishes(command_at(words, i)) {
            return tool;
        }
    }
    ""
}

// What one `gh` command does that lands or ships work, as a person would
// type it after `gh`. Empty when it does neither.
fn ships(command) {
    for i in 1..command.len() {
        if command[i - 1] == "pr" && command[i] == "merge" {
            return "pr merge";
        }
        if command[i - 1] == "release" && command[i] == "create" {
            return "release create";
        }
    }
    ""
}

// [`ships`], for whichever `gh` command on the line does it first.
fn gh_ships(cmd) {
    let words = tokenize(cmd);
    for i in 0..words.len() {
        if is_program(words[i], "gh") {
            let shipped = ships(command_at(words, i));
            if shipped != "" {
                return shipped;
            }
        }
    }
    ""
}

fn check(cmd, cwd, input) {
    if cmd.contains("publish") {
        let tool = publishes_with(cmd);
        if tool != "" {
            return "Blocked (RELEASE-002): the agent may not publish a package (`" + tool + " publish`). A published version cannot be taken back, so shipping one is a human's call. A `--dry-run` is fine; leave the real publish to a person.";
        }
    }

    if cmd.contains("gh") {
        let ships = gh_ships(cmd);
        if ships != "" {
            return "Blocked (RELEASE-003): the agent may not run `gh " + ships + "`. Merging a pull request and cutting a release are how work lands and ships, and that is a human's call. Leave it ready for a person to do.";
        }
    }
}
