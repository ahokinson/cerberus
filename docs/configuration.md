# Configuration

cerberus reads `${XDG_CONFIG_HOME:-$HOME/.config}/cerberus/config.toml`.

## Which heads run

```toml
# All heads run by default. Set `disabled = true` on a head to remove it
# from `cerberus guard`'s stack. `gate` (the fail-closed backstop) always
# runs first automatically and isn't listed here.
#
# Each head catches a different kind of bad outcome:
[heads]
risk = { disabled = false }      # general risk avoidance: tirith command-pattern scanning
policy = { disabled = false }    # governance policy: cupcake policy evaluation
judgement = { disabled = false } # contextual bad decisions: Rhai situational checks
```

A missing file, a missing `[heads]` table, or a head simply absent from the
table all mean the same thing: enabled. A config problem never switches a
head off. Run order is fixed (`gate`, then `risk`, `policy`, `judgement`)
and isn't configurable. Only which heads are enabled is.

`health` never complains about a disabled head. Turning one off is a choice,
not a degradation. `cerberus doctor --unattended` does mention it, as a
warning.

## The lockout

```toml
# A session is locked once the heads have denied this many of its tool calls:
# every call in it is then denied until a human runs `cerberus unlock
# <session>` in a terminal. 0 switches the lockout off.
[guard]
max_denies = 20
```

An agent that is told no can reword the call and try again for as long as
it runs, and each attempt is judged on its own. Twenty denies in one
session is not progress; it is an agent working its way around something.
Past the limit every call in that session is denied, with a message that
tells the agent to stop and report.

A missing file, a missing `[guard]` table, or a config that does not parse
all give the default of 20. A config problem does not switch the brake
off. Calls the guard itself stops (while degraded, or while locked) do not
count toward the limit.
