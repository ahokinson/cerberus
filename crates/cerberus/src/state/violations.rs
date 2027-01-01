use super::stores;
use crate::config::{self, Paths};
use crate::domain::Head;
use crate::domain::is_deny;

/// The name denials by the guard itself are counted under: a call stopped by
/// the degraded gate or by a session's lockout, rather than by a head.
pub const GATE: &str = "gate";

/// A session's deny count per head, and by the guard itself. Field names
/// match [`Head::name`] and [`GATE`], which is also what `cerberus
/// violations` prints as keys.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Counts {
    pub risk: u32,
    pub policy: u32,
    pub judgement: u32,
    pub gate: u32,
}

impl Counts {
    /// The denies a head made: the ones a session earned one call at a
    /// time, and the ones its lockout goes by. A call the gate stopped is
    /// left out. The gate already stops every call while the guard is
    /// degraded, and its block has to lift when the guard is repaired, not
    /// turn into a lockout a person must also clear.
    pub fn by_heads(&self) -> u32 {
        self.risk + self.policy + self.judgement
    }
}

/// The session's counts, zero for a head that never denied (or a session
/// that was never seen).
pub fn read_counts(paths: &Paths, session_id: &str) -> stores::Result<Counts> {
    let mut counts = Counts::default();
    for (head, n) in stores::violations(paths, session_id)? {
        let n = n as u32;
        match head.as_str() {
            h if h == Head::Risk.name() => counts.risk = n,
            h if h == Head::Policy.name() => counts.policy = n,
            h if h == Head::Judgement.name() => counts.judgement = n,
            GATE => counts.gate = n,
            _ => {}
        }
    }
    Ok(counts)
}

/// How many calls the heads have denied in this session, if that has reached
/// the configured limit (`config::max_denies`) and the session is locked.
/// `None` otherwise, and when the limit is switched off.
///
/// An agent that is told no can rephrase and try again for as long as it
/// runs, and each variant is judged on its own. Nothing about one denied
/// call says the session has gone wrong; the twentieth does. Past the limit
/// every call is denied until a person lifts it with `cerberus unlock`.
///
/// Counts that can't be read are not a lock. This is a brake on a session
/// that keeps being told no, not what stops any single call, and a damaged
/// database must not stop every session on the machine.
pub fn locked(paths: &Paths, session_id: &str) -> Option<u32> {
    let limit = config::max_denies(paths)?;
    let denied = read_counts(paths, session_id).ok()?.by_heads();
    (denied >= limit).then_some(denied)
}

/// Forgets a session's counts, lifting its lockout. Returns how many denies
/// were forgotten.
pub fn unlock(paths: &Paths, session_id: &str) -> stores::Result<u64> {
    stores::clear_violations(paths, session_id)
}

/// Counts a call the guard itself stopped, for the record. Fails silently,
/// like [`record`], and needs a session to count against.
pub fn record_gate(paths: &Paths, session_id: Option<&str>) {
    if let Some(session_id) = session_id {
        let _ = stores::bump_violation(paths, session_id, GATE, crate::state::audits::now_secs());
    }
}

/// Increments `head`'s count for the session. Fails silently: a broken write
/// must never affect a guard's deny decision.
pub fn record(paths: &Paths, session_id: &str, head: Head) {
    let _ = stores::bump_violation(
        paths,
        session_id,
        head.name(),
        crate::state::audits::now_secs(),
    );
}

/// Records a violation against the session if `output` (the Claude-shaped
/// hook JSON a head's `evaluate` produced) is an actual deny rather than
/// e.g. cupcake's `ask`, and a session id was present on the hook event.
/// `guard::run` calls this directly rather than printing `output` itself,
/// since a harness whose response needs reshaping before it's printed
/// (see `harness::cursor::from_decision`) still needs the same counting
/// behavior against the pre-translation, Claude-shaped decision.
///
/// Unlike the audit record this is always on: a count holds no command text.
pub fn record_if_denied(paths: &Paths, session_id: Option<&str>, head: Head, output: &str) {
    if is_deny(output)
        && let Some(session_id) = session_id
    {
        record(paths, session_id, head);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch_paths(name: &str) -> Paths {
        let root = std::env::temp_dir().join(format!(
            "cerberus-violations-test-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        Paths {
            state_home: root.join("state"),
            data_home: root.join("data"),
            config_home: root.join("config"),
            cache_home: root.join("cache"),
            home: root.join("home"),
        }
    }

    #[test]
    fn read_counts_defaults_to_zero_for_an_unseen_session() {
        let paths = scratch_paths("missing");
        assert_eq!(read_counts(&paths, "s1").unwrap(), Counts::default());
    }

    #[test]
    fn record_increments_only_the_given_head_for_only_that_session() {
        let paths = scratch_paths("record");
        record(&paths, "s1", Head::Policy);
        record(&paths, "s1", Head::Policy);
        record(&paths, "s1", Head::Risk);
        record(&paths, "s2", Head::Judgement);
        assert_eq!(
            read_counts(&paths, "s1").unwrap(),
            Counts {
                risk: 1,
                policy: 2,
                ..Counts::default()
            }
        );
        assert_eq!(
            read_counts(&paths, "s2").unwrap(),
            Counts {
                judgement: 1,
                ..Counts::default()
            }
        );
    }

    fn set_limit(paths: &Paths, limit: u32) {
        fs::create_dir_all(paths.config_dir()).unwrap();
        fs::write(
            paths.config_file(),
            format!("[guard]\nmax_denies = {limit}\n"),
        )
        .unwrap();
    }

    #[test]
    fn a_session_locks_when_the_heads_have_denied_it_the_limit() {
        let paths = scratch_paths("locks");
        set_limit(&paths, 3);
        record(&paths, "s1", Head::Risk);
        record(&paths, "s1", Head::Judgement);
        assert_eq!(locked(&paths, "s1"), None, "two of three");
        record(&paths, "s1", Head::Policy);
        assert_eq!(locked(&paths, "s1"), Some(3));
        record(&paths, "s1", Head::Policy);
        assert_eq!(locked(&paths, "s1"), Some(4), "it stays locked past it");
        assert_eq!(locked(&paths, "another-session"), None);
    }

    #[test]
    fn calls_the_gate_stopped_are_counted_and_do_not_lock_the_session() {
        let paths = scratch_paths("gate-counts");
        set_limit(&paths, 2);
        for _ in 0..5 {
            record_gate(&paths, Some("s1"));
        }
        record_gate(&paths, None);
        let counts = read_counts(&paths, "s1").unwrap();
        assert_eq!(counts.gate, 5);
        assert_eq!(counts.by_heads(), 0);
        assert_eq!(locked(&paths, "s1"), None);
    }

    #[test]
    fn the_default_limit_applies_with_no_config_and_zero_switches_it_off() {
        let paths = scratch_paths("limit-default");
        for _ in 0..config::DEFAULT_MAX_DENIES - 1 {
            record(&paths, "s1", Head::Judgement);
        }
        assert_eq!(locked(&paths, "s1"), None);
        record(&paths, "s1", Head::Judgement);
        assert_eq!(locked(&paths, "s1"), Some(config::DEFAULT_MAX_DENIES));

        set_limit(&paths, 0);
        assert_eq!(locked(&paths, "s1"), None, "zero means never lock");
    }

    #[test]
    fn unlock_forgets_the_session_and_only_that_session() {
        let paths = scratch_paths("unlock");
        set_limit(&paths, 1);
        record(&paths, "s1", Head::Risk);
        record_gate(&paths, Some("s1"));
        record(&paths, "s2", Head::Risk);
        assert!(locked(&paths, "s1").is_some());

        assert_eq!(unlock(&paths, "s1").unwrap(), 2);
        assert_eq!(locked(&paths, "s1"), None);
        assert_eq!(read_counts(&paths, "s1").unwrap(), Counts::default());
        assert!(
            locked(&paths, "s2").is_some(),
            "another session is untouched"
        );
        assert_eq!(unlock(&paths, "s1").unwrap(), 0, "nothing left to forget");
    }

    #[test]
    fn unlocking_a_session_nobody_has_seen_creates_nothing() {
        let paths = scratch_paths("unlock-unseen");
        assert_eq!(unlock(&paths, "never-seen").unwrap(), 0);
        assert!(!paths.database_file().exists());
    }

    #[test]
    fn counts_that_cannot_be_read_do_not_lock_anyone() {
        let paths = scratch_paths("unreadable-counts");
        fs::create_dir_all(paths.state_dir()).unwrap();
        fs::write(paths.database_file(), "this is not a database").unwrap();
        assert_eq!(locked(&paths, "s1"), None);
    }

    #[test]
    fn only_a_deny_with_a_session_is_counted() {
        let paths = scratch_paths("deny-only");
        let deny = r#"{"hookSpecificOutput":{"permissionDecision":"deny"}}"#;
        let ask = r#"{"hookSpecificOutput":{"permissionDecision":"ask"}}"#;
        record_if_denied(&paths, Some("s1"), Head::Risk, ask);
        record_if_denied(&paths, None, Head::Risk, deny);
        assert_eq!(read_counts(&paths, "s1").unwrap(), Counts::default());
        record_if_denied(&paths, Some("s1"), Head::Risk, deny);
        assert_eq!(read_counts(&paths, "s1").unwrap().risk, 1);
    }
}
