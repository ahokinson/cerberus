//! The health record: what the last health check found, when it ran, and
//! what the guard's files looked like at the time.
//!
//! It replaces a sentinel file whose presence meant "degraded" and whose
//! absence meant "fine". Absence is the wrong default for a guard. A file
//! that was deleted, never written, or unwritable all read as healthy, and
//! nothing re-examined the guard between one `SessionStart` and the next,
//! which in a session that loops for a day is a day.
//!
//! This record is positive instead. `gate` lets a call through only on a
//! record that says the checks passed, is recent, and describes the files
//! that are there now. Anything else (no record, an old one, one that can't
//! be parsed, one written for different files) sends it back to run the
//! checks. Nothing about the record can open the gate except the checks
//! having passed; losing it only costs a re-check.

use crate::config::Paths;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;

/// How long one health check stands before the gate runs the checks again,
/// when nothing it can see has changed. Ten minutes bounds how long a
/// failure the fingerprint can't see (a tool that starts failing in place)
/// goes unnoticed, against running three subprocess canaries on every call.
pub const FRESH_FOR_SECS: u64 = 600;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    /// Seconds since the Unix epoch when the checks ran.
    pub checked_at: u64,
    /// `healths::fingerprint` as it was then.
    pub fingerprint: String,
    /// Every failed check's summary. Empty means the guard was enforcing.
    pub problems: Vec<String>,
}

impl Attestation {
    pub fn healthy(&self) -> bool {
        self.problems.is_empty()
    }

    /// True while this record can stand in for running the checks again: it
    /// is younger than [`FRESH_FOR_SECS`] and the guard's files are as they
    /// were. A record dated in the future is not current; a clock that moved
    /// is no reason to trust one for longer.
    pub fn current(&self, now: u64, fingerprint: &str) -> bool {
        self.fingerprint == fingerprint
            && self.checked_at <= now
            && now - self.checked_at < FRESH_FOR_SECS
    }
}

/// The stored record, or `None` when there isn't one that can be read.
pub fn load(paths: &Paths) -> Option<Attestation> {
    let text = fs::read_to_string(paths.health_file()).ok()?;
    serde_json::from_str(&text).ok()
}

/// Replaces the stored record. Written beside the target and renamed into
/// place, so a reader never sees half a record.
pub fn store(paths: &Paths, record: &Attestation) -> io::Result<()> {
    let path = paths.health_file();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let staged = path.with_extension(format!("json.{}", std::process::id()));
    fs::write(&staged, serde_json::to_string(record)?)?;
    fs::rename(&staged, &path).inspect_err(|_| {
        let _ = fs::remove_file(&staged);
    })
}

/// Drops the stored record, so the next call runs the checks.
pub fn discard(paths: &Paths) {
    let _ = fs::remove_file(paths.health_file());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_paths(name: &str) -> Paths {
        let root = std::env::temp_dir().join(format!(
            "cerberus-attestation-test-{}-{name}",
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

    fn record(checked_at: u64, problems: &[&str]) -> Attestation {
        Attestation {
            checked_at,
            fingerprint: "abc".to_string(),
            problems: problems.iter().map(|p| p.to_string()).collect(),
        }
    }

    #[test]
    fn healthy_means_no_problems() {
        assert!(record(0, &[]).healthy());
        assert!(!record(0, &["risk: tirith not on PATH"]).healthy());
    }

    #[test]
    fn current_needs_a_matching_fingerprint_and_a_recent_check() {
        let checked = 1_000_000;
        let rec = record(checked, &[]);
        assert!(rec.current(checked, "abc"));
        assert!(rec.current(checked + FRESH_FOR_SECS - 1, "abc"));
        assert!(!rec.current(checked + FRESH_FOR_SECS, "abc"), "it expires");
        assert!(
            !rec.current(checked, "different"),
            "the files it was written for have changed"
        );
        assert!(
            !rec.current(checked - 1, "abc"),
            "a record dated after now is not believed"
        );
    }

    #[test]
    fn a_record_round_trips_through_the_file() {
        let paths = scratch_paths("round-trip");
        assert_eq!(load(&paths), None, "nothing stored yet");

        let rec = record(42, &["policy: opa not on PATH"]);
        store(&paths, &rec).unwrap();
        assert_eq!(load(&paths), Some(rec));

        let leftovers: Vec<_> = fs::read_dir(paths.state_dir())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(leftovers, vec!["health.json"], "no staging file is left");

        discard(&paths);
        assert_eq!(load(&paths), None);
    }

    #[test]
    fn a_record_that_cannot_be_parsed_is_no_record() {
        let paths = scratch_paths("garbage");
        fs::create_dir_all(paths.state_dir()).unwrap();
        for garbage in ["", "not json", "{}", r#"{"checked_at":"soon"}"#, "[]"] {
            fs::write(paths.health_file(), garbage).unwrap();
            assert_eq!(load(&paths), None, "{garbage:?}");
        }
    }

    #[test]
    fn a_record_that_cannot_be_written_reports_it_and_leaves_nothing_behind() {
        let paths = scratch_paths("unwritable");
        // A directory where the file should be: the rename cannot land.
        fs::create_dir_all(paths.health_file().join("occupied")).unwrap();
        assert!(store(&paths, &record(1, &[])).is_err());
        assert_eq!(load(&paths), None);
        let staged: Vec<_> = fs::read_dir(paths.state_dir())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .filter(|name| name != "health.json")
            .collect();
        assert!(staged.is_empty(), "{staged:?}");
    }
}
