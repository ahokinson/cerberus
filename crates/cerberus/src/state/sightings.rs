//! Proof that a harness calls the guard, as opposed to being told to.
//!
//! A hooks file says what a harness was asked to run. It does not say the
//! harness runs it: Codex skips a user-level hook until a person has trusted
//! that exact definition, and either harness can have its hooks switched off
//! by a layer cerberus does not read. The one thing that shows a hook fires
//! is a call arriving. So `cerberus guard` leaves a stamp each time a
//! harness calls it, and `doctor` asks whether that stamp is newer than the
//! last change to the harness's hook definition.

use crate::config::Paths;
use serde::{Deserialize, Serialize};
use std::fs;
use std::time::SystemTime;

/// Notes that `harness` has just called the guard.
///
/// Fails silently. A stamp that can't be written leaves `doctor` saying the
/// harness has not been seen, which is the safe thing for it to say, and
/// must not cost the call its verdict.
pub fn record(paths: &Paths, harness: &str) {
    let stamp = paths.seen_file(harness);
    let touch = || {
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&stamp)?
            .set_modified(SystemTime::now())
    };
    if touch().is_ok() {
        return;
    }
    if let Some(dir) = stamp.parent() {
        let _ = fs::create_dir_all(dir);
    }
    let _ = touch();
}

/// When `harness` last called the guard, if it ever has.
pub fn last(paths: &Paths, harness: &str) -> Option<SystemTime> {
    fs::metadata(paths.seen_file(harness)).ok()?.modified().ok()
}

/// A harness's hook definition as `doctor` last read it, and the earliest
/// moment that definition is known to have been in place.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Definition {
    text: String,
    since: SystemTime,
}

/// The moment since which `harness`'s hook definition has read `text`.
///
/// `changed` is when the files that hold the definition were last written.
/// A definition that differs from the remembered one changed no later than
/// that, so that is its moment, and it is remembered. One that matches keeps
/// the moment it was given before: the files have been written since, but
/// not in the part that wires the guard. Without that, every unrelated edit
/// to a settings file would make `doctor` ask for the hook to be proven
/// again.
pub fn in_place_since(paths: &Paths, harness: &str, text: &str, changed: SystemTime) -> SystemTime {
    let file = paths.definition_file(harness);
    let remembered: Option<Definition> = fs::read_to_string(&file)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok());
    if let Some(remembered) = remembered
        && remembered.text == text
    {
        return remembered.since;
    }
    let definition = Definition {
        text: text.to_string(),
        since: changed,
    };
    if let Some(dir) = file.parent() {
        let _ = fs::create_dir_all(dir);
    }
    if let Ok(raw) = serde_json::to_string(&definition) {
        let _ = fs::write(&file, raw);
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::healths::testing::scratch_paths;
    use std::time::Duration;

    #[test]
    fn a_harness_that_never_called_has_no_stamp() {
        let paths = scratch_paths("sightings-none");
        assert_eq!(last(&paths, "codex"), None);
    }

    #[test]
    fn a_call_is_stamped_per_harness_and_a_later_call_moves_the_stamp() {
        let paths = scratch_paths("sightings-stamp");
        let before = SystemTime::now() - Duration::from_secs(1);
        record(&paths, "claude");
        let first = last(&paths, "claude").expect("a stamp");
        assert!(first >= before);
        assert_eq!(last(&paths, "codex"), None, "the stamp is per harness");

        // An old stamp, as from an earlier session.
        let long_ago = SystemTime::now() - Duration::from_secs(3600);
        fs::File::options()
            .append(true)
            .open(paths.seen_file("claude"))
            .unwrap()
            .set_modified(long_ago)
            .unwrap();
        assert!(last(&paths, "claude").unwrap() < first);
        record(&paths, "claude");
        assert!(last(&paths, "claude").unwrap() >= first);
    }

    #[test]
    fn a_stamp_that_cannot_be_written_is_not_an_error() {
        let paths = scratch_paths("sightings-unwritable");
        // The state directory's place is taken by a file.
        fs::create_dir_all(paths.state_dir().parent().unwrap()).unwrap();
        fs::write(paths.state_dir(), "in the way").unwrap();
        record(&paths, "claude");
        assert_eq!(last(&paths, "claude"), None);
    }

    #[test]
    fn a_definition_keeps_its_moment_until_its_text_changes() {
        let paths = scratch_paths("sightings-definition");
        let monday = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        let tuesday = SystemTime::UNIX_EPOCH + Duration::from_secs(2_000);
        let wednesday = SystemTime::UNIX_EPOCH + Duration::from_secs(3_000);

        assert_eq!(in_place_since(&paths, "claude", "hooks v1", monday), monday);
        // The file was written again on Tuesday, but the hooks read the same.
        assert_eq!(
            in_place_since(&paths, "claude", "hooks v1", tuesday),
            monday
        );
        // On Wednesday the hooks themselves changed.
        assert_eq!(
            in_place_since(&paths, "claude", "hooks v2", wednesday),
            wednesday
        );
        assert_eq!(
            in_place_since(&paths, "codex", "hooks v1", tuesday),
            tuesday,
            "each harness has its own"
        );
    }

    #[test]
    fn a_remembered_definition_that_cannot_be_read_is_replaced() {
        let paths = scratch_paths("sightings-definition-garbled");
        let file = paths.definition_file("claude");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "not json").unwrap();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(5_000);
        assert_eq!(in_place_since(&paths, "claude", "hooks", now), now);
        assert_eq!(
            in_place_since(&paths, "claude", "hooks", now + Duration::from_secs(9)),
            now
        );
    }
}
