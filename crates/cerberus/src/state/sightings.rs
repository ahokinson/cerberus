//! Proof that a harness calls the guard, as opposed to being told to.
//!
//! A hooks file says what a harness was asked to run. It does not say the
//! harness runs it: Codex skips a user-level hook until a person has trusted
//! that exact definition, and either harness can have its hooks switched off
//! by a layer cerberus does not read. The one thing that shows a hook fires
//! is a call arriving. So `cerberus guard` leaves a stamp each time a
//! harness calls it, and `doctor` asks whether that stamp is newer than the
//! moment cerberus first saw the harness's hook definition as it reads now.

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

/// A harness's hook definition, and the moment cerberus first saw it read
/// that way.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
struct Definition {
    text: String,
    since: SystemTime,
}

/// The moment cerberus first saw `harness`'s hook definition read `text`:
/// `now`, when this is the first time, and then remembered.
///
/// A call that arrived after that moment was made under this definition.
/// The moment is when cerberus noticed, not when the file says it changed,
/// and that is deliberate. A file's own time does not say when its content
/// became what it is: one moved into place keeps the time it had before,
/// and one that is a link into a read-only store (a settings file nix
/// manages) carries no time of its own at all. Going by either would let a
/// call made under the old definition stand as proof of the new one.
///
/// The cost is an order. After the hooks change, cerberus has to see the
/// new definition before the call that proves it: `init` records it as it
/// writes it, and `doctor` as it reads it.
///
/// A definition that matches the remembered one keeps its moment, so an
/// edit somewhere else in the same settings file asks for no new proof.
pub fn first_seen(paths: &Paths, harness: &str, text: &str, now: SystemTime) -> SystemTime {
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
        since: now,
    };
    if let Some(dir) = file.parent() {
        let _ = fs::create_dir_all(dir);
    }
    if let Ok(raw) = serde_json::to_string(&definition) {
        let _ = fs::write(&file, raw);
    }
    now
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// Leaves `harness`'s stamp as a call at `at` would have: a test's way
    /// of placing a call before or after some other moment without waiting
    /// for the clock.
    pub(crate) fn seen_at(paths: &Paths, harness: &str, at: SystemTime) {
        record(paths, harness);
        fs::File::options()
            .append(true)
            .open(paths.seen_file(harness))
            .unwrap()
            .set_modified(at)
            .unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::testing::seen_at;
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
        seen_at(
            &paths,
            "claude",
            SystemTime::now() - Duration::from_secs(3600),
        );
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

        assert_eq!(first_seen(&paths, "claude", "hooks v1", monday), monday);
        // Looked at again on Tuesday, and the hooks read the same.
        assert_eq!(first_seen(&paths, "claude", "hooks v1", tuesday), monday);
        // On Wednesday the hooks themselves read differently.
        assert_eq!(
            first_seen(&paths, "claude", "hooks v2", wednesday),
            wednesday
        );
        assert_eq!(
            first_seen(&paths, "codex", "hooks v1", tuesday),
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
        assert_eq!(first_seen(&paths, "claude", "hooks", now), now);
        assert_eq!(
            first_seen(&paths, "claude", "hooks", now + Duration::from_secs(9)),
            now
        );
    }
}
