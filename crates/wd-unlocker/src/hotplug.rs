//! Background detection of WD drives being connected or removed.

use std::time::Duration;

use wd_core::detect::{wd_drive_fingerprint, DetectedDrive, DriveFingerprint};

/// How often the attached-drive fingerprint is polled. Polling only reads a few sysfs
/// attributes per disk; drives are probed through the helper only after a change.
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Spawn a thread that polls the WD drive fingerprint and calls `on_change` with it whenever
/// it changes. The first poll always reports the current state (there is no baseline), so a
/// drive attached between the GUI's initial scan and the watcher starting is not missed;
/// [`decide`] discards it when that scan already covered it. The thread stops once
/// `on_change` returns `false` (e.g. the GUI has gone away). If the thread cannot be spawned,
/// hotplug detection is skipped and manual scanning still works.
pub fn spawn_watcher(on_change: impl FnMut(DriveFingerprint) -> bool + Send + 'static) {
    let _ = spawn_watcher_with(POLL_INTERVAL, wd_drive_fingerprint, on_change);
}

fn spawn_watcher_with(
    interval: Duration,
    mut fingerprint: impl FnMut() -> DriveFingerprint + Send + 'static,
    mut on_change: impl FnMut(DriveFingerprint) -> bool + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("wd-hotplug".into())
        .spawn(move || {
            let mut last: Option<DriveFingerprint> = None;
            loop {
                std::thread::sleep(interval);
                let current = fingerprint();
                if last.as_ref() != Some(&current) {
                    last = Some(current.clone());
                    if !on_change(current) {
                        break;
                    }
                }
            }
        })
}

/// What to do with a pending hotplug change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// The last completed drive scan already reflects this state.
    Discard,
    /// Keep it pending and decide again later.
    Wait,
    /// Rescan the drives now.
    Refresh,
}

/// Decide what to do with a pending hotplug change (`pending`), given the fingerprint taken
/// at the start of the last completed scan (`scanned`).
///
/// A rescan never interrupts a running operation (`busy`), nor a form in use (`form_in_use`:
/// an open password panel or a password being typed) unless that form's drive (`selected`) was
/// removed, or replaced by another drive under the same `/dev/sdX` name.
pub fn decide(
    pending: &DriveFingerprint,
    scanned: Option<&DriveFingerprint>,
    busy: bool,
    form_in_use: bool,
    selected: Option<&DetectedDrive>,
) -> Action {
    if scanned == Some(pending) {
        return Action::Discard;
    }
    if busy {
        return Action::Wait;
    }
    if !form_in_use {
        return Action::Refresh;
    }
    let selected_removed = match selected {
        Some(drive) => !pending.iter().any(|(name, attach_id, ..)| {
            *name == drive.block_name && *attach_id == drive.attach_id
        }),
        None => true,
    };
    if selected_removed {
        Action::Refresh
    } else {
        Action::Wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive(name: &str, attach_id: Option<&str>) -> DetectedDrive {
        DetectedDrive {
            block_device: format!("/dev/{name}"),
            block_name: name.to_string(),
            sg_device: Some("/dev/sg1".to_string()),
            model: "My Passport 25E2".to_string(),
            serial: None,
            size_sectors: 3_906_963_456,
            usb_vid: None,
            usb_pid: None,
            has_partitions: false,
            attach_id: attach_id.map(str::to_string),
        }
    }

    fn entry(
        name: &str,
        seq: &str,
        sg: Option<&str>,
        parts: bool,
    ) -> (String, Option<String>, Option<String>, bool) {
        (
            name.to_string(),
            Some(seq.to_string()),
            sg.map(str::to_string),
            parts,
        )
    }

    #[test]
    fn decide_discards_changes_the_last_refresh_already_scanned() {
        let fp = vec![entry("sdb", "7", Some("/dev/sg1"), true)];
        // Even while busy (e.g. a later operation runs), an already-scanned state is dropped.
        assert_eq!(
            decide(&fp, Some(&fp), true, true, Some(&drive("sdb", Some("7")))),
            Action::Discard
        );
        assert_eq!(decide(&fp, Some(&fp), false, false, None), Action::Discard);
    }

    #[test]
    fn decide_waits_for_running_operations() {
        let fp = vec![entry("sdb", "7", None, false)];
        assert_eq!(decide(&fp, None, true, false, None), Action::Wait);
        assert_eq!(
            decide(
                &vec![],
                Some(&fp),
                true,
                true,
                Some(&drive("sdb", Some("7")))
            ),
            Action::Wait
        );
    }

    #[test]
    fn decide_refreshes_immediately_when_no_form_is_in_use() {
        let fp = vec![entry("sdb", "7", None, false)];
        assert_eq!(decide(&fp, None, false, false, None), Action::Refresh);
        assert_eq!(
            decide(
                &vec![],
                Some(&fp),
                false,
                false,
                Some(&drive("sdb", Some("7")))
            ),
            Action::Refresh
        );
    }

    #[test]
    fn decide_defers_while_a_form_is_in_use_unless_its_drive_was_removed() {
        let both = vec![
            entry("sdb", "7", Some("/dev/sg1"), false),
            entry("sdc", "9", Some("/dev/sg2"), false),
        ];
        let only_c = vec![entry("sdc", "9", Some("/dev/sg2"), false)];
        assert_eq!(
            decide(&both, None, false, true, Some(&drive("sdb", Some("7")))),
            Action::Wait
        );
        assert_eq!(
            decide(&only_c, None, false, true, Some(&drive("sdb", Some("7")))),
            Action::Refresh
        );
        assert_eq!(decide(&both, None, false, true, None), Action::Refresh);
    }

    #[test]
    fn decide_refreshes_when_another_drive_replaced_the_form_drive() {
        let selected = drive("sdb", Some("7"));
        let scanned = vec![entry("sdb", "7", Some("/dev/sg1"), true)];
        let replaced = vec![entry("sdb", "8", Some("/dev/sg1"), true)];
        assert_eq!(
            decide(&replaced, Some(&scanned), false, true, Some(&selected)),
            Action::Refresh
        );
        // A running operation is still not interrupted.
        assert_eq!(
            decide(&replaced, Some(&scanned), true, true, Some(&selected)),
            Action::Wait
        );
        // The same drive changing in other ways leaves the form open.
        let partitions_gone = vec![entry("sdb", "7", Some("/dev/sg1"), false)];
        assert_eq!(
            decide(
                &partitions_gone,
                Some(&scanned),
                false,
                true,
                Some(&selected)
            ),
            Action::Wait
        );
    }

    #[test]
    fn decide_does_not_mistake_a_missing_identity_for_a_replaced_drive() {
        let pending = vec![("sdb".to_string(), None, None, false)];
        assert_eq!(
            decide(&pending, None, false, true, Some(&drive("sdb", None))),
            Action::Wait
        );
    }

    #[test]
    fn watcher_reports_initial_state_then_each_change_and_stops_when_told_to() {
        use std::sync::{Arc, Mutex};

        // First poll (no baseline) reports the initial state; then: no change, drive attached
        // (no sg node yet), sg node appears, no change, drive removed. Afterwards the source
        // keeps returning the last state.
        let script: Vec<DriveFingerprint> = vec![
            vec![],
            vec![],
            vec![entry("sdb", "7", None, false)],
            vec![entry("sdb", "7", Some("/dev/sg1"), false)],
            vec![entry("sdb", "7", Some("/dev/sg1"), false)],
            vec![],
        ];
        let expected: Vec<DriveFingerprint> = vec![
            script[0].clone(),
            script[2].clone(),
            script[3].clone(),
            script[5].clone(),
        ];
        let mut step = 0;
        let source = move || {
            let fp = script[step.min(script.len() - 1)].clone();
            step += 1;
            fp
        };

        let seen: Arc<Mutex<Vec<DriveFingerprint>>> = Arc::default();
        let seen_in_watcher = Arc::clone(&seen);
        let handle = spawn_watcher_with(Duration::from_millis(1), source, move |fingerprint| {
            let mut seen = seen_in_watcher.lock().unwrap();
            seen.push(fingerprint);
            seen.len() < 4
        })
        .unwrap();
        handle.join().unwrap();

        assert_eq!(*seen.lock().unwrap(), expected);
    }
}
