//! Background detection of WD drives being connected or removed.

use std::time::Duration;

use wd_core::detect::{wd_drive_fingerprint, DriveFingerprint};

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

/// Block devices (`/dev/sdX`) present in a fingerprint.
pub fn block_devices(fingerprint: &DriveFingerprint) -> Vec<String> {
    fingerprint
        .iter()
        .map(|(name, ..)| format!("/dev/{name}"))
        .collect()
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
/// an open password panel or a password being typed) unless that form's drive
/// (`selected_block_device`) was removed.
pub fn decide(
    pending: &DriveFingerprint,
    scanned: Option<&DriveFingerprint>,
    busy: bool,
    form_in_use: bool,
    selected_block_device: Option<&str>,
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
    let selected_removed = match selected_block_device {
        Some(device) => !block_devices(pending).iter().any(|p| p == device),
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

    fn present(devices: &[&str]) -> Vec<String> {
        devices.iter().map(|d| d.to_string()).collect()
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
            decide(&fp, Some(&fp), true, true, Some("/dev/sdb")),
            Action::Discard
        );
        assert_eq!(decide(&fp, Some(&fp), false, false, None), Action::Discard);
    }

    #[test]
    fn decide_waits_for_running_operations() {
        let fp = vec![entry("sdb", "7", None, false)];
        assert_eq!(decide(&fp, None, true, false, None), Action::Wait);
        assert_eq!(
            decide(&vec![], Some(&fp), true, true, Some("/dev/sdb")),
            Action::Wait
        );
    }

    #[test]
    fn decide_refreshes_immediately_when_no_form_is_in_use() {
        let fp = vec![entry("sdb", "7", None, false)];
        assert_eq!(decide(&fp, None, false, false, None), Action::Refresh);
        assert_eq!(
            decide(&vec![], Some(&fp), false, false, Some("/dev/sdb")),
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
            decide(&both, None, false, true, Some("/dev/sdb")),
            Action::Wait
        );
        assert_eq!(
            decide(&only_c, None, false, true, Some("/dev/sdb")),
            Action::Refresh
        );
        assert_eq!(decide(&both, None, false, true, None), Action::Refresh);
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

    #[test]
    fn block_devices_maps_fingerprint_names() {
        let fingerprint: DriveFingerprint = vec![
            entry("sdb", "7", Some("/dev/sg1"), false),
            ("sdc".into(), None, None, true),
        ];
        assert_eq!(
            block_devices(&fingerprint),
            present(&["/dev/sdb", "/dev/sdc"])
        );
    }
}
