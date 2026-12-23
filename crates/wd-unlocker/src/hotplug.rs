//! Background detection of WD drives being connected or removed.

use std::time::{Duration, Instant};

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

/// How long to wait before each extra scan for a drive that was scanned before it was ready:
/// udev may still have to grant access to its `/dev/sg*` node, and udisks to export its
/// volume. Neither changes the fingerprint, so the watcher does not report it.
const RETRY_DELAYS: &[Duration] = &[Duration::from_secs(1), Duration::from_secs(3)];

/// The delays of the extra scans still to make after a completed scan (`scanned`), of which
/// `left` remained before it.
///
/// A drive that is not ready (its block name is in `unready`) gets a full set if it changed
/// since the `previous` scan. If it did not, only the scans `left` are made, so a drive that
/// never gets ready is not scanned forever. The first scan starts none: its drives may have
/// been attached long ago.
pub fn retries_after_scan(
    previous: Option<&DriveFingerprint>,
    scanned: &DriveFingerprint,
    unready: &[&str],
    left: &'static [Duration],
) -> &'static [Duration] {
    let Some(previous) = previous else {
        return &[];
    };
    if unready.is_empty() {
        return &[];
    }
    let changed = scanned
        .iter()
        .any(|drive| unready.contains(&drive.0.as_str()) && !previous.contains(drive));
    if changed {
        RETRY_DELAYS
    } else {
        left
    }
}

/// What to do about the next extra scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryAction {
    /// Nothing for now.
    Idle,
    /// Decide again after this long.
    WakeAfter(Duration),
    /// Scan now.
    Scan,
}

/// Decide whether to make the extra scan that is `due`. Like a hotplug rescan (see [`decide`])
/// it never interrupts a running operation or a form in use, but stays due until they end.
pub fn decide_retry(
    due: Option<Instant>,
    now: Instant,
    busy: bool,
    form_in_use: bool,
) -> RetryAction {
    let Some(due) = due else {
        return RetryAction::Idle;
    };
    if busy || form_in_use {
        RetryAction::Idle
    } else if now < due {
        RetryAction::WakeAfter(due - now)
    } else {
        RetryAction::Scan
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
        use std::sync::mpsc::{self, RecvTimeoutError};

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

        // Bounded waits, so that a watcher that reports too little or never stops fails the test
        // instead of hanging it.
        let timeout = Duration::from_secs(10);
        let (tx, rx) = mpsc::channel();
        let mut reports = 0;
        spawn_watcher_with(Duration::from_millis(1), source, move |fingerprint| {
            tx.send(fingerprint).unwrap();
            reports += 1;
            reports < 4
        })
        .unwrap();
        for fingerprint in expected {
            assert_eq!(rx.recv_timeout(timeout), Ok(fingerprint));
        }
        // The callback, and with it `tx`, is dropped when the thread ends.
        assert_eq!(
            rx.recv_timeout(timeout),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn a_changed_drive_that_is_not_ready_gets_a_few_retries() {
        let attached = vec![entry("sdb", "7", None, false)];
        let with_sg = vec![entry("sdb", "7", Some("/dev/sg1"), false)];
        let with_partitions = vec![entry("sdb", "7", Some("/dev/sg1"), true)];

        // Every step of the drive appearing starts over: any of them may be scanned too early.
        for (previous, scanned) in [
            (&vec![], &attached),
            (&attached, &with_sg),
            (&with_sg, &with_partitions),
        ] {
            assert_eq!(
                retries_after_scan(Some(previous), scanned, &["sdb"], &[]),
                RETRY_DELAYS
            );
        }
        assert!((1..=2).contains(&RETRY_DELAYS.len()));
    }

    #[test]
    fn retries_run_out_if_the_drive_never_gets_ready() {
        let fp = vec![entry("sdb", "7", Some("/dev/sg1"), true)];
        let mut left = RETRY_DELAYS;
        for _ in RETRY_DELAYS {
            // One retry ran, and found nothing new.
            left = retries_after_scan(Some(&fp), &fp, &["sdb"], &left[1..]);
        }
        assert!(left.is_empty());
        assert!(retries_after_scan(Some(&fp), &fp, &["sdb"], left).is_empty());
    }

    #[test]
    fn retries_stop_once_every_drive_is_ready() {
        let before = vec![];
        let fp = vec![entry("sdb", "7", Some("/dev/sg1"), true)];
        assert!(retries_after_scan(Some(&before), &fp, &[], RETRY_DELAYS).is_empty());
        assert!(retries_after_scan(Some(&fp), &fp, &[], RETRY_DELAYS).is_empty());
    }

    #[test]
    fn a_drive_that_did_not_just_change_starts_no_retries() {
        let old = vec![entry("sdb", "7", Some("/dev/sg1"), true)];
        let both = vec![old[0].clone(), entry("sdc", "9", Some("/dev/sg2"), true)];
        // The newly attached sdc is ready; sdb was already not ready before.
        assert!(retries_after_scan(Some(&old), &both, &["sdb"], &[]).is_empty());
        // The first scan cannot tell when a drive was attached.
        assert!(retries_after_scan(None, &old, &["sdb"], &[]).is_empty());
    }

    #[test]
    fn a_due_retry_waits_for_operations_and_forms() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        assert_eq!(decide_retry(None, now, false, false), RetryAction::Idle);
        assert_eq!(
            decide_retry(Some(later), now, false, false),
            RetryAction::WakeAfter(Duration::from_secs(1))
        );
        assert_eq!(
            decide_retry(Some(now), now, false, false),
            RetryAction::Scan
        );
        assert_eq!(
            decide_retry(Some(now), later, false, false),
            RetryAction::Scan
        );
        assert_eq!(decide_retry(Some(now), now, true, false), RetryAction::Idle);
        assert_eq!(decide_retry(Some(now), now, false, true), RetryAction::Idle);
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
