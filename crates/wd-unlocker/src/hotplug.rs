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

/// How long to wait before each retry, an extra scan for a drive that was scanned before it was
/// ready: udev may still have to grant access to its `/dev/sg*` node, and udisks to export its
/// volume. Neither changes the fingerprint, so the watcher does not report it.
const RETRY_DELAYS: &[Duration] = &[Duration::from_secs(1), Duration::from_secs(3)];

/// How many retries may start for one change of the drives. More than there are delays, because
/// a retry whose result is dropped (the user started something meanwhile) is made again.
const MAX_RETRY_STARTS: usize = 2 * RETRY_DELAYS.len();

/// The retries still to make.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Retries {
    /// The delays before the retries that still have to deliver a result.
    delays: &'static [Duration],
    starts_left: usize,
}

impl Retries {
    const ALL: Self = Self {
        delays: RETRY_DELAYS,
        starts_left: MAX_RETRY_STARTS,
    };

    /// The retries still to make after a completed scan (`scanned`), itself one of them if
    /// `was_retry`.
    ///
    /// A drive that is not ready (its block name is in `unready`) gets all of them if it
    /// changed since the `previous` scan. If it did not, only the remaining ones are made, so a
    /// drive that never gets ready is not scanned forever. The first scan starts none: its
    /// drives may have been attached long ago.
    pub fn after_scan(
        self,
        was_retry: bool,
        previous: Option<&DriveFingerprint>,
        scanned: &DriveFingerprint,
        unready: &[&str],
    ) -> Self {
        let Some(previous) = previous else {
            return Self::default();
        };
        if unready.is_empty() {
            return Self::default();
        }
        let changed = scanned
            .iter()
            .any(|drive| unready.contains(&drive.0.as_str()) && !previous.contains(drive));
        if changed {
            Self::ALL
        } else if was_retry {
            Self {
                delays: self.delays.get(1..).unwrap_or_default(),
                ..self
            }
        } else {
            self
        }
    }

    /// These retries once one more has started. It is only done when its result arrives, which
    /// [`Self::after_scan`] takes into account.
    pub fn after_start(self) -> Self {
        Self {
            starts_left: self.starts_left.saturating_sub(1),
            ..self
        }
    }

    /// How long to wait before the next retry, if there is one.
    pub fn next_delay(self) -> Option<Duration> {
        if self.starts_left == 0 {
            return None;
        }
        self.delays.first().copied()
    }
}

/// What to do about the next retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryAction {
    /// There is none.
    Idle,
    /// Not now. Its delay starts over once nothing is in the way.
    Postpone,
    /// Make it at this time.
    WaitUntil(Instant),
    /// Make it now.
    Scan,
}

/// Decide what to do about the next retry, to be made after `delay` or, if that has started
/// already, at `due`. Like a hotplug rescan (see [`decide`]) it never interrupts a running
/// operation or a form in use.
pub fn decide_retry(
    delay: Option<Duration>,
    due: Option<Instant>,
    now: Instant,
    busy: bool,
    form_in_use: bool,
) -> RetryAction {
    let Some(delay) = delay else {
        return RetryAction::Idle;
    };
    if busy || form_in_use {
        return RetryAction::Postpone;
    }
    let due = due.unwrap_or(now + delay);
    if now < due {
        RetryAction::WaitUntil(due)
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
    fn a_changed_drive_that_is_not_ready_gets_all_retries() {
        let attached = vec![entry("sdb", "7", None, false)];
        let with_sg = vec![entry("sdb", "7", Some("/dev/sg1"), false)];
        let with_partitions = vec![entry("sdb", "7", Some("/dev/sg1"), true)];

        // Every step of the drive appearing starts over: any of them may be scanned too early.
        for (previous, scanned) in [
            (&vec![], &attached),
            (&attached, &with_sg),
            (&with_sg, &with_partitions),
        ] {
            for was_retry in [false, true] {
                assert_eq!(
                    Retries::default().after_scan(was_retry, Some(previous), scanned, &["sdb"]),
                    Retries::ALL
                );
            }
        }
        assert_eq!(Retries::ALL.next_delay(), Some(RETRY_DELAYS[0]));
    }

    #[test]
    fn retries_run_out_if_the_drive_never_gets_ready() {
        let fp = vec![entry("sdb", "7", Some("/dev/sg1"), true)];
        let mut retries = Retries::ALL;
        for delay in RETRY_DELAYS {
            assert_eq!(retries.next_delay(), Some(*delay));
            // A scan that is not a retry, such as one by the user, uses none up.
            retries = retries.after_scan(false, Some(&fp), &fp, &["sdb"]);
            assert_eq!(retries.next_delay(), Some(*delay));
            retries = retries
                .after_start()
                .after_scan(true, Some(&fp), &fp, &["sdb"]);
        }
        assert_eq!(retries.next_delay(), None);
        for was_retry in [false, true] {
            let later = retries.after_scan(was_retry, Some(&fp), &fp, &["sdb"]);
            assert_eq!(later.next_delay(), None);
        }
    }

    #[test]
    fn a_dropped_retry_is_made_again_but_not_forever() {
        let mut retries = Retries::ALL;
        let mut starts = 0;
        while retries.next_delay().is_some() {
            // No scan result follows, so the same delay is up again.
            assert_eq!(retries.next_delay(), Some(RETRY_DELAYS[0]));
            retries = retries.after_start();
            starts += 1;
            assert!(starts <= MAX_RETRY_STARTS);
        }
        assert_eq!(starts, MAX_RETRY_STARTS);
        assert_eq!(retries.after_start().next_delay(), None);
    }

    #[test]
    fn retries_stop_once_every_drive_is_ready() {
        let before = vec![];
        let fp = vec![entry("sdb", "7", Some("/dev/sg1"), true)];
        for previous in [&before, &fp] {
            let retries = Retries::ALL.after_scan(true, Some(previous), &fp, &[]);
            assert_eq!(retries.next_delay(), None);
        }
    }

    #[test]
    fn a_drive_that_did_not_just_change_starts_no_retries() {
        let none = Retries::default();
        let old = vec![entry("sdb", "7", Some("/dev/sg1"), true)];
        let both = vec![old[0].clone(), entry("sdc", "9", Some("/dev/sg2"), true)];
        // The newly attached sdc is ready; sdb was already not ready before.
        assert_eq!(none.after_scan(false, Some(&old), &both, &["sdb"]), none);
        // The first scan cannot tell when a drive was attached.
        assert_eq!(none.after_scan(false, None, &old, &["sdb"]), none);
        assert_eq!(none.next_delay(), None);
    }

    #[test]
    fn a_retry_is_made_after_its_delay_unless_something_is_in_the_way() {
        let now = Instant::now();
        let second = Duration::from_secs(1);
        let delay = Some(second);

        assert_eq!(
            decide_retry(None, Some(now), now, false, false),
            RetryAction::Idle
        );
        assert_eq!(
            decide_retry(delay, None, now, false, false),
            RetryAction::WaitUntil(now + second)
        );
        let due = Some(now + second);
        assert_eq!(
            decide_retry(delay, due, now + second / 2, false, false),
            RetryAction::WaitUntil(now + second)
        );
        for late in [second, 2 * second] {
            assert_eq!(
                decide_retry(delay, due, now + late, false, false),
                RetryAction::Scan
            );
        }
        // Overdue, but an operation is running, a form is in use, or both.
        for (busy, form_in_use) in [(true, false), (false, true), (true, true)] {
            assert_eq!(
                decide_retry(delay, due, now + 2 * second, busy, form_in_use),
                RetryAction::Postpone
            );
        }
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
