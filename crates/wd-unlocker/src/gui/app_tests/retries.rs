//! Tests of the extra scans for a drive that is not ready yet, and of how they share the helper
//! with password operations. No test here reaches a real drive or starts a helper.

use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use eframe::egui;
use wd_core::detect::DriveFingerprint;
use wd_core::ipc::{ErrorKind, HelperError, MAX_HELPER_STDIN_BYTES};

use super::Harness;
use crate::gui::{
    build_preview_drives, probe_drives, probe_state, DriveEntry, DriveProbeState, HelperLock,
    PreviewMode, SetupIssue, WdUnlockerApp, WorkerMsg, PW_INPUT_ID_KEY,
};
use crate::hotplug::tests::device_node;

const TIMEOUT: Duration = Duration::from_secs(60);
/// Not a valid block device name, so udisks is never asked about it.
const FAKE_BLOCK_NAME: &str = "no-drive";

/// A device path too long for a helper request, which `wd_core::ipc` refuses before it starts a
/// helper. (As root it opens the device itself, but only at a valid path.)
fn unreachable_sg_device() -> String {
    format!("/dev/sg-none-{}", "x".repeat(MAX_HELPER_STDIN_BYTES))
}

/// Draws frames until `done`.
fn frames_until(gui: &mut Harness, done: impl Fn(&WdUnlockerApp) -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !done(&gui.app) {
        assert!(Instant::now() < deadline, "timed out");
        std::thread::sleep(Duration::from_millis(1));
        gui.frame(vec![]);
    }
}

fn ready() -> DriveProbeState {
    build_preview_drives(PreviewMode::Locked).remove(0).probe
}

fn not_ready() -> DriveProbeState {
    DriveProbeState::SysfsFallback {
        likely_unlocked: false,
        setup_issue: Some(SetupIssue::OpenDenied),
    }
}

/// The app outside preview mode, with scans that only find a fake drive. Each scan runs until
/// the test says in what state it finds the drive.
struct Scans {
    gui: Harness,
    started: Receiver<()>,
    found: Sender<DriveProbeState>,
}

impl Scans {
    /// The fake drive was just attached, and the scan for that is running.
    fn new() -> Self {
        // Only the first scan needs to know how old the drive is.
        Self::with_previous_scan(Some(vec![]), false)
    }

    /// The app just started, and its first scan is running.
    fn at_launch(just_attached: bool) -> Self {
        Self::with_previous_scan(None, just_attached)
    }

    fn with_previous_scan(fingerprint: Option<DriveFingerprint>, just_attached: bool) -> Self {
        let mut gui = Harness::new(PreviewMode::Empty);
        let (started_tx, started) = mpsc::channel();
        let (found, found_rx) = mpsc::channel();
        let found_rx = Mutex::new(found_rx);
        gui.app.scan = Arc::new(move || {
            let _ = started_tx.send(());
            let Ok(probe) = found_rx.lock().unwrap().recv() else {
                return (vec![], vec![]); // The test is over.
            };
            let mut entry = build_preview_drives(PreviewMode::Locked).remove(0);
            entry.drive.block_name = FAKE_BLOCK_NAME.to_string();
            entry.probe = probe;
            entry.just_attached = just_attached;
            let fingerprint = vec![(FAKE_BLOCK_NAME.into(), Some("7".into()), None, false)];
            (vec![entry], fingerprint)
        });
        gui.app.preview_mode = None;
        gui.app.scanned_fingerprint = fingerprint;
        gui.app.start_refresh(&gui.ctx, false);
        let scans = Self {
            gui,
            started,
            found,
        };
        scans.expect_scan();
        scans
    }

    fn expect_scan(&self) {
        self.started
            .recv_timeout(TIMEOUT)
            .expect("no scan was started");
    }

    /// Ends the running scan, up to the frame that handles its result.
    fn finish(&mut self, probe: DriveProbeState) {
        self.found.send(probe).unwrap();
        frames_until(&mut self.gui, |app| {
            !app.busy && app.running_retry.is_none()
        });
    }

    /// Lets the delay of the next retry, which must have started, pass. Starts the retry.
    fn run_retry(&mut self) {
        assert!(self.gui.app.retry_due.is_some(), "no retry is scheduled");
        self.gui.app.retry_due = Some(Instant::now());
        self.gui.frame(vec![]);
        self.expect_scan();
        assert!(self.gui.app.running_retry.is_some());
        assert!(!self.gui.app.busy, "a retry must not block the window");
    }

    fn assert_no_retry_left(&self) {
        assert_eq!(self.gui.app.retries.next_delay(), None);
        assert_eq!(self.gui.app.retry_due, None);
        assert_eq!(self.gui.app.running_retry, None);
        assert!(self.started.try_recv().is_err());
    }

    /// Empties the password field. The delay of the next retry must start over then.
    fn free_the_form(&mut self) {
        self.gui.frame(vec![]);
        assert_eq!(self.gui.app.retry_due, None);
        let before = Instant::now();
        self.gui.app.clear_password();
        self.gui.frame(vec![]);
        if let Some(delay) = self.gui.app.retries.next_delay() {
            assert!(self.gui.app.retry_due.unwrap() >= before + delay);
        }
    }
}

#[test]
fn only_states_that_may_pass_by_themselves_are_retried() {
    let locked = build_preview_drives(PreviewMode::Locked).remove(0);
    let unlocked = build_preview_drives(PreviewMode::Unlocked).remove(0);
    let with_issue = |setup_issue| DriveEntry {
        probe: DriveProbeState::SysfsFallback {
            likely_unlocked: false,
            setup_issue,
        },
        ..locked.clone()
    };
    assert!(!locked.may_not_be_ready());
    assert!(!unlocked.may_not_be_ready());

    assert!(with_issue(Some(SetupIssue::OpenDenied)).may_not_be_ready());
    assert!(with_issue(None).may_not_be_ready());
    let no_volume = DriveEntry {
        volume: None,
        ..unlocked
    };
    assert!(no_volume.may_not_be_ready());

    // Only running install.sh helps with these.
    assert!(!with_issue(Some(SetupIssue::HelperNotFound)).may_not_be_ready());
    assert!(!with_issue(Some(SetupIssue::RawIoDenied)).may_not_be_ready());
}

#[test]
fn a_new_drive_that_is_not_ready_is_scanned_again_a_few_times() {
    let mut scans = Scans::new();
    scans.finish(not_ready());
    for _ in 0..2 {
        scans.run_retry();
        scans.finish(not_ready());
    }
    scans.assert_no_retry_left();
}

#[test]
fn a_drive_attached_just_before_the_app_started_is_scanned_again_a_few_times() {
    let mut scans = Scans::at_launch(true);
    scans.finish(not_ready());
    // The note is shown meanwhile, and goes away by itself.
    assert!(scans.gui.app.drives[0].setup_issue().is_some());
    scans.run_retry();
    scans.finish(not_ready());
    scans.run_retry();
    scans.finish(ready());
    assert!(scans.gui.app.drives[0].setup_issue().is_none());
    scans.assert_no_retry_left();
}

#[test]
fn slow_probes_do_not_make_a_new_drive_look_old() {
    let (files, drives): (Vec<_>, Vec<_>) = ["no-drive-1", "no-drive-2"]
        .into_iter()
        .map(|name| {
            let (file, node) = device_node(SystemTime::now());
            let mut drive = build_preview_drives(PreviewMode::Locked).remove(0).drive;
            drive.block_name = name.to_string();
            drive.block_device = format!("/dev/{name}");
            drive.sg_device = Some(node);
            drive.has_partitions = false;
            (file, drive)
        })
        .unzip();
    let entries = probe_drives(drives, |_| {
        for file in &files {
            file.set_modified(SystemTime::UNIX_EPOCH).unwrap();
        }
        not_ready()
    });
    assert_eq!(entries.len(), 2);
    for entry in entries {
        assert!(entry.just_attached, "{}", entry.drive.block_name);
    }
}

#[test]
fn a_drive_attached_long_before_the_app_started_is_not_scanned_again() {
    let mut scans = Scans::at_launch(false);
    scans.finish(not_ready());
    assert!(scans.gui.app.drives[0].setup_issue().is_some());
    scans.gui.frame(vec![]);
    scans.assert_no_retry_left();
}

#[test]
fn a_retry_that_finds_the_drive_ready_updates_it_without_moving_the_focus() {
    let password_id = egui::Id::new(PW_INPUT_ID_KEY);
    let mut scans = Scans::new();
    scans.finish(not_ready());
    assert!(scans.gui.ctx.memory(|m| m.has_focus(password_id)));
    scans.gui.ctx.memory_mut(|m| m.surrender_focus(password_id));

    scans.run_retry();
    scans.finish(ready());
    assert!(scans.gui.app.drives[0].setup_issue().is_none());
    scans.gui.frame(vec![]);
    assert!(!scans.gui.ctx.memory(|m| m.has_focus(password_id)));
    scans.assert_no_retry_left();
}

#[test]
fn a_retry_never_touches_a_password_being_typed_and_is_made_again() {
    let mut scans = Scans::new();
    scans.finish(not_ready());
    scans.run_retry();
    scans.gui.type_into(PW_INPUT_ID_KEY, "abc");
    scans.finish(ready());
    assert_eq!(&*scans.gui.app.password, "abc");
    assert!(scans.gui.app.drives[0].setup_issue().is_some());

    // The dropped retry does not count: both are still made.
    scans.free_the_form();
    for _ in 0..2 {
        scans.run_retry();
        scans.finish(not_ready());
    }
    scans.assert_no_retry_left();
}

#[test]
fn typing_during_every_retry_does_not_cause_endless_scans() {
    let mut scans = Scans::new();
    scans.finish(not_ready());
    let mut retries = 0;
    while scans.gui.app.retries.next_delay().is_some() {
        scans.run_retry();
        scans.gui.type_into(PW_INPUT_ID_KEY, "a");
        scans.finish(not_ready());
        scans.free_the_form();
        retries += 1;
        assert!(retries <= 4);
    }
    assert_eq!(retries, 4);
    scans.assert_no_retry_left();
}

#[test]
fn a_retry_overtaken_by_an_operation_that_fails_is_made_again() {
    // Neither failure is followed by a scan.
    let rescan_partitions = |gui: &mut Harness| gui.app.start_rescan(&gui.ctx);
    let unlock = |gui: &mut Harness| {
        gui.type_into(PW_INPUT_ID_KEY, "abc");
        // What `start_unlock` does, except that no helper is asked.
        gui.app.op_gen += 1;
        gui.app.busy = true;
        let msg = WorkerMsg::UnlockFinished {
            gen: gui.app.op_gen,
            result: Err(HelperError {
                kind: ErrorKind::WrongPassword,
                message: "Incorrect password".to_string(),
            }),
            rescan_warning: None,
        };
        gui.app.tx.send(msg).unwrap();
    };
    for operation in [rescan_partitions, unlock] {
        let mut scans = Scans::new();
        scans.finish(not_ready());
        scans.run_retry();
        operation(&mut scans.gui);
        assert!(scans.gui.app.busy);
        frames_until(&mut scans.gui, |app| !app.busy);
        scans.finish(ready());
        assert!(scans.gui.app.drives[0].setup_issue().is_some());

        if !scans.gui.app.password.is_empty() {
            scans.free_the_form();
        }
        for _ in 0..2 {
            scans.run_retry();
            scans.finish(not_ready());
        }
        scans.assert_no_retry_left();
    }
}

#[test]
fn scans_after_an_unlock_get_no_retries_on_top() {
    let mut scans = Scans::new();
    scans.gui.app.post_unlock_polls = vec![Instant::now() + TIMEOUT];
    scans.finish(not_ready());
    scans.assert_no_retry_left();
}

#[test]
fn password_operations_wait_for_a_running_probe() {
    type Start = fn(&mut WdUnlockerApp, &egui::Context);
    let operations: [(PreviewMode, Start); 4] = [
        (PreviewMode::LockedFilled, WdUnlockerApp::start_unlock),
        (PreviewMode::SetPassword, WdUnlockerApp::start_set_password),
        (
            PreviewMode::ChangePassword,
            WdUnlockerApp::start_change_password,
        ),
        (
            PreviewMode::DisablePassword,
            WdUnlockerApp::start_disable_password,
        ),
    ];
    for (preview, start) in operations {
        let mut gui = Harness::new(preview);
        let helper = gui.app.helper.clone();
        helper.run(|| {
            // Preview mode turns operations off, and must be on again when the result arrives,
            // or a rescan that follows would look for real drives. The path is only set while
            // the operation starts, because the window shows it.
            let shown = gui.app.drives[0]
                .drive
                .sg_device
                .replace(unreachable_sg_device());
            gui.app.preview_mode = None;
            start(&mut gui.app, &gui.ctx);
            gui.app.preview_mode = Some(preview);
            gui.app.drives[0].drive.sg_device = shown;

            // Without the lock it would fail at once.
            std::thread::sleep(Duration::from_millis(200));
            gui.frame(vec![]);
            assert!(gui.app.busy, "{preview:?}: did not wait for the helper");
        });
        frames_until(&mut gui, |app| !app.busy);
    }
}

#[test]
fn a_probe_waits_for_a_running_password_operation() {
    let helper = HelperLock::default();
    let mut drive = build_preview_drives(PreviewMode::Locked).remove(0).drive;
    drive.sg_device = Some(unreachable_sg_device());
    let (tx, rx) = mpsc::channel();
    helper.run(|| {
        let helper = helper.clone();
        std::thread::spawn(move || tx.send(probe_state(&helper, &drive)));
        let early = rx.recv_timeout(Duration::from_millis(200));
        assert_eq!(early.unwrap_err(), RecvTimeoutError::Timeout);
    });
    rx.recv_timeout(TIMEOUT).unwrap();
}

#[test]
fn a_panic_while_using_the_helper_does_not_lock_it_forever() {
    let helper = HelperLock::default();
    let panicking = helper.clone();
    let result = std::thread::spawn(move || panicking.run(|| panic!("expected by this test")));
    assert!(result.join().is_err());
    assert_eq!(helper.run(|| 7), 7);
}
