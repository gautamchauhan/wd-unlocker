//! Tests that drive the whole GUI in preview mode (no hardware, D-Bus, or single-instance
//! lock), one frame at a time.

use eframe::egui::{self, Event, Key, Modifiers, Pos2, Rect, Vec2};

use super::{
    GuiOptions, PreviewMode, StatusTone, ThemeOverride, WdUnlockerApp, CONFIRM_PW_INPUT_ID_KEY,
    CURRENT_PW_INPUT_ID_KEY, NEW_PW_INPUT_ID_KEY, PW_INPUT_ID_KEY,
};
use crate::residue_tests::{arm_scanner, key, keystrokes, leaks, SECRETS};
use wd_core::ipc::MAX_PASSWORD_BYTES;

struct Harness {
    ctx: egui::Context,
    app: WdUnlockerApp,
}

impl Harness {
    fn new(preview: PreviewMode) -> Self {
        let ctx = egui::Context::default();
        let opts = GuiOptions {
            screenshot_path: None,
            preview: Some(preview),
            theme: Some(ThemeOverride::Dark),
        };
        let cc = eframe::CreationContext::_new_kittest(ctx.clone());
        let app = WdUnlockerApp::new(&cc, opts, None);
        let mut harness = Self { ctx, app };
        harness.frame(vec![]);
        harness
    }

    fn frame(&mut self, events: Vec<Event>) {
        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(520.0, 580.0))),
            events,
            ..Default::default()
        };
        let mut frame = eframe::Frame::_new_kittest();
        let _ = self.ctx.run(raw, |ctx| {
            eframe::App::update(&mut self.app, ctx, &mut frame);
        });
    }

    fn focus(&mut self, field_key: &str) {
        self.ctx
            .memory_mut(|m| m.request_focus(egui::Id::new(field_key)));
        self.frame(vec![]);
    }

    /// Focuses a password field, selects its contents, and types `text` over them one
    /// character per frame, as the windowing backend delivers keystrokes.
    fn type_into(&mut self, field_key: &str, text: &str) {
        self.focus(field_key);
        self.frame(vec![key(Key::A, Modifiers::COMMAND)]);
        for event in keystrokes(text) {
            self.frame(vec![event]);
        }
    }

    /// Shows the panel's passwords for two frames, then hides them again.
    fn show_new_passwords_briefly(&mut self) {
        self.app.show_new_password = true;
        self.frame(vec![]);
        self.frame(vec![]);
        self.app.show_new_password = false;
        self.frame(vec![]);
    }
}

#[test]
fn gui_password_fields_leave_no_secret_fragments_in_freed_memory() {
    let _armed = arm_scanner();
    let baseline = leaks();
    for secret in SECRETS {
        // Unlock form: type, show and hide, press Enter (submitting is a no-op in preview
        // mode, so the hand-off to the helper is not covered here), clear.
        let mut gui = Harness::new(PreviewMode::Locked);
        gui.type_into(PW_INPUT_ID_KEY, secret);
        assert_eq!(&*gui.app.password, secret);
        gui.app.show_password = true;
        gui.frame(vec![]);
        gui.frame(vec![]);
        gui.app.show_password = false;
        gui.frame(vec![key(Key::Enter, Modifiers::NONE)]);
        gui.app.clear_password();
        gui.frame(vec![]);

        // Set Password panel: a confirmation that does not match yet, then one that does.
        let mut gui = Harness::new(PreviewMode::SetPassword);
        gui.type_into(NEW_PW_INPUT_ID_KEY, secret);
        gui.type_into(CONFIRM_PW_INPUT_ID_KEY, &secret[..secret.len() - 4]);
        gui.show_new_passwords_briefly();
        gui.type_into(CONFIRM_PW_INPUT_ID_KEY, secret);
        assert_eq!(&*gui.app.new_password, secret);
        assert_eq!(&*gui.app.confirm_password, secret);
        gui.show_new_passwords_briefly();
        gui.frame(vec![key(Key::Enter, Modifiers::NONE)]);
        gui.app.close_panel(&gui.ctx);
        gui.frame(vec![]);

        // Change Password panel: current, new, and confirmation fields.
        let mut gui = Harness::new(PreviewMode::ChangePassword);
        for field in [
            CURRENT_PW_INPUT_ID_KEY,
            NEW_PW_INPUT_ID_KEY,
            CONFIRM_PW_INPUT_ID_KEY,
        ] {
            gui.type_into(field, secret);
        }
        assert_eq!(&*gui.app.current_password, secret);
        assert_eq!(&*gui.app.new_password, secret);
        assert_eq!(&*gui.app.confirm_password, secret);
        gui.show_new_passwords_briefly();
        gui.app.close_panel(&gui.ctx);
        gui.frame(vec![]);

        // Remove Password panel: the current password, then drop the app without closing
        // the panel first.
        let mut gui = Harness::new(PreviewMode::DisablePassword);
        gui.type_into(CURRENT_PW_INPUT_ID_KEY, secret);
        assert_eq!(&*gui.app.current_password, secret);
        gui.show_new_passwords_briefly();
    }
    assert_eq!(
        leaks() - baseline,
        0,
        "the GUI freed password bytes without zeroizing them"
    );
}

#[test]
fn rejected_password_edits_explain_why_in_the_banner() {
    let mut gui = Harness::new(PreviewMode::SetPassword);
    gui.focus(CONFIRM_PW_INPUT_ID_KEY);
    gui.frame(vec![key(Key::A, Modifiers::COMMAND)]);
    gui.frame(vec![Event::Paste("two\nlines".into())]);
    assert_eq!(&*gui.app.confirm_password, "preview-pass");
    assert_eq!(
        gui.app.status_banner,
        Some((
            StatusTone::Error,
            "Pasted text has more than one line. Paste only the password.".to_string()
        ))
    );

    // Two fields refuse an edit in the same frame: one message, and both flags are reset.
    gui.app.status_banner = None;
    let too_long = "a".repeat(MAX_PASSWORD_BYTES + 1);
    assert!(!gui.app.new_password.replace_chars(0..0, &too_long));
    assert_eq!(gui.app.confirm_password.paste(0..0, "a\nb"), None);
    gui.frame(vec![]);
    assert_eq!(
        gui.app.status_banner,
        Some((
            StatusTone::Error,
            format!("Password is too long (maximum {MAX_PASSWORD_BYTES} bytes).")
        ))
    );
    assert_eq!(gui.app.new_password.take_rejected_edit(), None);
    assert_eq!(gui.app.confirm_password.take_rejected_edit(), None);
}

fn not_ready() -> super::DriveProbeState {
    super::DriveProbeState::SysfsFallback {
        likely_unlocked: false,
        setup_issue: Some(super::SetupIssue::OpenDenied),
    }
}

/// Delivers a finished scan of the preview drive, just attached, with `probe` as its state.
fn finish_scan(gui: &mut Harness, probe: super::DriveProbeState) {
    let mut drives = super::build_preview_drives(PreviewMode::Locked);
    drives[0].probe = probe;
    let msg = super::WorkerMsg::Refreshed {
        gen: gui.app.op_gen,
        drives,
        clear_banner: false,
        fingerprint: vec![(
            "sda".into(),
            Some("7".into()),
            Some("/dev/sg0".into()),
            false,
        )],
    };
    gui.app.tx.send(msg).unwrap();
    gui.frame(vec![]);
}

/// Makes the scheduled retry due now, and draws the frame that starts it. (In preview mode it
/// scans nothing; `finish_scan` delivers the result.)
fn run_retry(gui: &mut Harness) {
    assert!(gui.app.retry_due.is_some());
    gui.app.retry_due = Some(std::time::Instant::now());
    gui.frame(vec![]);
}

#[test]
fn only_states_that_may_pass_by_themselves_are_retried() {
    use super::{DriveProbeState, SetupIssue};

    let locked = super::build_preview_drives(PreviewMode::Locked).remove(0);
    let unlocked = super::build_preview_drives(PreviewMode::Unlocked).remove(0);
    let with_issue = |setup_issue| {
        let mut entry = locked.clone();
        entry.probe = DriveProbeState::SysfsFallback {
            likely_unlocked: false,
            setup_issue,
        };
        entry
    };
    assert!(!locked.may_not_be_ready());
    assert!(!unlocked.may_not_be_ready());

    assert!(with_issue(Some(SetupIssue::OpenDenied)).may_not_be_ready());
    assert!(with_issue(None).may_not_be_ready());
    let mut no_volume = unlocked;
    no_volume.volume = None;
    assert!(no_volume.may_not_be_ready());

    // Only running install.sh helps with these.
    assert!(!with_issue(Some(SetupIssue::HelperNotFound)).may_not_be_ready());
    assert!(!with_issue(Some(SetupIssue::RawIoDenied)).may_not_be_ready());
}

#[test]
fn an_attached_drive_that_is_not_ready_is_scanned_again_a_few_times() {
    let mut gui = Harness::new(PreviewMode::Empty);
    gui.app.scanned_fingerprint = Some(vec![]);
    finish_scan(&mut gui, not_ready());
    let mut retries = 0;
    while gui.app.retry_due.is_some() {
        run_retry(&mut gui);
        assert!(gui.app.retry_due.is_none(), "one retry at a time");
        assert!(!gui.app.busy, "a retry does not block or redraw the window");
        finish_scan(&mut gui, not_ready());
        retries += 1;
        assert!(retries <= 2);
    }
    assert_eq!(retries, 2);
}

#[test]
fn a_retry_that_finds_the_drive_ready_updates_it_without_moving_the_focus() {
    let ready = super::build_preview_drives(PreviewMode::Locked)
        .remove(0)
        .probe;
    let mut gui = Harness::new(PreviewMode::Empty);
    gui.app.scanned_fingerprint = Some(vec![]);
    let password_focused = |gui: &Harness| {
        gui.ctx
            .memory(|m| m.has_focus(egui::Id::new(PW_INPUT_ID_KEY)))
    };
    finish_scan(&mut gui, not_ready());
    assert!(password_focused(&gui));
    gui.ctx
        .memory_mut(|m| m.surrender_focus(egui::Id::new(PW_INPUT_ID_KEY)));

    run_retry(&mut gui);
    finish_scan(&mut gui, ready);
    assert!(gui.app.drives[0].setup_issue().is_none());
    assert!(gui.app.retry_due.is_none());
    assert!(!password_focused(&gui));
}

#[test]
fn a_retry_never_touches_a_password_being_typed() {
    let ready = super::build_preview_drives(PreviewMode::Locked)
        .remove(0)
        .probe;
    let mut gui = Harness::new(PreviewMode::Empty);
    gui.app.scanned_fingerprint = Some(vec![]);
    finish_scan(&mut gui, not_ready());

    // Typing starts while the retry runs: its result is dropped.
    run_retry(&mut gui);
    gui.type_into(PW_INPUT_ID_KEY, "abc");
    finish_scan(&mut gui, ready.clone());
    assert_eq!(&*gui.app.password, "abc");
    assert!(gui.app.drives[0].setup_issue().is_some());

    // The retry stays due, and runs once the field is empty again.
    gui.frame(vec![]);
    assert!(gui.app.retry_due.is_some());
    gui.app.clear_password();
    gui.frame(vec![]);
    assert!(gui.app.retry_due.is_none());
    finish_scan(&mut gui, ready);
    assert!(gui.app.drives[0].setup_issue().is_none());
}
