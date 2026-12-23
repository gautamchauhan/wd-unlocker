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

/// Delivers a finished scan that found the drives shown now, the first one attached as
/// `attach_id`.
fn rescan_with_attach_id(gui: &mut Harness, attach_id: &str) {
    let mut drives = gui.app.drives.clone();
    drives[0].drive.attach_id = Some(attach_id.to_string());
    let msg = super::WorkerMsg::Refreshed {
        gen: gui.app.op_gen,
        drives,
        clear_banner: false,
        fingerprint: Vec::new(),
    };
    gui.app.tx.send(msg).unwrap();
    gui.frame(vec![]);
}

#[test]
fn a_scan_closes_the_password_panel_only_if_another_drive_took_the_device_name() {
    let mut gui = Harness::new(PreviewMode::ChangePassword);
    gui.app.drives[0].drive.attach_id = Some("7".to_string());

    rescan_with_attach_id(&mut gui, "7");
    assert_eq!(gui.app.active_panel, super::ActivePanel::ChangePassword);
    assert!(!gui.app.current_password.is_empty());

    rescan_with_attach_id(&mut gui, "8");
    assert_eq!(gui.app.active_panel, super::ActivePanel::Main);
    assert!(gui.app.current_password.is_empty());
    assert!(gui.app.new_password.is_empty());
    assert!(gui.app.confirm_password.is_empty());
}

#[test]
fn a_scan_clears_the_typed_password_only_if_another_drive_took_the_device_name() {
    let mut gui = Harness::new(PreviewMode::LockedFilled);
    gui.app.drives[0].drive.attach_id = Some("7".to_string());

    rescan_with_attach_id(&mut gui, "7");
    assert!(!gui.app.password.is_empty());

    rescan_with_attach_id(&mut gui, "8");
    assert!(gui.app.password.is_empty());
}

#[test]
fn password_operations_do_not_start_once_their_drive_is_gone() {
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
        // The app's own check runs here, on a drive that does not exist. Its device path is not
        // valid either, so the helper refuses it should an operation start anyway.
        let mut gui = Harness::new(preview);
        gui.app.drives[0].drive.block_name = "sdzz".to_string();
        gui.app.drives[0].drive.sg_device = Some("/dev/sg-none".to_string());

        // Preview mode turns operations off, so leave it to start one. It is on again when the
        // result arrives, or the rescan that follows would look for real drives.
        gui.app.preview_mode = None;
        start(&mut gui.app, &gui.ctx);
        gui.app.preview_mode = Some(preview);
        assert!(gui.app.busy, "{preview:?}: the operation was not submitted");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while gui.app.busy {
            assert!(
                std::time::Instant::now() < deadline,
                "{preview:?}: no result"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
            gui.frame(vec![]);
        }

        let message = "The drive was disconnected or replaced, so the password was not sent.";
        assert_eq!(
            gui.app.status_banner,
            Some((StatusTone::Error, message.to_string())),
            "{preview:?}"
        );
        assert_eq!(gui.app.active_panel, super::ActivePanel::Main);
        assert!(gui.app.password.is_empty());
        assert!(gui.app.current_password.is_empty());
        assert!(gui.app.new_password.is_empty());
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
