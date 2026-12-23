//! Tests that drive the whole GUI in preview mode (no hardware, D-Bus, or single-instance
//! lock), one frame at a time. Submitted passwords go to a stub helper.

use std::ffi::OsString;
use std::fs::{DirBuilder, Permissions};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, TryRecvError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{self, Event, Key, Modifiers, Pos2, Rect, Vec2};
use zeroize::Zeroizing;

use super::{
    GuiOptions, PreviewMode, StatusTone, ThemeOverride, WdUnlockerApp, CONFIRM_PW_INPUT_ID_KEY,
    CURRENT_PW_INPUT_ID_KEY, NEW_PW_INPUT_ID_KEY, PW_INPUT_ID_KEY, UNSAFE_HINT_MESSAGE,
};
use crate::residue_tests::{
    arm_scanner, key, keystrokes, leaks, Armed, SECRET, SECRETS, WIDE_SECRET,
};
use wd_core::ipc::{
    serialize_request_bounded, ErrorKind, HelperError, HelperRequest, HelperResponse,
    MAX_PASSWORD_BYTES,
};
use wd_core::protocol::{
    ChangePasswordOutcome, DisablePasswordOutcome, HintUpdate, SetPasswordOutcome, UnlockOutcome,
};

struct Harness {
    ctx: egui::Context,
    app: WdUnlockerApp,
}

mod fields;
mod focus;
mod retries;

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

    fn frame(&mut self, events: Vec<Event>) -> egui::FullOutput {
        let raw = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(520.0, 580.0))),
            events,
            ..Default::default()
        };
        let mut frame = eframe::Frame::_new_kittest();
        self.ctx.run(raw, |ctx| {
            eframe::App::update(&mut self.app, ctx, &mut frame);
        })
    }

    /// Draws a frame and returns where the text starting with `prefix` is painted.
    fn painted_text_rect(&mut self, prefix: &str) -> Rect {
        let output = self.frame(vec![]);
        output
            .shapes
            .iter()
            .find_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) if text.galley.text().starts_with(prefix) => {
                    Some(text.visual_bounding_rect())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("{prefix:?} is not painted"))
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
        // mode; the test below covers the hand-off to the helper), clear.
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
fn unsafe_hint_message_fits_beside_the_title() {
    for preview in [PreviewMode::SetPassword, PreviewMode::ChangePassword] {
        let mut gui = Harness::new(preview);
        gui.app.hint_input = "my\u{200b}hint".to_string();
        let title = gui.painted_text_rect("Password Hint (Optional");
        let message = gui.painted_text_rect(UNSAFE_HINT_MESSAGE);
        assert!(
            title.right() + 8.0 <= message.left() && message.right() <= 520.0,
            "{title:?} {message:?}"
        );
        assert!((title.center().y - message.center().y).abs() < 4.0);
    }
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

/// Device path the fake drive reports. No real node can have this name, and both the real
/// helper and the direct (root) path refuse it, so a submission can never reach a drive.
const STUB_SG_DEVICE: &str = "/dev/sg-stub";
/// As [`STUB_SG_DEVICE`], for submissions that the stub helper answers with "wrong password".
const STUB_SG_DEVICE_WRONG: &str = "/dev/sg-stub-wrong";
/// Not a valid block device name, so the partition rescan that follows an unlock stops before
/// it calls UDisks2.
const STUB_BLOCK_NAME: &str = "stub-drive";
const STUB_WRONG_PASSWORD_MESSAGE: &str = "The stub helper says: wrong password";

/// A stand-in for `wd-unlocker-helper`: a shell script that answers the requests it was given,
/// and an error for anything else. While it exists, `WD_UNLOCKER_HELPER` points to it.
struct StubHelper {
    dir: PathBuf,
    previous: Option<OsString>,
}

impl StubHelper {
    /// Writes the script and points `WD_UNLOCKER_HELPER` at it. `_armed` shows that the caller
    /// holds the residue lock: only one test at a time may change the variable.
    fn install(_armed: &Armed, answers: &[(HelperRequest, &HelperResponse)]) -> Self {
        // Uses only shell builtins, because the helper runs with an empty environment. `read`
        // ends at the end of stdin, and the GUI side stops a helper that takes too long, so
        // the stub cannot hang the test.
        let mut script = String::from("#!/bin/sh\nIFS= read -r request\ncase \"$request\" in\n");
        for (request, response) in answers {
            let request = serialize_request_bounded(request).unwrap();
            let request = std::str::from_utf8(&request).unwrap();
            let response = serde_json::to_string(response).unwrap();
            assert!(!request.contains('\'') && !response.contains('\''));
            script += &format!("'{request}') printf '%s' '{response}' ;;\n");
        }
        let unexpected = HelperResponse::Error(HelperError {
            kind: ErrorKind::HelperFailed,
            message: "the stub helper got an unexpected request".to_string(),
        });
        let unexpected = serde_json::to_string(&unexpected).unwrap();
        script += &format!("*) printf '%s' '{unexpected}' ;;\nesac\n");

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("wd_unlocker_stub_{}_{nanos}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let stub = Self {
            dir,
            previous: std::env::var_os("WD_UNLOCKER_HELPER"),
        };
        let path = stub.dir.join("helper.sh");
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        // A process that another test starts at the wrong moment briefly holds the script open
        // for writing, and running it then fails. Once it has run, that cannot happen again.
        for _ in 0..1000 {
            match Command::new(&path).stdin(Stdio::null()).output() {
                Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                _ => break,
            }
        }
        std::env::set_var("WD_UNLOCKER_HELPER", &path);
        stub
    }
}

impl Drop for StubHelper {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var("WD_UNLOCKER_HELPER", value),
            None => std::env::remove_var("WD_UNLOCKER_HELPER"),
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The passwords that the submitted forms contain. They differ so that a request with the
/// wrong one in a field does not match, and `NEW` catches copies of even two characters.
const CURRENT: &str = SECRET;
const NEW: &str = WIDE_SECRET;

fn zeroizing(secret: &str) -> Zeroizing<String> {
    Zeroizing::new(secret.to_string())
}

/// One password operation: how to submit it in the GUI and what must come of it.
struct Operation {
    panel: PreviewMode,
    /// Fields to fill in, in order. Enter in the last one submits.
    fields: &'static [(&'static str, &'static str)],
    /// The request that the helper must receive for the given device.
    request: fn(String) -> HelperRequest,
    success: HelperResponse,
    success_banner: (StatusTone, &'static str),
    wrong_password_banner: &'static str,
}

fn operations() -> [Operation; 4] {
    [
        Operation {
            panel: PreviewMode::Locked,
            fields: &[(PW_INPUT_ID_KEY, CURRENT)],
            request: |sg_device| HelperRequest::Unlock {
                sg_device,
                password: zeroizing(CURRENT),
            },
            success: HelperResponse::Unlock {
                outcome: UnlockOutcome::Unlocked,
            },
            success_banner: (
                StatusTone::Info,
                "Unlocked, but partition rescan failed: invalid block device name: 'stub-drive'",
            ),
            wrong_password_banner: "Incorrect password. Please try again.",
        },
        Operation {
            panel: PreviewMode::SetPassword,
            fields: &[(NEW_PW_INPUT_ID_KEY, NEW), (CONFIRM_PW_INPUT_ID_KEY, NEW)],
            request: |sg_device| HelperRequest::SetPassword {
                sg_device,
                new_password: zeroizing(NEW),
                // The preview fills in this hint.
                hint: Some("My favorite mountain trail".to_string()),
            },
            success: HelperResponse::SetPassword {
                outcome: SetPasswordOutcome::PasswordSet,
            },
            success_banner: (
                StatusTone::Success,
                "Password lock enabled. Drive will lock on next reconnect.",
            ),
            // The real helper never answers this request that way, so the GUI has no wording
            // of its own for it and shows the helper's message.
            wrong_password_banner: STUB_WRONG_PASSWORD_MESSAGE,
        },
        Operation {
            panel: PreviewMode::ChangePassword,
            fields: &[
                (CURRENT_PW_INPUT_ID_KEY, CURRENT),
                (NEW_PW_INPUT_ID_KEY, NEW),
                (CONFIRM_PW_INPUT_ID_KEY, NEW),
            ],
            request: |sg_device| HelperRequest::ChangePassword {
                sg_device,
                current_password: zeroizing(CURRENT),
                new_password: zeroizing(NEW),
                hint_update: HintUpdate::Keep,
            },
            success: HelperResponse::ChangePassword {
                outcome: ChangePasswordOutcome { hint_warning: None },
            },
            success_banner: (
                StatusTone::Success,
                "Hardware password changed successfully.",
            ),
            wrong_password_banner: "Incorrect current password. Please try again.",
        },
        Operation {
            panel: PreviewMode::DisablePassword,
            fields: &[(CURRENT_PW_INPUT_ID_KEY, CURRENT)],
            request: |sg_device| HelperRequest::DisablePassword {
                sg_device,
                current_password: zeroizing(CURRENT),
            },
            success: HelperResponse::DisablePassword {
                outcome: DisablePasswordOutcome::Disabled { hint_warning: None },
            },
            success_banner: (StatusTone::Success, "Hardware password lock removed."),
            wrong_password_banner: "Incorrect current password. Please try again.",
        },
    ]
}

/// Fills in the operation's form and submits it with Enter to the helper, through the same
/// `start_*` function as in normal use. Returns once the worker thread is done and the GUI
/// shows its result.
fn submit(gui: &mut Harness, operation: &Operation, sg_device: &str) {
    // The stub drive is not attached, which the check before each operation would notice.
    gui.app.is_still_attached = |_| true;
    for entry in &mut gui.app.drives {
        entry.drive.sg_device = Some(sg_device.to_string());
        entry.drive.block_name = STUB_BLOCK_NAME.to_string();
    }
    for (field, text) in operation.fields {
        gui.type_into(field, text);
    }

    // Preview mode turns the `start_*` functions off, so leave it for the frame that submits.
    // It is on again when the result arrives, because the scan that follows a success would
    // otherwise look for real drives.
    gui.app.preview_mode = None;
    gui.frame(vec![key(Key::Enter, Modifiers::NONE)]);
    gui.app.preview_mode = Some(operation.panel);
    assert!(gui.app.busy, "{:?}: Enter did not submit", operation.panel);

    // Longer than the 25 s after which `call_helper` stops a helper that does not answer.
    let deadline = Instant::now() + Duration::from_secs(60);
    let wait = || {
        assert!(Instant::now() < deadline, "the submission never finished");
        std::thread::sleep(Duration::from_millis(5));
    };
    // Without the app's own sender, the channel closes when the worker thread is done.
    let (tx, rx) = mpsc::channel();
    gui.app.tx = tx;
    while gui.app.busy {
        wait();
        gui.frame(vec![]);
    }
    loop {
        match gui.app.rx.try_recv() {
            Err(TryRecvError::Disconnected) => break,
            Err(TryRecvError::Empty) => wait(),
            Ok(_) => panic!("the worker sent a second message"),
        }
    }
    gui.app.rx = rx;
    gui.frame(vec![]);
}

#[test]
fn submitting_passwords_to_the_helper_leaves_no_secret_fragments_in_freed_memory() {
    // SAFETY: `geteuid` has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("skipped: as root, the GUI opens the device itself instead of using a helper");
        return;
    }
    let armed = arm_scanner();
    let operations = operations();
    let wrong_password = HelperResponse::Error(HelperError {
        kind: ErrorKind::WrongPassword,
        message: STUB_WRONG_PASSWORD_MESSAGE.to_string(),
    });
    let mut answers = Vec::new();
    for op in &operations {
        answers.push(((op.request)(STUB_SG_DEVICE.into()), &op.success));
        answers.push(((op.request)(STUB_SG_DEVICE_WRONG.into()), &wrong_password));
    }
    let _stub = StubHelper::install(&armed, &answers);

    for op in &operations {
        let baseline = leaks();
        let mut gui = Harness::new(op.panel);

        // The banners show that the stub gave the expected answer, which it only does if it
        // got exactly the expected request.
        submit(&mut gui, op, STUB_SG_DEVICE_WRONG);
        assert_eq!(
            gui.app.status_banner,
            Some((StatusTone::Error, op.wrong_password_banner.to_string()))
        );

        submit(&mut gui, op, STUB_SG_DEVICE);
        let (tone, message) = op.success_banner;
        assert_eq!(gui.app.status_banner, Some((tone, message.to_string())));

        drop(gui);
        assert_eq!(
            leaks() - baseline,
            0,
            "{:?}: password bytes (plaintext or hex) were freed without being zeroized",
            op.panel
        );
    }
}
