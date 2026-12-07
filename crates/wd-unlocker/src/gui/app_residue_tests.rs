//! Drives the whole GUI, in preview mode (no hardware), through typing, revealing,
//! submitting, and clearing passwords, and checks that no copy of a password is left in
//! freed memory. `crate::residue_tests` explains how freed memory is scanned.

use eframe::egui::{self, Pos2, Rect, Vec2};

use super::{
    GuiOptions, PreviewMode, ThemeOverride, WdUnlockerApp, CONFIRM_PW_INPUT_ID_KEY,
    CURRENT_PW_INPUT_ID_KEY, NEW_PW_INPUT_ID_KEY, PW_INPUT_ID_KEY,
};
use crate::residue_tests::{exclusive, key, leaks, SECRET};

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
        Self { ctx, app }
    }

    fn frame(&mut self, events: Vec<egui::Event>) {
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

    /// Focuses a password field, selects its contents, and types `text` over them one
    /// character per frame, as the windowing backend delivers keystrokes.
    fn type_into(&mut self, field_key: &str, text: &str) {
        self.ctx
            .memory_mut(|m| m.request_focus(egui::Id::new(field_key)));
        self.frame(vec![]);
        self.frame(vec![key(egui::Key::A, egui::Modifiers::COMMAND)]);
        for c in text.chars() {
            self.frame(vec![egui::Event::Text(c.to_string())]);
        }
    }
}

#[test]
fn gui_password_fields_leave_no_secret_fragments_in_freed_memory() {
    let _exclusive = exclusive();
    let baseline = leaks();
    {
        // Unlock form: type, show and hide, submit (a no-op in preview mode), clear.
        let mut gui = Harness::new(PreviewMode::Locked);
        gui.frame(vec![]);
        gui.type_into(PW_INPUT_ID_KEY, SECRET);
        assert_eq!(&*gui.app.password, SECRET);
        gui.app.show_password = true;
        gui.frame(vec![]);
        gui.frame(vec![]);
        gui.app.show_password = false;
        gui.frame(vec![key(egui::Key::Enter, egui::Modifiers::NONE)]);
        gui.app.clear_password();
        gui.frame(vec![]);

        // Change Password panel: current, new, and confirmation fields.
        let mut gui = Harness::new(PreviewMode::ChangePassword);
        gui.frame(vec![]);
        for field in [
            CURRENT_PW_INPUT_ID_KEY,
            NEW_PW_INPUT_ID_KEY,
            CONFIRM_PW_INPUT_ID_KEY,
        ] {
            gui.type_into(field, SECRET);
        }
        assert_eq!(&*gui.app.current_password, SECRET);
        assert_eq!(&*gui.app.new_password, SECRET);
        assert_eq!(&*gui.app.confirm_password, SECRET);
        gui.app.show_new_password = true;
        gui.frame(vec![]);
        gui.frame(vec![]);
        gui.app.close_panel(&gui.ctx);
        gui.frame(vec![]);
    }
    assert_eq!(
        leaks() - baseline,
        0,
        "the GUI freed password bytes without zeroizing them"
    );
}
