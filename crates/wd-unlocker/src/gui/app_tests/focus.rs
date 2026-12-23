//! Tests that keyboard focus only lands on something the user can act on, and is not lost.

use std::sync::{mpsc, Arc, Mutex};

use eframe::egui::{
    Event, Id, Key, Modifiers, PointerButton, Pos2, Rect, ViewportCommand, ViewportId,
};

use super::{key, Harness};
use crate::gui::{build_preview_drives, PreviewMode};

impl Harness {
    fn press(&mut self, pressed: Key) {
        self.frame(vec![key(pressed, Modifiers::NONE)]);
        self.frame(vec![]);
    }

    fn focused(&self) -> Option<Id> {
        self.ctx.memory(|m| m.focused())
    }

    fn focused_rect(&self) -> Option<Rect> {
        self.ctx.read_response(self.focused()?).map(|r| r.rect)
    }

    /// Presses Tab until the focus is on the widget at `pos`.
    fn tab_to(&mut self, pos: Pos2) -> Id {
        for _ in 0..20 {
            self.press(Key::Tab);
            if self.focused_rect().is_some_and(|rect| rect.contains(pos)) {
                return self.focused().unwrap();
            }
        }
        panic!("Tab never reached {pos:?}");
    }
}

#[test]
fn every_tab_stop_can_be_clicked() {
    for preview in [
        PreviewMode::Empty,
        PreviewMode::LockedFilled,
        PreviewMode::Unlocked,
        PreviewMode::ChangePassword,
        PreviewMode::About,
    ] {
        let mut gui = Harness::new(preview);
        let mut stops = 0;
        for _ in 0..20 {
            gui.press(Key::Tab);
            let Some(id) = gui.focused() else { continue };
            let widget = gui.ctx.read_response(id).unwrap();
            assert!(
                widget.sense.senses_click(),
                "{preview:?}: Tab reached {:?}, which does nothing",
                widget.rect
            );
            stops += 1;
        }
        assert!(stops >= 18, "{preview:?}: {stops}");
    }
}

/// The Refresh button in the title bar, left of Minimize and Close.
const REFRESH: Pos2 = Pos2::new(424.0, 28.0);

#[test]
fn a_scan_button_keeps_the_focus_while_it_scans() {
    let empty_scan_button = Harness::new(PreviewMode::Empty)
        .painted_text_rect("Scan for WD Drives")
        .center();
    for (preview, button) in [
        (PreviewMode::Unlocked, REFRESH),
        (PreviewMode::Empty, REFRESH),
        (PreviewMode::Empty, empty_scan_button),
    ] {
        let mut gui = Harness::new(preview);
        let (found, found_rx) = mpsc::channel::<()>();
        let (started_tx, started) = mpsc::channel();
        let found_rx = Mutex::new(found_rx);
        gui.app.scan = Arc::new(move || {
            let _ = started_tx.send(());
            let _ = found_rx.lock().unwrap().recv();
            (build_preview_drives(preview), vec![])
        });
        let focused = gui.tab_to(button);
        gui.app.preview_mode = None;

        // More presses during the scan do not start another one.
        for _ in 0..3 {
            gui.press(Key::Enter);
            assert!(gui.app.busy);
            assert_eq!(gui.focused(), Some(focused), "{preview:?} while scanning");
        }
        found.send(()).unwrap();
        while gui.app.busy {
            std::thread::sleep(std::time::Duration::from_millis(1));
            gui.frame(vec![]);
        }
        gui.frame(vec![]);
        assert_eq!(gui.focused(), Some(focused), "{preview:?} after the scan");
        assert_eq!(started.try_iter().count(), 1);

        // It works again.
        gui.press(Key::Enter);
        assert!(gui.app.busy);
        drop(found);
    }
}

#[test]
fn the_focus_does_not_jump_to_another_button_when_the_view_changes() {
    for (form, button, after) in [
        (
            PreviewMode::LockedFilled,
            "Unlock Drive",
            PreviewMode::Unlocked,
        ),
        (
            PreviewMode::Empty,
            "Scan for WD Drives",
            PreviewMode::Unlocked,
        ),
        (PreviewMode::Blocked, "Check Again", PreviewMode::NoLock),
    ] {
        let mut gui = Harness::new(form);
        let pos = gui.painted_text_rect(button).center();
        let focused = gui.tab_to(pos);
        gui.app.busy = true;
        gui.frame(vec![]);
        assert_eq!(gui.focused(), Some(focused), "{button} while busy");

        gui.app.busy = false;
        gui.app.drives = build_preview_drives(after);
        gui.frame(vec![]);
        gui.frame(vec![]);
        assert_eq!(gui.focused(), None, "{button} is gone");
    }
}

#[test]
fn the_title_bar_still_drags_the_window() {
    let mut gui = Harness::new(PreviewMode::Empty);
    let pos = Pos2::new(200.0, 28.0);
    gui.frame(vec![Event::PointerMoved(pos)]);
    let output = gui.frame(vec![Event::PointerButton {
        pos,
        button: PointerButton::Primary,
        pressed: true,
        modifiers: Modifiers::NONE,
    }]);
    let commands = &output.viewport_output[&ViewportId::ROOT].commands;
    assert!(
        commands.contains(&ViewportCommand::StartDrag),
        "{commands:?}"
    );
}
