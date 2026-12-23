//! Tests for the layout of the text fields.

use eframe::egui::{FullOutput, Id, Rect, Shape};

use super::Harness;
use crate::gui::{
    PreviewMode, WdPalette, CONFIRM_PW_INPUT_ID_KEY, CURRENT_PW_INPUT_ID_KEY, HINT_INPUT_ID_KEY,
    NEW_PW_INPUT_ID_KEY, PW_INPUT_ID_KEY,
};

/// Left and right edge of the content column: the drive card, the fields, and the buttons.
const COLUMN: (f32, f32) = (20.0, 500.0);

/// The rectangles filled with the background color of text fields.
fn field_backgrounds(output: &FullOutput) -> Vec<Rect> {
    let fill = WdPalette::for_mode(true).input_bg;
    output
        .shapes
        .iter()
        .filter_map(|clipped| match &clipped.shape {
            Shape::Rect(r) if r.fill == fill && r.rect.height() < 60.0 => Some(r.rect),
            _ => None,
        })
        .collect()
}

#[test]
fn text_fields_are_as_wide_as_the_card_and_do_not_move_with_the_focus() {
    for (preview, fields) in [
        (PreviewMode::Locked, &[PW_INPUT_ID_KEY][..]),
        (
            PreviewMode::SetPassword,
            &[
                NEW_PW_INPUT_ID_KEY,
                CONFIRM_PW_INPUT_ID_KEY,
                HINT_INPUT_ID_KEY,
            ],
        ),
        (
            PreviewMode::ChangePassword,
            &[
                CURRENT_PW_INPUT_ID_KEY,
                NEW_PW_INPUT_ID_KEY,
                CONFIRM_PW_INPUT_ID_KEY,
                HINT_INPUT_ID_KEY,
            ],
        ),
        (PreviewMode::DisablePassword, &[CURRENT_PW_INPUT_ID_KEY]),
    ] {
        let mut gui = Harness::new(preview);
        let mut unfocused = None;
        for focus in [None].into_iter().chain(fields.iter().map(Some)) {
            gui.ctx.memory_mut(|m| match focus {
                Some(key) => m.request_focus(Id::new(key)),
                None => m.stop_text_input(),
            });
            gui.frame(vec![]);
            let output = gui.frame(vec![]);

            let frames = field_backgrounds(&output);
            assert_eq!(frames.len(), fields.len(), "{preview:?}: {frames:?}");
            for frame in &frames {
                let edges = (frame.left(), frame.right());
                assert_eq!(edges, COLUMN, "{preview:?}, focus on {focus:?}");
            }

            let texts: Vec<Rect> = fields
                .iter()
                .map(|key| gui.ctx.read_response(Id::new(key)).unwrap().rect)
                .collect();
            let layout = (frames, texts);
            assert_eq!(
                *unfocused.get_or_insert_with(|| layout.clone()),
                layout,
                "{preview:?} moves when {focus:?} has the focus"
            );
        }
    }
}
