//! Single-line password field that edits a [`SecretInput`] in place.
//!
//! egui's `TextEdit` keeps plaintext copies of the text it edits: the whole text every frame,
//! snapshots in its undo history, and a layout of the whole text while a password is shown.
//! egui frees those copies without zeroizing them. This widget instead:
//!
//! - applies key, text, and paste events directly to the [`SecretInput`], with no undo
//!   history and no per-frame copy;
//! - draws a hidden password as dots, without laying out any text;
//! - lays out a shown password one character at a time, so egui's text layout cache never
//!   holds more than a single character of it in any entry;
//! - never copies the password to the clipboard (Copy and Cut are ignored), and leaves IME
//!   (input method composition) off.
//!
//! Copies made before input reaches the widget are outside its control: the windowing
//! backend delivers each typed character as a short-lived one-character string, and a paste
//! arrives as a string read from the clipboard, which egui itself copies a few times while
//! passing the event along.

use std::ops::Range;
use std::time::Duration;

use eframe::egui::{
    self, CursorIcon, Event, EventFilter, FontId, Key, Pos2, Rect, Sense, TextWrapMode, Vec2,
    WidgetInfo, WidgetText,
};

use super::SecretInput;

/// Padding between the widget's edge and its text, matching egui's `TextEdit` default.
const MARGIN: Vec2 = Vec2::new(4.0, 2.0);
/// Room kept for the cursor at the right edge when the text is scrolled.
const CURSOR_ROOM: f32 = 2.0;

/// A single-line password input for a [`SecretInput`].
///
/// Like a single-line `TextEdit`, pressing Enter releases focus, so callers can submit with
/// `response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))`.
pub struct PasswordField<'a> {
    input: &'a mut SecretInput,
    id: egui::Id,
    reveal: bool,
    font: FontId,
    hint: WidgetText,
    desired_width: f32,
    interactive: bool,
}

impl<'a> PasswordField<'a> {
    pub fn new(input: &'a mut SecretInput, id: egui::Id) -> Self {
        Self {
            input,
            id,
            reveal: false,
            font: FontId::proportional(14.0),
            hint: WidgetText::default(),
            desired_width: 200.0,
            interactive: true,
        }
    }

    /// Shows the password instead of dots.
    pub fn reveal(mut self, reveal: bool) -> Self {
        self.reveal = reveal;
        self
    }

    pub fn font(mut self, font: FontId) -> Self {
        self.font = font;
        self
    }

    /// Text shown while the field is empty.
    pub fn hint_text(mut self, hint: impl Into<WidgetText>) -> Self {
        self.hint = hint.into();
        self
    }

    pub fn desired_width(mut self, width: f32) -> Self {
        self.desired_width = width;
        self
    }

    /// When `false`, the field shows its content but cannot be focused or edited.
    pub fn interactive(mut self, interactive: bool) -> Self {
        self.interactive = interactive;
        self
    }
}

/// Per-field cursor state, kept in egui memory. It holds no password text, and is clamped to
/// the text every frame, so clearing the `SecretInput` needs no matching reset here.
#[derive(Clone, Copy, Debug, Default)]
struct FieldState {
    /// Char index of the cursor.
    cursor: usize,
    /// Char index where the selection started; equal to `cursor` when nothing is selected.
    anchor: usize,
    /// How far the text is scrolled left, in points.
    scroll_x: f32,
    /// When the text or cursor last changed, so the cursor blink restarts visible.
    last_activity: f64,
    /// Whether the field had keyboard focus in the previous frame.
    had_focus: bool,
}

impl FieldState {
    fn selection(&self) -> Range<usize> {
        self.cursor.min(self.anchor)..self.cursor.max(self.anchor)
    }

    fn move_to(&mut self, index: usize, extend_selection: bool) {
        self.cursor = index;
        if !extend_selection {
            self.anchor = index;
        }
    }
}

/// Character positions, from glyph advances, without laying out any text.
struct Metrics<'f> {
    font: &'f FontId,
    reveal: bool,
    dot_advance: f32,
}

impl Metrics<'_> {
    fn advance(&self, fonts: &egui::text::Fonts, c: char) -> f32 {
        if self.reveal {
            fonts.glyph_width(self.font, c)
        } else {
            self.dot_advance
        }
    }

    /// Horizontal offset of the boundary before char `index`.
    fn x_of(&self, fonts: &egui::text::Fonts, text: &str, index: usize) -> f32 {
        if self.reveal {
            text.chars()
                .take(index)
                .map(|c| self.advance(fonts, c))
                .sum()
        } else {
            index as f32 * self.dot_advance
        }
    }

    /// The char boundary nearest to horizontal offset `x`.
    fn index_at(&self, fonts: &egui::text::Fonts, text: &str, x: f32) -> usize {
        let mut left = 0.0;
        for (index, c) in text.chars().enumerate() {
            let advance = self.advance(fonts, c);
            if x < left + advance / 2.0 {
                return index;
            }
            left += advance;
        }
        text.chars().count()
    }
}

impl egui::Widget for PasswordField<'_> {
    fn ui(self, ui: &mut egui::Ui) -> egui::Response {
        let Self {
            input,
            id,
            reveal,
            font,
            hint,
            desired_width,
            interactive,
        } = self;

        let row_height = ui.fonts(|f| f.row_height(&font));
        let width = desired_width.min(ui.available_width());
        let (_, rect) = ui.allocate_space(Vec2::new(width, row_height + 2.0 * MARGIN.y));
        let sense = if interactive {
            Sense::click_and_drag()
        } else {
            Sense::hover()
        };
        let mut response = ui.interact(rect, id, sense);
        // For screen readers: the hint as the label, and only the length as the value.
        let hint_label = hint.text().to_owned();
        let text_rect = rect.shrink2(MARGIN);

        let now = ui.input(|i| i.time);
        let mut state = ui
            .data(|d| d.get_temp::<FieldState>(id))
            .unwrap_or_default();
        let len = input.char_count();
        state.cursor = state.cursor.min(len);
        state.anchor = state.anchor.min(len);
        let before = (state.cursor, state.anchor);

        let metrics = Metrics {
            font: &font,
            reveal,
            dot_advance: ui.fonts(|f| f.glyph_width(&font, '\u{2022}')),
        };

        if interactive {
            response = response.on_hover_cursor(CursorIcon::Text);
            if response.is_pointer_button_down_on() {
                if let Some(pos) = response.interact_pointer_pos() {
                    let x = pos.x - text_rect.left() + state.scroll_x;
                    let index = ui.fonts(|f| metrics.index_at(f, input.as_str(), x));
                    let press_started = ui.input(|i| i.pointer.any_pressed());
                    if press_started {
                        response.request_focus();
                    }
                    let extend = !press_started || ui.input(|i| i.modifiers.shift);
                    state.move_to(index, extend);
                }
            }
            if response.double_clicked() {
                state.anchor = 0;
                state.cursor = len;
            }
        }

        let has_focus = interactive && ui.memory(|m| m.has_focus(id));
        let mut changed = false;
        if has_focus {
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    id,
                    EventFilter {
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        tab: false,
                        escape: false,
                    },
                );
            });
            // egui's `gained_focus()` misses focus that arrives between frames (Tab,
            // `request_focus`), so track it here.
            if !state.had_focus {
                // Restart the blink so the cursor is visible right away.
                state.last_activity = now;
                if !response.is_pointer_button_down_on() {
                    state.move_to(len, false);
                }
            }

            let mut submit = false;
            ui.input(|i| {
                for event in &i.events {
                    changed |= apply_event(input, &mut state, event, &mut submit);
                }
            });
            if submit {
                ui.memory_mut(|m| m.surrender_focus(id));
            }
        }
        if changed {
            response.mark_changed();
        }
        if changed || (state.cursor, state.anchor) != before {
            state.last_activity = now;
        }

        // Scroll so the cursor stays visible.
        let text = input.as_str();
        let len = input.char_count();
        let (cursor_x, total_width) = ui.fonts(|f| {
            (
                metrics.x_of(f, text, state.cursor),
                metrics.x_of(f, text, len),
            )
        });
        let visible_width = text_rect.width();
        if cursor_x < state.scroll_x {
            state.scroll_x = cursor_x;
        } else if cursor_x + CURSOR_ROOM > state.scroll_x + visible_width {
            state.scroll_x = cursor_x + CURSOR_ROOM - visible_width;
        }
        state.scroll_x = state
            .scroll_x
            .clamp(0.0, (total_width + CURSOR_ROOM - visible_width).max(0.0));

        if ui.is_rect_visible(rect) {
            let painter = ui.painter_at(text_rect.expand2(Vec2::new(1.0, 0.0)));
            let text_color = ui.visuals().text_color();
            let top = text_rect.center().y - row_height / 2.0;
            let origin_x = text_rect.left() - state.scroll_x;

            let selection = state.selection();
            if has_focus && !selection.is_empty() {
                let (start, end) = ui.fonts(|f| {
                    (
                        metrics.x_of(f, text, selection.start),
                        metrics.x_of(f, text, selection.end),
                    )
                });
                painter.rect_filled(
                    Rect::from_x_y_ranges(
                        origin_x + start..=origin_x + end,
                        top..=top + row_height,
                    ),
                    0.0,
                    ui.visuals().selection.bg_fill,
                );
            }

            if text.is_empty() {
                let galley = hint.into_galley(
                    ui,
                    Some(TextWrapMode::Truncate),
                    visible_width,
                    font.clone(),
                );
                painter.galley(
                    Pos2::new(text_rect.left(), top),
                    galley,
                    ui.visuals().weak_text_color(),
                );
            } else if reveal {
                // One galley per character: never a layout of the whole password.
                let mut x = origin_x;
                for c in text.chars() {
                    if x > text_rect.right() {
                        break;
                    }
                    let advance = ui.fonts(|f| metrics.advance(f, c));
                    if x + advance > text_rect.left() {
                        let galley =
                            ui.fonts(|f| f.layout_no_wrap(c.to_string(), font.clone(), text_color));
                        painter.galley(Pos2::new(x, top), galley, text_color);
                    }
                    x += advance;
                }
            } else {
                let advance = metrics.dot_advance;
                let radius = (font.size * 0.12).max(1.3);
                let center_y = text_rect.center().y;
                let first = (state.scroll_x / advance).floor() as usize;
                let last = (((state.scroll_x + visible_width) / advance).ceil() as usize).min(len);
                for i in first..last {
                    let center_x = origin_x + (i as f32 + 0.5) * advance;
                    painter.circle_filled(Pos2::new(center_x, center_y), radius, text_color);
                }
            }

            if has_focus {
                let cursor = ui.visuals().text_cursor.clone();
                let period = cursor.on_duration + cursor.off_duration;
                let since = (now - state.last_activity) as f32;
                if !cursor.blink || since % period < cursor.on_duration {
                    let x = origin_x + cursor_x;
                    painter.line_segment(
                        [Pos2::new(x, top), Pos2::new(x, top + row_height)],
                        cursor.stroke,
                    );
                }
                if cursor.blink {
                    let phase = since % period;
                    let next_toggle = if phase < cursor.on_duration {
                        cursor.on_duration - phase
                    } else {
                        period - phase
                    };
                    ui.ctx()
                        .request_repaint_after(Duration::from_secs_f32(next_toggle));
                }
            }
        }

        state.had_focus = has_focus;
        ui.data_mut(|d| d.insert_temp(id, state));
        response.widget_info(|| {
            let masked = "\u{2022}".repeat(len);
            let mut info = WidgetInfo::text_edit(interactive, masked.clone(), masked);
            info.label = Some(hint_label.clone());
            info
        });
        // `widget_info` reports a plain text input; mark it as a password input, as egui's
        // `TextEdit` does for password fields.
        ui.ctx().accesskit_node_builder(id, |node| {
            node.set_role(egui::accesskit::Role::PasswordInput);
        });
        response
    }
}

/// Applies one input event to the field. Returns `true` if the text changed.
fn apply_event(
    input: &mut SecretInput,
    state: &mut FieldState,
    event: &Event,
    submit: &mut bool,
) -> bool {
    let len = input.char_count();
    let selection = state.selection();
    match event {
        // Enter and Tab arrive as key events. The windowing backend already drops control
        // characters from text events; this makes sure none ever reach a password.
        Event::Text(text) if !text.is_empty() && !text.chars().any(char::is_control) => {
            let applied = input.replace_chars(selection.clone(), text);
            if applied {
                state.move_to(selection.start + text.chars().count(), false);
            }
            applied
        }
        Event::Paste(pasted) if !pasted.is_empty() => {
            match input.paste(selection.clone(), pasted) {
                Some(inserted) => {
                    state.move_to(selection.start + inserted, false);
                    inserted > 0 || !selection.is_empty()
                }
                None => false,
            }
        }
        Event::Key {
            key,
            pressed: true,
            modifiers,
            ..
        } => {
            // A password has no words, so word-wise moves and deletes go to the start or end.
            let whole = modifiers.command || modifiers.alt;
            let extend = modifiers.shift;
            match key {
                Key::Enter => {
                    *submit = true;
                    false
                }
                Key::Backspace => {
                    let range = if !selection.is_empty() {
                        selection
                    } else if whole {
                        0..state.cursor
                    } else {
                        state.cursor.saturating_sub(1)..state.cursor
                    };
                    delete(input, state, range)
                }
                Key::Delete => {
                    let range = if !selection.is_empty() {
                        selection
                    } else if whole {
                        state.cursor..len
                    } else {
                        state.cursor..(state.cursor + 1).min(len)
                    };
                    delete(input, state, range)
                }
                Key::ArrowLeft => {
                    let target = if whole {
                        0
                    } else if !extend && !selection.is_empty() {
                        selection.start
                    } else {
                        state.cursor.saturating_sub(1)
                    };
                    state.move_to(target, extend);
                    false
                }
                Key::ArrowRight => {
                    let target = if whole {
                        len
                    } else if !extend && !selection.is_empty() {
                        selection.end
                    } else {
                        (state.cursor + 1).min(len)
                    };
                    state.move_to(target, extend);
                    false
                }
                Key::Home | Key::ArrowUp => {
                    state.move_to(0, extend);
                    false
                }
                Key::End | Key::ArrowDown => {
                    state.move_to(len, extend);
                    false
                }
                Key::A if modifiers.command => {
                    state.anchor = 0;
                    state.cursor = len;
                    false
                }
                _ => false,
            }
        }
        // Copy and Cut are ignored: a password never goes to the clipboard.
        _ => false,
    }
}

fn delete(input: &mut SecretInput, state: &mut FieldState, chars: Range<usize>) -> bool {
    if chars.is_empty() {
        return false;
    }
    input.delete_chars(chars.clone());
    state.move_to(chars.start, false);
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_input::RejectedEdit;
    use eframe::egui::{Event, Key, Modifiers, Pos2, Rect, Vec2};
    use wd_core::ipc::MAX_PASSWORD_BYTES;

    fn field_id() -> egui::Id {
        egui::Id::new("password-field-test")
    }

    struct FrameResult {
        rect: Rect,
        available_width: f32,
        has_focus: bool,
        lost_focus: bool,
        enter_pressed: bool,
        changed: bool,
        output: egui::FullOutput,
    }

    struct Field {
        ctx: egui::Context,
        input: SecretInput,
        reveal: bool,
        interactive: bool,
        width: f32,
        /// Input time, advanced by `step` per frame. The default 0.2 s step keeps separate
        /// clicks from counting as a double click (egui's limit is 0.3 s).
        time: f64,
        step: f64,
    }

    impl Field {
        fn new() -> Self {
            Self {
                ctx: egui::Context::default(),
                input: SecretInput::new(),
                reveal: false,
                interactive: true,
                width: 240.0,
                time: 0.0,
                step: 0.2,
            }
        }

        fn focused() -> Self {
            let mut field = Self::new();
            field.ctx.memory_mut(|m| m.request_focus(field_id()));
            field.frame(vec![]);
            assert!(field.frame(vec![]).has_focus);
            field
        }

        fn frame(&mut self, events: Vec<Event>) -> FrameResult {
            self.time += self.step;
            let raw = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(400.0, 200.0))),
                time: Some(self.time),
                events,
                ..Default::default()
            };
            let Self {
                ctx,
                input,
                reveal,
                interactive,
                width,
                ..
            } = self;
            let mut result = None;
            let output = ctx.run(raw, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let available_width = ui.available_width();
                    let response = ui.add(
                        PasswordField::new(input, field_id())
                            .reveal(*reveal)
                            .interactive(*interactive)
                            .desired_width(*width)
                            .hint_text("Enter password"),
                    );
                    result = Some((
                        available_width,
                        response.rect,
                        response.has_focus(),
                        response.lost_focus(),
                        ui.input(|i| i.key_pressed(Key::Enter)),
                        response.changed(),
                    ));
                });
            });
            let (available_width, rect, has_focus, lost_focus, enter_pressed, changed) =
                result.expect("field was drawn");
            FrameResult {
                rect,
                available_width,
                has_focus,
                lost_focus,
                enter_pressed,
                changed,
                output,
            }
        }

        fn type_text(&mut self, text: &str) {
            for c in text.chars() {
                self.frame(vec![Event::Text(c.to_string())]);
            }
        }

        fn press(&mut self, key: Key, modifiers: Modifiers) -> FrameResult {
            self.frame(vec![Event::Key {
                key,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers,
            }])
        }

        fn click(&mut self, pos: Pos2) {
            let button = |pressed| Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Modifiers::NONE,
            };
            self.frame(vec![Event::PointerMoved(pos)]);
            self.frame(vec![button(true)]);
            self.frame(vec![button(false)]);
        }

        fn text(&self) -> &str {
            self.input.as_str()
        }
    }

    const NONE: Modifiers = Modifiers::NONE;

    fn texts(output: &egui::FullOutput) -> Vec<(String, Rect)> {
        fn collect(shape: &egui::Shape, out: &mut Vec<(String, Rect)>) {
            match shape {
                egui::Shape::Text(text) => out.push((
                    text.galley.text().to_string(),
                    text.galley.rect.translate(text.pos.to_vec2()),
                )),
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect(s, out)),
                _ => {}
            }
        }
        let mut out = Vec::new();
        for clipped in &output.shapes {
            collect(&clipped.shape, &mut out);
        }
        out
    }

    /// Text shapes, each clipped to the clip rect it is painted with (dropped when hidden).
    fn visible_texts(output: &egui::FullOutput) -> Vec<(String, Rect)> {
        fn collect(shape: &egui::Shape, out: &mut Vec<(String, Rect)>) {
            match shape {
                egui::Shape::Text(text) => out.push((
                    text.galley.text().to_string(),
                    text.galley.rect.translate(text.pos.to_vec2()),
                )),
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| collect(s, out)),
                _ => {}
            }
        }
        let mut out = Vec::new();
        for clipped in &output.shapes {
            let mut texts = Vec::new();
            collect(&clipped.shape, &mut texts);
            out.extend(
                texts
                    .into_iter()
                    .map(|(t, rect)| (t, rect.intersect(clipped.clip_rect)))
                    .filter(|(_, rect)| rect.is_positive()),
            );
        }
        out
    }

    fn key_event(key: Key, modifiers: Modifiers) -> Event {
        Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    #[test]
    fn several_events_in_one_frame_apply_in_order() {
        let mut field = Field::focused();
        field.frame(vec![
            Event::Text("a".into()),
            Event::Text("b".into()),
            Event::Text("c".into()),
            key_event(Key::ArrowLeft, NONE),
            key_event(Key::Backspace, NONE),
            Event::Text("X".into()),
        ]);
        assert_eq!(field.text(), "aXc");
    }

    #[test]
    fn typed_control_characters_are_ignored() {
        let mut field = Field::focused();
        for text in ["a\nb", "\t", "\r", "\u{7f}", "x\u{1b}"] {
            field.frame(vec![Event::Text(text.into())]);
        }
        assert_eq!(field.text(), "");
    }

    #[test]
    fn an_empty_paste_changes_nothing() {
        let mut field = Field::focused();
        field.type_text("abc");
        field.press(Key::A, Modifiers::COMMAND);
        let frame = field.frame(vec![Event::Paste(String::new())]);
        assert!(!frame.changed);
        field.type_text("X");
        assert_eq!(field.text(), "X", "the selection was kept");
    }

    #[test]
    fn tab_moves_focus_to_the_next_field() {
        let ctx = egui::Context::default();
        let (first, second) = (egui::Id::new("first"), egui::Id::new("second"));
        let mut inputs = [SecretInput::new(), SecretInput::new()];
        let mut frame = |events: Vec<Event>| {
            let raw = egui::RawInput {
                events,
                ..Default::default()
            };
            let _ = ctx.run(raw, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let [a, b] = &mut inputs;
                    ui.add(PasswordField::new(a, first));
                    ui.add(PasswordField::new(b, second));
                });
            });
        };
        ctx.memory_mut(|m| m.request_focus(first));
        frame(vec![]);
        frame(vec![key_event(Key::Tab, NONE)]);
        frame(vec![Event::Text("x".into())]);
        assert!(ctx.memory(|m| m.has_focus(second)));
        assert_eq!(inputs[0].as_str(), "");
        assert_eq!(inputs[1].as_str(), "x");
    }

    #[test]
    fn screen_readers_see_a_password_input_without_the_password() {
        let mut field = Field::focused();
        field.ctx.enable_accesskit();
        field.type_text("secret");
        let frame = field.frame(vec![]);
        let update = frame
            .output
            .platform_output
            .accesskit_update
            .expect("accesskit is enabled");
        let node_id = egui::accesskit::NodeId::from(field_id().value());
        let (_, node) = update
            .nodes
            .iter()
            .find(|(id, _)| *id == node_id)
            .expect("the field has an accessibility node");
        assert_eq!(node.role(), egui::accesskit::Role::PasswordInput);
        assert_eq!(node.label(), Some("Enter password"));
        for (_, node) in &update.nodes {
            for text in [node.value(), node.label()].into_iter().flatten() {
                assert!(!text.contains("secret"), "{text:?}");
            }
        }
    }

    #[test]
    fn typing_inserts_at_the_cursor_and_backspace_and_delete_edit_around_it() {
        let mut field = Field::focused();
        field.type_text("abc");
        assert_eq!(field.text(), "abc");

        field.press(Key::ArrowLeft, NONE);
        field.type_text("X");
        assert_eq!(field.text(), "abXc");

        field.press(Key::Backspace, NONE);
        assert_eq!(field.text(), "abc");
        field.press(Key::ArrowLeft, NONE);
        field.press(Key::Delete, NONE);
        assert_eq!(field.text(), "ac");

        field.press(Key::Home, NONE);
        field.type_text("\u{1F511}");
        field.press(Key::End, NONE);
        field.type_text("é");
        assert_eq!(field.text(), "\u{1F511}acé");
    }

    #[test]
    fn edits_report_a_change() {
        let mut field = Field::focused();
        assert!(!field.frame(vec![]).changed);
        assert!(field.frame(vec![Event::Text("a".into())]).changed);
    }

    #[test]
    fn shift_selection_select_all_and_word_deletes() {
        let mut field = Field::focused();
        field.type_text("hello");
        field.press(Key::Home, NONE);
        field.press(Key::ArrowRight, Modifiers::SHIFT);
        field.press(Key::ArrowRight, Modifiers::SHIFT);
        field.type_text("J");
        assert_eq!(field.text(), "Jllo");

        // A collapsed cursor after a selection: Left moves to the selection start.
        field.press(Key::End, Modifiers::SHIFT);
        field.press(Key::ArrowLeft, NONE);
        field.type_text("-");
        assert_eq!(field.text(), "J-llo");

        field.press(Key::A, Modifiers::COMMAND);
        field.press(Key::Backspace, NONE);
        assert_eq!(field.text(), "");

        field.type_text("secret");
        field.press(Key::ArrowLeft, NONE);
        field.press(Key::ArrowLeft, NONE);
        field.press(Key::Backspace, Modifiers::COMMAND);
        assert_eq!(field.text(), "et", "Ctrl+Backspace deletes to the start");
        field.press(Key::Home, NONE);
        field.press(Key::Delete, Modifiers::COMMAND);
        assert_eq!(field.text(), "", "Ctrl+Delete deletes to the end");
    }

    #[test]
    fn paste_replaces_the_selection_and_follows_secret_input_rules() {
        let mut field = Field::focused();
        field.frame(vec![Event::Paste("hunter2\n".into())]);
        assert_eq!(field.text(), "hunter2");
        field.type_text("!");
        assert_eq!(field.text(), "hunter2!", "cursor is after the pasted text");

        field.press(Key::A, Modifiers::COMMAND);
        field.frame(vec![Event::Paste("two\nlines".into())]);
        assert_eq!(field.text(), "hunter2!");
        assert_eq!(
            field.input.take_rejected_edit(),
            Some(RejectedEdit::LineBreak)
        );

        field.frame(vec![Event::Paste("p".repeat(MAX_PASSWORD_BYTES + 1))]);
        assert_eq!(field.text(), "hunter2!");
        assert_eq!(
            field.input.take_rejected_edit(),
            Some(RejectedEdit::TooLong)
        );

        field.frame(vec![Event::Paste("new".into())]);
        assert_eq!(field.text(), "new", "a paste replaces the selection");
    }

    #[test]
    fn enter_releases_focus_so_the_caller_can_submit() {
        let mut field = Field::focused();
        field.type_text("pw");
        let enter = field.press(Key::Enter, NONE);
        assert!(enter.lost_focus && enter.enter_pressed);
        assert_eq!(field.text(), "pw", "Enter is not inserted");
        assert!(!field.frame(vec![]).has_focus);
    }

    #[test]
    fn copy_and_cut_never_put_the_password_on_the_clipboard() {
        let mut field = Field::focused();
        field.type_text("secret");
        field.press(Key::A, Modifiers::COMMAND);
        for event in [Event::Copy, Event::Cut] {
            let frame = field.frame(vec![event]);
            assert!(
                !frame
                    .output
                    .platform_output
                    .commands
                    .iter()
                    .any(|c| matches!(c, egui::OutputCommand::CopyText(_))),
                "no clipboard write"
            );
            #[allow(deprecated)]
            let copied = &frame.output.platform_output.copied_text;
            assert!(copied.is_empty(), "no clipboard write");
        }
        assert_eq!(field.text(), "secret", "cut does not delete");
    }

    #[test]
    fn focused_field_keeps_ime_off() {
        let mut field = Field::focused();
        let frame = field.frame(vec![Event::Text("a".into())]);
        assert!(frame.has_focus);
        assert!(frame.output.platform_output.ime.is_none());
    }

    #[test]
    fn masked_field_draws_no_text() {
        let mut field = Field::focused();
        field.type_text("secret");
        let frame = field.frame(vec![]);
        assert!(
            texts(&frame.output).is_empty(),
            "{:?}",
            texts(&frame.output)
        );
    }

    #[test]
    fn revealed_field_lays_out_one_character_per_galley() {
        let mut field = Field::focused();
        field.type_text("s3cr3t!");
        field.reveal = true;
        let frame = field.frame(vec![]);

        let mut glyphs = texts(&frame.output);
        assert!(
            glyphs.iter().all(|(t, _)| t.chars().count() == 1),
            "{glyphs:?}"
        );
        glyphs.sort_by(|a, b| a.1.left().total_cmp(&b.1.left()));
        let shown: String = glyphs.into_iter().map(|(t, _)| t).collect();
        assert_eq!(shown, "s3cr3t!");
    }

    #[test]
    fn hint_shows_only_while_empty() {
        let mut field = Field::new();
        let frame = field.frame(vec![]);
        assert_eq!(texts(&frame.output)[0].0, "Enter password");

        field.input.replace_with("x");
        assert!(texts(&field.frame(vec![]).output).is_empty());
    }

    #[test]
    fn field_ignores_typing_unless_focused_and_interactive() {
        let mut field = Field::new();
        field.type_text("abc");
        assert_eq!(field.text(), "", "not focused");

        let mut field = Field::focused();
        field.interactive = false;
        field.type_text("abc");
        assert_eq!(field.text(), "", "not interactive");
        assert!(!field.frame(vec![]).has_focus);
    }

    #[test]
    fn clicking_focuses_the_field_and_places_the_cursor() {
        let mut field = Field::new();
        field.input.replace_with("abcd");
        let rect = field.frame(vec![]).rect;

        field.click(Pos2::new(rect.left() + 1.0, rect.center().y));
        assert!(field.frame(vec![]).has_focus);
        field.type_text("<");
        assert_eq!(field.text(), "<abcd");

        field.click(Pos2::new(rect.right() - 1.0, rect.center().y));
        field.type_text(">");
        assert_eq!(field.text(), "<abcd>");
    }

    #[test]
    fn double_click_selects_everything() {
        let mut field = Field::new();
        field.input.replace_with("abcd");
        let rect = field.frame(vec![]).rect;
        let pos = Pos2::new(rect.left() + 5.0, rect.center().y);
        let button = |pressed| Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        field.step = 0.05;
        field.frame(vec![Event::PointerMoved(pos)]);
        for pressed in [true, false, true, false] {
            field.frame(vec![button(pressed)]);
        }
        field.type_text("new");
        assert_eq!(field.text(), "new");
    }

    #[test]
    fn field_never_grows_wider_than_the_space_available() {
        let mut field = Field::new();
        field.width = 1000.0;
        let frame = field.frame(vec![]);
        assert!(
            frame.rect.width() <= frame.available_width,
            "{} > {}",
            frame.rect.width(),
            frame.available_width
        );
    }

    #[test]
    fn cursor_shows_as_soon_as_the_field_gains_focus() {
        fn cursor_drawn(output: &egui::FullOutput) -> bool {
            output
                .shapes
                .iter()
                .any(|clipped| matches!(clipped.shape, egui::Shape::LineSegment { .. }))
        }
        // Pick a time in the "off" half of a blink cycle counted from time zero, so the
        // cursor only shows if gaining focus restarts the blink.
        let mut field = Field::new();
        field.time = 10.3; // frames at 10.5 and then 10.7: 0.7 s into a 1 s cycle
        field.frame(vec![]);
        field.ctx.memory_mut(|m| m.request_focus(field_id()));
        let frame = field.frame(vec![]);
        assert!(frame.has_focus);
        assert!(cursor_drawn(&frame.output));
    }

    #[test]
    fn keyboard_focus_puts_the_cursor_after_existing_text() {
        let mut field = Field::new();
        field.input.replace_with("abcd");
        field.frame(vec![]);
        field.ctx.memory_mut(|m| m.request_focus(field_id()));
        field.frame(vec![]);
        field.type_text("!");
        assert_eq!(field.text(), "abcd!");
    }

    #[test]
    fn long_passwords_scroll_to_keep_the_cursor_visible() {
        let mut field = Field::focused();
        field.width = 80.0;
        field.reveal = true;
        field.type_text("abcdefghijklmnopqrstuvwxyz");
        let frame = field.frame(vec![]);

        let visible = |output: &egui::FullOutput, glyph: &str| {
            visible_texts(output)
                .iter()
                .any(|(t, rect)| t == glyph && frame.rect.contains_rect(*rect))
        };
        assert!(visible(&frame.output, "z"), "the cursor end is in view");
        assert!(
            !visible(&frame.output, "a"),
            "the start scrolled out of view"
        );

        field.press(Key::Home, NONE);
        let output = field.frame(vec![]).output;
        assert!(visible(&output, "a"));
        assert!(!visible(&output, "z"));
    }
}
