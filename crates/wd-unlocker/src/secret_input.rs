//! Fixed-capacity secret text buffer for egui password fields.

use std::ops::{Deref, Range};

use eframe::egui;
use wd_core::ipc::MAX_PASSWORD_BYTES;
use zeroize::{Zeroize, Zeroizing};

/// Password input buffer pre-allocated to [`MAX_PASSWORD_BYTES`] that never grows.
///
/// egui's `TextBuffer` implementation for `String` grows the buffer on demand, which frees
/// each previous heap allocation without zeroizing it. This buffer instead refuses any edit
/// that would exceed its fixed capacity, so the field's own storage is never reallocated and
/// is zeroized when the field is cleared or dropped.
///
/// This does not cover copies that egui's `TextEdit` makes internally, outside the
/// `TextBuffer` interface: a per-frame copy of the text, undo-history snapshots, and the
/// plaintext layout when the password is shown (tracked in issue #41).
///
/// Oversized edits are rejected whole rather than truncated, so a long pasted password is
/// never silently replaced by a prefix of itself (which would then be set as the drive
/// password). [`SecretInput::take_rejected_oversize`] reports that an edit was refused.
pub struct SecretInput {
    text: Zeroizing<String>,
    rejected_oversize: bool,
}

impl SecretInput {
    pub fn new() -> Self {
        Self {
            text: Zeroizing::new(String::with_capacity(MAX_PASSWORD_BYTES)),
            rejected_oversize: false,
        }
    }

    pub fn as_str(&self) -> &str {
        self.text.as_str()
    }

    /// Returns `true` once if an edit was refused because it would have exceeded
    /// [`MAX_PASSWORD_BYTES`] since the previous call.
    pub fn take_rejected_oversize(&mut self) -> bool {
        std::mem::take(&mut self.rejected_oversize)
    }
}

impl Default for SecretInput {
    fn default() -> Self {
        Self::new()
    }
}

/// Read-only access, so existing `is_empty()` checks and comparisons work unchanged; all
/// mutation goes through the capacity-checked [`egui::TextBuffer`] implementation.
impl Deref for SecretInput {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl Zeroize for SecretInput {
    fn zeroize(&mut self) {
        // Zeroizes the whole allocation (contents and spare capacity) but keeps it.
        self.text.zeroize();
        self.rejected_oversize = false;
    }
}

impl egui::TextBuffer for SecretInput {
    fn is_mutable(&self) -> bool {
        true
    }

    fn as_str(&self) -> &str {
        SecretInput::as_str(self)
    }

    fn insert_text(&mut self, text: &str, char_index: usize) -> usize {
        if self.text.len() + text.len() > MAX_PASSWORD_BYTES {
            self.rejected_oversize = true;
            return 0;
        }
        let byte_index = self.byte_index_from_char_index(char_index);
        // Fits within the pre-allocated capacity, so `insert_str` never reallocates.
        self.text.insert_str(byte_index, text);
        text.chars().count()
    }

    fn delete_char_range(&mut self, char_range: Range<usize>) {
        assert!(char_range.start <= char_range.end);
        let start = self.byte_index_from_char_index(char_range.start);
        let end = self.byte_index_from_char_index(char_range.end);
        self.text.drain(start..end);
    }

    fn clear(&mut self) {
        self.text.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::TextBuffer as _;

    fn fill(input: &mut SecretInput, byte_len: usize) {
        assert_eq!(input.insert_text(&"a".repeat(byte_len), 0), byte_len);
    }

    #[test]
    fn new_input_preallocates_max_password_bytes() {
        let input = SecretInput::new();
        assert!(input.is_empty());
        assert_eq!(input.text.capacity(), MAX_PASSWORD_BYTES);
    }

    #[test]
    fn edits_up_to_the_limit_never_reallocate() {
        let mut input = SecretInput::new();
        let buffer = input.text.as_ptr();

        // Mixed-width chars inserted at the end, start, and middle (char indices, not bytes).
        assert_eq!(input.insert_text("pässwörd", 0), 8);
        assert_eq!(input.insert_text("\u{1F511}", 0), 1);
        assert_eq!(input.insert_text("-", 5), 1);
        assert_eq!(input.as_str(), "\u{1F511}päss-wörd");

        input.delete_char_range(1..3);
        assert_eq!(input.as_str(), "\u{1F511}ss-wörd");

        let remaining = MAX_PASSWORD_BYTES - input.len();
        assert_eq!(input.insert_text(&"x".repeat(remaining), 2), remaining);
        assert_eq!(input.len(), MAX_PASSWORD_BYTES);

        assert_eq!(input.text.as_ptr(), buffer);
        assert_eq!(input.text.capacity(), MAX_PASSWORD_BYTES);
        assert!(!input.take_rejected_oversize());
    }

    #[test]
    fn edits_past_the_limit_are_rejected_whole_and_reported_once() {
        let mut input = SecretInput::new();
        let buffer = input.text.as_ptr();
        fill(&mut input, MAX_PASSWORD_BYTES - 1);

        // A 2-byte char no longer fits: nothing is inserted (no truncation).
        assert_eq!(input.insert_text("é", 0), 0);
        assert_eq!(input.len(), MAX_PASSWORD_BYTES - 1);
        assert!(input.take_rejected_oversize());
        assert!(!input.take_rejected_oversize());

        // A single byte still fits exactly.
        assert_eq!(input.insert_text("b", 0), 1);
        assert_eq!(input.len(), MAX_PASSWORD_BYTES);

        let mut empty = SecretInput::new();
        assert_eq!(empty.insert_text(&"a".repeat(MAX_PASSWORD_BYTES + 1), 0), 0);
        assert!(empty.is_empty());
        assert!(empty.take_rejected_oversize());

        assert_eq!(input.text.as_ptr(), buffer);
        assert_eq!(input.text.capacity(), MAX_PASSWORD_BYTES);
    }

    #[test]
    fn clear_replace_and_zeroize_keep_the_same_allocation() {
        let mut input = SecretInput::new();
        let buffer = input.text.as_ptr();
        fill(&mut input, 100);

        input.replace_with("undo-state");
        assert_eq!(input.as_str(), "undo-state");

        input.clear();
        assert!(input.is_empty());

        fill(&mut input, 10);
        input.insert_text(&"a".repeat(MAX_PASSWORD_BYTES), 0);
        assert!(input.take_rejected_oversize());
        input.insert_text(&"a".repeat(MAX_PASSWORD_BYTES), 0);
        input.zeroize();
        assert!(input.is_empty());
        assert!(!input.take_rejected_oversize(), "zeroize resets the flag");

        assert_eq!(input.text.as_ptr(), buffer);
        assert_eq!(input.text.capacity(), MAX_PASSWORD_BYTES);
    }

    #[test]
    fn egui_text_edit_typing_and_pasting_stay_within_the_buffer() {
        let ctx = egui::Context::default();
        let id = egui::Id::new("secret-input-test");
        let mut input = SecretInput::new();
        let buffer = input.text.as_ptr();

        let frame = |input: &mut SecretInput, events: Vec<egui::Event>| {
            let raw = egui::RawInput {
                events,
                ..Default::default()
            };
            let _ = ctx.run(raw, |ctx| {
                ctx.memory_mut(|m| m.request_focus(id));
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.add(egui::TextEdit::singleline(input).id(id).password(true));
                });
            });
        };

        frame(&mut input, vec![]);
        frame(&mut input, vec![egui::Event::Text("hunter2".to_string())]);
        assert_eq!(input.as_str(), "hunter2");

        let paste = "p".repeat(MAX_PASSWORD_BYTES - input.len());
        frame(&mut input, vec![egui::Event::Paste(paste)]);
        assert_eq!(input.len(), MAX_PASSWORD_BYTES);
        assert!(!input.take_rejected_oversize());

        frame(&mut input, vec![egui::Event::Text("!".to_string())]);
        assert_eq!(input.len(), MAX_PASSWORD_BYTES);
        assert!(input.take_rejected_oversize());

        assert_eq!(input.text.as_ptr(), buffer);
        assert_eq!(input.text.capacity(), MAX_PASSWORD_BYTES);
    }
}
