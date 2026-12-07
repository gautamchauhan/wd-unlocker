//! Fixed-capacity secret text buffer for the GUI's password fields, and the widget that edits it.

use std::ops::{Deref, Range};

use eframe::egui;
use wd_core::ipc::MAX_PASSWORD_BYTES;
use zeroize::{Zeroize, Zeroizing};

pub mod password_field;

use password_field::PasswordField;

/// Why [`SecretInput`] refused an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectedEdit {
    /// The result would exceed [`MAX_PASSWORD_BYTES`].
    TooLong,
    /// Pasted text contained a line break (other than one trailing line break).
    LineBreak,
}

/// Password input buffer pre-allocated to [`MAX_PASSWORD_BYTES`] that never grows.
///
/// Edits are made in place inside one fixed allocation, so typing, pasting, or deleting never
/// reallocates the buffer (which would free the previous copy without zeroizing it). Bytes
/// vacated by an edit are wiped right away, and the whole buffer is zeroized when the field
/// is cleared or dropped.
///
/// It is edited only by [`password_field::PasswordField`], and deliberately does not
/// implement `egui::TextBuffer`: egui's `TextEdit` copies the text it edits (every frame, into
/// its undo history, and into text layouts), and those copies are freed without zeroizing.
///
/// Edits that would exceed the capacity are rejected whole rather than truncated, so a long
/// pasted password is never silently replaced by a prefix of itself (which would then be set
/// as the drive password). [`SecretInput::take_rejected_edit`] reports a refused edit.
pub struct SecretInput {
    text: Zeroizing<String>,
    rejected: Option<RejectedEdit>,
}

impl SecretInput {
    pub fn new() -> Self {
        let mut input = Self {
            text: Zeroizing::new(String::with_capacity(MAX_PASSWORD_BYTES)),
            rejected: None,
        };
        input.wipe_spare_capacity();
        input
    }

    pub fn as_str(&self) -> &str {
        self.text.as_str()
    }

    /// A password field widget, with the given egui `id`, that edits this buffer in place.
    pub fn field(&mut self, id: egui::Id) -> PasswordField<'_> {
        PasswordField::new(self, id)
    }

    pub fn char_count(&self) -> usize {
        self.text.chars().count()
    }

    /// Replaces the characters in `chars` (char indices, clamped to the text) with `text`.
    ///
    /// Returns `false` and changes nothing if the result would exceed
    /// [`MAX_PASSWORD_BYTES`].
    pub fn replace_chars(&mut self, chars: Range<usize>, text: &str) -> bool {
        let start = self.byte_index(chars.start);
        let end = self.byte_index(chars.end.max(chars.start));
        if self.text.len() - (end - start) + text.len() > MAX_PASSWORD_BYTES {
            self.rejected = Some(RejectedEdit::TooLong);
            return false;
        }
        self.text.drain(start..end);
        // Fits within the pre-allocated capacity, so `insert_str` never reallocates.
        self.text.insert_str(start, text);
        self.wipe_spare_capacity();
        true
    }

    pub fn delete_chars(&mut self, chars: Range<usize>) {
        self.replace_chars(chars, "");
    }

    /// Replaces the characters in `chars` with pasted text, returning how many characters
    /// were inserted.
    ///
    /// One trailing line break (`\n` or `\r\n`, as copied from a file or terminal) is
    /// dropped, like `--password-stdin` does. Text that still contains a line break is not a
    /// single password and is rejected whole.
    pub fn paste(&mut self, chars: Range<usize>, pasted: &str) -> Option<usize> {
        if pasted.is_empty() {
            return Some(0);
        }
        let text = pasted
            .strip_suffix('\n')
            .map(|t| t.strip_suffix('\r').unwrap_or(t))
            .unwrap_or(pasted);
        if text.is_empty() || text.contains(['\n', '\r']) {
            self.rejected = Some(RejectedEdit::LineBreak);
            return None;
        }
        self.replace_chars(chars, text)
            .then(|| text.chars().count())
    }

    /// Replaces the whole text (used for GUI preview fixtures).
    pub fn replace_with(&mut self, text: &str) {
        let end = self.char_count();
        self.replace_chars(0..end, text);
    }

    /// Returns the reason the most recent refused edit was refused, once.
    pub fn take_rejected_edit(&mut self) -> Option<RejectedEdit> {
        self.rejected.take()
    }

    fn byte_index(&self, char_index: usize) -> usize {
        self.text
            .char_indices()
            .nth(char_index)
            .map_or(self.text.len(), |(byte, _)| byte)
    }

    /// Zeroes every byte past the end of the text, so text that was deleted or shifted by an
    /// edit does not linger in the buffer.
    fn wipe_spare_capacity(&mut self) {
        // SAFETY: only the spare capacity is written, never the initialized UTF-8 contents.
        unsafe { self.text.as_mut_vec() }
            .spare_capacity_mut()
            .zeroize();
    }
}

impl Default for SecretInput {
    fn default() -> Self {
        Self::new()
    }
}

/// Read-only access, so existing `is_empty()` checks and comparisons work unchanged; all
/// mutation goes through the capacity-checked methods above.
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
        self.rejected = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The whole fixed buffer, contents and spare capacity. `SecretInput` keeps every byte
    /// of its allocation initialized (zeroed when vacated), so reading all of it is sound.
    fn whole_buffer(input: &SecretInput) -> &[u8] {
        unsafe { std::slice::from_raw_parts(input.text.as_ptr(), input.text.capacity()) }
    }

    fn assert_same_allocation(input: &SecretInput, buffer: *const u8) {
        assert_eq!(input.text.as_ptr(), buffer);
        assert_eq!(input.text.capacity(), MAX_PASSWORD_BYTES);
    }

    #[test]
    fn new_input_preallocates_max_password_bytes() {
        let input = SecretInput::new();
        assert!(input.is_empty());
        assert_eq!(input.char_count(), 0);
        assert_eq!(input.text.capacity(), MAX_PASSWORD_BYTES);
        assert!(whole_buffer(&input).iter().all(|&b| b == 0));
    }

    #[test]
    fn char_range_edits_up_to_the_limit_never_reallocate() {
        let mut input = SecretInput::new();
        let buffer = input.text.as_ptr();

        // Mixed-width chars inserted at the end, start, and middle (char indices, not bytes).
        assert!(input.replace_chars(0..0, "pässwörd"));
        assert!(input.replace_chars(0..0, "\u{1F511}"));
        assert!(input.replace_chars(5..5, "-"));
        assert_eq!(input.as_str(), "\u{1F511}päss-wörd");
        assert_eq!(input.char_count(), 10);

        // Replace a selection, then delete one.
        assert!(input.replace_chars(1..3, "PA"));
        assert_eq!(input.as_str(), "\u{1F511}PAss-wörd");
        input.delete_chars(5..7);
        assert_eq!(input.as_str(), "\u{1F511}PAssörd");

        let remaining = MAX_PASSWORD_BYTES - input.len();
        assert!(input.replace_chars(2..2, &"x".repeat(remaining)));
        assert_eq!(input.len(), MAX_PASSWORD_BYTES);

        assert_same_allocation(&input, buffer);
        assert_eq!(input.take_rejected_edit(), None);
    }

    #[test]
    fn edits_past_the_limit_are_rejected_whole_and_reported_once() {
        let mut input = SecretInput::new();
        let buffer = input.text.as_ptr();
        assert!(input.replace_chars(0..0, &"a".repeat(MAX_PASSWORD_BYTES - 1)));

        // A 2-byte char no longer fits: nothing is inserted (no truncation).
        assert!(!input.replace_chars(0..0, "é"));
        assert_eq!(input.len(), MAX_PASSWORD_BYTES - 1);
        assert_eq!(input.take_rejected_edit(), Some(RejectedEdit::TooLong));
        assert_eq!(input.take_rejected_edit(), None);

        // Replacing a selection with text that does not fit keeps the selection.
        assert!(input.replace_chars(0..1, "b"));
        assert!(!input.replace_chars(0..1, "cc\u{e9}"));
        assert!(input.starts_with('b'));
        assert_eq!(input.len(), MAX_PASSWORD_BYTES - 1);
        assert_eq!(input.take_rejected_edit(), Some(RejectedEdit::TooLong));

        // Replacing a selection frees room for the replacement: a single byte fits exactly.
        assert!(input.replace_chars(0..1, "cd"));
        assert_eq!(input.len(), MAX_PASSWORD_BYTES);

        let mut empty = SecretInput::new();
        assert!(!empty.replace_chars(0..0, &"a".repeat(MAX_PASSWORD_BYTES + 1)));
        assert!(empty.is_empty());
        assert_eq!(empty.take_rejected_edit(), Some(RejectedEdit::TooLong));

        assert_same_allocation(&input, buffer);
    }

    #[test]
    fn paste_strips_one_trailing_line_break_and_rejects_others() {
        let mut input = SecretInput::new();
        assert_eq!(input.paste(0..0, "hunter2\n"), Some(7));
        assert_eq!(input.as_str(), "hunter2");
        assert_eq!(input.paste(0..7, "s3cret\r\n"), Some(6));
        assert_eq!(input.as_str(), "s3cret");
        assert_eq!(input.paste(6..6, "!"), Some(1));
        assert_eq!(input.as_str(), "s3cret!");
        assert_eq!(input.take_rejected_edit(), None);

        // Anything else with a line break is not a single password: reject it whole rather
        // than silently changing it.
        for pasted in ["two\nlines", "trailing\n\n", "cr\ronly", "\n"] {
            assert_eq!(input.paste(0..7, pasted), None, "{pasted:?}");
            assert_eq!(input.as_str(), "s3cret!");
            assert_eq!(input.take_rejected_edit(), Some(RejectedEdit::LineBreak));
        }

        assert_eq!(input.paste(0..0, &"a".repeat(MAX_PASSWORD_BYTES)), None);
        assert_eq!(input.take_rejected_edit(), Some(RejectedEdit::TooLong));
    }

    #[test]
    fn deleted_and_replaced_text_is_wiped_from_the_buffer() {
        let mut input = SecretInput::new();
        assert!(input.replace_chars(0..0, "wrong-password-123"));
        input.delete_chars(0..input.char_count());
        assert!(whole_buffer(&input).iter().all(|&b| b == 0));

        assert!(input.replace_chars(0..0, "abcdefgh"));
        input.delete_chars(2..5);
        assert_eq!(input.as_str(), "abfgh");
        assert!(whole_buffer(&input)[5..].iter().all(|&b| b == 0));

        assert!(input.replace_chars(0..5, "xy"));
        assert_eq!(input.as_str(), "xy");
        assert!(whole_buffer(&input)[2..].iter().all(|&b| b == 0));
    }

    #[test]
    fn replace_with_and_zeroize_keep_the_same_allocation() {
        let mut input = SecretInput::new();
        let buffer = input.text.as_ptr();
        input.replace_with("preview-pass");
        assert_eq!(input.as_str(), "preview-pass");
        input.replace_with("short");
        assert_eq!(input.as_str(), "short");

        assert!(!input.replace_chars(0..0, &"a".repeat(MAX_PASSWORD_BYTES)));
        input.zeroize();
        assert!(input.is_empty());
        assert_eq!(input.take_rejected_edit(), None, "zeroize resets the flag");
        assert!(whole_buffer(&input).iter().all(|&b| b == 0));
        assert_same_allocation(&input, buffer);
    }
}
