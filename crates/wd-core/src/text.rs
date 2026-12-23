//! Neutralizes text stored on a drive (password hint, model, serial, volume label) before it
//! reaches a terminal or the GUI.

/// Whether `text` contains characters that [`sanitize_for_display`] replaces.
pub fn has_unsafe_chars(text: &str) -> bool {
    flag_unsafe_chars(text).any(|(_, is_unsafe)| is_unsafe)
}

/// Copy of `text` that is safe to show, with every unsafe character replaced by `U+FFFD`.
///
/// Only for display: keep the original wherever the text identifies something, such as a mount
/// point that is going to be opened.
pub fn sanitize_for_display(text: &str) -> String {
    flag_unsafe_chars(text)
        .map(|(c, is_unsafe)| if is_unsafe { '\u{fffd}' } else { c })
        .collect()
}

fn flag_unsafe_chars(text: &str) -> impl Iterator<Item = (char, bool)> + '_ {
    let mut prev = None;
    text.chars()
        .map(move |c| (c, is_unsafe_after(prev.replace(c), c)))
}

/// Whether `c` is unsafe to show directly after `prev`.
///
/// Joiners and variation selectors are invisible too, but emoji sequences and the spelling of
/// some languages (Persian, Malayalam, ...) need them. They are fine after a character they can
/// modify, and unsafe where they could only hide something: in ASCII text or in runs.
fn is_unsafe_after(prev: Option<char>, c: char) -> bool {
    let after = |allowed: fn(char) -> bool| prev.is_some_and(allowed);
    if is_joiner(c) {
        !after(|p| is_modifiable(p) || is_variation_selector(p))
    } else if is_variation_selector(c) {
        // ASCII digits, `#` and `*` take one in keycap emoji.
        !after(|p| is_modifiable(p) || matches!(p, '0'..='9' | '#' | '*'))
    } else {
        is_always_unsafe(c)
    }
}

fn is_modifiable(c: char) -> bool {
    !c.is_ascii()
        && !c.is_whitespace()
        && !is_always_unsafe(c)
        && !is_joiner(c)
        && !is_variation_selector(c)
}

fn is_joiner(c: char) -> bool {
    matches!(c, '\u{200c}' | '\u{200d}')
}

fn is_variation_selector(c: char) -> bool {
    matches!(c, '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
}

/// Characters that can drive a terminal or break the GUI layout (controls, line and paragraph
/// separators), visually reorder the text (bidirectional formatting), or hide in it.
fn is_always_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}' // soft hyphen
                | '\u{61c}' // Arabic letter mark
                | '\u{200b}' // zero-width space
                | '\u{200e}'..='\u{200f}' // directional marks
                | '\u{2028}'..='\u{202e}' // separators, directional embeddings and overrides
                | '\u{2060}'..='\u{206f}' // invisible operators, directional isolates
                | '\u{feff}' // byte order mark
                | '\u{fff9}'..='\u{fffb}' // interlinear annotations
                | '\u{e0000}'..='\u{e007f}' // tags
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_for_display_replaces_control_bidi_and_invisible_characters() {
        for bad in [
            '\0',
            '\n',
            '\t',
            '\u{1b}',
            '\u{7f}',
            '\u{9b}', // controls
            '\u{61c}',
            '\u{200e}',
            '\u{200f}',
            '\u{202a}',
            '\u{202e}',
            '\u{2066}', // bidi
            '\u{2069}',
            '\u{2028}',
            '\u{2029}', // bidi, separators
            '\u{ad}',
            '\u{200b}',
            '\u{2060}',
            '\u{2064}',
            '\u{206a}',
            '\u{206f}', // invisible
            '\u{feff}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e007f}',
        ] {
            // Next to ASCII, an emoji, and at either end.
            for (before, after) in [("My ", "Book"), ("\u{1f4be}", ""), ("", "x"), ("", "")] {
                let text = format!("{before}{bad}{after}");
                assert!(has_unsafe_chars(&text), "{text:?}");
                assert_eq!(
                    sanitize_for_display(&text),
                    format!("{before}\u{fffd}{after}"),
                    "{text:?}"
                );
            }
        }
    }

    #[test]
    fn sanitize_for_display_keeps_legitimate_text() {
        for text in [
            "",
            "My Passport 25E2",
            "Caf\u{e9} \u{2615} \u{65e5}\u{672c}",
            // Joined emoji: technologist, with a skin tone, heart on fire, rainbow flag.
            "\u{1f468}\u{200d}\u{1f4bb}",
            "\u{1f469}\u{1f3fd}\u{200d}\u{1f4bb} work",
            "\u{2764}\u{fe0f}\u{200d}\u{1f525}",
            "\u{1f3f3}\u{fe0f}\u{200d}\u{1f308}",
            // Variation selectors: text-style (c), keycap 1, a CJK ideographic variant.
            "\u{a9}\u{fe0e} 1\u{fe0f}\u{20e3} \u{845b}\u{e0100}",
            // Joiners that are part of the spelling: Persian, Malayalam (at the word's end).
            "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}",
            "\u{d28}\u{d4d}\u{200d}",
        ] {
            assert!(!has_unsafe_chars(text), "{text:?}");
            assert_eq!(sanitize_for_display(text), text);
        }
    }

    #[test]
    fn sanitize_for_display_replaces_joiners_and_selectors_that_modify_nothing() {
        for (text, expected) in [
            // ASCII never needs a joiner, so there it only hides a difference.
            ("My\u{200d}Passport", "My\u{fffd}Passport"),
            ("My\u{200c}Passport", "My\u{fffd}Passport"),
            ("\u{200d}Backup", "\u{fffd}Backup"),
            (" \u{200d}\u{1f4bb}", " \u{fffd}\u{1f4bb}"),
            ("My\u{fe0f}Book", "My\u{fffd}Book"),
            ("\u{fe0f}", "\u{fffd}"),
            // Runs can carry hidden data; one per character is all real text uses.
            (
                "\u{1f4be}\u{200d}\u{200c}\u{200d}",
                "\u{1f4be}\u{200d}\u{fffd}\u{fffd}",
            ),
            (
                "\u{1f4be}\u{fe0f}\u{fe01}\u{e0100}",
                "\u{1f4be}\u{fe0f}\u{fffd}\u{fffd}",
            ),
            ("\u{1f4be}\u{200b}\u{200d}", "\u{1f4be}\u{fffd}\u{fffd}"),
        ] {
            assert!(has_unsafe_chars(text), "{text:?}");
            assert_eq!(sanitize_for_display(text), expected, "{text:?}");
        }
    }
}
