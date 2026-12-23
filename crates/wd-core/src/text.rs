//! Neutralizes text stored on a drive (password hint, model, serial, volume label) before it
//! reaches a terminal or the GUI.

/// Flags of England, Scotland and Wales, which are spelled with invisible tag characters. Only
/// these exact sequences are kept: other tags could spell out hidden text.
const TAG_FLAGS: [&str; 3] = [
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}",
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}",
    "\u{1f3f4}\u{e0067}\u{e0062}\u{e0077}\u{e006c}\u{e0073}\u{e007f}",
];

/// Whether `text` contains characters that [`sanitize_for_display`] replaces.
pub fn has_unsafe_chars(text: &str) -> bool {
    sanitize_for_display(text) != text
}

/// Copy of `text` that is safe to show, with every unsafe character replaced by `U+FFFD`.
///
/// Some invisible characters are part of normal text: joiners and variation selectors in emoji
/// and in the spelling of some languages (Persian, Malayalam, ...), zero-width spaces between
/// Khmer or Thai words. They are kept directly after a visible character that takes them, and
/// replaced where they could only hide something: in ASCII text or in runs.
///
/// Only for display: keep the original wherever the text identifies something, such as a mount
/// point that is going to be opened.
pub fn sanitize_for_display(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    // The visible character that an invisible one would belong to, and whether it already has a
    // variation selector. Anything else invisible, or replaced, ends its reach.
    let mut base: Option<char> = None;
    let mut has_selector = false;
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if let Some(flag) = TAG_FLAGS.iter().find(|flag| rest.starts_with(**flag)) {
            shown.push_str(flag);
            rest = &rest[flag.len()..];
            (base, has_selector) = (None, false);
            continue;
        }
        rest = &rest[c.len_utf8()..];

        let is_selector = matches!(c, '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}');
        let (is_safe, is_visible) = match c {
            _ if is_selector => (!has_selector && base.is_some_and(takes_selector), false),
            '\u{200c}' | '\u{200d}' => (base.is_some_and(takes_joiner), false),
            '\u{200b}' => (base.is_some_and(takes_zero_width_space), false),
            // Mongolian vowel separator.
            '\u{180e}' => (base.is_some_and(is_mongolian), false),
            _ => {
                let is_visible = !is_always_unsafe(c);
                (is_visible, is_visible)
            }
        };
        has_selector = is_selector && is_safe;
        if !has_selector {
            base = is_visible.then_some(c);
        }
        shown.push(if is_safe { c } else { '\u{fffd}' });
    }
    shown
}

fn takes_joiner(base: char) -> bool {
    !base.is_ascii() && !base.is_whitespace()
}

fn takes_selector(base: char) -> bool {
    // ASCII digits, `#` and `*` take one in keycap emoji.
    takes_joiner(base) || matches!(base, '0'..='9' | '#' | '*')
}

/// Whether `base` belongs to a script that is written without spaces between words, where a
/// zero-width space marks the word break.
fn takes_zero_width_space(base: char) -> bool {
    matches!(
        base,
        '\u{e00}'..='\u{eff}' // Thai, Lao
            | '\u{1000}'..='\u{109f}' // Myanmar
            | '\u{1780}'..='\u{17ff}' // Khmer
            | '\u{19e0}'..='\u{19ff}' // Khmer symbols
            | '\u{a9e0}'..='\u{a9ff}' // Myanmar extended B
            | '\u{aa60}'..='\u{aa7f}' // Myanmar extended A
    )
}

fn is_mongolian(base: char) -> bool {
    matches!(base, '\u{1800}'..='\u{18af}')
}

/// Characters that can drive a terminal or break the GUI layout (controls, line and paragraph
/// separators), visually reorder the text (bidirectional formatting), or hide in it. Invisible
/// characters that some text needs are handled in [`sanitize_for_display`].
fn is_always_unsafe(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}' // soft hyphen
                | '\u{61c}' // Arabic letter mark
                | '\u{200e}'..='\u{200f}' // directional marks
                | '\u{2028}'..='\u{202e}' // separators, directional embeddings and overrides
                | '\u{2060}'..='\u{206f}' // invisible operators, directional isolates
                | '\u{feff}' // byte order mark
                | '\u{fff9}'..='\u{fffb}' // interlinear annotations
                | '\u{1bca0}'..='\u{1bca3}' // shorthand format controls
                | '\u{1d173}'..='\u{1d17a}' // musical format controls
                | '\u{e0000}'..='\u{e007f}' // tags
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "Hello world" with the zero-width space that Khmer writes between words.
    const KHMER: &str = "\u{179f}\u{17bd}\u{179f}\u{17d2}\u{178f}\u{17b8}\u{200b}\u{1796}\u{17b7}\u{1797}\u{1796}\u{179b}\u{17c4}\u{1780}";

    #[test]
    fn sanitize_for_display_replaces_control_bidi_and_invisible_characters() {
        let controls = [
            '\0', '\n', '\t', '\u{1b}', '\u{7f}', '\u{9b}', '\u{2028}', '\u{2029}',
        ];
        let bidi = [
            '\u{61c}', '\u{200e}', '\u{200f}', '\u{202a}', '\u{202e}', '\u{2066}', '\u{2069}',
        ];
        let invisible = [
            '\u{ad}',
            '\u{180e}',
            '\u{200b}',
            '\u{2060}',
            '\u{2064}',
            '\u{206a}',
            '\u{206f}',
            '\u{feff}',
            '\u{fff9}',
            '\u{fffb}',
            '\u{1bca0}',
            '\u{1bca3}',
            '\u{1d173}',
            '\u{1d17a}',
            '\u{e0000}',
            '\u{e0041}',
            '\u{e007f}',
        ];
        for bad in controls.into_iter().chain(bidi).chain(invisible) {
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
            // Zero-width spaces between words: Khmer, Thai, Lao, Myanmar (also after a variation
            // selector and at the end, where the next word is still being typed).
            KHMER,
            "\u{e14}\u{e35}\u{200b}\u{e21}\u{e32}\u{e01}",
            "\u{e94}\u{eb5}\u{200b}\u{eab}\u{ebc}\u{eb2}\u{e8d}",
            "\u{1000}\u{fe00}\u{200b}\u{aa61}\u{200b}",
            // Mongolian vowel separator.
            "\u{182d}\u{180e}\u{1820}",
            // Flags of England, Scotland and Wales.
            "\u{1f3f4}\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f} home",
            "\u{1f3f4}\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}",
            "\u{1f3f4}\u{e0067}\u{e0062}\u{e0077}\u{e006c}\u{e0073}\u{e007f}",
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
            ("\u{1780}\u{200b}\u{200b}", "\u{1780}\u{200b}\u{fffd}"),
            ("\u{1780}\u{200b}\u{200d}", "\u{1780}\u{200b}\u{fffd}"),
            ("\u{1820}\u{180e}\u{180e}", "\u{1820}\u{180e}\u{fffd}"),
            // A selector does not make its base able to take a joiner.
            ("My\u{fe0f}\u{200d}Passport", "My\u{fffd}\u{fffd}Passport"),
            ("Backup 1\u{fe0f}\u{200d}", "Backup 1\u{fe0f}\u{fffd}"),
            ("Backup 1\u{fe0f}\u{fe0f}", "Backup 1\u{fe0f}\u{fffd}"),
        ] {
            assert!(has_unsafe_chars(text), "{text:?}");
            assert_eq!(sanitize_for_display(text), expected, "{text:?}");
            // A stored hint is sanitized on read and checked again when the form is submitted.
            assert!(!has_unsafe_chars(expected), "{expected:?}");
        }
    }

    #[test]
    fn sanitize_for_display_replaces_tags_that_spell_no_known_flag() {
        let tags = |text: &str| -> String {
            text.bytes()
                .map(|b| char::from_u32(0xe0000 + u32::from(b)).unwrap())
                .collect()
        };
        for (before, hidden) in [
            ("\u{1f3f4}", "usca\x7f"),   // well-formed, but not one of the three
            ("\u{1f3f4}", "gbeng"),      // unterminated
            ("\u{1f3f4}", "gbengx\x7f"), // extended
            ("\u{1f3f4}", "secret"),
            ("\u{1f4be}", "gbeng\x7f"), // on another emoji
            ("My Passport", "gbeng\x7f"),
        ] {
            assert_eq!(
                sanitize_for_display(&format!("{before}{}", tags(hidden))),
                format!("{before}{}", "\u{fffd}".repeat(hidden.len())),
                "{hidden:?}"
            );
        }
        // Tags and joiners after a complete flag belong to nothing.
        let flag = format!("\u{1f3f4}{}", tags("gbeng\x7f"));
        assert_eq!(
            sanitize_for_display(&format!("{flag}{}\u{200d}", tags("a"))),
            format!("{flag}\u{fffd}\u{fffd}")
        );
    }
}
