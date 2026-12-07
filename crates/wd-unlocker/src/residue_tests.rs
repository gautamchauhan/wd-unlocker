//! End-to-end check that typing a password into a GUI password field never leaves a copy of
//! it in freed, unzeroized heap memory.
//!
//! This test binary installs a global allocator that zero-initializes every allocation and,
//! on every deallocation, scans the freed block for any 8-byte fragment of the secret.
//! `SecretInput` is zeroized before it is freed, so any match is a leaked (possibly partial)
//! copy made by the widget or by egui on its behalf.
//!
//! Each typed character arrives as its own one-character `egui::Event::Text`, as it does from
//! the windowing backend, so those event strings can never match an 8-byte fragment.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use eframe::egui;
use zeroize::Zeroize;

use crate::secret_input::password_field::PasswordField;
use crate::secret_input::SecretInput;

/// Random-looking secret (no repeated 8-byte windows) with mixed character classes.
pub(crate) const SECRET: &str = "Zq7#\"vK9\\pW2$mX4!rT8&j";
const FRAGMENT_LEN: usize = 8;

static FREED_BLOCKS_WITH_SECRET: AtomicUsize = AtomicUsize::new(0);

fn contains_secret_fragment(block: &[u8]) -> bool {
    let secret = SECRET.as_bytes();
    if block.len() < FRAGMENT_LEN {
        return false;
    }
    block.windows(FRAGMENT_LEN).any(|window| {
        // Cheap first-byte filter before comparing against every fragment.
        secret.contains(&window[0])
            && secret
                .windows(FRAGMENT_LEN)
                .any(|fragment| window == fragment)
    })
}

struct ResidueCheckingAllocator;

// SAFETY: delegates to `System`. Every block is zero-initialized on allocation, so scanning
// it on deallocation only reads initialized memory. Scanning does not allocate.
unsafe impl GlobalAlloc for ResidueCheckingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
        if contains_secret_fragment(block) {
            FREED_BLOCKS_WITH_SECRET.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: ResidueCheckingAllocator = ResidueCheckingAllocator;

pub(crate) fn leaks() -> usize {
    FREED_BLOCKS_WITH_SECRET.load(Ordering::SeqCst)
}

/// Residue tests share one leak counter, so they run one at a time. (Other tests never
/// handle `SECRET`, so they cannot change the count.)
pub(crate) fn exclusive() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// One key press event.
pub(crate) fn key(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
    egui::Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    }
}

const FIELD_ID: &str = "residue-test-password-field";

/// Draws the password field under test, as the GUI does.
fn password_field(ui: &mut egui::Ui, input: &mut SecretInput, reveal: bool) -> egui::Response {
    ui.add(PasswordField::new(input, egui::Id::new(FIELD_ID)).reveal(reveal))
}

struct Harness {
    ctx: egui::Context,
    input: SecretInput,
    reveal: bool,
}

impl Harness {
    fn frame(&mut self, events: Vec<egui::Event>) {
        let raw = egui::RawInput {
            events,
            ..Default::default()
        };
        let Self { ctx, input, reveal } = self;
        let _ = ctx.run(raw, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                password_field(ui, input, *reveal);
            });
        });
    }

    fn type_text(&mut self, text: &str) {
        for c in text.chars() {
            self.frame(vec![egui::Event::Text(c.to_string())]);
        }
    }
}

#[test]
fn typing_editing_and_revealing_a_password_leaves_no_secret_fragments_in_freed_memory() {
    let _exclusive = exclusive();

    // Positive controls: the scanner must catch a whole copy and a partial copy.
    let before = leaks();
    drop(std::hint::black_box(SECRET.to_string()));
    drop(std::hint::black_box(SECRET.as_bytes()[5..15].to_vec()));
    assert_eq!(
        leaks() - before,
        2,
        "residue scanner failed its positive controls"
    );

    let baseline = leaks();
    {
        let mut harness = Harness {
            ctx: egui::Context::default(),
            input: SecretInput::new(),
            reveal: false,
        };
        harness
            .ctx
            .memory_mut(|m| m.request_focus(egui::Id::new(FIELD_ID)));
        harness.frame(vec![]);

        harness.type_text(SECRET);
        assert_eq!(harness.input.as_str(), SECRET);

        // Edit in the middle: move left, delete a character, and type it again.
        let none = egui::Modifiers::NONE;
        harness.frame(vec![key(egui::Key::ArrowLeft, none)]);
        harness.frame(vec![key(egui::Key::ArrowLeft, none)]);
        harness.frame(vec![key(egui::Key::Backspace, none)]);
        harness.type_text("8");
        harness.frame(vec![key(egui::Key::End, none)]);
        assert_eq!(harness.input.as_str(), SECRET);

        // Show the password for a few frames, then hide it again.
        harness.reveal = true;
        for _ in 0..3 {
            harness.frame(vec![]);
        }
        harness.reveal = false;
        harness.frame(vec![]);

        // Select everything, delete it, and type the password again.
        harness.frame(vec![key(egui::Key::A, egui::Modifiers::COMMAND)]);
        harness.frame(vec![key(egui::Key::Backspace, none)]);
        assert!(harness.input.is_empty());
        harness.type_text(SECRET);
        assert_eq!(harness.input.as_str(), SECRET);

        // Clear the field the way the GUI does, then tear everything down.
        harness.input.zeroize();
        harness.frame(vec![]);
        harness.frame(vec![]);
    }

    assert_eq!(
        leaks() - baseline,
        0,
        "password bytes were freed without being zeroized"
    );
}
