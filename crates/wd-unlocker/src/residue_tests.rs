//! End-to-end checks that entering a password in a GUI password field never leaves a copy of
//! it in freed, unzeroized heap memory.
//!
//! This test binary installs a global allocator that zero-initializes every allocation and,
//! while a residue test is running, scans every freed block for any 8-unit run of a test
//! secret: as UTF-8 bytes, as UTF-16 code units, as UTF-32 `char`s (little-endian, at
//! offsets aligned to the unit size), or as the lowercase hex digits sent to the helper.
//! Buffers that hold a password are zeroized before they are freed, so any match is a leaked
//! (possibly partial) copy.
//!
//! Each typed character arrives as its own one-character `egui::Event::Text`, as it does from
//! the windowing backend, so those event strings never match. A paste arrives as one string,
//! which egui copies; `paste_adds_no_copies_beyond_egui_s_own` compares against that baseline.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use eframe::egui::{self, Event, Key, Modifiers, Pos2, Rect, Vec2};
use zeroize::Zeroize;

use crate::secret_input::password_field::PasswordField;
use crate::secret_input::SecretInput;

/// Random-looking ASCII secret (no repeated 8-byte windows) with mixed character classes.
pub(crate) const SECRET: &str = "Zq7#\"vK9\\pW2$mX4!rT8&j";
/// Secret of 4-byte UTF-8 characters, so an 8-byte run is only 2 characters: this catches
/// layouts or copies of even two characters of a password.
pub(crate) const WIDE_SECRET: &str =
    "\u{1D4B5}\u{1F511}\u{1D50E}\u{1F680}\u{1D4C1}\u{1F308}\u{1D552}\u{1F9E9}\u{1D57F}\u{1F340}";
pub(crate) const SECRETS: [&str; 2] = [SECRET, WIDE_SECRET];

const WINDOW: usize = 8;

static ARMED: AtomicBool = AtomicBool::new(false);
static FREED_BLOCKS_WITH_SECRET: AtomicUsize = AtomicUsize::new(0);

/// Reads the little-endian unit of `unit_bytes` bytes at unit index `i`.
fn unit_at(block: &[u8], i: usize, unit_bytes: usize) -> u32 {
    let at = i * unit_bytes;
    match unit_bytes {
        1 => u32::from(block[at]),
        2 => u32::from(u16::from_le_bytes([block[at], block[at + 1]])),
        _ => u32::from_le_bytes([block[at], block[at + 1], block[at + 2], block[at + 3]]),
    }
}

/// Whether `block`, read as little-endian units of `unit_bytes` bytes at aligned offsets,
/// contains `WINDOW` consecutive units of `secret` (given as an iterator over its units).
///
/// This runs inside the allocator, so it must not allocate. It also never copies the
/// secret into a local array: a run of its units left on the stack could later be copied
/// into a heap block (for example through struct padding when a large value is moved into
/// a `Box`) and be reported as a leak.
fn contains_run<I: Iterator<Item = u32> + Clone>(
    block: &[u8],
    unit_bytes: usize,
    secret: I,
) -> bool {
    let units = block.len() / unit_bytes;
    if units < WINDOW {
        return false;
    }
    let len = secret.clone().count();
    if len < WINDOW {
        return false;
    }
    // Fast filter: only compare where `WINDOW` units in a row have low bytes that occur in the
    // secret. This and the plain loop matter because tests are built without optimizations
    // and every block freed during a residue test is scanned.
    let mut occurs = [false; 256];
    for u in secret.clone() {
        occurs[(u & 0xff) as usize] = true;
    }
    let run_starts_at = |i: usize| {
        let first = unit_at(block, i, unit_bytes);
        secret
            .clone()
            .enumerate()
            .take(len - WINDOW + 1)
            .any(|(k, u)| {
                u == first
                    && secret
                        .clone()
                        .skip(k + 1)
                        .take(WINDOW - 1)
                        .enumerate()
                        .all(|(j, u)| unit_at(block, i + 1 + j, unit_bytes) == u)
            })
    };
    let mut in_a_row = 0;
    let mut i = 0;
    while i < units {
        if occurs[block[i * unit_bytes] as usize] {
            in_a_row += 1;
            if in_a_row >= WINDOW && run_starts_at(i + 1 - WINDOW) {
                return true;
            }
        } else {
            in_a_row = 0;
        }
        i += 1;
    }
    false
}

/// The digits of `secret` as `wd_core::ipc` encodes it in a helper request.
fn hex_digits(secret: &str) -> impl Iterator<Item = u8> + Clone + '_ {
    secret
        .bytes()
        .flat_map(|byte| [byte >> 4, byte & 0x0f])
        .map(|digit| b"0123456789abcdef"[usize::from(digit)])
}

fn contains_secret_fragment(block: &[u8]) -> bool {
    SECRETS.iter().any(|secret| {
        contains_run(block, 1, secret.bytes().map(u32::from))
            || contains_run(block, 1, hex_digits(secret).map(u32::from))
            || contains_run(block, 2, secret.encode_utf16().map(u32::from))
            || contains_run(block, 4, secret.chars().map(u32::from))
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
        if ARMED.load(Ordering::SeqCst) {
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if contains_secret_fragment(block) {
                FREED_BLOCKS_WITH_SECRET.fetch_add(1, Ordering::SeqCst);
            }
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: ResidueCheckingAllocator = ResidueCheckingAllocator;

pub(crate) fn leaks() -> usize {
    FREED_BLOCKS_WITH_SECRET.load(Ordering::SeqCst)
}

/// Held by a running residue test: residue tests run one at a time (they share the leak
/// counter), and freed memory is only scanned while one runs. Other tests never handle the
/// test secrets, so they cannot change the count.
pub(crate) struct Armed {
    _lock: MutexGuard<'static, ()>,
}

impl Drop for Armed {
    fn drop(&mut self) {
        ARMED.store(false, Ordering::SeqCst);
    }
}

/// Starts a residue test, after checking that the scanner catches whole and partial copies
/// of the secrets in each encoding.
pub(crate) fn arm_scanner() -> Armed {
    static LOCK: Mutex<()> = Mutex::new(());
    let lock = LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    ARMED.store(true, Ordering::SeqCst);

    let before = leaks();
    drop(std::hint::black_box(SECRET.to_string()));
    drop(std::hint::black_box(SECRET.as_bytes()[5..15].to_vec()));
    drop(std::hint::black_box(WIDE_SECRET[8..16].to_string()));
    // Pre-sized, so each control frees exactly one block (growing a Vec frees the smaller
    // buffer, which would be a second copy).
    let mut chars = Vec::with_capacity(9);
    chars.extend(SECRET.chars().skip(3).take(9));
    drop(std::hint::black_box(chars));
    let mut units = Vec::with_capacity(WIDE_SECRET.len());
    units.extend(WIDE_SECRET.encode_utf16().skip(2));
    drop(std::hint::black_box(units));
    let mut hex = Vec::with_capacity(9);
    hex.extend(hex_digits(SECRET).skip(5).take(9));
    drop(std::hint::black_box(hex));
    assert_eq!(
        leaks() - before,
        6,
        "residue scanner failed its positive controls"
    );
    Armed { _lock: lock }
}

/// One key press event.
pub(crate) fn key(key: Key, modifiers: Modifiers) -> Event {
    Event::Key {
        key,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers,
    }
}

/// One character per event, as the windowing backend delivers keystrokes.
pub(crate) fn keystrokes(text: &str) -> impl Iterator<Item = Event> + '_ {
    text.chars().map(|c| Event::Text(c.to_string()))
}

const FIELD_ID: &str = "residue-test-password-field";

struct Harness {
    ctx: egui::Context,
    input: SecretInput,
    reveal: bool,
    width: f32,
    time: f64,
    rect: Rect,
}

impl Harness {
    fn new() -> Self {
        Self {
            ctx: egui::Context::default(),
            input: SecretInput::new(),
            reveal: false,
            width: 200.0,
            time: 0.0,
            rect: Rect::NOTHING,
        }
    }

    fn focus(&mut self) {
        self.ctx
            .memory_mut(|m| m.request_focus(egui::Id::new(FIELD_ID)));
        self.frame(vec![]);
    }

    fn frame(&mut self, events: Vec<Event>) {
        // 0.2 s per frame, so separate clicks never count as a double click.
        self.time += 0.2;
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
            width,
            rect,
            ..
        } = self;
        let _ = ctx.run(raw, |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                *rect = ui
                    .add(
                        PasswordField::new(input, egui::Id::new(FIELD_ID))
                            .reveal(*reveal)
                            .desired_width(*width),
                    )
                    .rect;
            });
        });
    }

    fn type_text(&mut self, text: &str) {
        for event in keystrokes(text) {
            self.frame(vec![event]);
        }
    }

    fn press(&mut self, k: Key, modifiers: Modifiers) {
        self.frame(vec![key(k, modifiers)]);
    }

    fn pointer(&mut self, pos: Pos2, pressed: bool) {
        self.frame(vec![Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        }]);
    }

    /// Clicks at both ends, drags across, and double-clicks the field.
    fn use_the_mouse(&mut self) {
        let y = self.rect.center().y;
        let left = Pos2::new(self.rect.left() + 2.0, y);
        let middle = Pos2::new(self.rect.center().x, y);
        let right = Pos2::new(self.rect.right() - 2.0, y);
        for pos in [left, right] {
            self.frame(vec![Event::PointerMoved(pos)]);
            self.pointer(pos, true);
            self.pointer(pos, false);
        }
        self.frame(vec![Event::PointerMoved(left)]);
        self.pointer(left, true);
        self.frame(vec![Event::PointerMoved(middle)]);
        self.pointer(middle, false);
        // A double click: four button events 0.05 s apart, within egui's 0.3 s limit.
        self.time += 1.0;
        for pressed in [true, false, true, false] {
            self.time -= 0.15;
            self.pointer(middle, pressed);
        }
        self.press(Key::End, Modifiers::NONE);
    }
}

#[test]
fn entering_editing_and_revealing_a_password_leaves_no_secret_fragments_in_freed_memory() {
    let _armed = arm_scanner();
    let baseline = leaks();
    for secret in SECRETS {
        let mut harness = Harness::new();
        harness.frame(vec![]);
        harness.focus();

        harness.type_text(secret);
        assert_eq!(harness.input.as_str(), secret);

        // Edit in the middle: move left, delete a character, and type it again.
        let none = Modifiers::NONE;
        let second_last = secret.chars().rev().nth(1).unwrap().to_string();
        harness.press(Key::ArrowLeft, none);
        harness.press(Key::Backspace, none);
        harness.type_text(&second_last);
        harness.press(Key::End, none);
        assert_eq!(harness.input.as_str(), secret);

        // Mouse and clipboard shortcuts, hidden and shown, then a narrow field that has to
        // scroll.
        for reveal in [false, true] {
            harness.reveal = reveal;
            harness.use_the_mouse();
            harness.press(Key::A, Modifiers::COMMAND);
            harness.frame(vec![Event::Copy, Event::Cut]);
            harness.press(Key::End, none);
        }
        harness.width = 40.0;
        for k in [Key::Home, Key::ArrowRight, Key::End] {
            harness.press(k, none);
        }
        harness.width = 200.0;
        harness.reveal = false;
        assert_eq!(harness.input.as_str(), secret);

        // Select everything, delete it, and enter the password again, all in one frame.
        harness.press(Key::A, Modifiers::COMMAND);
        harness.press(Key::Backspace, none);
        assert!(harness.input.is_empty());
        harness.frame(keystrokes(secret).collect());
        assert_eq!(harness.input.as_str(), secret);

        // Tear down without clearing first: dropping the field's buffer must wipe it too.
    }
    assert_eq!(
        leaks() - baseline,
        0,
        "password bytes were freed without being zeroized"
    );
}

#[test]
fn paste_adds_no_copies_beyond_egui_s_own() {
    let _armed = arm_scanner();
    for secret in SECRETS {
        // egui copies a paste event's text itself. Count that baseline with a field that
        // ignores the paste because it is not focused, then require the same count when the
        // focused field takes the paste and shows it.
        let run = |focused: bool| {
            let before = leaks();
            let mut harness = Harness::new();
            harness.frame(vec![]);
            if focused {
                harness.focus();
            }
            harness.frame(vec![Event::Paste(format!("{secret}\n"))]);
            assert_eq!(harness.input.as_str(), if focused { secret } else { "" });
            harness.reveal = true;
            harness.frame(vec![]);
            harness.frame(vec![]);
            harness.input.zeroize();
            drop(harness);
            leaks() - before
        };
        let ignored = run(false);
        let applied = run(true);
        assert_eq!(
            applied, ignored,
            "the field added copies of a pasted password"
        );
    }
}
