//! Verifies that serializing and deserializing `HelperRequest` never frees heap memory that
//! still contains a plaintext password (e.g. serde_json's string-unescape scratch buffer or
//! serde's internally tagged `Content` buffering).
//!
//! This test binary installs a global allocator that zero-initializes every allocation and,
//! on every deallocation, scans the freed block for a known plaintext secret. Zeroizing
//! buffers are wiped before they are freed, so any match is an unzeroized copy.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use wd_core::ipc::HelperRequest;
use wd_core::protocol::HintUpdate;
use zeroize::Zeroizing;

/// Plaintext secret containing `"` and `\` so a JSON string encoding of it needs escapes.
const SECRET: &str = "wd-residue-marker\"\\-7f3a9c2e51";

static FREED_BLOCKS_WITH_SECRET: AtomicUsize = AtomicUsize::new(0);

struct ResidueCheckingAllocator;

// SAFETY: delegates to `System`; every block is zero-initialized on allocation, so scanning
// it on deallocation only reads initialized memory.
unsafe impl GlobalAlloc for ResidueCheckingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
        let needle = SECRET.as_bytes();
        if block.windows(needle.len()).any(|w| w == needle) {
            FREED_BLOCKS_WITH_SECRET.fetch_add(1, Ordering::SeqCst);
        }
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: ResidueCheckingAllocator = ResidueCheckingAllocator;

fn secret() -> Zeroizing<String> {
    Zeroizing::new(SECRET.to_string())
}

/// Serialize into a pre-sized zeroizing buffer, mirroring how `wd-core::ipc` and
/// `wd-unlocker-helper` hold the wire request.
fn to_wire(req: &HelperRequest) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(64 * 1024));
    serde_json::to_writer(&mut *buf, req).unwrap();
    assert!(
        buf.len() < buf.capacity(),
        "wire buffer must not reallocate"
    );
    buf
}

/// Append `extra` (e.g. `,"op":"unlock"`) as additional object members before the closing brace.
fn with_trailing_members(wire: &Zeroizing<Vec<u8>>, extra: &str) -> Zeroizing<Vec<u8>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(64 * 1024));
    buf.extend_from_slice(&wire[..wire.len() - 1]);
    buf.extend_from_slice(extra.as_bytes());
    buf.push(b'}');
    buf
}

#[test]
fn helper_request_round_trips_leave_no_plaintext_secret_in_freed_memory() {
    let requests = [
        HelperRequest::Unlock {
            sg_device: "/dev/sg0".to_string(),
            password: secret(),
        },
        HelperRequest::SetPassword {
            sg_device: "/dev/sg0".to_string(),
            new_password: secret(),
            hint: Some("hint with \"quotes\"".to_string()),
        },
        HelperRequest::ChangePassword {
            sg_device: "/dev/sg0".to_string(),
            current_password: secret(),
            new_password: secret(),
            hint_update: HintUpdate::Keep,
        },
        HelperRequest::DisablePassword {
            sg_device: "/dev/sg0".to_string(),
            current_password: secret(),
        },
    ];

    for req in &requests {
        let wire = to_wire(req);
        let text = std::str::from_utf8(&wire).unwrap();

        // Successful parse: every secret field must come back intact.
        let parsed: HelperRequest = serde_json::from_str(text).unwrap();
        match parsed {
            HelperRequest::Unlock { ref password, .. } => assert_eq!(password.as_str(), SECRET),
            HelperRequest::SetPassword {
                ref new_password, ..
            } => assert_eq!(new_password.as_str(), SECRET),
            HelperRequest::ChangePassword {
                ref current_password,
                ref new_password,
                ..
            } => {
                assert_eq!(current_password.as_str(), SECRET);
                assert_eq!(new_password.as_str(), SECRET);
            }
            HelperRequest::DisablePassword {
                ref current_password,
                ..
            } => assert_eq!(current_password.as_str(), SECRET),
            HelperRequest::Probe { .. } => panic!("unexpected Probe"),
        }
        drop(parsed);

        // Failed parse after the secret was already consumed (trailing invalid member).
        let invalid = with_trailing_members(&wire, r#","sg_device":7"#);
        let invalid_text = std::str::from_utf8(&invalid).unwrap();
        assert!(serde_json::from_str::<HelperRequest>(invalid_text).is_err());
    }
    drop(requests);

    assert_eq!(
        FREED_BLOCKS_WITH_SECRET.load(Ordering::SeqCst),
        0,
        "plaintext password bytes were freed without being zeroized"
    );
}
