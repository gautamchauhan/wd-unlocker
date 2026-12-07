//! End-to-end check that a request's password never lands in freed, unzeroized heap memory
//! on its way from the client (`wd_core::ipc::serialize_request_bounded`) through the helper's
//! own stdin parsing (`read_request_from_reader`).
//!
//! This test binary installs a global allocator that zero-initializes every allocation and,
//! on every deallocation, scans the freed block for any 8-byte fragment of the secret in
//! plaintext, lowercase hex, or uppercase hex. Zeroizing buffers are wiped before they are
//! freed, so any match is a leaked (possibly partial) copy.

use std::alloc::{GlobalAlloc, Layout, System};
use std::io::Cursor;
use std::sync::atomic::{AtomicUsize, Ordering};

use wd_core::ipc::{serialize_request_bounded, HelperRequest};
use wd_core::protocol::HintUpdate;
use zeroize::Zeroizing;

use super::read_request_from_reader;

/// Random-looking secret (no repeated 8-byte windows) containing `"` and `\`, so a plain
/// JSON string encoding of it would need escapes.
const SECRET: &str = "Zq7#\"vK9\\pW2$mX4!rT8&j";
const SECRET_LEN: usize = SECRET.len();
const FRAGMENT_LEN: usize = 8;

const fn hex_encode(digits: &[u8; 16]) -> [u8; 2 * SECRET_LEN] {
    let bytes = SECRET.as_bytes();
    let mut out = [0u8; 2 * SECRET_LEN];
    let mut i = 0;
    while i < SECRET_LEN {
        out[2 * i] = digits[(bytes[i] >> 4) as usize];
        out[2 * i + 1] = digits[(bytes[i] & 0x0f) as usize];
        i += 1;
    }
    out
}

const SECRET_HEX_LOWER: [u8; 2 * SECRET_LEN] = hex_encode(b"0123456789abcdef");
const SECRET_HEX_UPPER: [u8; 2 * SECRET_LEN] = hex_encode(b"0123456789ABCDEF");

static FREED_BLOCKS_WITH_SECRET: AtomicUsize = AtomicUsize::new(0);

fn contains_secret_fragment(block: &[u8]) -> bool {
    [SECRET.as_bytes(), &SECRET_HEX_LOWER, &SECRET_HEX_UPPER]
        .iter()
        .flat_map(|encoding| encoding.windows(FRAGMENT_LEN))
        .any(|fragment| block.windows(FRAGMENT_LEN).any(|w| w == fragment))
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

fn leaks() -> usize {
    FREED_BLOCKS_WITH_SECRET.load(Ordering::SeqCst)
}

fn secret() -> Zeroizing<String> {
    Zeroizing::new(SECRET.to_string())
}

fn assert_secrets_intact(req: &HelperRequest) {
    let secrets: Vec<&str> = match req {
        HelperRequest::Probe { .. } => vec![],
        HelperRequest::Unlock { password, .. } => vec![password],
        HelperRequest::SetPassword { new_password, .. } => vec![new_password],
        HelperRequest::ChangePassword {
            current_password,
            new_password,
            ..
        } => vec![current_password, new_password],
        HelperRequest::DisablePassword {
            current_password, ..
        } => vec![current_password],
    };
    assert!(!secrets.is_empty());
    assert!(secrets.iter().all(|s| *s == SECRET));
}

#[test]
fn client_to_helper_request_path_leaves_no_secret_fragments_in_freed_memory() {
    // Positive controls: the scanner must catch a whole plaintext copy and partial copies
    // of the plaintext and of its hex encoding.
    let before = leaks();
    drop(std::hint::black_box(SECRET.to_string()));
    drop(std::hint::black_box(SECRET.as_bytes()[5..15].to_vec()));
    drop(std::hint::black_box(SECRET_HEX_UPPER[9..21].to_vec()));
    assert_eq!(
        leaks() - before,
        3,
        "residue scanner failed its positive controls"
    );

    let baseline = leaks();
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
            hint_update: HintUpdate::Set("new \\ hint".to_string()),
        },
        HelperRequest::DisablePassword {
            sg_device: "/dev/sg0".to_string(),
            current_password: secret(),
        },
    ];

    for req in &requests {
        let wire = serialize_request_bounded(req).unwrap();

        let parsed = read_request_from_reader(&mut Cursor::new(&wire[..])).unwrap();
        assert_secrets_intact(&parsed);
        drop(parsed);

        // A parse that fails after the secrets were already decoded (trailing bad member).
        let mut invalid = Zeroizing::new(Vec::with_capacity(wire.len() + 32));
        invalid.extend_from_slice(&wire[..wire.len() - 1]);
        invalid.extend_from_slice(br#","sg_device":7}"#);
        assert!(read_request_from_reader(&mut Cursor::new(&invalid[..])).is_err());
    }
    drop(requests);

    assert_eq!(
        leaks() - baseline,
        0,
        "password bytes (plaintext or hex) were freed without being zeroized"
    );
}
