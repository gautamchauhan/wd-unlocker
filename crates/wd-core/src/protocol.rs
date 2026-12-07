use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

pub const BLOCK_SIZE: usize = 512;
pub const STATUS_ALLOC_LEN: usize = 0x30; // 48 bytes
pub const HSB1_SIGNATURE: [u8; 4] = [0x00, 0x01, 0x44, 0x57];
pub const MAX_HASH_ITERATIONS: u32 = 10_000_000;
pub const DEFAULT_HASH_ITERATIONS: u32 = 1000;
pub const DEFAULT_SALT: &str = "WDC.";
pub const MAX_SALT_UTF16_UNITS: usize = 4;
pub const MAX_HINT_UTF16_UNITS: usize = 101;
/// Maximum accepted byte length for a single password (4 KiB). Every password operation
/// in this module rejects longer passwords before issuing any SCSI command, so the limit
/// holds for direct root callers and `wd-unlocker-helper` alike.
pub const MAX_PASSWORD_BYTES: usize = 4 * 1024;
const PASS_FLAG_CHANGE: u8 = 0x00;
const PASS_FLAG_OLD_DEFAULT: u8 = 0x01;
const PASS_FLAG_NEW_DEFAULT: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityStatus {
    NoLock,
    Locked,
    Unlocked,
    LockedUnlockBlocked,
    NoKeys,
    Unknown(u8),
}

impl SecurityStatus {
    pub fn from_byte(b: u8) -> Self {
        match b {
            0x00 => Self::NoLock,
            0x01 => Self::Locked,
            0x02 => Self::Unlocked,
            0x06 => Self::LockedUnlockBlocked,
            0x07 => Self::NoKeys,
            other => Self::Unknown(other),
        }
    }
}

impl fmt::Display for SecurityStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoLock => write!(f, "No lock"),
            Self::Locked => write!(f, "Locked"),
            Self::Unlocked => write!(f, "Unlocked"),
            Self::LockedUnlockBlocked => write!(f, "Locked (unlock blocked)"),
            Self::NoKeys => write!(f, "No keys"),
            Self::Unknown(b) => write!(f, "Unknown (0x{b:02x})"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CipherId {
    Aes128Ecb,
    Aes128Cbc,
    Aes128Xts,
    Aes256Ecb,
    Aes256Cbc,
    Aes256Xts,
    FullDiskEncryption,
    Unknown(u8),
}

impl CipherId {
    pub fn from_byte(b: u8) -> Self {
        match b {
            0x10 => Self::Aes128Ecb,
            0x12 => Self::Aes128Cbc,
            0x18 => Self::Aes128Xts,
            0x20 => Self::Aes256Ecb,
            0x22 => Self::Aes256Cbc,
            0x28 => Self::Aes256Xts,
            0x30 => Self::FullDiskEncryption,
            other => Self::Unknown(other),
        }
    }

    pub fn password_block_len(self) -> Option<usize> {
        match self {
            Self::Aes128Ecb | Self::Aes128Cbc | Self::Aes128Xts => Some(16),
            Self::Aes256Ecb | Self::Aes256Cbc | Self::Aes256Xts | Self::FullDiskEncryption => {
                Some(32)
            }
            Self::Unknown(_) => None,
        }
    }
}

impl fmt::Display for CipherId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Aes128Ecb => write!(f, "AES-128-ECB"),
            Self::Aes128Cbc => write!(f, "AES-128-CBC"),
            Self::Aes128Xts => write!(f, "AES-128-XTS"),
            Self::Aes256Ecb => write!(f, "AES-256-ECB"),
            Self::Aes256Cbc => write!(f, "AES-256-CBC"),
            Self::Aes256Xts => write!(f, "AES-256-XTS"),
            Self::FullDiskEncryption => write!(f, "Full Disk Encryption"),
            Self::Unknown(b) => write!(f, "Unknown (0x{b:02x})"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptionStatus {
    pub security_status: SecurityStatus,
    pub cipher_id: CipherId,
    pub key_reset_enabler: [u8; 4],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hsb1Info {
    pub iterations: u32,
    pub salt_utf16: Vec<u16>,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlockOutcome {
    Unlocked,
    AlreadyUnlocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetPasswordOutcome {
    PasswordSet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "value", rename_all = "snake_case")]
pub enum HintUpdate {
    Keep,
    Set(String),
    Clear,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangePasswordOutcome {
    pub hint_warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DisablePasswordOutcome {
    Disabled { hint_warning: Option<String> },
    AlreadyDisabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScsiSense {
    pub sense_key: u8,
    pub asc: u8,
    pub ascq: u8,
}

impl fmt::Display for ScsiSense {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sense_key=0x{:02x} asc=0x{:02x} ascq=0x{:02x}",
            self.sense_key, self.asc, self.ascq
        )
    }
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Permission denied opening {0}")]
    PermissionDeniedOpen(String),

    #[error("Permission denied issuing SCSI SG_IO command on {0} (missing CAP_SYS_RAWIO)")]
    PermissionDeniedRawIo(String),

    #[error("Invalid or unsupported WD SCSI generic device: {0}")]
    InvalidDevice(String),

    #[error("Device not found: {0}")]
    DeviceNotFound(String),

    #[error("SCSI check condition (status=0x{status:02x}, sense={sense:?})")]
    ScsiCheckCondition {
        status: u8,
        sense: Option<ScsiSense>,
    },

    #[error("SCSI transport error (status=0x{status:02x}, host=0x{host_status:04x}, driver=0x{driver_status:04x})")]
    ScsiTransportError {
        status: u8,
        host_status: u16,
        driver_status: u16,
    },

    #[error("Invalid WD device response: {0}")]
    InvalidResponse(String),

    #[error("Invalid Handy Store Block 1 checksum")]
    InvalidHsb1Checksum,

    #[error("Invalid Handy Store Block 1 signature")]
    InvalidHsb1Signature,

    #[error("Invalid password hash iteration count: {0}")]
    InvalidIterations(u32),

    #[error("Unsupported cipher: {0}")]
    UnsupportedCipher(CipherId),

    #[error("Incorrect password")]
    WrongPassword { sense: Option<ScsiSense> },

    #[error(
        "Too many failed attempts; unlock is blocked until the drive is unplugged and reconnected"
    )]
    UnlockBlocked,

    #[error("Unexpected drive security status: {0}")]
    UnexpectedStatus(SecurityStatus),

    #[error("Password cannot be empty")]
    PasswordEmpty,

    #[error("Password is too long (maximum {MAX_PASSWORD_BYTES} bytes)")]
    PasswordTooLong,

    #[error("Password hint is too long (maximum {MAX_HINT_UTF16_UNITS} UTF-16 code units)")]
    HintTooLong,

    #[error("Password hint cannot contain control or text-direction characters")]
    InvalidHint,

    #[error("Drive already has a password lock configured; use change-password or disable-password instead")]
    PasswordAlreadySet,

    #[error("Drive has no password lock configured; use set-password instead")]
    NoPasswordSet,

    #[error("Drive must be unlocked before modifying password settings")]
    DriveMustBeUnlocked,

    #[error("Failed to verify Handy Store Block 1 after writing")]
    Hsb1VerificationFailed,
}

pub trait ScsiTransport {
    fn scsi_read(&mut self, cdb: &[u8], buf: &mut [u8]) -> Result<usize, ProtocolError>;
    fn scsi_write(&mut self, cdb: &[u8], data: &[u8]) -> Result<(), ProtocolError>;
}

pub fn parse_encryption_status(data: &[u8]) -> Result<EncryptionStatus, ProtocolError> {
    if data.len() < 12 {
        return Err(ProtocolError::InvalidResponse(format!(
            "encryption status response too short ({} bytes)",
            data.len()
        )));
    }
    if data[0] != 0x45 {
        return Err(ProtocolError::InvalidResponse(format!(
            "unexpected encryption status signature 0x{:02x}",
            data[0]
        )));
    }
    let mut key_reset_enabler = [0u8; 4];
    key_reset_enabler.copy_from_slice(&data[8..12]);
    Ok(EncryptionStatus {
        security_status: SecurityStatus::from_byte(data[3]),
        cipher_id: CipherId::from_byte(data[4]),
        key_reset_enabler,
    })
}

pub fn get_encryption_status<T: ScsiTransport>(
    transport: &mut T,
) -> Result<EncryptionStatus, ProtocolError> {
    let cdb: [u8; 10] = [0xC0, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x00];
    let mut buf = [0u8; STATUS_ALLOC_LEN];
    let n = transport.scsi_read(&cdb, &mut buf)?;
    parse_encryption_status(&buf[..n])
}

/// Verify Handy Store Block 1 checksum at byte 511.
/// Accepts standard 511-byte two's-complement checksum as well as the historical
/// wdpass variant that adds `sector[0]` twice across `0..510`.
pub fn verify_hsb_checksum(sector: &[u8; BLOCK_SIZE]) -> bool {
    let sum511 = sector[..511]
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    if 0u8.wrapping_sub(sum511) == sector[511] {
        return true;
    }

    let sum510 = sector[..510]
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b))
        .wrapping_add(sector[0]);
    0u8.wrapping_sub(sum510) == sector[511]
}

pub fn parse_hsb1(sector: &[u8; BLOCK_SIZE]) -> Result<Hsb1Info, ProtocolError> {
    if !verify_hsb_checksum(sector) {
        return Err(ProtocolError::InvalidHsb1Checksum);
    }
    if sector[0..4] != HSB1_SIGNATURE {
        return Err(ProtocolError::InvalidHsb1Signature);
    }

    let iterations = u32::from_le_bytes([sector[8], sector[9], sector[10], sector[11]]);
    if iterations == 0 || iterations > MAX_HASH_ITERATIONS {
        return Err(ProtocolError::InvalidIterations(iterations));
    }

    let mut salt_utf16 = Vec::with_capacity(4);
    for &chunk in sector[12..20].as_chunks::<2>().0 {
        let code = u16::from_le_bytes(chunk);
        if code == 0 {
            break;
        }
        salt_utf16.push(code);
    }

    let mut hint_utf16 = Vec::new();
    for &chunk in sector[24..226].as_chunks::<2>().0 {
        let code = u16::from_le_bytes(chunk);
        if code == 0 {
            break;
        }
        hint_utf16.push(code);
    }
    let hint_str = String::from_utf16_lossy(&hint_utf16);
    let hint_trimmed = hint_str.trim();
    let hint = if hint_trimmed.is_empty() {
        None
    } else {
        // Hints written by other tools are not validated: neutralize unsafe characters so
        // they cannot reach a terminal or the GUI as control sequences.
        Some(
            hint_trimmed
                .chars()
                .map(|c| {
                    if is_unsafe_hint_char(c) {
                        '\u{fffd}'
                    } else {
                        c
                    }
                })
                .collect(),
        )
    };

    Ok(Hsb1Info {
        iterations,
        salt_utf16,
        hint,
    })
}

/// Characters a password hint must not contain: control characters and line/paragraph
/// separators (which can drive a terminal or break the GUI layout) and Unicode
/// bidirectional formatting characters (which can visually reorder the displayed text).
fn is_unsafe_hint_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}'
        )
}

/// Whether a hint (after trimming surrounding whitespace, as [`normalize_and_validate_hint`]
/// does) contains characters that [`normalize_and_validate_hint`] rejects. Lets the GUI flag
/// them while the user types.
pub fn hint_has_unsafe_chars(hint: &str) -> bool {
    hint.trim().chars().any(is_unsafe_hint_char)
}

pub fn normalize_and_validate_hint(hint: Option<&str>) -> Result<Option<String>, ProtocolError> {
    let Some(raw) = hint else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if hint_has_unsafe_chars(trimmed) {
        return Err(ProtocolError::InvalidHint);
    }
    if trimmed.encode_utf16().count() > MAX_HINT_UTF16_UNITS {
        return Err(ProtocolError::HintTooLong);
    }
    Ok(Some(trimmed.to_string()))
}

pub fn encode_hsb1_sector(
    base_sector: Option<&[u8; BLOCK_SIZE]>,
    iterations: u32,
    salt_utf16: &[u16],
    hint: Option<&str>,
) -> Result<[u8; BLOCK_SIZE], ProtocolError> {
    if iterations == 0 || iterations > MAX_HASH_ITERATIONS {
        return Err(ProtocolError::InvalidIterations(iterations));
    }
    if salt_utf16.len() > MAX_SALT_UTF16_UNITS {
        return Err(ProtocolError::InvalidResponse(format!(
            "HSB1 salt exceeds {MAX_SALT_UTF16_UNITS} UTF-16 code units"
        )));
    }
    if salt_utf16.contains(&0) {
        return Err(ProtocolError::InvalidResponse(
            "HSB1 salt cannot contain NUL code units".to_string(),
        ));
    }
    let normalized_hint = normalize_and_validate_hint(hint)?;

    let mut sector = base_sector.copied().unwrap_or([0u8; BLOCK_SIZE]);
    sector[0..4].copy_from_slice(&HSB1_SIGNATURE);
    sector[8..12].copy_from_slice(&iterations.to_le_bytes());

    sector[12..20].fill(0);
    for (i, &u) in salt_utf16.iter().enumerate() {
        sector[12 + i * 2..14 + i * 2].copy_from_slice(&u.to_le_bytes());
    }

    sector[24..226].fill(0);
    if let Some(ref h) = normalized_hint {
        for (i, u) in h.encode_utf16().enumerate() {
            sector[24 + i * 2..26 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
    }

    let sum = sector[..511]
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b));
    sector[511] = 0u8.wrapping_sub(sum);
    Ok(sector)
}

pub fn read_hsb1_raw<T: ScsiTransport>(
    transport: &mut T,
) -> Result<[u8; BLOCK_SIZE], ProtocolError> {
    let page: u32 = 1;
    let page_be = page.to_be_bytes();
    let cdb: [u8; 10] = [
        0xD8, 0x00, page_be[0], page_be[1], page_be[2], page_be[3], 0x00, 0x00, 0x01, 0x00,
    ];
    let mut sector = [0u8; BLOCK_SIZE];
    let n = transport.scsi_read(&cdb, &mut sector)?;
    if n < BLOCK_SIZE {
        return Err(ProtocolError::InvalidResponse(format!(
            "HSB1 short read ({n} bytes, expected {BLOCK_SIZE})"
        )));
    }
    Ok(sector)
}

pub fn read_hsb1<T: ScsiTransport>(transport: &mut T) -> Result<Hsb1Info, ProtocolError> {
    let sector = read_hsb1_raw(transport)?;
    parse_hsb1(&sector)
}

pub fn write_hsb1_raw<T: ScsiTransport>(
    transport: &mut T,
    sector: &[u8; BLOCK_SIZE],
) -> Result<(), ProtocolError> {
    let page: u32 = 1;
    let page_be = page.to_be_bytes();
    let cdb: [u8; 10] = [
        0xDA, 0x00, page_be[0], page_be[1], page_be[2], page_be[3], 0x00, 0x00, 0x01, 0x00,
    ];
    transport.scsi_write(&cdb, sector)
}

/// Derive the WD password hash: UTF-16LE(salt || password), hashed with SHA-256 `iterations` times.
pub fn derive_password_hash(
    password: &str,
    iterations: u32,
    salt_utf16: &[u16],
) -> Zeroizing<[u8; 32]> {
    let iters = iterations.max(1);
    let mut input = Zeroizing::new(Vec::with_capacity((salt_utf16.len() + password.len()) * 2));
    for &u in salt_utf16 {
        input.extend_from_slice(&u.to_le_bytes());
    }
    for u in password.encode_utf16() {
        input.extend_from_slice(&u.to_le_bytes());
    }

    let mut hash = Zeroizing::new([0u8; 32]);
    let mut hasher = Sha256::new();
    hasher.update(input.as_slice());
    hasher.finalize_into_reset((&mut *hash).into());
    drop(input);

    for _ in 1..iters {
        hasher.update(hash.as_slice());
        hasher.finalize_into_reset((&mut *hash).into());
    }
    hash
}

/// Reject empty passwords and passwords longer than [`MAX_PASSWORD_BYTES`]. Callers outside
/// this module (`wd-core::ipc`, `wd-unlocker-helper`) use it to reject bad input before
/// launching the helper or opening a device.
pub fn validate_password_input(password: &str) -> Result<(), ProtocolError> {
    if password.is_empty() {
        return Err(ProtocolError::PasswordEmpty);
    }
    validate_password_length(password)
}

/// Reject passwords longer than [`MAX_PASSWORD_BYTES`] (measured in UTF-8 bytes).
pub fn validate_password_length(password: &str) -> Result<(), ProtocolError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(ProtocolError::PasswordTooLong);
    }
    Ok(())
}

pub fn unlock<T: ScsiTransport>(
    transport: &mut T,
    password: &str,
) -> Result<UnlockOutcome, ProtocolError> {
    // An empty password can never be right; rejecting it here keeps callers that bypass the
    // GUI/CLI checks (the helper, the direct-root path) from spending a lockout attempt.
    if password.is_empty() {
        return Err(ProtocolError::PasswordEmpty);
    }
    validate_password_length(password)?;
    let status = get_encryption_status(transport)?;
    match status.security_status {
        SecurityStatus::NoLock | SecurityStatus::Unlocked => {
            return Ok(UnlockOutcome::AlreadyUnlocked);
        }
        SecurityStatus::LockedUnlockBlocked => return Err(ProtocolError::UnlockBlocked),
        SecurityStatus::Locked => {}
        other => return Err(ProtocolError::UnexpectedStatus(other)),
    }

    let pwblen = status
        .cipher_id
        .password_block_len()
        .ok_or(ProtocolError::UnsupportedCipher(status.cipher_id))?;

    let hsb1 = read_hsb1(transport)?;
    let pwd_hash = derive_password_hash(password, hsb1.iterations, &hsb1.salt_utf16);

    let mut payload = Zeroizing::new(Vec::with_capacity(8 + pwblen));
    payload.extend_from_slice(&[
        0x45,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        ((pwblen >> 8) & 0xFF) as u8,
        (pwblen & 0xFF) as u8,
    ]);
    payload.extend_from_slice(&pwd_hash[..pwblen]);

    let cdb: [u8; 10] = [
        0xC1,
        0xE1,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        (pwblen + 8) as u8,
        0x00,
    ];

    match transport.scsi_write(&cdb, &payload) {
        Ok(()) => Ok(UnlockOutcome::Unlocked),
        Err(ProtocolError::ScsiCheckCondition { status, sense }) => Err(diagnose_auth_failure(
            transport,
            SecurityStatus::Locked,
            status,
            sense,
        )),
        Err(e) => Err(e),
    }
}

pub(crate) fn send_change_passphrase<T: ScsiTransport>(
    transport: &mut T,
    pwblen: usize,
    flags: u8,
    old_hash: Option<&[u8; 32]>,
    new_hash: Option<&[u8; 32]>,
) -> Result<(), ProtocolError> {
    assert!(pwblen == 16 || pwblen == 32, "unsupported pwblen {pwblen}");
    let total_len = 8 + 2 * pwblen;
    let mut payload = Zeroizing::new(Vec::with_capacity(total_len));
    payload.extend_from_slice(&[
        0x45,
        0x00,
        0x00,
        flags,
        0x00,
        0x00,
        ((pwblen >> 8) & 0xFF) as u8,
        (pwblen & 0xFF) as u8,
    ]);
    match old_hash {
        Some(h) => payload.extend_from_slice(&h[..pwblen]),
        None => {
            let new_len = payload.len() + pwblen;
            payload.resize(new_len, 0u8);
        }
    }
    match new_hash {
        Some(h) => payload.extend_from_slice(&h[..pwblen]),
        None => {
            let new_len = payload.len() + pwblen;
            payload.resize(new_len, 0u8);
        }
    }

    let cdb: [u8; 10] = [
        0xC1,
        0xE2,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        ((total_len >> 8) & 0xFF) as u8,
        (total_len & 0xFF) as u8,
        0x00,
    ];
    transport.scsi_write(&cdb, &payload)
}

pub fn set_password<T: ScsiTransport>(
    transport: &mut T,
    new_password: &str,
    hint: Option<&str>,
) -> Result<SetPasswordOutcome, ProtocolError> {
    if new_password.is_empty() {
        return Err(ProtocolError::PasswordEmpty);
    }
    validate_password_length(new_password)?;
    let normalized_hint = normalize_and_validate_hint(hint)?;

    let status = get_encryption_status(transport)?;
    match status.security_status {
        SecurityStatus::NoLock => {}
        SecurityStatus::Unlocked => return Err(ProtocolError::PasswordAlreadySet),
        SecurityStatus::Locked => return Err(ProtocolError::DriveMustBeUnlocked),
        SecurityStatus::LockedUnlockBlocked => return Err(ProtocolError::UnlockBlocked),
        other => return Err(ProtocolError::UnexpectedStatus(other)),
    }

    let pwblen = status
        .cipher_id
        .password_block_len()
        .ok_or(ProtocolError::UnsupportedCipher(status.cipher_id))?;

    let raw_hsb1 = read_hsb1_raw(transport)?;
    let (iterations, salt_utf16) = match parse_hsb1(&raw_hsb1) {
        Ok(existing) => {
            let desired = encode_hsb1_sector(
                Some(&raw_hsb1),
                existing.iterations,
                &existing.salt_utf16,
                normalized_hint.as_deref(),
            )?;
            if desired != raw_hsb1 {
                write_hsb1_raw(transport, &desired)?;
                let verified = read_hsb1(transport)?;
                if verified.iterations != existing.iterations
                    || verified.salt_utf16 != existing.salt_utf16
                    || verified.hint != normalized_hint
                {
                    return Err(ProtocolError::Hsb1VerificationFailed);
                }
            }
            (existing.iterations, existing.salt_utf16)
        }
        Err(
            ProtocolError::InvalidHsb1Checksum
            | ProtocolError::InvalidHsb1Signature
            | ProtocolError::InvalidIterations(_),
        ) => {
            let iterations = DEFAULT_HASH_ITERATIONS;
            let salt_utf16: Vec<u16> = DEFAULT_SALT.encode_utf16().collect();
            let fresh =
                encode_hsb1_sector(None, iterations, &salt_utf16, normalized_hint.as_deref())?;
            write_hsb1_raw(transport, &fresh)?;
            let verified = read_hsb1(transport)?;
            if verified.iterations != iterations
                || verified.salt_utf16 != salt_utf16
                || verified.hint != normalized_hint
            {
                return Err(ProtocolError::Hsb1VerificationFailed);
            }
            (iterations, salt_utf16)
        }
        Err(other) => return Err(other),
    };

    let new_hash = derive_password_hash(new_password, iterations, &salt_utf16);
    send_change_passphrase(
        transport,
        pwblen,
        PASS_FLAG_OLD_DEFAULT,
        None,
        Some(&new_hash),
    )?;
    Ok(SetPasswordOutcome::PasswordSet)
}

pub(crate) fn diagnose_auth_failure<T: ScsiTransport>(
    transport: &mut T,
    expected_unchanged_status: SecurityStatus,
    status: u8,
    sense: Option<ScsiSense>,
) -> ProtocolError {
    // Do not misclassify Not Ready (0x02), Medium Error (0x03), Hardware Error (0x04),
    // Unit Attention (0x06), or Aborted Command (0x0B) as a wrong password.
    let is_transport_or_hw = matches!(
        sense,
        Some(ScsiSense {
            sense_key: 0x02 | 0x03 | 0x04 | 0x06 | 0x0B,
            ..
        })
    );
    if is_transport_or_hw {
        return ProtocolError::ScsiCheckCondition { status, sense };
    }
    if let Ok(after) = get_encryption_status(transport) {
        if after.security_status == SecurityStatus::LockedUnlockBlocked {
            return ProtocolError::UnlockBlocked;
        }
        if after.security_status == expected_unchanged_status {
            return ProtocolError::WrongPassword { sense };
        }
    }
    ProtocolError::ScsiCheckCondition { status, sense }
}

pub fn change_password<T: ScsiTransport>(
    transport: &mut T,
    current_password: &str,
    new_password: &str,
    hint_update: &HintUpdate,
) -> Result<ChangePasswordOutcome, ProtocolError> {
    if current_password.is_empty() || new_password.is_empty() {
        return Err(ProtocolError::PasswordEmpty);
    }
    validate_password_length(current_password)?;
    validate_password_length(new_password)?;
    let target_hint: Option<Option<String>> = match hint_update {
        HintUpdate::Keep => None,
        HintUpdate::Clear => Some(None),
        HintUpdate::Set(raw) => Some(normalize_and_validate_hint(Some(raw))?),
    };

    let status = get_encryption_status(transport)?;
    match status.security_status {
        SecurityStatus::Unlocked => {}
        SecurityStatus::NoLock => return Err(ProtocolError::NoPasswordSet),
        SecurityStatus::Locked => return Err(ProtocolError::DriveMustBeUnlocked),
        SecurityStatus::LockedUnlockBlocked => return Err(ProtocolError::UnlockBlocked),
        other => return Err(ProtocolError::UnexpectedStatus(other)),
    }

    let pwblen = status
        .cipher_id
        .password_block_len()
        .ok_or(ProtocolError::UnsupportedCipher(status.cipher_id))?;

    let raw_hsb1 = read_hsb1_raw(transport)?;
    let hsb1 = parse_hsb1(&raw_hsb1)?;

    let old_hash = derive_password_hash(current_password, hsb1.iterations, &hsb1.salt_utf16);
    let new_hash = derive_password_hash(new_password, hsb1.iterations, &hsb1.salt_utf16);

    let send_res = send_change_passphrase(
        transport,
        pwblen,
        PASS_FLAG_CHANGE,
        Some(&old_hash),
        Some(&new_hash),
    );
    drop(old_hash);
    drop(new_hash);
    if let Err(err) = send_res {
        return Err(match err {
            ProtocolError::ScsiCheckCondition { status, sense } => {
                diagnose_auth_failure(transport, SecurityStatus::Unlocked, status, sense)
            }
            other => other,
        });
    }

    let mut hint_warning = None;
    if let Some(desired_hint) = target_hint {
        match encode_hsb1_sector(
            Some(&raw_hsb1),
            hsb1.iterations,
            &hsb1.salt_utf16,
            desired_hint.as_deref(),
        ) {
            Ok(updated) if updated != raw_hsb1 => {
                if let Err(err) = write_hsb1_raw(transport, &updated) {
                    hint_warning = Some(format!(
                        "Password was changed, but updating the hint failed: {err}"
                    ));
                }
            }
            Ok(_) => {}
            Err(err) => {
                hint_warning = Some(format!(
                    "Password was changed, but encoding the updated hint failed: {err}"
                ));
            }
        }
    }

    Ok(ChangePasswordOutcome { hint_warning })
}

pub fn disable_password<T: ScsiTransport>(
    transport: &mut T,
    current_password: &str,
) -> Result<DisablePasswordOutcome, ProtocolError> {
    validate_password_length(current_password)?;
    let status = get_encryption_status(transport)?;
    match status.security_status {
        SecurityStatus::NoLock => return Ok(DisablePasswordOutcome::AlreadyDisabled),
        SecurityStatus::Unlocked => {}
        SecurityStatus::Locked => return Err(ProtocolError::DriveMustBeUnlocked),
        SecurityStatus::LockedUnlockBlocked => return Err(ProtocolError::UnlockBlocked),
        other => return Err(ProtocolError::UnexpectedStatus(other)),
    }

    if current_password.is_empty() {
        return Err(ProtocolError::PasswordEmpty);
    }

    let pwblen = status
        .cipher_id
        .password_block_len()
        .ok_or(ProtocolError::UnsupportedCipher(status.cipher_id))?;

    let raw_hsb1 = read_hsb1_raw(transport)?;
    let hsb1 = parse_hsb1(&raw_hsb1)?;

    let old_hash = derive_password_hash(current_password, hsb1.iterations, &hsb1.salt_utf16);
    let send_res = send_change_passphrase(
        transport,
        pwblen,
        PASS_FLAG_NEW_DEFAULT,
        Some(&old_hash),
        None,
    );
    drop(old_hash);
    if let Err(err) = send_res {
        return Err(match err {
            ProtocolError::ScsiCheckCondition { status, sense } => {
                diagnose_auth_failure(transport, SecurityStatus::Unlocked, status, sense)
            }
            other => other,
        });
    }

    let mut hint_warning = None;
    match encode_hsb1_sector(Some(&raw_hsb1), hsb1.iterations, &hsb1.salt_utf16, None) {
        Ok(cleared) if cleared != raw_hsb1 => {
            if let Err(err) = write_hsb1_raw(transport, &cleared) {
                hint_warning = Some(format!(
                    "Password lock was disabled, but clearing the stored hint failed: {err}"
                ));
            }
        }
        Ok(_) => {}
        Err(err) => {
            hint_warning = Some(format!(
                "Password lock was disabled, but encoding the cleared hint failed: {err}"
            ));
        }
    }

    Ok(DisablePasswordOutcome::Disabled { hint_warning })
}

pub fn probe<T: ScsiTransport>(
    transport: &mut T,
) -> Result<(EncryptionStatus, Option<String>), ProtocolError> {
    let status = get_encryption_status(transport)?;
    let hint = match status.security_status {
        SecurityStatus::Locked | SecurityStatus::Unlocked | SecurityStatus::LockedUnlockBlocked => {
            read_hsb1(transport).ok().and_then(|h| h.hint)
        }
        _ => None,
    };
    Ok((status, hint))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    fn to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn build_valid_hsb1(iterations: u32, salt: &str, hint: Option<&str>) -> [u8; BLOCK_SIZE] {
        let mut sector = [0u8; BLOCK_SIZE];
        sector[0..4].copy_from_slice(&HSB1_SIGNATURE);
        sector[8..12].copy_from_slice(&iterations.to_le_bytes());

        for (i, u) in salt.encode_utf16().take(4).enumerate() {
            sector[12 + i * 2..14 + i * 2].copy_from_slice(&u.to_le_bytes());
        }
        if let Some(h) = hint {
            for (i, u) in h.encode_utf16().take(101).enumerate() {
                sector[24 + i * 2..26 + i * 2].copy_from_slice(&u.to_le_bytes());
            }
        }

        let sum = sector[..511]
            .iter()
            .fold(0u8, |acc, &b| acc.wrapping_add(b));
        sector[511] = 0u8.wrapping_sub(sum);
        sector
    }

    fn build_status_bytes(status: u8, cipher: u8) -> Vec<u8> {
        let mut buf = vec![0u8; STATUS_ALLOC_LEN];
        buf[0] = 0x45;
        buf[3] = status;
        buf[4] = cipher;
        buf[8..12].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        buf
    }

    enum MockStep {
        Read {
            expected_opcode: u8,
            response: Result<Vec<u8>, ProtocolError>,
        },
        Write {
            expected_cdb: Vec<u8>,
            expected_len: usize,
            response: Result<(), ProtocolError>,
        },
    }

    struct MockTransport {
        steps: VecDeque<MockStep>,
        written_payloads: Vec<Vec<u8>>,
    }

    impl MockTransport {
        fn new(steps: Vec<MockStep>) -> Self {
            Self {
                steps: steps.into(),
                written_payloads: Vec::new(),
            }
        }

        fn assert_exhausted(&self) {
            assert!(
                self.steps.is_empty(),
                "expected all mock SCSI commands to be consumed, {} left",
                self.steps.len()
            );
        }
    }

    impl ScsiTransport for MockTransport {
        fn scsi_read(&mut self, cdb: &[u8], buf: &mut [u8]) -> Result<usize, ProtocolError> {
            match self.steps.pop_front().expect("unexpected scsi_read") {
                MockStep::Read {
                    expected_opcode,
                    response,
                } => {
                    assert_eq!(cdb[0], expected_opcode);
                    let data = response?;
                    let n = data.len().min(buf.len());
                    buf[..n].copy_from_slice(&data[..n]);
                    Ok(n)
                }
                MockStep::Write { .. } => panic!("expected scsi_write, got scsi_read"),
            }
        }

        fn scsi_write(&mut self, cdb: &[u8], data: &[u8]) -> Result<(), ProtocolError> {
            match self.steps.pop_front().expect("unexpected scsi_write") {
                MockStep::Write {
                    expected_cdb,
                    expected_len,
                    response,
                } => {
                    assert_eq!(cdb, expected_cdb.as_slice());
                    assert_eq!(data.len(), expected_len);
                    self.written_payloads.push(data.to_vec());
                    response
                }
                MockStep::Read { .. } => panic!("expected scsi_read, got scsi_write"),
            }
        }
    }

    #[test]
    fn derive_password_hash_matches_wdpass_vectors() {
        let salt: Vec<u16> = "WDC.".encode_utf16().collect();

        let h1 = derive_password_hash("hello", 1000, &salt);
        assert_eq!(
            to_hex(&*h1),
            "c5efb66ed4ebdffa82903a0cd75ca7c7a57d3052ecb48a73f53cdda543fd5134"
        );

        let h2 = derive_password_hash("p$ss\"word`!\\ -n", 1000, &salt);
        assert_eq!(
            to_hex(&*h2),
            "582d610e7d7fd3d32522cff344164e2135d91743781444beb13cb3b6295aa6df"
        );
    }

    #[test]
    fn normalize_and_validate_hint_rejects_control_and_bidi_characters() {
        for bad in [
            "line\nbreak",
            "tab\there",
            "esc\u{1b}seq",
            "del\u{7f}char",
            "c1\u{9b}csi",
            "rlo\u{202e}override",
            "isolate\u{2066}x",
            "mark\u{200f}x",
            "alm\u{061c}x",
            "lrm\u{200e}x",
            "lre\u{202a}x",
            "lro\u{202d}x",
            "fsi\u{2068}x",
            "pdi\u{2069}x",
            "line\u{2028}separator",
            "para\u{2029}separator",
        ] {
            assert!(
                matches!(
                    normalize_and_validate_hint(Some(bad)),
                    Err(ProtocolError::InvalidHint)
                ),
                "{bad:?} should be rejected"
            );
        }
        // Ordinary Unicode text and surrounding whitespace (trimmed) are still accepted.
        assert_eq!(
            normalize_and_validate_hint(Some("  Caf\u{e9} \u{2615} \u{65e5}\u{672c}  \n"))
                .unwrap()
                .as_deref(),
            Some("Caf\u{e9} \u{2615} \u{65e5}\u{672c}")
        );
    }

    #[test]
    fn hint_has_unsafe_chars_matches_validation_after_trimming() {
        assert!(!hint_has_unsafe_chars("  my hint\n"));
        assert!(hint_has_unsafe_chars("my\nhint"));
        assert!(hint_has_unsafe_chars("\u{1b}my hint"));
        assert!(!hint_has_unsafe_chars(
            "emoji \u{1f468}\u{200d}\u{1f4bb} ok"
        ));
    }

    #[test]
    fn parse_hsb1_replaces_control_and_bidi_characters_in_stored_hints() {
        // Hints written by other tools are not validated; neutralize them on read.
        let sector = build_valid_hsb1(1000, "WDC.", Some("a\u{1b}b\nc\u{202e}d\u{9b}e"));
        let info = parse_hsb1(&sector).unwrap();
        assert_eq!(
            info.hint.as_deref(),
            Some("a\u{fffd}b\u{fffd}c\u{fffd}d\u{fffd}e")
        );

        // Surrounding whitespace is trimmed first; a leading non-whitespace control is replaced.
        let edges = build_valid_hsb1(1000, "WDC.", Some("\u{1b}hint\u{2069}\n"));
        assert_eq!(
            parse_hsb1(&edges).unwrap().hint.as_deref(),
            Some("\u{fffd}hint\u{fffd}")
        );

        // Replacement keeps the UTF-16 length (every replaced character is a single unit).
        let stored = "x\u{202e}y\u{9b}z\u{2028}w";
        let parsed = parse_hsb1(&build_valid_hsb1(1000, "WDC.", Some(stored)))
            .unwrap()
            .hint
            .unwrap();
        assert_eq!(parsed.encode_utf16().count(), stored.encode_utf16().count());
    }

    #[test]
    fn parse_hsb1_valid_with_and_without_hint() {
        let sector = build_valid_hsb1(1000, "WDC.", Some("my childhood pet"));
        let info = parse_hsb1(&sector).unwrap();
        assert_eq!(info.iterations, 1000);
        assert_eq!(info.salt_utf16, "WDC.".encode_utf16().collect::<Vec<_>>());
        assert_eq!(info.hint.as_deref(), Some("my childhood pet"));

        let sector_no_hint = build_valid_hsb1(1000, "WDC.", None);
        let info2 = parse_hsb1(&sector_no_hint).unwrap();
        assert_eq!(info2.hint, None);
    }

    #[test]
    fn parse_hsb1_rejects_bad_checksum_signature_and_iterations() {
        let mut bad_csum = build_valid_hsb1(1000, "WDC.", None);
        bad_csum[511] ^= 0x01;
        assert!(matches!(
            parse_hsb1(&bad_csum),
            Err(ProtocolError::InvalidHsb1Checksum)
        ));

        let mut bad_sig = build_valid_hsb1(1000, "WDC.", None);
        bad_sig[2] = 0x00;
        let sum = bad_sig[..511].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        bad_sig[511] = 0u8.wrapping_sub(sum);
        assert!(matches!(
            parse_hsb1(&bad_sig),
            Err(ProtocolError::InvalidHsb1Signature)
        ));

        let zero_iter = build_valid_hsb1(0, "WDC.", None);
        assert!(matches!(
            parse_hsb1(&zero_iter),
            Err(ProtocolError::InvalidIterations(0))
        ));

        let huge_iter = build_valid_hsb1(MAX_HASH_ITERATIONS + 1, "WDC.", None);
        assert!(matches!(
            parse_hsb1(&huge_iter),
            Err(ProtocolError::InvalidIterations(_))
        ));
    }

    #[test]
    fn verify_hsb_checksum_accepts_wdpass_quirk() {
        let mut sector = build_valid_hsb1(1000, "WDC.", None);
        // Set byte 510 non-zero and compute checksum with wdpass's 0..510 + sector[0] formula.
        sector[510] = 0x42;
        let sum510 = sector[..510]
            .iter()
            .fold(0u8, |a, &b| a.wrapping_add(b))
            .wrapping_add(sector[0]);
        sector[511] = 0u8.wrapping_sub(sum510);
        assert!(verify_hsb_checksum(&sector));
    }

    #[test]
    fn parse_encryption_status_all_variants() {
        for (byte, expected) in [
            (0x00, SecurityStatus::NoLock),
            (0x01, SecurityStatus::Locked),
            (0x02, SecurityStatus::Unlocked),
            (0x06, SecurityStatus::LockedUnlockBlocked),
            (0x07, SecurityStatus::NoKeys),
            (0x42, SecurityStatus::Unknown(0x42)),
        ] {
            let parsed = parse_encryption_status(&build_status_bytes(byte, 0x28)).unwrap();
            assert_eq!(parsed.security_status, expected);
            assert_eq!(parsed.cipher_id, CipherId::Aes256Xts);
            assert_eq!(parsed.key_reset_enabler, [0xDE, 0xAD, 0xBE, 0xEF]);
        }

        let mut bad = build_status_bytes(0x01, 0x28);
        bad[0] = 0x99;
        assert!(matches!(
            parse_encryption_status(&bad),
            Err(ProtocolError::InvalidResponse(_))
        ));
    }

    #[test]
    fn unlock_256bit_happy_path_sends_no_extra_command_after_success() {
        let hsb1 = build_valid_hsb1(1000, "WDC.", None);
        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x01, 0x28)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 40, 0x00],
                expected_len: 40,
                response: Ok(()),
            },
        ]);

        let outcome = unlock(&mut mock, "hello").unwrap();
        assert_eq!(outcome, UnlockOutcome::Unlocked);
        mock.assert_exhausted();
        assert_eq!(
            &mock.written_payloads[0][0..8],
            &[0x45, 0, 0, 0, 0, 0, 0, 32]
        );
        assert_eq!(
            to_hex(&mock.written_payloads[0][8..]),
            "c5efb66ed4ebdffa82903a0cd75ca7c7a57d3052ecb48a73f53cdda543fd5134"
        );
    }

    #[test]
    fn unlock_128bit_uses_24_byte_payload_matching_cdb() {
        let hsb1 = build_valid_hsb1(1000, "WDC.", None);
        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x01, 0x18)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 24, 0x00],
                expected_len: 24,
                response: Ok(()),
            },
        ]);

        let outcome = unlock(&mut mock, "hello").unwrap();
        assert_eq!(outcome, UnlockOutcome::Unlocked);
        mock.assert_exhausted();
        assert_eq!(
            &mock.written_payloads[0][0..8],
            &[0x45, 0, 0, 0, 0, 0, 0, 16]
        );
        assert_eq!(mock.written_payloads[0].len(), 24);
    }

    #[test]
    fn unlock_already_unlocked_skips_write() {
        for status_byte in [0x00, 0x02] {
            let mut mock = MockTransport::new(vec![MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(status_byte, 0x28)),
            }]);
            assert_eq!(
                unlock(&mut mock, "irrelevant").unwrap(),
                UnlockOutcome::AlreadyUnlocked
            );
            mock.assert_exhausted();
        }
    }

    #[test]
    fn unlock_wrong_password_returns_error_not_success() {
        let hsb1 = build_valid_hsb1(1000, "WDC.", None);
        let sense = Some(ScsiSense {
            sense_key: 0x05,
            asc: 0x26,
            ascq: 0x00,
        });
        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x01, 0x28)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 40, 0x00],
                expected_len: 40,
                response: Err(ProtocolError::ScsiCheckCondition {
                    status: 0x02,
                    sense,
                }),
            },
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x01, 0x28)),
            },
        ]);

        let err = unlock(&mut mock, "wrong").unwrap_err();
        assert!(matches!(err, ProtocolError::WrongPassword { .. }));
        mock.assert_exhausted();
    }

    #[test]
    fn unlock_fifth_wrong_attempt_detects_lockout() {
        let hsb1 = build_valid_hsb1(1000, "WDC.", None);
        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x01, 0x28)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 40, 0x00],
                expected_len: 40,
                response: Err(ProtocolError::ScsiCheckCondition {
                    status: 0x02,
                    sense: None,
                }),
            },
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x06, 0x28)),
            },
        ]);

        let err = unlock(&mut mock, "wrong5").unwrap_err();
        assert!(matches!(err, ProtocolError::UnlockBlocked));
        mock.assert_exhausted();
    }

    #[test]
    fn unlock_pre_blocked_drive_fails_immediately() {
        let mut mock = MockTransport::new(vec![MockStep::Read {
            expected_opcode: 0xC0,
            response: Ok(build_status_bytes(0x06, 0x28)),
        }]);
        let err = unlock(&mut mock, "anything").unwrap_err();
        assert!(matches!(err, ProtocolError::UnlockBlocked));
        mock.assert_exhausted();
    }

    #[test]
    fn encode_hsb1_sector_round_trips_and_validates_hint() {
        let salt: Vec<u16> = DEFAULT_SALT.encode_utf16().collect();
        let sector = encode_hsb1_sector(None, 1000, &salt, Some("  mountain trail  ")).unwrap();
        let parsed = parse_hsb1(&sector).unwrap();
        assert_eq!(parsed.iterations, 1000);
        assert_eq!(parsed.salt_utf16, salt);
        assert_eq!(parsed.hint.as_deref(), Some("mountain trail"));

        // Preserves reserved bytes from base sector while clearing hint
        let mut base = sector;
        base[4..8].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        let updated = encode_hsb1_sector(Some(&base), 1000, &salt, Some("   ")).unwrap();
        assert_eq!(&updated[4..8], &[0x11, 0x22, 0x33, 0x44]);
        let parsed2 = parse_hsb1(&updated).unwrap();
        assert_eq!(parsed2.hint, None);

        // Exactly 101 UTF-16 code units succeeds; 102 fails
        let ok_hint = "a".repeat(MAX_HINT_UTF16_UNITS);
        assert!(encode_hsb1_sector(None, 1000, &salt, Some(&ok_hint)).is_ok());
        let too_long_ascii = "a".repeat(MAX_HINT_UTF16_UNITS + 1);
        assert!(matches!(
            encode_hsb1_sector(None, 1000, &salt, Some(&too_long_ascii)),
            Err(ProtocolError::HintTooLong)
        ));
        // Surrogate-pair emoji takes 2 UTF-16 code units each: 51 emojis = 102 code units
        let too_long_emoji = "🔑".repeat(51);
        assert!(matches!(
            encode_hsb1_sector(None, 1000, &salt, Some(&too_long_emoji)),
            Err(ProtocolError::HintTooLong)
        ));

        // Embedded NUL in hint or salt is rejected before writing to disk
        assert!(matches!(
            encode_hsb1_sector(None, 1000, &salt, Some("foo\0bar")),
            Err(ProtocolError::InvalidHint)
        ));
        assert!(matches!(
            encode_hsb1_sector(None, 1000, &[b'W' as u16, 0, b'D' as u16], None),
            Err(ProtocolError::InvalidResponse(_))
        ));
    }

    #[test]
    fn set_password_256bit_initializes_missing_hsb1_verifies_and_sends_c1_e2() {
        let salt: Vec<u16> = DEFAULT_SALT.encode_utf16().collect();
        let expected_hsb1 = encode_hsb1_sector(None, 1000, &salt, Some("my hint")).unwrap();
        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x00, 0x28)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(vec![0u8; BLOCK_SIZE]),
            },
            MockStep::Write {
                expected_cdb: vec![0xDA, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00],
                expected_len: BLOCK_SIZE,
                response: Ok(()),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(expected_hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                expected_len: 72,
                response: Ok(()),
            },
        ]);

        let outcome = set_password(&mut mock, "hello", Some("my hint")).unwrap();
        assert_eq!(outcome, SetPasswordOutcome::PasswordSet);
        mock.assert_exhausted();

        assert_eq!(mock.written_payloads[0], expected_hsb1.to_vec());
        let c1e2 = &mock.written_payloads[1];
        assert_eq!(&c1e2[0..8], &[0x45, 0, 0, 0x01, 0, 0, 0, 32]);
        assert_eq!(&c1e2[8..40], &[0u8; 32]);
        assert_eq!(
            to_hex(&c1e2[40..72]),
            "c5efb66ed4ebdffa82903a0cd75ca7c7a57d3052ecb48a73f53cdda543fd5134"
        );
    }

    #[test]
    fn set_password_128bit_uses_40_byte_payload_matching_cdb() {
        let existing_hsb1 = build_valid_hsb1(1000, "WDC.", None);
        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x00, 0x18)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(existing_hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 40, 0x00],
                expected_len: 40,
                response: Ok(()),
            },
        ]);

        let outcome = set_password(&mut mock, "hello", None).unwrap();
        assert_eq!(outcome, SetPasswordOutcome::PasswordSet);
        mock.assert_exhausted();

        assert_eq!(mock.written_payloads.len(), 1);
        let c1e2 = &mock.written_payloads[0];
        assert_eq!(&c1e2[0..8], &[0x45, 0, 0, 0x01, 0, 0, 0, 16]);
        assert_eq!(&c1e2[8..24], &[0u8; 16]);
        assert_eq!(to_hex(&c1e2[24..40]), "c5efb66ed4ebdffa82903a0cd75ca7c7");
    }

    #[test]
    fn set_password_updates_hint_on_existing_valid_hsb1_preserving_salt() {
        let existing = build_valid_hsb1(2500, "ABCD", Some("old stale hint"));
        let expected_salt: Vec<u16> = "ABCD".encode_utf16().collect();
        let expected_updated =
            encode_hsb1_sector(Some(&existing), 2500, &expected_salt, Some("new hint")).unwrap();
        let expected_hash = derive_password_hash("secret123", 2500, &expected_salt);

        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x00, 0x30)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(existing.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xDA, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00],
                expected_len: BLOCK_SIZE,
                response: Ok(()),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(expected_updated.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                expected_len: 72,
                response: Ok(()),
            },
        ]);

        let outcome = set_password(&mut mock, "secret123", Some("new hint")).unwrap();
        assert_eq!(outcome, SetPasswordOutcome::PasswordSet);
        mock.assert_exhausted();

        assert_eq!(mock.written_payloads[0], expected_updated.to_vec());
        assert_eq!(&mock.written_payloads[1][40..72], &expected_hash[..]);
    }

    #[test]
    fn set_password_aborts_before_c1_e2_if_hsb1_readback_mismatches() {
        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x00, 0x28)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(vec![0u8; BLOCK_SIZE]),
            },
            MockStep::Write {
                expected_cdb: vec![0xDA, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00],
                expected_len: BLOCK_SIZE,
                response: Ok(()),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                // Drive returned mismatched hint on read-back
                response: Ok(build_valid_hsb1(1000, "WDC.", Some("wrong")).to_vec()),
            },
        ]);

        let err = set_password(&mut mock, "hello", Some("expected")).unwrap_err();
        assert!(matches!(err, ProtocolError::Hsb1VerificationFailed));
        mock.assert_exhausted();
    }

    #[test]
    fn set_password_rejects_empty_password_long_hint_and_invalid_states() {
        let mut empty_mock = MockTransport::new(vec![]);
        assert!(matches!(
            set_password(&mut empty_mock, "", None),
            Err(ProtocolError::PasswordEmpty)
        ));
        let long_hint = "x".repeat(MAX_HINT_UTF16_UNITS + 1);
        assert!(matches!(
            set_password(&mut empty_mock, "secret", Some(&long_hint)),
            Err(ProtocolError::HintTooLong)
        ));

        for (status_byte, check_err) in [
            (0x02u8, "already_set"),
            (0x01u8, "must_unlock"),
            (0x06u8, "blocked"),
        ] {
            let mut mock = MockTransport::new(vec![MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(status_byte, 0x28)),
            }]);
            let err = set_password(&mut mock, "secret", None).unwrap_err();
            match check_err {
                "already_set" => assert!(matches!(err, ProtocolError::PasswordAlreadySet)),
                "must_unlock" => assert!(matches!(err, ProtocolError::DriveMustBeUnlocked)),
                "blocked" => assert!(matches!(err, ProtocolError::UnlockBlocked)),
                _ => unreachable!(),
            }
            mock.assert_exhausted();
        }

        let mut bad_cipher = MockTransport::new(vec![MockStep::Read {
            expected_opcode: 0xC0,
            response: Ok(build_status_bytes(0x00, 0xFF)),
        }]);
        assert!(matches!(
            set_password(&mut bad_cipher, "secret", None),
            Err(ProtocolError::UnsupportedCipher(CipherId::Unknown(0xFF)))
        ));
        bad_cipher.assert_exhausted();
    }

    #[test]
    fn change_password_256bit_keep_hint_sends_only_c1_e2() {
        let hsb1 = build_valid_hsb1(1000, "WDC.", Some("existing hint"));
        let salt: Vec<u16> = "WDC.".encode_utf16().collect();
        let expected_old = derive_password_hash("hello", 1000, &salt);
        let expected_new = derive_password_hash("new-secret-42", 1000, &salt);

        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x28)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                expected_len: 72,
                response: Ok(()),
            },
        ]);

        let outcome =
            change_password(&mut mock, "hello", "new-secret-42", &HintUpdate::Keep).unwrap();
        assert_eq!(outcome, ChangePasswordOutcome { hint_warning: None });
        mock.assert_exhausted();

        assert_eq!(mock.written_payloads.len(), 1);
        let c1e2 = &mock.written_payloads[0];
        assert_eq!(&c1e2[0..8], &[0x45, 0, 0, 0x00, 0, 0, 0, 32]);
        assert_eq!(&c1e2[8..40], &expected_old[..]);
        assert_eq!(&c1e2[40..72], &expected_new[..]);
    }

    #[test]
    fn change_password_128bit_uses_40_byte_payload_matching_cdb() {
        let hsb1 = build_valid_hsb1(1000, "WDC.", None);
        let salt: Vec<u16> = "WDC.".encode_utf16().collect();
        let expected_old = derive_password_hash("oldpw", 1000, &salt);
        let expected_new = derive_password_hash("newpw", 1000, &salt);

        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x18)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 40, 0x00],
                expected_len: 40,
                response: Ok(()),
            },
        ]);

        let outcome = change_password(&mut mock, "oldpw", "newpw", &HintUpdate::Keep).unwrap();
        assert_eq!(outcome, ChangePasswordOutcome { hint_warning: None });
        mock.assert_exhausted();

        let c1e2 = &mock.written_payloads[0];
        assert_eq!(&c1e2[0..8], &[0x45, 0, 0, 0x00, 0, 0, 0, 16]);
        assert_eq!(&c1e2[8..24], &expected_old[..16]);
        assert_eq!(&c1e2[24..40], &expected_new[..16]);
    }

    #[test]
    fn change_password_updates_and_clears_hint_only_after_c1_e2_succeeds() {
        let mut base = build_valid_hsb1(2000, "TEST", Some("old hint"));
        base[4..8].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        let sum = base[..511].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        base[511] = 0u8.wrapping_sub(sum);

        let salt: Vec<u16> = "TEST".encode_utf16().collect();
        let expected_set =
            encode_hsb1_sector(Some(&base), 2000, &salt, Some("updated hint")).unwrap();

        let mut mock_set = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x30)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(base.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                expected_len: 72,
                response: Ok(()),
            },
            MockStep::Write {
                expected_cdb: vec![0xDA, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00],
                expected_len: BLOCK_SIZE,
                response: Ok(()),
            },
        ]);
        let res_set = change_password(
            &mut mock_set,
            "old",
            "new",
            &HintUpdate::Set("updated hint".to_string()),
        )
        .unwrap();
        assert_eq!(res_set.hint_warning, None);
        mock_set.assert_exhausted();
        assert_eq!(mock_set.written_payloads[1], expected_set.to_vec());
        assert_eq!(
            &mock_set.written_payloads[1][4..8],
            &[0xAA, 0xBB, 0xCC, 0xDD]
        );

        // Clear hint when 0xDA fails after 0xC1 0xE2 succeeded -> Ok with hint_warning
        let mut mock_warn = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x30)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(base.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                expected_len: 72,
                response: Ok(()),
            },
            MockStep::Write {
                expected_cdb: vec![0xDA, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00],
                expected_len: BLOCK_SIZE,
                response: Err(ProtocolError::ScsiCheckCondition {
                    status: 0x02,
                    sense: None,
                }),
            },
        ]);
        let res_warn = change_password(&mut mock_warn, "old", "new", &HintUpdate::Clear).unwrap();
        assert!(res_warn.hint_warning.is_some());
        mock_warn.assert_exhausted();
    }

    #[test]
    fn change_password_wrong_current_password_and_lockout_leave_hsb1_untouched() {
        let hsb1 = build_valid_hsb1(1000, "WDC.", Some("original"));
        let auth_sense = Some(ScsiSense {
            sense_key: 0x05,
            asc: 0x74,
            ascq: 0x40,
        });

        let mut mock_wrong = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x28)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                expected_len: 72,
                response: Err(ProtocolError::ScsiCheckCondition {
                    status: 0x02,
                    sense: auth_sense,
                }),
            },
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x28)),
            },
        ]);
        let err = change_password(
            &mut mock_wrong,
            "wrong",
            "new",
            &HintUpdate::Set("should not write".to_string()),
        )
        .unwrap_err();
        assert!(matches!(err, ProtocolError::WrongPassword { .. }));
        mock_wrong.assert_exhausted();

        // Fifth wrong attempt triggers LockedUnlockBlocked (0x06)
        let mut mock_blocked = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x28)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                expected_len: 72,
                response: Err(ProtocolError::ScsiCheckCondition {
                    status: 0x02,
                    sense: auth_sense,
                }),
            },
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x06, 0x28)),
            },
        ]);
        let err2 =
            change_password(&mut mock_blocked, "wrong5", "new", &HintUpdate::Clear).unwrap_err();
        assert!(matches!(err2, ProtocolError::UnlockBlocked));
        mock_blocked.assert_exhausted();

        // Aborted Command (0x0B) or Medium Error (0x03) must NOT be misclassified as WrongPassword
        for sense_key in [0x03u8, 0x0Bu8] {
            let mut mock_hw = MockTransport::new(vec![
                MockStep::Read {
                    expected_opcode: 0xC0,
                    response: Ok(build_status_bytes(0x02, 0x28)),
                },
                MockStep::Read {
                    expected_opcode: 0xD8,
                    response: Ok(hsb1.to_vec()),
                },
                MockStep::Write {
                    expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                    expected_len: 72,
                    response: Err(ProtocolError::ScsiCheckCondition {
                        status: 0x02,
                        sense: Some(ScsiSense {
                            sense_key,
                            asc: 0x00,
                            ascq: 0x00,
                        }),
                    }),
                },
            ]);
            let err_hw =
                change_password(&mut mock_hw, "old", "new", &HintUpdate::Keep).unwrap_err();
            assert!(matches!(err_hw, ProtocolError::ScsiCheckCondition { .. }));
            mock_hw.assert_exhausted();
        }
    }

    #[test]
    fn change_password_rejects_empty_passwords_invalid_hint_and_invalid_states() {
        let mut empty_mock = MockTransport::new(vec![]);
        assert!(matches!(
            change_password(&mut empty_mock, "", "new", &HintUpdate::Keep),
            Err(ProtocolError::PasswordEmpty)
        ));
        assert!(matches!(
            change_password(&mut empty_mock, "old", "", &HintUpdate::Keep),
            Err(ProtocolError::PasswordEmpty)
        ));
        assert!(matches!(
            change_password(
                &mut empty_mock,
                "old",
                "new",
                &HintUpdate::Set("bad\0hint".to_string()),
            ),
            Err(ProtocolError::InvalidHint)
        ));
        assert!(matches!(
            change_password(
                &mut empty_mock,
                "old",
                "new",
                &HintUpdate::Set("x".repeat(MAX_HINT_UTF16_UNITS + 1)),
            ),
            Err(ProtocolError::HintTooLong)
        ));

        for (status_byte, expected) in [
            (0x00u8, "no_pw"),
            (0x01u8, "must_unlock"),
            (0x06u8, "blocked"),
        ] {
            let mut mock = MockTransport::new(vec![MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(status_byte, 0x28)),
            }]);
            let err = change_password(&mut mock, "old", "new", &HintUpdate::Keep).unwrap_err();
            match expected {
                "no_pw" => assert!(matches!(err, ProtocolError::NoPasswordSet)),
                "must_unlock" => assert!(matches!(err, ProtocolError::DriveMustBeUnlocked)),
                "blocked" => assert!(matches!(err, ProtocolError::UnlockBlocked)),
                _ => unreachable!(),
            }
            mock.assert_exhausted();
        }
    }

    #[test]
    fn disable_password_256bit_sends_newdef_and_clears_stored_hint() {
        let mut base = build_valid_hsb1(1000, "WDC.", Some("my secret trail"));
        base[4..8].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
        let sum = base[..511].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        base[511] = 0u8.wrapping_sub(sum);

        let salt: Vec<u16> = "WDC.".encode_utf16().collect();
        let expected_old = derive_password_hash("hello", 1000, &salt);
        let expected_cleared = encode_hsb1_sector(Some(&base), 1000, &salt, None).unwrap();

        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x28)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(base.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                expected_len: 72,
                response: Ok(()),
            },
            MockStep::Write {
                expected_cdb: vec![0xDA, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00],
                expected_len: BLOCK_SIZE,
                response: Ok(()),
            },
        ]);

        let outcome = disable_password(&mut mock, "hello").unwrap();
        assert_eq!(
            outcome,
            DisablePasswordOutcome::Disabled { hint_warning: None }
        );
        mock.assert_exhausted();

        let c1e2 = &mock.written_payloads[0];
        assert_eq!(&c1e2[0..8], &[0x45, 0, 0, 0x10, 0, 0, 0, 32]);
        assert_eq!(&c1e2[8..40], &expected_old[..]);
        assert_eq!(&c1e2[40..72], &[0u8; 32]);

        assert_eq!(mock.written_payloads[1], expected_cleared.to_vec());
        assert_eq!(&mock.written_payloads[1][4..8], &[0x12, 0x34, 0x56, 0x78]);
    }

    #[test]
    fn disable_password_128bit_uses_40_byte_payload_and_skips_hsb1_write_when_no_hint() {
        let hsb1 = build_valid_hsb1(1000, "WDC.", None);
        let salt: Vec<u16> = "WDC.".encode_utf16().collect();
        let expected_old = derive_password_hash("hello", 1000, &salt);

        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x18)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 40, 0x00],
                expected_len: 40,
                response: Ok(()),
            },
        ]);

        let outcome = disable_password(&mut mock, "hello").unwrap();
        assert_eq!(
            outcome,
            DisablePasswordOutcome::Disabled { hint_warning: None }
        );
        mock.assert_exhausted();

        assert_eq!(mock.written_payloads.len(), 1);
        let c1e2 = &mock.written_payloads[0];
        assert_eq!(&c1e2[0..8], &[0x45, 0, 0, 0x10, 0, 0, 0, 16]);
        assert_eq!(&c1e2[8..24], &expected_old[..16]);
        assert_eq!(&c1e2[24..40], &[0u8; 16]);
    }

    #[test]
    fn disable_password_already_disabled_skips_write() {
        let mut mock = MockTransport::new(vec![MockStep::Read {
            expected_opcode: 0xC0,
            response: Ok(build_status_bytes(0x00, 0x28)),
        }]);
        assert_eq!(
            disable_password(&mut mock, "irrelevant").unwrap(),
            DisablePasswordOutcome::AlreadyDisabled
        );
        mock.assert_exhausted();
    }

    #[test]
    fn disable_password_hint_clear_failure_returns_disabled_with_warning() {
        let hsb1 = build_valid_hsb1(1000, "WDC.", Some("stale hint"));
        let mut mock = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x30)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                expected_len: 72,
                response: Ok(()),
            },
            MockStep::Write {
                expected_cdb: vec![0xDA, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00],
                expected_len: BLOCK_SIZE,
                response: Err(ProtocolError::ScsiCheckCondition {
                    status: 0x02,
                    sense: None,
                }),
            },
        ]);

        let outcome = disable_password(&mut mock, "hello").unwrap();
        assert!(matches!(
            outcome,
            DisablePasswordOutcome::Disabled {
                hint_warning: Some(_)
            }
        ));
        mock.assert_exhausted();
    }

    #[test]
    fn disable_password_wrong_password_lockout_and_transport_error_leave_hsb1_untouched() {
        let hsb1 = build_valid_hsb1(1000, "WDC.", Some("keep me"));
        let auth_sense = Some(ScsiSense {
            sense_key: 0x05,
            asc: 0x74,
            ascq: 0x40,
        });

        let mut mock_wrong = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x28)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                expected_len: 72,
                response: Err(ProtocolError::ScsiCheckCondition {
                    status: 0x02,
                    sense: auth_sense,
                }),
            },
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x28)),
            },
        ]);
        assert!(matches!(
            disable_password(&mut mock_wrong, "wrong"),
            Err(ProtocolError::WrongPassword { .. })
        ));
        mock_wrong.assert_exhausted();

        let mut mock_blocked = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x28)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                expected_len: 72,
                response: Err(ProtocolError::ScsiCheckCondition {
                    status: 0x02,
                    sense: auth_sense,
                }),
            },
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x06, 0x28)),
            },
        ]);
        assert!(matches!(
            disable_password(&mut mock_blocked, "wrong5"),
            Err(ProtocolError::UnlockBlocked)
        ));
        mock_blocked.assert_exhausted();

        let mut mock_aborted = MockTransport::new(vec![
            MockStep::Read {
                expected_opcode: 0xC0,
                response: Ok(build_status_bytes(0x02, 0x28)),
            },
            MockStep::Read {
                expected_opcode: 0xD8,
                response: Ok(hsb1.to_vec()),
            },
            MockStep::Write {
                expected_cdb: vec![0xC1, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 72, 0x00],
                expected_len: 72,
                response: Err(ProtocolError::ScsiCheckCondition {
                    status: 0x02,
                    sense: Some(ScsiSense {
                        sense_key: 0x0B,
                        asc: 0x00,
                        ascq: 0x00,
                    }),
                }),
            },
        ]);
        assert!(matches!(
            disable_password(&mut mock_aborted, "hello"),
            Err(ProtocolError::ScsiCheckCondition { .. })
        ));
        mock_aborted.assert_exhausted();
    }

    #[test]
    fn disable_password_rejects_empty_password_and_invalid_states() {
        let mut mock_empty = MockTransport::new(vec![MockStep::Read {
            expected_opcode: 0xC0,
            response: Ok(build_status_bytes(0x02, 0x28)),
        }]);
        assert!(matches!(
            disable_password(&mut mock_empty, ""),
            Err(ProtocolError::PasswordEmpty)
        ));
        mock_empty.assert_exhausted();

        let mut mock_locked = MockTransport::new(vec![MockStep::Read {
            expected_opcode: 0xC0,
            response: Ok(build_status_bytes(0x01, 0x28)),
        }]);
        assert!(matches!(
            disable_password(&mut mock_locked, "pw"),
            Err(ProtocolError::DriveMustBeUnlocked)
        ));
        mock_locked.assert_exhausted();

        let mut mock_blocked = MockTransport::new(vec![MockStep::Read {
            expected_opcode: 0xC0,
            response: Ok(build_status_bytes(0x06, 0x28)),
        }]);
        assert!(matches!(
            disable_password(&mut mock_blocked, "pw"),
            Err(ProtocolError::UnlockBlocked)
        ));
        mock_blocked.assert_exhausted();

        let mut mock_bad_cipher = MockTransport::new(vec![MockStep::Read {
            expected_opcode: 0xC0,
            response: Ok(build_status_bytes(0x02, 0xFF)),
        }]);
        assert!(matches!(
            disable_password(&mut mock_bad_cipher, "pw"),
            Err(ProtocolError::UnsupportedCipher(CipherId::Unknown(0xFF)))
        ));
        mock_bad_cipher.assert_exhausted();
    }

    #[test]
    fn password_ops_reject_oversized_passwords_before_any_scsi_command() {
        let ascii_over = "a".repeat(MAX_PASSWORD_BYTES + 1);
        // 1025 four-byte chars: well under MAX_PASSWORD_BYTES chars, but over it in bytes.
        let multibyte_over = "\u{1F511}".repeat(MAX_PASSWORD_BYTES / 4 + 1);
        assert!(multibyte_over.chars().count() < MAX_PASSWORD_BYTES);

        for too_long in [ascii_over.as_str(), multibyte_over.as_str()] {
            // No mock steps: issuing any SCSI command would panic.
            let mut mock = MockTransport::new(vec![]);
            assert!(matches!(
                unlock(&mut mock, too_long),
                Err(ProtocolError::PasswordTooLong)
            ));
            assert!(matches!(
                set_password(&mut mock, too_long, None),
                Err(ProtocolError::PasswordTooLong)
            ));
            assert!(matches!(
                change_password(&mut mock, too_long, "new", &HintUpdate::Keep),
                Err(ProtocolError::PasswordTooLong)
            ));
            assert!(matches!(
                change_password(&mut mock, "old", too_long, &HintUpdate::Keep),
                Err(ProtocolError::PasswordTooLong)
            ));
            assert!(matches!(
                disable_password(&mut mock, too_long),
                Err(ProtocolError::PasswordTooLong)
            ));
            mock.assert_exhausted();
        }
    }

    #[test]
    fn unlock_rejects_empty_password_before_any_scsi_command() {
        // No mock steps: issuing any SCSI command (status read or unlock) would panic.
        let mut mock = MockTransport::new(vec![]);
        assert!(matches!(
            unlock(&mut mock, ""),
            Err(ProtocolError::PasswordEmpty)
        ));
        mock.assert_exhausted();
    }

    #[test]
    fn password_ops_accept_passwords_of_exactly_max_bytes() {
        let exact = "a".repeat(MAX_PASSWORD_BYTES);
        let mut mock = MockTransport::new(vec![MockStep::Read {
            expected_opcode: 0xC0,
            response: Ok(build_status_bytes(0x02, 0x28)),
        }]);
        assert!(matches!(
            unlock(&mut mock, &exact),
            Ok(UnlockOutcome::AlreadyUnlocked)
        ));
        mock.assert_exhausted();
    }

    #[test]
    fn sha256_hasher_implements_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Sha256>();
    }
}
