use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

pub const BLOCK_SIZE: usize = 512;
pub const STATUS_ALLOC_LEN: usize = 0x30; // 48 bytes
pub const HSB1_SIGNATURE: [u8; 4] = [0x00, 0x01, 0x44, 0x57];
pub const MAX_HASH_ITERATIONS: u32 = 10_000_000;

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
    ScsiCheckCondition { status: u8, sense: Option<ScsiSense> },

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

    #[error("Too many failed attempts; unlock is blocked until the drive is unplugged and reconnected")]
    UnlockBlocked,

    #[error("Unexpected drive security status: {0}")]
    UnexpectedStatus(SecurityStatus),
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
    for chunk in sector[12..20].chunks_exact(2) {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        salt_utf16.push(code);
    }

    let mut hint_utf16 = Vec::new();
    for chunk in sector[24..226].chunks_exact(2) {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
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
        Some(hint_trimmed.to_string())
    };

    Ok(Hsb1Info {
        iterations,
        salt_utf16,
        hint,
    })
}

pub fn read_hsb1<T: ScsiTransport>(transport: &mut T) -> Result<Hsb1Info, ProtocolError> {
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
    parse_hsb1(&sector)
}

/// Derive the WD password hash: UTF-16LE(salt || password), hashed with SHA-256 `iterations` times.
pub fn derive_password_hash(
    password: &str,
    iterations: u32,
    salt_utf16: &[u16],
) -> Zeroizing<[u8; 32]> {
    let iters = iterations.max(1);
    let mut input = Zeroizing::new(Vec::with_capacity(
        (salt_utf16.len() + password.len()) * 2,
    ));
    for &u in salt_utf16 {
        input.extend_from_slice(&u.to_le_bytes());
    }
    for u in password.encode_utf16() {
        input.extend_from_slice(&u.to_le_bytes());
    }

    let mut hash = Zeroizing::new([0u8; 32]);
    let mut hasher = Sha256::new();
    hasher.update(input.as_slice());
    hash.copy_from_slice(&hasher.finalize_reset());
    drop(input);

    for _ in 1..iters {
        hasher.update(*hash);
        hash.copy_from_slice(&hasher.finalize_reset());
    }
    hash
}

pub fn unlock<T: ScsiTransport>(
    transport: &mut T,
    password: &str,
) -> Result<UnlockOutcome, ProtocolError> {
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
        Err(ProtocolError::ScsiCheckCondition { status, sense }) => {
            // Do not misclassify device-not-ready (0x02), hardware error (0x04),
            // or Unit Attention (0x06) as a wrong password.
            let is_transport_or_hw = matches!(
                sense,
                Some(ScsiSense {
                    sense_key: 0x02 | 0x04 | 0x06,
                    ..
                })
            );
            if is_transport_or_hw {
                return Err(ProtocolError::ScsiCheckCondition { status, sense });
            }
            // Diagnose whether the password was simply wrong or triggered the 5-attempt lockout.
            if let Ok(after) = get_encryption_status(transport) {
                match after.security_status {
                    SecurityStatus::LockedUnlockBlocked => Err(ProtocolError::UnlockBlocked),
                    SecurityStatus::Locked => Err(ProtocolError::WrongPassword { sense }),
                    _ => Err(ProtocolError::ScsiCheckCondition { status, sense }),
                }
            } else {
                Err(ProtocolError::ScsiCheckCondition { status, sense })
            }
        }
        Err(e) => Err(e),
    }
}

pub fn probe<T: ScsiTransport>(
    transport: &mut T,
) -> Result<(EncryptionStatus, Option<String>), ProtocolError> {
    let status = get_encryption_status(transport)?;
    let hint = match status.security_status {
        SecurityStatus::Locked
        | SecurityStatus::Unlocked
        | SecurityStatus::LockedUnlockBlocked => read_hsb1(transport).ok().and_then(|h| h.hint),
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
        assert_eq!(&mock.written_payloads[0][0..8], &[0x45, 0, 0, 0, 0, 0, 0, 32]);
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
        assert_eq!(&mock.written_payloads[0][0..8], &[0x45, 0, 0, 0, 0, 0, 0, 16]);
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
}
