use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::protocol::{
    ChangePasswordOutcome, CipherId, DisablePasswordOutcome, HintUpdate, ProtocolError,
    SecurityStatus, SetPasswordOutcome, UnlockOutcome,
};
use crate::sg::SgDevice;

pub use crate::protocol::MAX_PASSWORD_BYTES;
/// Maximum JSON request size accepted on `wd-unlocker-helper` stdin (64 KiB).
/// Secrets are hex-encoded on the wire (two bytes per password byte), so two
/// `MAX_PASSWORD_BYTES` passwords take 16 KiB; a maximum-length hint takes at most
/// six times its length under worst-case JSON escaping. The limit leaves ample headroom.
pub const MAX_HELPER_STDIN_BYTES: usize = 64 * 1024;

const HELPER_TIMEOUT: Duration = Duration::from_secs(25);
const MAX_HELPER_OUTPUT_BYTES: u64 = 64 * 1024;

/// Unbuffered reader over POSIX stdin (fd 0) that bypasses `std::io::Stdin`'s
/// internal 8 KiB `BufReader` so secret bytes are read directly into caller-owned
/// `Zeroizing` buffers without leaving copies in stdlib's global buffer.
pub struct UnbufferedStdin(ManuallyDrop<File>);

impl UnbufferedStdin {
    pub fn open() -> Self {
        // SAFETY: fd 0 is the process's standard input descriptor; ManuallyDrop
        // ensures we never close fd 0 when this wrapper is dropped.
        let file = unsafe { File::from_raw_fd(0) };
        Self(ManuallyDrop::new(file))
    }
}

impl Read for UnbufferedStdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (&*self.0).read(buf)
    }
}

/// Wire encoding for [`HelperRequest`].
///
/// Secret fields travel as hex-encoded UTF-8 bytes, so their JSON form never contains
/// escapes. The helper can then parse each secret as a zero-copy borrow of its zeroizing
/// input buffer and decode it straight into `Zeroizing` storage: serde_json never unescapes
/// a secret into its internal scratch buffer, and deserializing through the flat
/// `WireRequest` struct (instead of serde's internally tagged enum support) keeps serde from
/// buffering fields into its private, unzeroized `Content` representation.
mod wire {
    use std::fmt::{self, Write as _};

    use serde::de::{self, Deserializer, Visitor};
    use serde::{Deserialize, Serializer};
    use zeroize::{Zeroize, Zeroizing};

    use super::HelperRequest;
    use crate::protocol::HintUpdate;

    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

    struct HexDisplay<'a>(&'a [u8]);

    impl fmt::Display for HexDisplay<'_> {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            for &byte in self.0 {
                f.write_char(char::from(HEX_DIGITS[usize::from(byte >> 4)]))?;
                f.write_char(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]))?;
            }
            Ok(())
        }
    }

    /// Serialize a secret as lowercase hex, streamed directly into the serializer's writer
    /// via `collect_str` (serde_json does not build an intermediate `String`).
    pub(super) fn serialize_secret<S: Serializer>(
        secret: &Zeroizing<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(&HexDisplay(secret.as_bytes()))
    }

    /// A secret decoded from its hex wire form directly into zeroizing storage.
    struct HexSecret(Zeroizing<String>);

    impl<'de> Deserialize<'de> for HexSecret {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            deserializer.deserialize_str(HexSecretVisitor)
        }
    }

    struct HexSecretVisitor;

    impl<'de> Visitor<'de> for HexSecretVisitor {
        type Value = HexSecret;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a hex-encoded secret string")
        }

        fn visit_borrowed_str<E: de::Error>(self, hex: &'de str) -> Result<HexSecret, E> {
            decode_hex(hex).map(HexSecret)
        }

        fn visit_str<E: de::Error>(self, _copied: &str) -> Result<HexSecret, E> {
            // Only reached when the deserializer had to copy the string (to unescape it, or
            // because it reads from a stream). Refuse it, and never echo the value.
            Err(E::custom(
                "secret fields must be plain hex strings parsed from an in-memory buffer",
            ))
        }
    }

    fn decode_hex<E: de::Error>(hex: &str) -> Result<Zeroizing<String>, E> {
        let digits = hex.as_bytes();
        if !digits.len().is_multiple_of(2) {
            return Err(E::custom(
                "secret field must have an even number of hex digits",
            ));
        }
        // Exact capacity: pushing the decoded bytes never reallocates.
        let mut bytes = Zeroizing::new(Vec::with_capacity(digits.len() / 2));
        let (pairs, _) = digits.as_chunks::<2>();
        for &[high_digit, low_digit] in pairs {
            match (hex_value(high_digit), hex_value(low_digit)) {
                (Some(high), Some(low)) => bytes.push((high << 4) | low),
                _ => return Err(E::custom("secret field must contain only hex digits")),
            }
        }
        match String::from_utf8(std::mem::take(&mut *bytes)) {
            Ok(text) => Ok(Zeroizing::new(text)),
            Err(err) => {
                let mut raw = err.into_bytes();
                raw.zeroize();
                Err(E::custom("secret field is not valid UTF-8"))
            }
        }
    }

    fn hex_value(digit: u8) -> Option<u8> {
        match digit {
            b'0'..=b'9' => Some(digit - b'0'),
            b'a'..=b'f' => Some(digit - b'a' + 10),
            b'A'..=b'F' => Some(digit - b'A' + 10),
            _ => None,
        }
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum WireOp {
        Probe,
        Unlock,
        SetPassword,
        ChangePassword,
        DisablePassword,
    }

    /// Every field any request may carry, deserialized as a plain struct so each field is
    /// read straight from the JSON input in whatever order it appears. For optional fields
    /// the outer `Option` records presence, so a field sent as `null` on an op that does not
    /// use it is rejected rather than treated as absent.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WireRequest {
        op: WireOp,
        sg_device: String,
        #[serde(default, deserialize_with = "present")]
        password_hex: Option<Option<HexSecret>>,
        #[serde(default, deserialize_with = "present")]
        current_password_hex: Option<Option<HexSecret>>,
        #[serde(default, deserialize_with = "present")]
        new_password_hex: Option<Option<HexSecret>>,
        #[serde(default, deserialize_with = "present")]
        hint: Option<Option<String>>,
        #[serde(default, deserialize_with = "present")]
        hint_update: Option<Option<HintUpdate>>,
    }

    fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
    where
        D: Deserializer<'de>,
        T: Deserialize<'de>,
    {
        T::deserialize(deserializer).map(Some)
    }

    /// A required field must be present and not `null`.
    fn required<T>(value: Option<Option<T>>, name: &str) -> Result<T, String> {
        value
            .flatten()
            .ok_or_else(|| format!("missing or null field `{name}`"))
    }

    impl WireRequest {
        fn into_request(self) -> Result<HelperRequest, String> {
            let WireRequest {
                op,
                sg_device,
                password_hex,
                current_password_hex,
                new_password_hex,
                hint,
                hint_update,
            } = self;

            let allowed: &[&str] = match op {
                WireOp::Probe => &[],
                WireOp::Unlock => &["password_hex"],
                WireOp::SetPassword => &["new_password_hex", "hint"],
                WireOp::ChangePassword => {
                    &["current_password_hex", "new_password_hex", "hint_update"]
                }
                WireOp::DisablePassword => &["current_password_hex"],
            };
            let present = [
                ("password_hex", password_hex.is_some()),
                ("current_password_hex", current_password_hex.is_some()),
                ("new_password_hex", new_password_hex.is_some()),
                ("hint", hint.is_some()),
                ("hint_update", hint_update.is_some()),
            ];
            if let Some((name, _)) = present
                .iter()
                .find(|(name, is_present)| *is_present && !allowed.contains(name))
            {
                return Err(format!("field `{name}` is not valid for this op"));
            }

            Ok(match op {
                WireOp::Probe => HelperRequest::Probe { sg_device },
                WireOp::Unlock => HelperRequest::Unlock {
                    sg_device,
                    password: required(password_hex, "password_hex")?.0,
                },
                WireOp::SetPassword => HelperRequest::SetPassword {
                    sg_device,
                    new_password: required(new_password_hex, "new_password_hex")?.0,
                    hint: hint.flatten(),
                },
                WireOp::ChangePassword => HelperRequest::ChangePassword {
                    sg_device,
                    current_password: required(current_password_hex, "current_password_hex")?.0,
                    new_password: required(new_password_hex, "new_password_hex")?.0,
                    hint_update: required(hint_update, "hint_update")?,
                },
                WireOp::DisablePassword => HelperRequest::DisablePassword {
                    sg_device,
                    current_password: required(current_password_hex, "current_password_hex")?.0,
                },
            })
        }
    }

    impl<'de> Deserialize<'de> for HelperRequest {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            WireRequest::deserialize(deserializer)?
                .into_request()
                .map_err(de::Error::custom)
        }
    }
}

/// A typed request to `wd-unlocker-helper`, sent as one JSON object on its stdin.
///
/// Secret fields are hex-encoded on the wire (see the private `wire` module). Deserialize
/// requests only from an in-memory buffer (`serde_json::from_str` / `from_slice`), which lets
/// secrets be decoded without intermediate copies; stream deserializers are rejected.
#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperRequest {
    Probe {
        sg_device: String,
    },
    Unlock {
        sg_device: String,
        #[serde(rename = "password_hex", serialize_with = "wire::serialize_secret")]
        password: Zeroizing<String>,
    },
    SetPassword {
        sg_device: String,
        #[serde(rename = "new_password_hex", serialize_with = "wire::serialize_secret")]
        new_password: Zeroizing<String>,
        hint: Option<String>,
    },
    ChangePassword {
        sg_device: String,
        #[serde(
            rename = "current_password_hex",
            serialize_with = "wire::serialize_secret"
        )]
        current_password: Zeroizing<String>,
        #[serde(rename = "new_password_hex", serialize_with = "wire::serialize_secret")]
        new_password: Zeroizing<String>,
        hint_update: HintUpdate,
    },
    DisablePassword {
        sg_device: String,
        #[serde(
            rename = "current_password_hex",
            serialize_with = "wire::serialize_secret"
        )]
        current_password: Zeroizing<String>,
    },
}

impl fmt::Debug for HelperRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Probe { sg_device } => f
                .debug_struct("Probe")
                .field("sg_device", sg_device)
                .finish(),
            Self::Unlock { sg_device, .. } => f
                .debug_struct("Unlock")
                .field("sg_device", sg_device)
                .field("password", &"<redacted>")
                .finish(),
            Self::SetPassword {
                sg_device, hint, ..
            } => f
                .debug_struct("SetPassword")
                .field("sg_device", sg_device)
                .field("new_password", &"<redacted>")
                .field("has_hint", &hint.is_some())
                .finish(),
            Self::ChangePassword {
                sg_device,
                hint_update,
                ..
            } => {
                let hint_mode = match hint_update {
                    HintUpdate::Keep => "keep",
                    HintUpdate::Set(_) => "set",
                    HintUpdate::Clear => "clear",
                };
                f.debug_struct("ChangePassword")
                    .field("sg_device", sg_device)
                    .field("current_password", &"<redacted>")
                    .field("new_password", &"<redacted>")
                    .field("hint_mode", &hint_mode)
                    .finish()
            }
            Self::DisablePassword { sg_device, .. } => f
                .debug_struct("DisablePassword")
                .field("sg_device", sg_device)
                .field("current_password", &"<redacted>")
                .finish(),
        }
    }
}

impl HelperRequest {
    /// Validate request inputs that can be checked without touching a device (currently
    /// every password: non-empty and at most [`MAX_PASSWORD_BYTES`]).
    pub fn validate(&self) -> Result<(), HelperError> {
        let passwords: &[&Zeroizing<String>] = match self {
            Self::Probe { .. } => &[],
            Self::Unlock { password, .. } => &[password],
            Self::SetPassword { new_password, .. } => &[new_password],
            Self::ChangePassword {
                current_password,
                new_password,
                ..
            } => &[current_password, new_password],
            Self::DisablePassword {
                current_password, ..
            } => &[current_password],
        };
        for password in passwords {
            crate::protocol::validate_password_input(password)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    PermissionDeniedOpen,
    PermissionDeniedRawIo,
    DeviceNotFound,
    InvalidDevice,
    WrongPassword,
    UnlockBlocked,
    UnsupportedCipher,
    InvalidInput,
    PasswordAlreadySet,
    NoPasswordSet,
    DriveMustBeUnlocked,
    ProtocolError,
    HelperNotFound,
    HelperFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperError {
    pub kind: ErrorKind,
    pub message: String,
}

impl fmt::Display for HelperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for HelperError {}

impl From<ProtocolError> for HelperError {
    fn from(err: ProtocolError) -> Self {
        let kind = match &err {
            ProtocolError::PermissionDeniedOpen(_) => ErrorKind::PermissionDeniedOpen,
            ProtocolError::PermissionDeniedRawIo(_) => ErrorKind::PermissionDeniedRawIo,
            ProtocolError::DeviceNotFound(_) => ErrorKind::DeviceNotFound,
            ProtocolError::InvalidDevice(_) => ErrorKind::InvalidDevice,
            ProtocolError::WrongPassword { .. } => ErrorKind::WrongPassword,
            ProtocolError::UnlockBlocked => ErrorKind::UnlockBlocked,
            ProtocolError::UnsupportedCipher(_) => ErrorKind::UnsupportedCipher,
            ProtocolError::PasswordEmpty
            | ProtocolError::PasswordTooLong
            | ProtocolError::HintTooLong
            | ProtocolError::InvalidHint => ErrorKind::InvalidInput,
            ProtocolError::PasswordAlreadySet => ErrorKind::PasswordAlreadySet,
            ProtocolError::NoPasswordSet => ErrorKind::NoPasswordSet,
            ProtocolError::DriveMustBeUnlocked => ErrorKind::DriveMustBeUnlocked,
            _ => ErrorKind::ProtocolError,
        };
        Self {
            kind,
            message: err.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResult {
    pub status: SecurityStatus,
    pub cipher: CipherId,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HelperResponse {
    Probe(ProbeResult),
    Unlock { outcome: UnlockOutcome },
    SetPassword { outcome: SetPasswordOutcome },
    ChangePassword { outcome: ChangePasswordOutcome },
    DisablePassword { outcome: DisablePasswordOutcome },
    Error(HelperError),
}

pub fn find_helper_binary() -> Option<PathBuf> {
    // wd-core's own unit tests must never run a helper found on the machine: an installed
    // helper could answer in place of the code under test (masking regressions) or touch
    // real drives. With no helper, requests that reach `call_helper` fail with HelperNotFound.
    if cfg!(test) {
        return None;
    }
    if let Ok(custom) = std::env::var("WD_UNLOCKER_HELPER") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }

    for candidate in [
        "/usr/local/libexec/wd-unlocker-helper",
        "/usr/libexec/wd-unlocker-helper",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("wd-unlocker-helper");
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }

    None
}

struct BoundedVecWriter<'a> {
    buf: &'a mut Vec<u8>,
    limit: usize,
    overflowed: bool,
}

impl Write for BoundedVecWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let remaining = self.limit.saturating_sub(self.buf.len());
        if data.len() > remaining {
            self.overflowed = true;
            return Err(io::Error::other("buffer limit exceeded"));
        }
        debug_assert!(self.buf.len() + data.len() <= self.buf.capacity());
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serialize a request into a zeroizing buffer pre-allocated to [`MAX_HELPER_STDIN_BYTES`]
/// that never reallocates; oversized requests fail with [`ErrorKind::InvalidInput`].
pub fn serialize_request_bounded(
    request: &HelperRequest,
) -> Result<Zeroizing<Vec<u8>>, HelperError> {
    // Pre-allocate to the maximum allowed JSON size and write through BoundedVecWriter
    // so secret bytes can never trigger a heap reallocation leaving unzeroized copies.
    let mut payload = Zeroizing::new(Vec::with_capacity(MAX_HELPER_STDIN_BYTES));
    let mut writer = BoundedVecWriter {
        buf: &mut payload,
        limit: MAX_HELPER_STDIN_BYTES,
        overflowed: false,
    };
    if let Err(e) = serde_json::to_writer(&mut writer, request) {
        if writer.overflowed {
            return Err(HelperError {
                kind: ErrorKind::InvalidInput,
                message: "request exceeds maximum allowed size".to_string(),
            });
        }
        return Err(HelperError {
            kind: ErrorKind::HelperFailed,
            message: format!("failed to serialize helper request: {e}"),
        });
    }
    Ok(payload)
}

pub fn call_helper(request: &HelperRequest) -> Result<HelperResponse, HelperError> {
    // Serialize and validate size before locating/spawning the helper so oversized
    // requests fail fast with InvalidInput and never leak an un-reaped child process.
    let payload = serialize_request_bounded(request)?;

    let helper_path = find_helper_binary().ok_or_else(|| HelperError {
        kind: ErrorKind::HelperNotFound,
        message: "wd-unlocker-helper binary not found; run ./install.sh to install it".to_string(),
    })?;

    let mut child = Command::new(&helper_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .spawn()
        .map_err(|e| HelperError {
            kind: ErrorKind::HelperFailed,
            message: format!("failed to launch {}: {e}", helper_path.display()),
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&payload);
        let _ = stdin.flush();
    }
    // Zeroize and release serialized password immediately after closing stdin.
    drop(payload);

    let stdout_handle = child.stdout.take().map(|s| {
        std::thread::spawn(move || {
            let mut buf = String::new();
            let _ = s.take(MAX_HELPER_OUTPUT_BYTES).read_to_string(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|s| {
        std::thread::spawn(move || {
            let mut buf = String::new();
            let _ = s.take(MAX_HELPER_OUTPUT_BYTES).read_to_string(&mut buf);
            buf
        })
    });

    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => break,
            Ok(None) => {
                if start.elapsed() >= HELPER_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(HelperError {
                        kind: ErrorKind::HelperFailed,
                        message: "wd-unlocker-helper timed out waiting for device".to_string(),
                    });
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(HelperError {
                    kind: ErrorKind::HelperFailed,
                    message: format!("failed waiting for helper: {e}"),
                });
            }
        }
    }

    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    serde_json::from_str::<HelperResponse>(stdout.trim()).map_err(|e| {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else {
            e.to_string()
        };
        HelperError {
            kind: ErrorKind::HelperFailed,
            message: format!("invalid response from wd-unlocker-helper: {detail}"),
        }
    })
}

fn running_as_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn probe_drive(sg_device: &str) -> Result<ProbeResult, HelperError> {
    // When already running as root, talk to SgDevice directly instead of executing
    // any helper binary (avoids trusting WD_UNLOCKER_HELPER or sibling paths as root).
    if running_as_root() {
        let mut dev = SgDevice::open_wd_sg(sg_device)?;
        let (status, hint) = crate::protocol::probe(&mut dev)?;
        return Ok(ProbeResult {
            status: status.security_status,
            cipher: status.cipher_id,
            hint,
        });
    }

    let req = HelperRequest::Probe {
        sg_device: sg_device.to_string(),
    };
    match call_helper(&req)? {
        HelperResponse::Probe(res) => Ok(res),
        HelperResponse::Error(err) => Err(err),
        _ => Err(HelperError {
            kind: ErrorKind::HelperFailed,
            message: "unexpected response to probe request".to_string(),
        }),
    }
}

pub fn unlock_drive(
    sg_device: &str,
    password: Zeroizing<String>,
) -> Result<UnlockOutcome, HelperError> {
    crate::protocol::validate_password_input(&password)?;
    if running_as_root() {
        let mut dev = SgDevice::open_wd_sg(sg_device)?;
        let outcome = crate::protocol::unlock(&mut dev, &password)?;
        return Ok(outcome);
    }

    let req = HelperRequest::Unlock {
        sg_device: sg_device.to_string(),
        password,
    };
    match call_helper(&req)? {
        HelperResponse::Unlock { outcome } => Ok(outcome),
        HelperResponse::Error(err) => Err(err),
        _ => Err(HelperError {
            kind: ErrorKind::HelperFailed,
            message: "unexpected response to unlock request".to_string(),
        }),
    }
}

pub fn set_drive_password(
    sg_device: &str,
    new_password: Zeroizing<String>,
    hint: Option<String>,
) -> Result<SetPasswordOutcome, HelperError> {
    crate::protocol::validate_password_input(&new_password)?;
    if running_as_root() {
        let mut dev = SgDevice::open_wd_sg(sg_device)?;
        let outcome = crate::protocol::set_password(&mut dev, &new_password, hint.as_deref())?;
        return Ok(outcome);
    }

    let req = HelperRequest::SetPassword {
        sg_device: sg_device.to_string(),
        new_password,
        hint,
    };
    match call_helper(&req)? {
        HelperResponse::SetPassword { outcome } => Ok(outcome),
        HelperResponse::Error(err) => Err(err),
        _ => Err(HelperError {
            kind: ErrorKind::HelperFailed,
            message: "unexpected response to set_password request".to_string(),
        }),
    }
}

pub fn change_drive_password(
    sg_device: &str,
    current_password: Zeroizing<String>,
    new_password: Zeroizing<String>,
    hint_update: HintUpdate,
) -> Result<ChangePasswordOutcome, HelperError> {
    crate::protocol::validate_password_input(&current_password)?;
    crate::protocol::validate_password_input(&new_password)?;
    if running_as_root() {
        let mut dev = SgDevice::open_wd_sg(sg_device)?;
        let outcome = crate::protocol::change_password(
            &mut dev,
            &current_password,
            &new_password,
            &hint_update,
        )?;
        return Ok(outcome);
    }

    let req = HelperRequest::ChangePassword {
        sg_device: sg_device.to_string(),
        current_password,
        new_password,
        hint_update,
    };
    match call_helper(&req)? {
        HelperResponse::ChangePassword { outcome } => Ok(outcome),
        HelperResponse::Error(err) => Err(err),
        _ => Err(HelperError {
            kind: ErrorKind::HelperFailed,
            message: "unexpected response to change_password request".to_string(),
        }),
    }
}

pub fn disable_drive_password(
    sg_device: &str,
    current_password: Zeroizing<String>,
) -> Result<DisablePasswordOutcome, HelperError> {
    crate::protocol::validate_password_input(&current_password)?;
    if running_as_root() {
        let mut dev = SgDevice::open_wd_sg(sg_device)?;
        let outcome = crate::protocol::disable_password(&mut dev, &current_password)?;
        return Ok(outcome);
    }

    let req = HelperRequest::DisablePassword {
        sg_device: sg_device.to_string(),
        current_password,
    };
    match call_helper(&req)? {
        HelperResponse::DisablePassword { outcome } => Ok(outcome),
        HelperResponse::Error(err) => Err(err),
        _ => Err(HelperError {
            kind: ErrorKind::HelperFailed,
            message: "unexpected response to disable_password request".to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helper_request_debug_redacts_password() {
        let req = HelperRequest::Unlock {
            sg_device: "/dev/sg0".to_string(),
            password: Zeroizing::new("super-secret-pw".to_string()),
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("super-secret-pw"));
        assert!(dbg.contains("<redacted>"));

        let set_req = HelperRequest::SetPassword {
            sg_device: "/dev/sg0".to_string(),
            new_password: Zeroizing::new("brand-new-secret".to_string()),
            hint: Some("my hint".to_string()),
        };
        let set_dbg = format!("{set_req:?}");
        assert!(!set_dbg.contains("brand-new-secret"));
        assert!(!set_dbg.contains("my hint"));
        assert!(set_dbg.contains("<redacted>"));

        let chg_req = HelperRequest::ChangePassword {
            sg_device: "/dev/sg0".to_string(),
            current_password: Zeroizing::new("old-secret-pw".to_string()),
            new_password: Zeroizing::new("new-secret-pw".to_string()),
            hint_update: HintUpdate::Set("private-hint-text".to_string()),
        };
        let chg_dbg = format!("{chg_req:?}");
        assert!(!chg_dbg.contains("old-secret-pw"));
        assert!(!chg_dbg.contains("new-secret-pw"));
        assert!(!chg_dbg.contains("private-hint-text"));
        assert!(chg_dbg.contains("<redacted>"));
        assert!(chg_dbg.contains("set"));

        let dis_req = HelperRequest::DisablePassword {
            sg_device: "/dev/sg0".to_string(),
            current_password: Zeroizing::new("remove-lock-secret".to_string()),
        };
        let dis_dbg = format!("{dis_req:?}");
        assert!(!dis_dbg.contains("remove-lock-secret"));
        assert!(dis_dbg.contains("<redacted>"));
    }

    #[test]
    fn helper_request_json_round_trip_with_special_chars() {
        let raw_pw = "p$ss\"word`!\\ \n\t🔑 -n";
        let req = HelperRequest::Unlock {
            sg_device: "/dev/sg0".to_string(),
            password: Zeroizing::new(raw_pw.to_string()),
        };
        let json = serde_json::to_string(&req).unwrap();
        let parsed: HelperRequest = serde_json::from_str(&json).unwrap();
        match parsed {
            HelperRequest::Unlock {
                sg_device,
                password,
            } => {
                assert_eq!(sg_device, "/dev/sg0");
                assert_eq!(password.as_str(), raw_pw);
            }
            _ => panic!("expected Unlock"),
        }

        let probe_json = r#"{"op":"probe","sg_device":"/dev/sg1"}"#;
        let parsed_probe: HelperRequest = serde_json::from_str(probe_json).unwrap();
        assert!(matches!(
            parsed_probe,
            HelperRequest::Probe { sg_device } if sg_device == "/dev/sg1"
        ));
    }

    fn hex(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn helper_request_wire_format_hex_encodes_secrets() {
        let raw_pw = "p\"\\ \u{1F511}";
        let req = HelperRequest::ChangePassword {
            sg_device: "/dev/sg0".to_string(),
            current_password: Zeroizing::new(raw_pw.to_string()),
            new_password: Zeroizing::new("new".to_string()),
            hint_update: HintUpdate::Keep,
        };
        let json = String::from_utf8(serialize_request_bounded(&req).unwrap().to_vec()).unwrap();
        assert_eq!(
            json,
            format!(
                r#"{{"op":"change_password","sg_device":"/dev/sg0","current_password_hex":"{}","new_password_hex":"{}","hint_update":{{"mode":"keep"}}}}"#,
                hex(raw_pw),
                hex("new")
            )
        );
        assert!(
            !json.contains('\\'),
            "secret fields must never need JSON escapes"
        );
    }

    #[test]
    fn helper_request_parses_secrets_in_any_field_order() {
        let json = format!(
            r#"{{"password_hex":"{}","sg_device":"/dev/sg0","op":"unlock"}}"#,
            hex("ab\"c")
        );
        match serde_json::from_str::<HelperRequest>(&json).unwrap() {
            HelperRequest::Unlock {
                sg_device,
                password,
            } => {
                assert_eq!(sg_device, "/dev/sg0");
                assert_eq!(password.as_str(), "ab\"c");
            }
            other => panic!("expected Unlock, got {other:?}"),
        }

        let set_json = format!(
            r#"{{"hint":null,"new_password_hex":"{}","op":"set_password","sg_device":"/dev/sg2"}}"#,
            hex("pw")
        );
        assert!(matches!(
            serde_json::from_str::<HelperRequest>(&set_json).unwrap(),
            HelperRequest::SetPassword { new_password, hint: None, .. } if new_password.as_str() == "pw"
        ));
    }

    #[test]
    fn helper_request_rejects_non_hex_or_escaped_secrets_without_echoing_them() {
        for (password_field, why) in [
            (r#""s3cr3t-value""#, "plaintext instead of hex"),
            (r#""\u0036\u0031""#, "JSON escapes inside the hex string"),
            (r#""616""#, "odd-length hex"),
            (r#""zz""#, "non-hex digits"),
            (r#""ff""#, "hex that is not UTF-8"),
            ("1234", "number instead of string"),
        ] {
            let json = format!(
                r#"{{"op":"unlock","sg_device":"/dev/sg0","password_hex":{password_field}}}"#
            );
            let err = match serde_json::from_str::<HelperRequest>(&json) {
                Ok(req) => panic!("{why}: accepted as {req:?}"),
                Err(err) => err.to_string(),
            };
            assert!(
                !err.contains("s3cr3t"),
                "{why}: error echoed the secret: {err}"
            );
        }
    }

    #[test]
    fn helper_request_rejects_unknown_missing_misplaced_and_duplicate_fields() {
        let pw = hex("pw");
        for (json, why) in [
            (
                r#"{"op":"probe","sg_device":"/dev/sg0","extra":1}"#.to_string(),
                "unknown field",
            ),
            (
                format!(r#"{{"op":"probe","sg_device":"/dev/sg0","password_hex":"{pw}"}}"#),
                "password on probe",
            ),
            (
                format!(
                    r#"{{"op":"unlock","sg_device":"/dev/sg0","password_hex":"{pw}","hint":null}}"#
                ),
                "hint on unlock",
            ),
            (
                r#"{"op":"unlock","sg_device":"/dev/sg0"}"#.to_string(),
                "missing password",
            ),
            (
                format!(
                    r#"{{"op":"change_password","sg_device":"/dev/sg0","current_password_hex":"{pw}","new_password_hex":"{pw}"}}"#
                ),
                "missing hint_update",
            ),
            (
                format!(r#"{{"op":"unlock","password_hex":"{pw}"}}"#),
                "missing sg_device",
            ),
            (
                format!(
                    r#"{{"op":"unlock","sg_device":"/dev/sg0","password_hex":"{pw}","password_hex":"{pw}"}}"#
                ),
                "duplicate password",
            ),
            (
                r#"{"op":"format_drive","sg_device":"/dev/sg0"}"#.to_string(),
                "unknown op",
            ),
            (
                r#"{"op":"unlock","sg_device":"/dev/sg0","password":"hunter2"}"#.to_string(),
                "legacy plaintext password field",
            ),
            (
                r#"{"op":"probe","sg_device":"/dev/sg0","password_hex":null}"#.to_string(),
                "null password_hex on probe",
            ),
            (
                format!(
                    r#"{{"op":"unlock","sg_device":"/dev/sg0","password_hex":"{pw}","hint_update":null}}"#
                ),
                "null hint_update on unlock",
            ),
            (
                format!(
                    r#"{{"op":"disable_password","sg_device":"/dev/sg0","current_password_hex":"{pw}","new_password_hex":null}}"#
                ),
                "null new_password_hex on disable_password",
            ),
            (
                r#"{"op":"unlock","sg_device":"/dev/sg0","password_hex":null}"#.to_string(),
                "null required password_hex",
            ),
            (
                format!(
                    r#"{{"op":"change_password","sg_device":"/dev/sg0","current_password_hex":"{pw}","new_password_hex":"{pw}","hint_update":null}}"#
                ),
                "null required hint_update",
            ),
            (
                format!(r#"{{"op":"unlock","sg_device":"/dev/sg0","password":"{pw}"}}"#),
                "hex under the legacy field name",
            ),
        ] {
            if let Ok(req) = serde_json::from_str::<HelperRequest>(&json) {
                panic!("{why}: accepted as {req:?}");
            }
        }
    }

    #[test]
    fn helper_request_null_field_errors_name_the_field() {
        let pw = hex("pw");
        for (json, expected) in [
            (
                format!(
                    r#"{{"op":"unlock","sg_device":"/dev/sg0","password_hex":"{pw}","current_password_hex":null}}"#
                ),
                "field `current_password_hex` is not valid for this op",
            ),
            (
                r#"{"op":"probe","sg_device":"/dev/sg0","new_password_hex":null}"#.to_string(),
                "field `new_password_hex` is not valid for this op",
            ),
            (
                r#"{"op":"unlock","sg_device":"/dev/sg0","password_hex":null}"#.to_string(),
                "missing or null field `password_hex`",
            ),
        ] {
            let err = serde_json::from_str::<HelperRequest>(&json)
                .unwrap_err()
                .to_string();
            assert!(err.contains(expected), "{json}: {err}");
        }

        // `hint` is optional for set_password: omitted entirely is the same as null.
        let set_json =
            format!(r#"{{"op":"set_password","sg_device":"/dev/sg0","new_password_hex":"{pw}"}}"#);
        assert!(matches!(
            serde_json::from_str::<HelperRequest>(&set_json).unwrap(),
            HelperRequest::SetPassword { hint: None, .. }
        ));
    }

    #[test]
    fn helper_response_json_round_trip() {
        let err_resp = HelperResponse::Error(HelperError {
            kind: ErrorKind::InvalidDevice,
            message: "bad device".to_string(),
        });
        let json = serde_json::to_string(&err_resp).unwrap();
        assert!(json.contains(r#""kind":"invalid_device""#));
        let back: HelperResponse = serde_json::from_str(&json).unwrap();
        assert_eq!(back, err_resp);

        let probe_resp = HelperResponse::Probe(ProbeResult {
            status: SecurityStatus::Locked,
            cipher: CipherId::Aes256Xts,
            hint: Some("pet name".to_string()),
        });
        let pjson = serde_json::to_string(&probe_resp).unwrap();
        let pback: HelperResponse = serde_json::from_str(&pjson).unwrap();
        assert_eq!(pback, probe_resp);

        let unlock_resp = HelperResponse::Unlock {
            outcome: UnlockOutcome::Unlocked,
        };
        let ujson = serde_json::to_string(&unlock_resp).unwrap();
        let uback: HelperResponse = serde_json::from_str(&ujson).unwrap();
        assert_eq!(uback, unlock_resp);

        let set_req = HelperRequest::SetPassword {
            sg_device: "/dev/sg2".to_string(),
            new_password: Zeroizing::new("p@ss!\"\\ \t🔑".to_string()),
            hint: Some("favorite peak".to_string()),
        };
        let sjson = serde_json::to_string(&set_req).unwrap();
        let sparsed: HelperRequest = serde_json::from_str(&sjson).unwrap();
        match sparsed {
            HelperRequest::SetPassword {
                sg_device,
                new_password,
                hint,
            } => {
                assert_eq!(sg_device, "/dev/sg2");
                assert_eq!(new_password.as_str(), "p@ss!\"\\ \t🔑");
                assert_eq!(hint.as_deref(), Some("favorite peak"));
            }
            _ => panic!("expected SetPassword"),
        }

        let set_resp = HelperResponse::SetPassword {
            outcome: SetPasswordOutcome::PasswordSet,
        };
        let srjson = serde_json::to_string(&set_resp).unwrap();
        let srback: HelperResponse = serde_json::from_str(&srjson).unwrap();
        assert_eq!(srback, set_resp);

        let chg_req = HelperRequest::ChangePassword {
            sg_device: "/dev/sg3".to_string(),
            current_password: Zeroizing::new("old!\"\\".to_string()),
            new_password: Zeroizing::new("new!🔑".to_string()),
            hint_update: HintUpdate::Set("new hint".to_string()),
        };
        let cjson = serde_json::to_string(&chg_req).unwrap();
        let cparsed: HelperRequest = serde_json::from_str(&cjson).unwrap();
        match cparsed {
            HelperRequest::ChangePassword {
                sg_device,
                current_password,
                new_password,
                hint_update,
            } => {
                assert_eq!(sg_device, "/dev/sg3");
                assert_eq!(current_password.as_str(), "old!\"\\");
                assert_eq!(new_password.as_str(), "new!🔑");
                assert_eq!(hint_update, HintUpdate::Set("new hint".to_string()));
            }
            _ => panic!("expected ChangePassword"),
        }

        for hu in [HintUpdate::Keep, HintUpdate::Clear] {
            let req = HelperRequest::ChangePassword {
                sg_device: "/dev/sg3".to_string(),
                current_password: Zeroizing::new("a".to_string()),
                new_password: Zeroizing::new("b".to_string()),
                hint_update: hu.clone(),
            };
            let j = serde_json::to_string(&req).unwrap();
            let back: HelperRequest = serde_json::from_str(&j).unwrap();
            assert!(matches!(
                back,
                HelperRequest::ChangePassword { hint_update, .. } if hint_update == hu
            ));
        }

        let chg_resp = HelperResponse::ChangePassword {
            outcome: ChangePasswordOutcome {
                hint_warning: Some("hint write failed".to_string()),
            },
        };
        let crjson = serde_json::to_string(&chg_resp).unwrap();
        let crback: HelperResponse = serde_json::from_str(&crjson).unwrap();
        assert_eq!(crback, chg_resp);

        let dis_req = HelperRequest::DisablePassword {
            sg_device: "/dev/sg4".to_string(),
            current_password: Zeroizing::new("cur!\"\\🔑".to_string()),
        };
        let djson = serde_json::to_string(&dis_req).unwrap();
        let dparsed: HelperRequest = serde_json::from_str(&djson).unwrap();
        match dparsed {
            HelperRequest::DisablePassword {
                sg_device,
                current_password,
            } => {
                assert_eq!(sg_device, "/dev/sg4");
                assert_eq!(current_password.as_str(), "cur!\"\\🔑");
            }
            _ => panic!("expected DisablePassword"),
        }

        for outcome in [
            DisablePasswordOutcome::Disabled { hint_warning: None },
            DisablePasswordOutcome::Disabled {
                hint_warning: Some("hint clear failed".to_string()),
            },
            DisablePasswordOutcome::AlreadyDisabled,
        ] {
            let resp = HelperResponse::DisablePassword { outcome };
            let rjson = serde_json::to_string(&resp).unwrap();
            let rback: HelperResponse = serde_json::from_str(&rjson).unwrap();
            assert_eq!(rback, resp);
        }
    }

    #[test]
    fn worst_case_escaped_requests_fit_within_helper_stdin_limit() {
        use crate::protocol::MAX_HINT_UTF16_UNITS;

        // Passwords are hex-encoded (2x) whatever their content; a control-byte hint is the
        // worst case for JSON escaping (6x per character).
        let worst_pw = "\x01".repeat(MAX_PASSWORD_BYTES);
        let worst_hint = "\x01".repeat(MAX_HINT_UTF16_UNITS);
        let sg = "/dev/sg4294967295".to_string();

        let requests = [
            HelperRequest::Unlock {
                sg_device: sg.clone(),
                password: Zeroizing::new(worst_pw.clone()),
            },
            HelperRequest::SetPassword {
                sg_device: sg.clone(),
                new_password: Zeroizing::new(worst_pw.clone()),
                hint: Some(worst_hint.clone()),
            },
            HelperRequest::ChangePassword {
                sg_device: sg.clone(),
                current_password: Zeroizing::new(worst_pw.clone()),
                new_password: Zeroizing::new(worst_pw.clone()),
                hint_update: HintUpdate::Set(worst_hint),
            },
            HelperRequest::DisablePassword {
                sg_device: sg,
                current_password: Zeroizing::new(worst_pw),
            },
        ];

        for req in &requests {
            let encoded = serde_json::to_string(req).unwrap();
            assert!(
                encoded.len() <= MAX_HELPER_STDIN_BYTES,
                "serialized request ({} bytes) exceeded MAX_HELPER_STDIN_BYTES ({MAX_HELPER_STDIN_BYTES})",
                encoded.len()
            );
        }
    }

    #[test]
    fn call_helper_rejects_oversized_request_before_spawning() {
        let oversized = HelperRequest::Unlock {
            sg_device: "/dev/sg0".to_string(),
            password: Zeroizing::new("a".repeat(MAX_HELPER_STDIN_BYTES + 1)),
        };
        let err = call_helper(&oversized).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidInput);
        assert!(err.message.contains("exceeds maximum allowed size"));
    }

    #[test]
    fn drive_ops_reject_empty_passwords_before_device_access() {
        // Nonexistent node: without the upfront check these calls fall through to the helper
        // or device layer (HelperNotFound on CI, or a device error) instead of InvalidInput.
        let sg = "/dev/sg4294967295";
        let empty = || Zeroizing::new(String::new());
        let ok = || Zeroizing::new("pw".to_string());

        let errors = [
            unlock_drive(sg, empty()).unwrap_err(),
            set_drive_password(sg, empty(), None).unwrap_err(),
            change_drive_password(sg, empty(), ok(), HintUpdate::Keep).unwrap_err(),
            change_drive_password(sg, ok(), empty(), HintUpdate::Keep).unwrap_err(),
            disable_drive_password(sg, empty()).unwrap_err(),
        ];
        for err in errors {
            assert_eq!(err.kind, ErrorKind::InvalidInput, "{err:?}");
            assert!(err.message.contains("cannot be empty"), "{err:?}");
        }
    }

    #[test]
    fn drive_ops_reject_oversized_passwords_before_device_access() {
        // Nonexistent node, and `find_helper_binary` finds no helper under `cfg(test)`: without
        // the upfront length check these calls fall through to HelperNotFound (or, as root, to a
        // device error) instead of InvalidInput, whatever helper is installed on the machine.
        let sg = "/dev/sg4294967295";
        let over = || Zeroizing::new("a".repeat(MAX_PASSWORD_BYTES + 1));
        let ok = || Zeroizing::new("pw".to_string());

        let errors = [
            unlock_drive(sg, over()).unwrap_err(),
            set_drive_password(sg, over(), None).unwrap_err(),
            change_drive_password(sg, over(), ok(), HintUpdate::Keep).unwrap_err(),
            change_drive_password(sg, ok(), over(), HintUpdate::Keep).unwrap_err(),
            disable_drive_password(sg, over()).unwrap_err(),
        ];
        for err in errors {
            assert_eq!(err.kind, ErrorKind::InvalidInput, "{err:?}");
            assert!(
                err.message.contains(&MAX_PASSWORD_BYTES.to_string()),
                "{err:?}"
            );
        }
    }

    #[test]
    fn serialize_request_bounded_never_reallocates() {
        let worst_pw = "\x01".repeat(MAX_PASSWORD_BYTES);
        let req = HelperRequest::ChangePassword {
            sg_device: "/dev/sg0".to_string(),
            current_password: Zeroizing::new(worst_pw.clone()),
            new_password: Zeroizing::new(worst_pw),
            hint_update: HintUpdate::Keep,
        };
        let buf = serialize_request_bounded(&req).unwrap();
        assert_eq!(buf.capacity(), MAX_HELPER_STDIN_BYTES);
        assert!(buf.len() <= MAX_HELPER_STDIN_BYTES);

        // Exact boundary: serialized length == MAX_HELPER_STDIN_BYTES fits without reallocating,
        // while serialized length == MAX_HELPER_STDIN_BYTES + 1 fails with InvalidInput.
        // Each password byte is two hex digits on the wire, so sg_device absorbs the parity.
        let unlock = |sg_device: &str, pw_len: usize| HelperRequest::Unlock {
            sg_device: sg_device.to_string(),
            password: Zeroizing::new("a".repeat(pw_len)),
        };
        let mut sg_device = "/dev/sg0".to_string();
        let mut envelope_len = serde_json::to_string(&unlock(&sg_device, 0)).unwrap().len();
        if !(MAX_HELPER_STDIN_BYTES - envelope_len).is_multiple_of(2) {
            sg_device.push('0');
            envelope_len += 1;
        }
        let exact_pw_len = (MAX_HELPER_STDIN_BYTES - envelope_len) / 2;

        let exact_buf = serialize_request_bounded(&unlock(&sg_device, exact_pw_len)).unwrap();
        assert_eq!(exact_buf.len(), MAX_HELPER_STDIN_BYTES);
        assert_eq!(exact_buf.capacity(), MAX_HELPER_STDIN_BYTES);

        sg_device.push('0');
        let over_req = unlock(&sg_device, exact_pw_len);
        let err = serialize_request_bounded(&over_req).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidInput);
        assert!(err.message.contains("exceeds maximum allowed size"));
    }
}
