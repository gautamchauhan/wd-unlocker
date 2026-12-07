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
/// Sized to accommodate two `MAX_PASSWORD_BYTES` passwords plus a maximum-length
/// hint even under worst-case 6x JSON `\u00XX` escaping and envelope framing.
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

mod serde_zeroizing_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(val: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(val.as_str())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum HelperRequest {
    Probe {
        sg_device: String,
    },
    Unlock {
        sg_device: String,
        #[serde(with = "serde_zeroizing_string")]
        password: Zeroizing<String>,
    },
    SetPassword {
        sg_device: String,
        #[serde(with = "serde_zeroizing_string")]
        new_password: Zeroizing<String>,
        hint: Option<String>,
    },
    ChangePassword {
        sg_device: String,
        #[serde(with = "serde_zeroizing_string")]
        current_password: Zeroizing<String>,
        #[serde(with = "serde_zeroizing_string")]
        new_password: Zeroizing<String>,
        hint_update: HintUpdate,
    },
    DisablePassword {
        sg_device: String,
        #[serde(with = "serde_zeroizing_string")]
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
    /// every password against [`MAX_PASSWORD_BYTES`]).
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
            crate::protocol::validate_password_length(password)?;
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

fn serialize_request_bounded(request: &HelperRequest) -> Result<Zeroizing<Vec<u8>>, HelperError> {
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
    crate::protocol::validate_password_length(&password)?;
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
    crate::protocol::validate_password_length(&new_password)?;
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
    crate::protocol::validate_password_length(&current_password)?;
    crate::protocol::validate_password_length(&new_password)?;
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
    crate::protocol::validate_password_length(&current_password)?;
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

        // Control byte 0x01 expands 6x ("\u0001") in JSON — worst possible serde_json expansion.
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
    fn drive_ops_reject_oversized_passwords_before_device_access() {
        // Nonexistent node: without the upfront length check these calls fall through to the
        // helper or device layer (HelperNotFound on CI, where no helper is installed, or a
        // device error) instead of InvalidInput. A locally installed helper that already
        // includes this fix would also answer InvalidInput, so CI is the authoritative run.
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
        let empty_unlock = HelperRequest::Unlock {
            sg_device: "/dev/sg0".to_string(),
            password: Zeroizing::new(String::new()),
        };
        let envelope_len = serde_json::to_string(&empty_unlock).unwrap().len();
        let exact_pw_len = MAX_HELPER_STDIN_BYTES - envelope_len;

        let exact_req = HelperRequest::Unlock {
            sg_device: "/dev/sg0".to_string(),
            password: Zeroizing::new("a".repeat(exact_pw_len)),
        };
        let exact_buf = serialize_request_bounded(&exact_req).unwrap();
        assert_eq!(exact_buf.len(), MAX_HELPER_STDIN_BYTES);
        assert_eq!(exact_buf.capacity(), MAX_HELPER_STDIN_BYTES);

        let over_req = HelperRequest::Unlock {
            sg_device: "/dev/sg0".to_string(),
            password: Zeroizing::new("a".repeat(exact_pw_len + 1)),
        };
        let err = serialize_request_bounded(&over_req).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidInput);
        assert!(err.message.contains("exceeds maximum allowed size"));
    }
}
