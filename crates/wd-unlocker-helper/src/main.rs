use std::io::{self, Read};
use std::process::ExitCode;

use wd_core::ipc::{
    ErrorKind, HelperError, HelperRequest, HelperResponse, ProbeResult, UnbufferedStdin,
    MAX_HELPER_STDIN_BYTES,
};
use wd_core::protocol;
use wd_core::sg::SgDevice;
use zeroize::{Zeroize, Zeroizing};

fn handle_request(req: HelperRequest) -> HelperResponse {
    // Reject invalid input (e.g. oversized passwords) before opening any device.
    if let Err(err) = req.validate() {
        return HelperResponse::Error(err);
    }
    match req {
        HelperRequest::Probe { sg_device } => match SgDevice::open_wd_sg(&sg_device) {
            Ok(mut dev) => match protocol::probe(&mut dev) {
                Ok((status, hint)) => HelperResponse::Probe(ProbeResult {
                    status: status.security_status,
                    cipher: status.cipher_id,
                    hint,
                }),
                Err(err) => HelperResponse::Error(HelperError::from(err)),
            },
            Err(err) => HelperResponse::Error(HelperError::from(err)),
        },
        HelperRequest::Unlock {
            sg_device,
            password,
        } => match SgDevice::open_wd_sg(&sg_device) {
            Ok(mut dev) => match protocol::unlock(&mut dev, &password) {
                Ok(outcome) => HelperResponse::Unlock { outcome },
                Err(err) => HelperResponse::Error(HelperError::from(err)),
            },
            Err(err) => HelperResponse::Error(HelperError::from(err)),
        },
        HelperRequest::SetPassword {
            sg_device,
            new_password,
            hint,
        } => match SgDevice::open_wd_sg(&sg_device) {
            Ok(mut dev) => {
                match protocol::set_password(&mut dev, &new_password, hint.as_deref()) {
                    Ok(outcome) => HelperResponse::SetPassword { outcome },
                    Err(err) => HelperResponse::Error(HelperError::from(err)),
                }
            }
            Err(err) => HelperResponse::Error(HelperError::from(err)),
        },
        HelperRequest::ChangePassword {
            sg_device,
            current_password,
            new_password,
            hint_update,
        } => match SgDevice::open_wd_sg(&sg_device) {
            Ok(mut dev) => match protocol::change_password(
                &mut dev,
                &current_password,
                &new_password,
                &hint_update,
            ) {
                Ok(outcome) => HelperResponse::ChangePassword { outcome },
                Err(err) => HelperResponse::Error(HelperError::from(err)),
            },
            Err(err) => HelperResponse::Error(HelperError::from(err)),
        },
        HelperRequest::DisablePassword {
            sg_device,
            current_password,
        } => match SgDevice::open_wd_sg(&sg_device) {
            Ok(mut dev) => match protocol::disable_password(&mut dev, &current_password) {
                Ok(outcome) => HelperResponse::DisablePassword { outcome },
                Err(err) => HelperResponse::Error(HelperError::from(err)),
            },
            Err(err) => HelperResponse::Error(HelperError::from(err)),
        },
    }
}

fn read_bounded_utf8_from_reader<R: Read>(reader: &mut R) -> Result<Zeroizing<String>, HelperError> {
    // Pre-allocate a fixed-size buffer and read directly into slices (avoiding Read::read_to_end,
    // which calls Vec::reserve(32) near capacity and can reallocate without zeroizing old memory).
    let mut raw = Zeroizing::new(vec![0u8; MAX_HELPER_STDIN_BYTES + 1]);
    let mut total = 0usize;
    while total < raw.len() {
        match reader.read(&mut raw[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(HelperError {
                    kind: ErrorKind::HelperFailed,
                    message: format!("failed reading request from stdin: {e}"),
                });
            }
        }
    }

    if total > MAX_HELPER_STDIN_BYTES {
        return Err(HelperError {
            kind: ErrorKind::InvalidInput,
            message: "request exceeds maximum allowed size".to_string(),
        });
    }

    raw.truncate(total);
    let text = Zeroizing::new(
        String::from_utf8(std::mem::take(&mut *raw)).map_err(|e| {
            let mut bad_bytes = e.into_bytes();
            bad_bytes.zeroize();
            HelperError {
                kind: ErrorKind::HelperFailed,
                message: "request on stdin is not valid UTF-8".to_string(),
            }
        })?,
    );
    Ok(text)
}

fn read_request_from_reader<R: Read>(reader: &mut R) -> Result<HelperRequest, HelperError> {
    let text = read_bounded_utf8_from_reader(reader)?;
    // Parse from the zeroizing in-memory buffer (never a stream): HelperRequest decodes its
    // hex-encoded secrets as zero-copy borrows of `text` straight into Zeroizing storage.
    serde_json::from_str::<HelperRequest>(text.trim()).map_err(|e| HelperError {
        kind: ErrorKind::HelperFailed,
        message: format!("invalid JSON request: {e}"),
    })
}

fn read_request_from_stdin() -> Result<HelperRequest, HelperError> {
    let mut stdin = UnbufferedStdin::open();
    read_request_from_reader(&mut stdin)
}

fn main() -> ExitCode {
    let response = match read_request_from_stdin() {
        Ok(req) => handle_request(req),
        Err(err) => HelperResponse::Error(err),
    };

    let is_error = matches!(response, HelperResponse::Error(_));
    match serde_json::to_string(&response) {
        Ok(line) => println!("{line}"),
        Err(e) => {
            let fallback = HelperResponse::Error(HelperError {
                kind: ErrorKind::HelperFailed,
                message: format!("serialization error: {e}"),
            });
            println!(
                "{}",
                serde_json::to_string(&fallback).unwrap_or_else(|_| {
                    r#"{"error":{"kind":"helper_failed","message":"serialization error"}}"#
                        .to_string()
                })
            );
            return ExitCode::FAILURE;
        }
    }

    if is_error {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use wd_core::ipc::MAX_PASSWORD_BYTES;
    use wd_core::protocol::{HintUpdate, MAX_HINT_UTF16_UNITS};

    #[test]
    fn handle_request_rejects_empty_passwords_before_opening_device() {
        let sg = || "/dev/sg4294967295".to_string();
        let empty = || Zeroizing::new(String::new());
        let ok = || Zeroizing::new("pw".to_string());

        let requests = [
            HelperRequest::Unlock {
                sg_device: sg(),
                password: empty(),
            },
            HelperRequest::SetPassword {
                sg_device: sg(),
                new_password: empty(),
                hint: None,
            },
            HelperRequest::ChangePassword {
                sg_device: sg(),
                current_password: empty(),
                new_password: ok(),
                hint_update: HintUpdate::Keep,
            },
            HelperRequest::ChangePassword {
                sg_device: sg(),
                current_password: ok(),
                new_password: empty(),
                hint_update: HintUpdate::Keep,
            },
            HelperRequest::DisablePassword {
                sg_device: sg(),
                current_password: empty(),
            },
        ];
        for req in requests {
            match handle_request(req) {
                HelperResponse::Error(err) => {
                    assert_eq!(err.kind, ErrorKind::InvalidInput, "{err:?}")
                }
                other => panic!("expected InvalidInput error, got {other:?}"),
            }
        }
    }

    #[test]
    fn handle_request_rejects_oversized_passwords_before_opening_device() {
        // Nonexistent node: without upfront validation the helper would fail on the device
        // instead of rejecting the oversized password.
        let sg = || "/dev/sg4294967295".to_string();
        let over = || Zeroizing::new("a".repeat(MAX_PASSWORD_BYTES + 1));
        let ok = || Zeroizing::new("pw".to_string());

        let requests = [
            HelperRequest::Unlock {
                sg_device: sg(),
                password: over(),
            },
            HelperRequest::SetPassword {
                sg_device: sg(),
                new_password: over(),
                hint: None,
            },
            HelperRequest::ChangePassword {
                sg_device: sg(),
                current_password: over(),
                new_password: ok(),
                hint_update: HintUpdate::Keep,
            },
            HelperRequest::ChangePassword {
                sg_device: sg(),
                current_password: ok(),
                new_password: over(),
                hint_update: HintUpdate::Keep,
            },
            HelperRequest::DisablePassword {
                sg_device: sg(),
                current_password: over(),
            },
        ];
        for req in requests {
            match handle_request(req) {
                HelperResponse::Error(err) => {
                    assert_eq!(err.kind, ErrorKind::InvalidInput, "{err:?}")
                }
                other => panic!("expected InvalidInput error, got {other:?}"),
            }
        }
    }

    #[test]
    fn read_request_accepts_worst_case_change_password_within_limit() {
        let worst_pw = "\x01".repeat(MAX_PASSWORD_BYTES);
        let worst_hint = "\x01".repeat(MAX_HINT_UTF16_UNITS);
        let req = HelperRequest::ChangePassword {
            sg_device: "/dev/sg0".to_string(),
            current_password: Zeroizing::new(worst_pw.clone()),
            new_password: Zeroizing::new(worst_pw.clone()),
            hint_update: HintUpdate::Set(worst_hint.clone()),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.len() <= MAX_HELPER_STDIN_BYTES);

        let mut cursor = Cursor::new(json.as_bytes());
        let parsed = read_request_from_reader(&mut cursor).unwrap();
        match parsed {
            HelperRequest::ChangePassword {
                sg_device,
                current_password,
                new_password,
                hint_update,
            } => {
                assert_eq!(sg_device, "/dev/sg0");
                assert_eq!(current_password.as_str(), worst_pw);
                assert_eq!(new_password.as_str(), worst_pw);
                assert_eq!(hint_update, HintUpdate::Set(worst_hint));
            }
            _ => panic!("expected ChangePassword"),
        }
    }

    #[test]
    fn read_request_rejects_oversized_invalid_utf8_and_malformed_json() {
        let oversized = vec![b' '; MAX_HELPER_STDIN_BYTES + 1];
        let mut cur_over = Cursor::new(oversized.as_slice());
        let err = read_request_from_reader(&mut cur_over).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidInput);
        assert!(err.message.contains("exceeds maximum allowed size"));

        let bad_utf8 = [0xFFu8, 0xFE, 0xFD];
        let mut cur_utf8 = Cursor::new(bad_utf8.as_slice());
        let err_utf8 = read_request_from_reader(&mut cur_utf8).unwrap_err();
        assert_eq!(err_utf8.kind, ErrorKind::HelperFailed);
        assert!(err_utf8.message.contains("UTF-8"));

        let mut cur_json = Cursor::new(b"{not valid json".as_slice());
        let err_json = read_request_from_reader(&mut cur_json).unwrap_err();
        assert_eq!(err_json.kind, ErrorKind::HelperFailed);
        assert!(err_json.message.contains("invalid JSON"));
    }

    struct OneByteReader<'a>(&'a [u8]);

    impl Read for OneByteReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.0[0];
            self.0 = &self.0[1..];
            Ok(1)
        }
    }

    #[test]
    fn read_bounded_utf8_never_reallocates_near_or_at_limit() {
        for size in [
            MAX_HELPER_STDIN_BYTES - 16,
            MAX_HELPER_STDIN_BYTES - 1,
            MAX_HELPER_STDIN_BYTES,
        ] {
            let data = vec![b'x'; size];
            let mut reader = OneByteReader(&data);
            let text = read_bounded_utf8_from_reader(&mut reader).unwrap();
            assert_eq!(text.len(), size);
            assert_eq!(text.capacity(), MAX_HELPER_STDIN_BYTES + 1);
        }

        // Exact MAX_HELPER_STDIN_BYTES valid JSON request parses cleanly via chunked reads
        let base = r#"{"op":"probe","sg_device":"/dev/sg0"}"#;
        let padded = format!("{base}{}", " ".repeat(MAX_HELPER_STDIN_BYTES - base.len()));
        assert_eq!(padded.len(), MAX_HELPER_STDIN_BYTES);
        let mut reader = OneByteReader(padded.as_bytes());
        let parsed = read_request_from_reader(&mut reader).unwrap();
        assert!(matches!(
            parsed,
            HelperRequest::Probe { sg_device } if sg_device == "/dev/sg0"
        ));
    }
}

#[cfg(test)]
mod residue_tests;
