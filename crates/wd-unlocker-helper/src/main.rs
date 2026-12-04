use std::io::{self, Read};
use std::process::ExitCode;

use wd_core::ipc::{ErrorKind, HelperError, HelperRequest, HelperResponse, ProbeResult};
use wd_core::protocol;
use wd_core::sg::SgDevice;
use zeroize::{Zeroize, Zeroizing};

const MAX_STDIN_BYTES: usize = 16 * 1024;

fn handle_request(req: HelperRequest) -> HelperResponse {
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

fn read_request_from_stdin() -> Result<HelperRequest, HelperError> {
    let mut raw = Zeroizing::new(Vec::new());
    let stdin = io::stdin();
    stdin
        .lock()
        .take((MAX_STDIN_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| HelperError {
            kind: ErrorKind::HelperFailed,
            message: format!("failed reading request from stdin: {e}"),
        })?;

    if raw.len() > MAX_STDIN_BYTES {
        return Err(HelperError {
            kind: ErrorKind::HelperFailed,
            message: "request exceeds maximum allowed size".to_string(),
        });
    }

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

    serde_json::from_str::<HelperRequest>(text.trim()).map_err(|e| HelperError {
        kind: ErrorKind::HelperFailed,
        message: format!("invalid JSON request: {e}"),
    })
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
