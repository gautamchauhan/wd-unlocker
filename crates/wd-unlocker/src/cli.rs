use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

use serde::Serialize;
use wd_core::detect::{detect_wd_drives, find_block_for_sg, sg_attach_id, DetectedDrive};
use wd_core::format_size;
use wd_core::ipc::{
    change_drive_password, disable_drive_password, probe_drive, set_drive_password, unlock_drive,
    ErrorKind, HelperError, ProbeResult, UnbufferedStdin, MAX_PASSWORD_BYTES,
};
use wd_core::protocol::{
    normalize_and_validate_hint, ChangePasswordOutcome, DisablePasswordOutcome, HintUpdate,
    SecurityStatus, SetPasswordOutcome, UnlockOutcome,
};
use wd_core::sg::validate_sg_path;
use zeroize::{Zeroize, Zeroizing};

use crate::udisks;

// Async-signal-safe storage for restoring terminal ECHO if Ctrl+C (SIGINT) or SIGTERM
// interrupts interactive password entry.
static ECHO_SAVED_ACTIVE: AtomicBool = AtomicBool::new(false);
static ECHO_SAVED_FD: AtomicI32 = AtomicI32::new(-1);
static mut ECHO_SAVED_TERMIOS: libc::termios = unsafe { std::mem::zeroed() };

extern "C" fn restore_echo_signal_handler(sig: libc::c_int) {
    if ECHO_SAVED_ACTIVE.swap(false, Ordering::SeqCst) {
        let fd = ECHO_SAVED_FD.load(Ordering::SeqCst);
        if fd >= 0 {
            unsafe {
                let ptr = std::ptr::addr_of!(ECHO_SAVED_TERMIOS);
                libc::tcsetattr(fd, libc::TCSANOW, ptr);
            }
        }
    }
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

struct TargetDevice {
    sg_device: String,
    block_name: Option<String>,
    /// Which drive had the `sg_device` name when it was chosen.
    attach_id: Option<String>,
    /// `sg_attach_id`, except in tests, which have no real drive.
    read_attach_id: fn(&str) -> Option<String>,
}

impl TargetDevice {
    fn new(sg_device: String, block_name: Option<String>) -> Self {
        Self {
            attach_id: sg_attach_id(&sg_device),
            read_attach_id: sg_attach_id,
            sg_device,
            block_name,
        }
    }

    /// Run a password operation on the drive's `/dev/sg*` path, unless the drive was removed or
    /// replaced since it was chosen. A password prompt can stay open for any length of time, and
    /// another drive may have the same path by the time it is answered.
    fn send_password<T>(
        &self,
        op: impl FnOnce(&str) -> Result<T, HelperError>,
    ) -> Result<T, HelperError> {
        let device = &self.sg_device;
        let message = match &self.attach_id {
            None => format!("{device} is not a connected USB drive, so the password was not sent."),
            chosen if (self.read_attach_id)(device) == *chosen => return op(device),
            Some(_) => format!(
                "The drive at {device} changed while waiting for the password, so the password was not sent. Check that the right drive is connected and run the command again."
            ),
        };
        Err(HelperError {
            kind: ErrorKind::DeviceNotFound,
            message,
        })
    }
}

#[derive(Serialize)]
struct ListEntryJson {
    block_device: String,
    sg_device: Option<String>,
    model: String,
    serial: Option<String>,
    size_sectors: u64,
    size_human: String,
    has_partitions: bool,
    hardware_status: Option<String>,
    cipher: Option<String>,
    hint: Option<String>,
    probe_error: Option<String>,
}

#[derive(Serialize)]
struct StatusOutputJson {
    device: String,
    status: SecurityStatus,
    status_display: String,
    cipher: String,
    hint: Option<String>,
}

pub fn run_cli(args: &[String]) -> ExitCode {
    match args[0].as_str() {
        "list" => cmd_list(&args[1..]),
        "status" => cmd_status(&args[1..]),
        "unlock" => cmd_unlock(&args[1..]),
        "set-password" => cmd_set_password(&args[1..]),
        "change-password" => cmd_change_password(&args[1..]),
        "disable-password" => cmd_disable_password(&args[1..]),
        "rescan" => cmd_rescan(&args[1..]),
        _ => ExitCode::from(2),
    }
}

fn cmd_list(args: &[String]) -> ExitCode {
    let mut json_mode = false;
    for arg in args {
        match arg.as_str() {
            "--json" => json_mode = true,
            "-h" | "--help" => {
                println!("Usage: wd-unlocker list [--json]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown option for 'list': {other}");
                return ExitCode::from(2);
            }
        }
    }

    let drives = detect_wd_drives();
    if drives.is_empty() {
        if json_mode {
            println!("[]");
        } else {
            println!("No supported Western Digital drives detected.");
        }
        return ExitCode::SUCCESS;
    }

    let mut entries = Vec::with_capacity(drives.len());
    let mut setup_hint_needed = false;

    for drive in drives {
        let probe_res = drive.sg_device.as_deref().map(probe_drive);
        let (hardware_status, cipher, hint, probe_error) = match probe_res {
            Some(Ok(p)) => (
                Some(p.status.to_string()),
                Some(p.cipher.to_string()),
                p.hint,
                None,
            ),
            Some(Err(e)) => {
                if matches!(
                    e.kind,
                    ErrorKind::PermissionDeniedOpen
                        | ErrorKind::PermissionDeniedRawIo
                        | ErrorKind::HelperNotFound
                ) {
                    setup_hint_needed = true;
                }
                (None, None, None, Some(e.message))
            }
            None => (
                None,
                None,
                None,
                Some("no /dev/sg* node found (is the 'sg' kernel driver loaded?)".to_string()),
            ),
        };

        entries.push(ListEntryJson {
            size_human: format_size(drive.size_sectors),
            block_device: drive.block_device,
            sg_device: drive.sg_device,
            model: drive.model,
            serial: drive.serial,
            size_sectors: drive.size_sectors,
            has_partitions: drive.has_partitions,
            hardware_status,
            cipher,
            hint,
            probe_error,
        });
    }

    if json_mode {
        match serde_json::to_string_pretty(&entries) {
            Ok(out) => println!("{out}"),
            Err(e) => {
                eprintln!("Serialization error: {e}");
                return ExitCode::FAILURE;
            }
        }
        return ExitCode::SUCCESS;
    }

    for entry in &entries {
        let sg_display = entry.sg_device.as_deref().unwrap_or("-");
        let size_part = if entry.size_human.is_empty() {
            String::new()
        } else {
            format!(" ({})", entry.size_human)
        };
        let state_str = if let Some(ref st) = entry.hardware_status {
            if let Some(ref c) = entry.cipher {
                format!("{st} [{c}]")
            } else {
                st.clone()
            }
        } else if entry.has_partitions {
            "Unlocked (sysfs heuristic)".to_string()
        } else {
            "Locked (sysfs heuristic)".to_string()
        };
        let part_note = if entry.has_partitions {
            " [partitions ready]"
        } else {
            ""
        };

        println!(
            "{} [{}]  {}{}  —  {}{}",
            entry.block_device, sg_display, entry.model, size_part, state_str, part_note
        );
        if let Some(ref hint) = entry.hint {
            println!("    Hint: {hint}");
        }
    }

    if setup_hint_needed {
        eprintln!(
            "\nNote: Hardware status probe unavailable without permissions. Run ./install.sh once for non-root access."
        );
    }

    ExitCode::SUCCESS
}

fn cmd_status(args: &[String]) -> ExitCode {
    let mut device_arg: Option<String> = None;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--device" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--device requires a path argument (e.g. /dev/sda or /dev/sg0)");
                    return ExitCode::from(2);
                }
                device_arg = Some(args[i].clone());
            }
            "--json" => json_mode = true,
            "-h" | "--help" => {
                println!("Usage: wd-unlocker status [-d|--device <PATH>] [--json]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown option for 'status': {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let target = match resolve_target(device_arg.as_deref(), false) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("Error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    match probe_drive(&target.sg_device) {
        Ok(ProbeResult {
            status,
            cipher,
            hint,
        }) => {
            if json_mode {
                let out = StatusOutputJson {
                    device: target.sg_device,
                    status,
                    status_display: status.to_string(),
                    cipher: cipher.to_string(),
                    hint,
                };
                match serde_json::to_string_pretty(&out) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("Serialization error: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!("Device:          {}", target.sg_device);
                println!("Security status: {status}");
                println!("Encryption type: {cipher}");
                if let Some(h) = hint {
                    println!("Password hint:   {h}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            print_helper_error(&err);
            ExitCode::FAILURE
        }
    }
}

fn cmd_unlock(args: &[String]) -> ExitCode {
    let mut device_arg: Option<String> = None;
    let mut password_stdin = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--device" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--device requires a path argument (e.g. /dev/sda or /dev/sg0)");
                    return ExitCode::from(2);
                }
                device_arg = Some(args[i].clone());
            }
            "--password-stdin" => password_stdin = true,
            "-h" | "--help" => {
                println!("Usage: wd-unlocker unlock [-d|--device <PATH>] [--password-stdin]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown option for 'unlock': {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let target = match resolve_target(device_arg.as_deref(), true) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("Error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    // Fail fast on setup/device errors before prompting interactively, and show hint if locked.
    if !password_stdin {
        match probe_drive(&target.sg_device) {
            Ok(probe) => match probe.status {
                SecurityStatus::Unlocked | SecurityStatus::NoLock => {
                    println!(
                        "Device {} is already unlocked ({}).",
                        target.sg_device, probe.status
                    );
                    rescan_if_needed(target.block_name.as_deref(), false);
                    return ExitCode::SUCCESS;
                }
                SecurityStatus::LockedUnlockBlocked => {
                    eprintln!(
                        "Error: Too many failed attempts; unlock is blocked until the drive is unplugged and reconnected."
                    );
                    return ExitCode::FAILURE;
                }
                _ => {
                    if let Some(hint) = probe.hint {
                        println!("Password hint: {hint}");
                    }
                }
            },
            Err(err)
                if matches!(
                    err.kind,
                    ErrorKind::PermissionDeniedOpen
                        | ErrorKind::PermissionDeniedRawIo
                        | ErrorKind::HelperNotFound
                        | ErrorKind::DeviceNotFound
                        | ErrorKind::InvalidDevice
                ) =>
            {
                print_helper_error(&err);
                return ExitCode::FAILURE;
            }
            Err(_) => {}
        }
    }

    let password = if password_stdin {
        match read_password_from_stdin() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error reading password from stdin: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        match prompt_password_hidden("Enter WD disk password: ") {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error reading password: {e}");
                return ExitCode::FAILURE;
            }
        }
    };

    if password.is_empty() {
        eprintln!("Error: Password cannot be empty.");
        return ExitCode::FAILURE;
    }

    match target.send_password(|sg| unlock_drive(sg, password)) {
        Ok(UnlockOutcome::Unlocked) => {
            println!("Device unlocked successfully.");
            rescan_if_needed(target.block_name.as_deref(), true);
            ExitCode::SUCCESS
        }
        Ok(UnlockOutcome::AlreadyUnlocked) => {
            println!("Device is already unlocked.");
            rescan_if_needed(target.block_name.as_deref(), false);
            ExitCode::SUCCESS
        }
        Err(err) => {
            print_helper_error(&err);
            ExitCode::FAILURE
        }
    }
}

fn change_password_usage() -> String {
    format!(
        "Usage: wd-unlocker change-password [-d|--device <PATH>] [--hint <TEXT> | --clear-hint] [--passwords-stdin]\n       When --passwords-stdin is used, pass current password on line 1 and new password on line 2.\n\nWarning: {}",
        crate::PASSWORD_LOSS_WARNING
    )
}

fn set_password_usage() -> String {
    format!(
        "Usage: wd-unlocker set-password [-d|--device <PATH>] [--hint <TEXT>] [--password-stdin]\n\nWarning: {}",
        crate::PASSWORD_LOSS_WARNING
    )
}

fn cmd_set_password(args: &[String]) -> ExitCode {
    let mut device_arg: Option<String> = None;
    let mut hint_arg: Option<String> = None;
    let mut password_stdin = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--device" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--device requires a path argument (e.g. /dev/sda or /dev/sg0)");
                    return ExitCode::from(2);
                }
                device_arg = Some(args[i].clone());
            }
            "--hint" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--hint requires a text argument");
                    return ExitCode::from(2);
                }
                hint_arg = Some(args[i].clone());
            }
            "--password-stdin" => password_stdin = true,
            "-h" | "--help" => {
                println!("{}", set_password_usage());
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown option for 'set-password': {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let mut normalized_hint = match normalize_and_validate_hint(hint_arg.as_deref()) {
        Ok(h) => h,
        Err(err) => {
            eprintln!("Error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let target = match resolve_target(device_arg.as_deref(), false) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("Error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    if !password_stdin {
        match probe_drive(&target.sg_device) {
            Ok(probe) => match probe.status {
                SecurityStatus::NoLock => {
                    if probe.cipher.password_block_len().is_none() {
                        eprintln!("Error: Unsupported cipher: {}", probe.cipher);
                        return ExitCode::FAILURE;
                    }
                }
                SecurityStatus::Unlocked => {
                    eprintln!(
                        "Error: Drive {} already has a password lock configured. Use 'wd-unlocker change-password' or 'wd-unlocker disable-password' instead.",
                        target.sg_device
                    );
                    return ExitCode::FAILURE;
                }
                SecurityStatus::Locked => {
                    eprintln!(
                        "Error: Drive {} is already password-protected and currently locked.",
                        target.sg_device
                    );
                    return ExitCode::FAILURE;
                }
                SecurityStatus::LockedUnlockBlocked => {
                    eprintln!(
                        "Error: Too many failed attempts; unlock is blocked until the drive is unplugged and reconnected."
                    );
                    return ExitCode::FAILURE;
                }
                other => {
                    eprintln!("Error: Unexpected drive security status: {other}");
                    return ExitCode::FAILURE;
                }
            },
            Err(err)
                if matches!(
                    err.kind,
                    ErrorKind::PermissionDeniedOpen
                        | ErrorKind::PermissionDeniedRawIo
                        | ErrorKind::HelperNotFound
                        | ErrorKind::DeviceNotFound
                        | ErrorKind::InvalidDevice
                ) =>
            {
                print_helper_error(&err);
                return ExitCode::FAILURE;
            }
            Err(_) => {}
        }
    }

    eprintln!("Warning: {}", crate::PASSWORD_LOSS_WARNING);
    let new_password = if password_stdin {
        match read_password_from_stdin() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error reading password from stdin: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        let first = match prompt_password_hidden("Enter new WD disk password: ") {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error reading password: {e}");
                return ExitCode::FAILURE;
            }
        };
        if first.is_empty() {
            eprintln!("Error: Password cannot be empty.");
            return ExitCode::FAILURE;
        }
        let confirm = match prompt_password_hidden("Confirm new WD disk password: ") {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error reading password confirmation: {e}");
                return ExitCode::FAILURE;
            }
        };
        if *first != *confirm {
            eprintln!("Error: Passwords do not match.");
            return ExitCode::FAILURE;
        }
        if hint_arg.is_none() {
            match prompt_line_visible("Password hint (optional, press Enter to skip): ") {
                Ok(raw_hint) => match normalize_and_validate_hint(Some(&raw_hint)) {
                    Ok(h) => normalized_hint = h,
                    Err(err) => {
                        eprintln!("Error: {err}");
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("Error reading password hint: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        first
    };

    if new_password.is_empty() {
        eprintln!("Error: Password cannot be empty.");
        return ExitCode::FAILURE;
    }

    match target.send_password(|sg| set_drive_password(sg, new_password, normalized_hint)) {
        Ok(SetPasswordOutcome::PasswordSet) => {
            println!(
                "Hardware password lock enabled. The drive remains accessible for this session and will require your password the next time it is reconnected."
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            print_helper_error(&err);
            ExitCode::FAILURE
        }
    }
}

fn cmd_change_password(args: &[String]) -> ExitCode {
    let mut device_arg: Option<String> = None;
    let mut hint_arg: Option<String> = None;
    let mut clear_hint = false;
    let mut passwords_stdin = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--device" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--device requires a path argument (e.g. /dev/sda or /dev/sg0)");
                    return ExitCode::from(2);
                }
                device_arg = Some(args[i].clone());
            }
            "--hint" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--hint requires a text argument");
                    return ExitCode::from(2);
                }
                hint_arg = Some(args[i].clone());
            }
            "--clear-hint" => clear_hint = true,
            "--passwords-stdin" => passwords_stdin = true,
            "-h" | "--help" => {
                println!("{}", change_password_usage());
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown option for 'change-password': {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if hint_arg.is_some() && clear_hint {
        eprintln!("Error: --hint and --clear-hint cannot be used together.");
        return ExitCode::from(2);
    }

    let mut hint_update = if clear_hint {
        HintUpdate::Clear
    } else if let Some(ref raw) = hint_arg {
        match normalize_and_validate_hint(Some(raw)) {
            Ok(Some(valid)) => HintUpdate::Set(valid),
            Ok(None) => HintUpdate::Clear,
            Err(err) => {
                eprintln!("Error: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        HintUpdate::Keep
    };

    let target = match resolve_target(device_arg.as_deref(), false) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("Error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    if !passwords_stdin {
        match probe_drive(&target.sg_device) {
            Ok(probe) => match probe.status {
                SecurityStatus::Unlocked => {
                    if probe.cipher.password_block_len().is_none() {
                        eprintln!("Error: Unsupported cipher: {}", probe.cipher);
                        return ExitCode::FAILURE;
                    }
                    if let Some(hint) = probe.hint {
                        println!("Current password hint: {hint}");
                    }
                }
                SecurityStatus::NoLock => {
                    eprintln!(
                        "Error: Drive {} has no password lock configured. Use 'wd-unlocker set-password' to set one.",
                        target.sg_device
                    );
                    return ExitCode::FAILURE;
                }
                SecurityStatus::Locked => {
                    eprintln!(
                        "Error: Drive {} is currently locked. Unlock it first with 'wd-unlocker unlock', then run 'wd-unlocker change-password'.",
                        target.sg_device
                    );
                    return ExitCode::FAILURE;
                }
                SecurityStatus::LockedUnlockBlocked => {
                    eprintln!(
                        "Error: Too many failed attempts; unlock is blocked until the drive is unplugged and reconnected."
                    );
                    return ExitCode::FAILURE;
                }
                other => {
                    eprintln!("Error: Unexpected drive security status: {other}");
                    return ExitCode::FAILURE;
                }
            },
            Err(err)
                if matches!(
                    err.kind,
                    ErrorKind::PermissionDeniedOpen
                        | ErrorKind::PermissionDeniedRawIo
                        | ErrorKind::HelperNotFound
                        | ErrorKind::DeviceNotFound
                        | ErrorKind::InvalidDevice
                ) =>
            {
                print_helper_error(&err);
                return ExitCode::FAILURE;
            }
            Err(_) => {}
        }
    }

    eprintln!("Warning: {}", crate::PASSWORD_LOSS_WARNING);
    let (current_password, new_password) = if passwords_stdin {
        let mut stdin = UnbufferedStdin::open();
        match read_two_passwords_from_reader(&mut stdin) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("Error reading passwords from stdin: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        let cur = match prompt_password_hidden("Enter current WD disk password: ") {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error reading current password: {e}");
                return ExitCode::FAILURE;
            }
        };
        if cur.is_empty() {
            eprintln!("Error: Current password cannot be empty.");
            return ExitCode::FAILURE;
        }
        let first = match prompt_password_hidden("Enter new WD disk password: ") {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error reading new password: {e}");
                return ExitCode::FAILURE;
            }
        };
        if first.is_empty() {
            eprintln!("Error: New password cannot be empty.");
            return ExitCode::FAILURE;
        }
        let confirm = match prompt_password_hidden("Confirm new WD disk password: ") {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error reading password confirmation: {e}");
                return ExitCode::FAILURE;
            }
        };
        if *first != *confirm {
            eprintln!("Error: Passwords do not match.");
            return ExitCode::FAILURE;
        }
        if hint_arg.is_none() && !clear_hint {
            match prompt_line_visible(
                "New password hint (press Enter to keep current; use --clear-hint to remove): ",
            ) {
                Ok(raw_hint) => match normalize_and_validate_hint(Some(&raw_hint)) {
                    Ok(Some(valid)) => hint_update = HintUpdate::Set(valid),
                    Ok(None) => hint_update = HintUpdate::Keep,
                    Err(err) => {
                        eprintln!("Error: {err}");
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("Error reading password hint: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        (cur, first)
    };

    if current_password.is_empty() {
        eprintln!("Error: Current password cannot be empty.");
        return ExitCode::FAILURE;
    }
    if new_password.is_empty() {
        eprintln!("Error: New password cannot be empty.");
        return ExitCode::FAILURE;
    }

    match target
        .send_password(|sg| change_drive_password(sg, current_password, new_password, hint_update))
    {
        Ok(ChangePasswordOutcome { hint_warning }) => {
            println!("Hardware password changed successfully.");
            if let Some(warn) = hint_warning {
                eprintln!("Warning: {warn}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            print_helper_error(&err);
            ExitCode::FAILURE
        }
    }
}

fn cmd_disable_password(args: &[String]) -> ExitCode {
    let mut device_arg: Option<String> = None;
    let mut password_stdin = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--device" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--device requires a path argument (e.g. /dev/sda or /dev/sg0)");
                    return ExitCode::from(2);
                }
                device_arg = Some(args[i].clone());
            }
            "--password-stdin" => password_stdin = true,
            "-h" | "--help" => {
                println!(
                    "Usage: wd-unlocker disable-password [-d|--device <PATH>] [--password-stdin]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown option for 'disable-password': {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let target = match resolve_target(device_arg.as_deref(), false) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("Error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    if !password_stdin {
        match probe_drive(&target.sg_device) {
            Ok(probe) => match probe.status {
                SecurityStatus::NoLock => {
                    println!("Device {} has no password lock enabled.", target.sg_device);
                    return ExitCode::SUCCESS;
                }
                SecurityStatus::Unlocked => {
                    if probe.cipher.password_block_len().is_none() {
                        eprintln!("Error: Unsupported cipher: {}", probe.cipher);
                        return ExitCode::FAILURE;
                    }
                    if let Some(hint) = probe.hint {
                        println!("Current password hint: {hint}");
                    }
                }
                SecurityStatus::Locked => {
                    eprintln!(
                        "Error: Drive {} is currently locked. Unlock it first with 'wd-unlocker unlock', then run 'wd-unlocker disable-password'.",
                        target.sg_device
                    );
                    return ExitCode::FAILURE;
                }
                SecurityStatus::LockedUnlockBlocked => {
                    eprintln!(
                        "Error: Too many failed attempts; unlock is blocked until the drive is unplugged and reconnected."
                    );
                    return ExitCode::FAILURE;
                }
                other => {
                    eprintln!("Error: Unexpected drive security status: {other}");
                    return ExitCode::FAILURE;
                }
            },
            Err(err)
                if matches!(
                    err.kind,
                    ErrorKind::PermissionDeniedOpen
                        | ErrorKind::PermissionDeniedRawIo
                        | ErrorKind::HelperNotFound
                        | ErrorKind::DeviceNotFound
                        | ErrorKind::InvalidDevice
                ) =>
            {
                print_helper_error(&err);
                return ExitCode::FAILURE;
            }
            Err(_) => {}
        }
    }

    let current_password = if password_stdin {
        match read_password_from_stdin() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error reading password from stdin: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        match prompt_password_hidden("Enter current WD disk password to disable lock: ") {
            Ok(p) => p,
            Err(e) => {
                eprintln!("Error reading password: {e}");
                return ExitCode::FAILURE;
            }
        }
    };

    if current_password.is_empty() {
        eprintln!("Error: Current password cannot be empty.");
        return ExitCode::FAILURE;
    }

    match target.send_password(|sg| disable_drive_password(sg, current_password)) {
        Ok(DisablePasswordOutcome::Disabled { hint_warning }) => {
            println!(
                "Hardware password lock disabled. The drive will no longer require a password when connected."
            );
            if let Some(warn) = hint_warning {
                eprintln!("Warning: {warn}");
            }
            ExitCode::SUCCESS
        }
        Ok(DisablePasswordOutcome::AlreadyDisabled) => {
            println!("Device has no password lock enabled.");
            ExitCode::SUCCESS
        }
        Err(err) => {
            print_helper_error(&err);
            ExitCode::FAILURE
        }
    }
}

fn cmd_rescan(args: &[String]) -> ExitCode {
    let mut device_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--device" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--device requires a path argument (e.g. /dev/sda or /dev/sg0)");
                    return ExitCode::from(2);
                }
                device_arg = Some(args[i].clone());
            }
            "-h" | "--help" => {
                println!("Usage: wd-unlocker rescan [-d|--device <PATH>]");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("Unknown option for 'rescan': {other}");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    let target = match resolve_target(device_arg.as_deref(), false) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("Error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let Some(block_name) = target.block_name else {
        eprintln!(
            "Error: Could not determine block device (/dev/sdX) for {}",
            target.sg_device
        );
        return ExitCode::FAILURE;
    };

    match udisks::rescan_after_unlock(&block_name) {
        Ok(true) => {
            println!("Rescanned /dev/{block_name}; partitions are now available.");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            println!("Rescanned /dev/{block_name} via UDisks2.");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn rescan_if_needed(block_name: Option<&str>, just_unlocked: bool) {
    let Some(blk) = block_name else {
        return;
    };
    if !just_unlocked && udisks::has_sysfs_partitions(blk) {
        return;
    }
    let res = if just_unlocked {
        udisks::rescan_after_unlock(blk).map(|_| ())
    } else {
        udisks::rescan_block_device(blk)
    };
    if let Err(err) = res {
        eprintln!("Warning: Device is unlocked, but automatic partition rescan failed ({err}).");
        eprintln!(
            "         Run `wd-unlocker rescan` or `sudo partprobe /dev/{blk}` if partitions do not appear."
        );
    }
}

fn resolve_target(device_arg: Option<&str>, prefer_locked: bool) -> Result<TargetDevice, String> {
    if let Some(dev) = device_arg {
        if dev.starts_with("/dev/sg") {
            let (sg_name, _) = validate_sg_path(dev).map_err(|e| e.to_string())?;
            let block_name = find_block_for_sg(&sg_name);
            return Ok(TargetDevice::new(dev.to_string(), block_name));
        }
        if let Some(block_name) = dev.strip_prefix("/dev/") {
            udisks::validate_block_name(block_name)?;
            let sg_dir = Path::new("/sys/block")
                .join(block_name)
                .join("device")
                .join("scsi_generic");
            if let Ok(entries) = fs::read_dir(&sg_dir) {
                let mut names: Vec<String> = entries
                    .flatten()
                    .filter_map(|e| e.file_name().into_string().ok())
                    .filter(|n| n.starts_with("sg"))
                    .collect();
                names.sort();
                if let Some(sg) = names.into_iter().next() {
                    return Ok(TargetDevice::new(
                        format!("/dev/{sg}"),
                        Some(block_name.to_string()),
                    ));
                }
            }
            return Err(format!(
                "could not map block device '{dev}' to a /dev/sg* SCSI generic node"
            ));
        }
        return Err(format!(
            "unsupported device path '{dev}' (expected /dev/sdX or /dev/sgN)"
        ));
    }

    let drives = detect_wd_drives();
    if drives.is_empty() {
        return Err("no supported Western Digital drives detected".to_string());
    }
    if drives.len() == 1 {
        return drive_target(&drives[0]);
    }

    if prefer_locked {
        let locked: Vec<&DetectedDrive> = drives.iter().filter(|d| !d.has_partitions).collect();
        if locked.len() == 1 {
            return drive_target(locked[0]);
        }
    }

    let list: Vec<String> = drives
        .iter()
        .map(|d| format!("{} ({})", d.block_device, d.model))
        .collect();
    Err(format!(
        "multiple WD drives detected ({}); specify one with --device",
        list.join(", ")
    ))
}

fn drive_target(drive: &DetectedDrive) -> Result<TargetDevice, String> {
    let sg_device = drive.sg_device.clone().ok_or_else(|| {
        format!(
            "no /dev/sg* node found for {} ({}); ensure the Linux 'sg' driver is loaded",
            drive.block_device, drive.model
        )
    })?;
    Ok(TargetDevice::new(sg_device, Some(drive.block_name.clone())))
}

fn read_line_zeroized<R: Read>(reader: &mut R, label: &str) -> io::Result<Zeroizing<String>> {
    // Pre-allocate to the exact maximum buffered length (MAX_PASSWORD_BYTES + 1 for trailing '\r')
    // so pushing secret bytes never triggers a heap reallocation leaving unzeroized copies.
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_BYTES + 1));
    let mut b = Zeroizing::new([0u8; 1]);
    let mut saw_newline = false;
    loop {
        match reader.read(&mut *b) {
            Ok(0) => break,
            Ok(_) => {
                if b[0] == b'\n' {
                    saw_newline = true;
                    break;
                }
                // Allow one extra byte before '\n' so an exact MAX_PASSWORD_BYTES line
                // terminated with CRLF ("\r\n") still succeeds after stripping '\r'.
                if bytes.len() > MAX_PASSWORD_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{label} exceeds maximum allowed length"),
                    ));
                }
                debug_assert!(bytes.len() < bytes.capacity());
                bytes.push(b[0]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    if saw_newline && bytes.ends_with(b"\r") {
        bytes.pop();
    }
    if bytes.len() > MAX_PASSWORD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{label} exceeds maximum allowed length"),
        ));
    }
    let s = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|e| {
        let mut bad = e.into_bytes();
        bad.zeroize();
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{label} is not valid UTF-8"),
        )
    })?;
    Ok(Zeroizing::new(s))
}

fn read_two_passwords_from_reader<R: Read>(
    reader: &mut R,
) -> io::Result<(Zeroizing<String>, Zeroizing<String>)> {
    let cur = read_line_zeroized(reader, "current password")?;
    let new_pw = read_line_zeroized(reader, "new password")?;
    let mut extra = Zeroizing::new([0u8; 1]);
    loop {
        match reader.read(&mut *extra) {
            Ok(0) => break,
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected extra input on stdin (expected exactly two lines: current password and new password; embedded newlines are not supported)",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok((cur, new_pw))
}

fn read_password_from_reader<R: Read>(reader: &mut R) -> io::Result<Zeroizing<String>> {
    // Pre-allocate a fixed-size buffer (MAX_PASSWORD_BYTES + 2 for "\r\n" + 1 overflow sentinel)
    // and read directly into slices so secret bytes never trigger Vec reallocation.
    let mut raw = Zeroizing::new(vec![0u8; MAX_PASSWORD_BYTES + 3]);
    let mut total = 0usize;
    while total < raw.len() {
        match reader.read(&mut raw[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    raw.truncate(total);
    if raw.ends_with(b"\n") {
        raw.pop();
        if raw.ends_with(b"\r") {
            raw.pop();
        }
    }
    if raw.len() > MAX_PASSWORD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "password input exceeds maximum allowed size",
        ));
    }
    let s = Zeroizing::new(String::from_utf8(std::mem::take(&mut *raw)).map_err(|e| {
        let mut bad = e.into_bytes();
        bad.zeroize();
        io::Error::new(io::ErrorKind::InvalidData, "password is not valid UTF-8")
    })?);
    Ok(s)
}

fn read_password_from_stdin() -> io::Result<Zeroizing<String>> {
    let mut stdin = UnbufferedStdin::open();
    read_password_from_reader(&mut stdin)
}

struct EchoGuard {
    fd: libc::c_int,
    original: libc::termios,
    prev_sigint: libc::sighandler_t,
    prev_sigterm: libc::sighandler_t,
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        ECHO_SAVED_ACTIVE.store(false, Ordering::SeqCst);
        ECHO_SAVED_FD.store(-1, Ordering::SeqCst);
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
            libc::signal(libc::SIGINT, self.prev_sigint);
            libc::signal(libc::SIGTERM, self.prev_sigterm);
        }
    }
}

fn prompt_password_hidden(prompt: &str) -> io::Result<Zeroizing<String>> {
    let mut tty_file = OpenOptions::new().read(true).write(true).open("/dev/tty");
    if let Ok(ref mut tty) = tty_file {
        tty.write_all(prompt.as_bytes())?;
        tty.flush()?;

        let fd = tty.as_raw_fd();
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut term) } != 0 {
            return Err(io::Error::last_os_error());
        }

        // Save termios for async-signal-safe restore on SIGINT/SIGTERM (Ctrl+C).
        unsafe {
            ECHO_SAVED_TERMIOS = term;
        }
        ECHO_SAVED_FD.store(fd, Ordering::SeqCst);
        ECHO_SAVED_ACTIVE.store(true, Ordering::SeqCst);

        let handler = restore_echo_signal_handler as *const () as libc::sighandler_t;
        let prev_sigint = unsafe { libc::signal(libc::SIGINT, handler) };
        let prev_sigterm = unsafe { libc::signal(libc::SIGTERM, handler) };

        let guard = EchoGuard {
            fd,
            original: term,
            prev_sigint,
            prev_sigterm,
        };

        term.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &term) } != 0 {
            return Err(io::Error::last_os_error());
        }

        let pw_res = read_line_zeroized(tty, "password");
        drop(guard);
        let _ = tty.write_all(b"\n");
        let _ = tty.flush();
        return pw_res;
    }

    // Fallback if /dev/tty is unavailable.
    let mut stdin = UnbufferedStdin::open();
    read_line_zeroized(&mut stdin, "password")
}

fn prompt_line_visible(prompt: &str) -> io::Result<String> {
    if let Ok(mut tty) = OpenOptions::new().read(true).write(true).open("/dev/tty") {
        tty.write_all(prompt.as_bytes())?;
        tty.flush()?;
        let line = read_line_zeroized(&mut tty, "hint")?;
        return Ok(line.as_str().to_string());
    }
    let mut stdin = UnbufferedStdin::open();
    let line = read_line_zeroized(&mut stdin, "hint")?;
    Ok(line.as_str().to_string())
}

fn print_helper_error(err: &HelperError) {
    eprintln!("Error: {}", err.message);
    match err.kind {
        ErrorKind::PermissionDeniedOpen => {
            eprintln!(
                "Hint: Run ./install.sh once to install the udev rule (/etc/udev/rules.d/70-wd-unlocker.rules) for non-root access."
            );
        }
        ErrorKind::PermissionDeniedRawIo => {
            eprintln!(
                "Hint: Run ./install.sh once to grant cap_sys_rawio+ep to /usr/local/libexec/wd-unlocker-helper."
            );
        }
        ErrorKind::HelperNotFound => {
            eprintln!("Hint: Run ./install.sh once to install wd-unlocker-helper.");
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn change_password_usage_warns_that_a_forgotten_password_loses_data() {
        let usage = change_password_usage();
        assert!(
            usage.starts_with("Usage: wd-unlocker change-password"),
            "{usage}"
        );
        assert!(usage.contains(crate::PASSWORD_LOSS_WARNING), "{usage}");
    }

    #[test]
    fn set_password_usage_warns_that_a_forgotten_password_loses_data() {
        let usage = set_password_usage();
        assert!(
            usage.starts_with("Usage: wd-unlocker set-password"),
            "{usage}"
        );
        assert!(usage.contains(crate::PASSWORD_LOSS_WARNING), "{usage}");
    }

    #[test]
    fn read_two_passwords_accepts_lf_and_crlf_and_rejects_extra_lines() {
        let mut lf = Cursor::new(b"old-pass\nnew-pass\n".as_slice());
        let (old, new) = read_two_passwords_from_reader(&mut lf).unwrap();
        assert_eq!(old.as_str(), "old-pass");
        assert_eq!(new.as_str(), "new-pass");

        let mut crlf_no_trailing = Cursor::new(b"old-pass\r\nnew-pass".as_slice());
        let (old2, new2) = read_two_passwords_from_reader(&mut crlf_no_trailing).unwrap();
        assert_eq!(old2.as_str(), "old-pass");
        assert_eq!(new2.as_str(), "new-pass");

        let mut one_line = Cursor::new(b"only-old\n".as_slice());
        let (old3, new3) = read_two_passwords_from_reader(&mut one_line).unwrap();
        assert_eq!(old3.as_str(), "only-old");
        assert!(new3.is_empty());

        let mut three_lines = Cursor::new(b"old\nnew\nextra\n".as_slice());
        assert!(read_two_passwords_from_reader(&mut three_lines).is_err());

        let mut trailing_blank = Cursor::new(b"old\nnew\n\n".as_slice());
        assert!(read_two_passwords_from_reader(&mut trailing_blank).is_err());
    }

    #[test]
    fn password_stdin_readers_enforce_max_password_bytes_with_lf_and_crlf() {
        let exact = "a".repeat(MAX_PASSWORD_BYTES);
        let too_long = "a".repeat(MAX_PASSWORD_BYTES + 1);

        // Single-password reader: exact length accepted with none, LF, and CRLF
        for suffix in ["", "\n", "\r\n"] {
            let input = format!("{exact}{suffix}");
            let mut cur = Cursor::new(input.as_bytes());
            let pw = read_password_from_reader(&mut cur).unwrap();
            assert_eq!(pw.len(), MAX_PASSWORD_BYTES);
        }

        // Single-password reader: MAX + 1 rejected with and without newline
        for suffix in ["", "\n", "\r\n"] {
            let input = format!("{too_long}{suffix}");
            let mut cur = Cursor::new(input.as_bytes());
            assert!(read_password_from_reader(&mut cur).is_err());
        }

        // Two-password reader: exact length accepted with LF and CRLF
        for sep in ["\n", "\r\n"] {
            let input = format!("{exact}{sep}{exact}{sep}");
            let mut cur = Cursor::new(input.as_bytes());
            let (p1, p2) = read_two_passwords_from_reader(&mut cur).unwrap();
            assert_eq!(p1.len(), MAX_PASSWORD_BYTES);
            assert_eq!(p2.len(), MAX_PASSWORD_BYTES);
        }

        // Two-password reader: MAX + 1 rejected on either line (with or without trailing newline)
        let mut cur_first = Cursor::new(format!("{too_long}\n{exact}\n").into_bytes());
        assert!(read_two_passwords_from_reader(&mut cur_first).is_err());

        let mut cur_second = Cursor::new(format!("{exact}\n{too_long}").into_bytes());
        assert!(read_two_passwords_from_reader(&mut cur_second).is_err());

        // Bare trailing '\r' without '\n' is preserved when within limit and rejected at MAX + 1
        let mut cur_single_cr = Cursor::new(b"pass\r".as_slice());
        assert_eq!(
            read_password_from_reader(&mut cur_single_cr)
                .unwrap()
                .as_str(),
            "pass\r"
        );
        let mut cur_single_cr_over = Cursor::new(format!("{exact}\r").into_bytes());
        assert!(read_password_from_reader(&mut cur_single_cr_over).is_err());

        let mut cur_two_cr = Cursor::new(b"old\nnew\r".as_slice());
        let (p1_cr, p2_cr) = read_two_passwords_from_reader(&mut cur_two_cr).unwrap();
        assert_eq!(p1_cr.as_str(), "old");
        assert_eq!(p2_cr.as_str(), "new\r");

        let mut cur_two_cr_over = Cursor::new(format!("{exact}\n{exact}\r").into_bytes());
        assert!(read_two_passwords_from_reader(&mut cur_two_cr_over).is_err());
    }

    #[test]
    fn a_password_is_only_sent_while_the_chosen_drive_is_attached() {
        let send = |chosen: Option<&str>, read_attach_id: fn(&str) -> Option<String>| {
            let target = TargetDevice {
                sg_device: "/dev/sg1".to_string(),
                block_name: None,
                attach_id: chosen.map(str::to_string),
                read_attach_id,
            };
            let mut sent_to = None;
            let result = target.send_password(|sg| {
                sent_to = Some(sg.to_string());
                Ok(())
            });
            (result, sent_to)
        };
        let same_drive = |sg: &str| (sg == "/dev/sg1").then(|| "7".to_string());

        let (result, sent_to) = send(Some("7"), same_drive);
        assert!(result.is_ok());
        assert_eq!(sent_to.as_deref(), Some("/dev/sg1"));

        for (chosen, now, reason) in [
            (Some("6"), same_drive as fn(&str) -> _, "changed while"),
            (Some("7"), |_| None, "changed while"),
            (None, |_| None, "not a connected USB drive"),
            (None, same_drive, "not a connected USB drive"),
        ] {
            let (result, sent_to) = send(chosen, now);
            let err = result.unwrap_err();
            assert_eq!(err.kind, ErrorKind::DeviceNotFound);
            assert!(err.message.contains(reason), "{err:?}");
            assert!(err.message.contains("password was not sent"), "{err:?}");
            assert_eq!(sent_to, None);
        }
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
    fn password_stdin_readers_never_reallocate_near_or_at_limit() {
        for size in [
            MAX_PASSWORD_BYTES - 16,
            MAX_PASSWORD_BYTES - 1,
            MAX_PASSWORD_BYTES,
        ] {
            let single = format!("{}\r\n", "p".repeat(size));
            let mut single_reader = OneByteReader(single.as_bytes());
            let pw = read_password_from_reader(&mut single_reader).unwrap();
            assert_eq!(pw.len(), size);
            assert_eq!(pw.capacity(), MAX_PASSWORD_BYTES + 3);

            let pair = format!("{}\r\n{}\r\n", "a".repeat(size), "b".repeat(size));
            let mut pair_reader = OneByteReader(pair.as_bytes());
            let (p1, p2) = read_two_passwords_from_reader(&mut pair_reader).unwrap();
            assert_eq!(p1.len(), size);
            assert_eq!(p2.len(), size);
            assert_eq!(p1.capacity(), MAX_PASSWORD_BYTES + 1);
            assert_eq!(p2.capacity(), MAX_PASSWORD_BYTES + 1);
        }
    }
}
