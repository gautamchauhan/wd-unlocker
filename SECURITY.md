# Security Policy

## Supported Versions

Security fixes are applied to the latest minor release on the `main` branch:

| Version | Supported |
| ------- | --------- |
| `0.3.x` | Yes       |
| `< 0.3` | No        |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately using GitHub Security Advisories:

- https://github.com/gautamchauhan/wd-unlocker/security/advisories/new

Include a description of the issue, reproduction steps or proof of concept, affected component(s), and potential impact. You can expect an initial acknowledgement within a few days and coordinated disclosure once a fix is ready.

## Security Scope & Architecture

Disk Unlocker for Western Digital (`wd-unlocker`) is a fully offline, local-only tool. It makes **zero network connections** and collects **no telemetry**.

The security-sensitive attack surface includes:

- **`wd-unlocker-helper` (`CAP_SYS_RAWIO`)**: Minimal headless binary installed with `cap_sys_rawio+ep` only (never setuid root, never `CAP_DAC_OVERRIDE` or `CAP_SYS_ADMIN`, and zero GUI/D-Bus/network dependencies). It must only accept hardcoded WD security operations (`probe`, `unlock`, `set_password`, `change_password`, `disable_password`) and never arbitrary SCSI CDBs.
- **Device validation (`crates/wd-core/src/sg.rs`)**: Strict `/dev/sg<N>` path validation, sysfs verification (`vendor == "WD"`, `type == "0"`, USB `idVendor == "1058"`), `O_NOFOLLOW | O_CLOEXEC` open flags, and `fstat` verification of character device major number `21`.
- **udev access rules (`udev/70-wd-unlocker.rules`)**: Scoped exclusively to `SUBSYSTEM=="scsi_generic"` devices with USB `idVendor=="1058"` and SCSI `type=="0"`, sorted before `73-seat-late.rules` so `TAG+="uaccess"` applies only to the active local desktop seat.
- **Secret handling & IPC (`crates/wd-core/src/ipc.rs`, `crates/wd-core/src/protocol.rs`)**: Passwords and derived keys are passed only over a private `stdin` JSON pipe (never argv, environment variables, shell interpolation, or temp files) and zeroized in memory (`zeroize::Zeroizing`).
- **UDisks2 D-Bus calls (`crates/wd-unlocker/src/udisks.rs`)**: Unprivileged partition rescan and filesystem mount requests over the system bus.
- **Single-instance locking (`crates/wd-unlocker/src/single_instance.rs`)**: Per-user runtime socket/lock under `XDG_RUNTIME_DIR` with restrictive permissions.
