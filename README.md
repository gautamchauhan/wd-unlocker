# Disk Unlocker for Western Digital

[![CI](https://github.com/gautamchauhan/wd-unlocker/actions/workflows/ci.yml/badge.svg)](https://github.com/gautamchauhan/wd-unlocker/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/gautamchauhan/wd-unlocker?display_name=tag)](https://github.com/gautamchauhan/wd-unlocker/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)
![Rust](https://img.shields.io/badge/rust-pure%20rust-orange.svg)

A pure-Rust GUI and CLI application for unlocking hardware-encrypted Western Digital external hard disks (My Passport & My Book) on Linux — **with no root access or sudo prompt required at unlock time** and **no Python, GTK, `pipx`, `wdpass`, `lsscsi`, or `sg3-utils` dependencies**.

> **Unofficial community project:** Disk Unlocker for Western Digital (`wd-unlocker`) is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Western Digital Corporation. "Western Digital", "WD", "My Passport", and "My Book" are trademarks of Western Digital Corporation.

## Screenshots

| Locked (Dark) | Unlocked (Dark) | Locked (Light) |
| :---: | :---: | :---: |
| ![Disk Unlocker for Western Digital with a locked drive in the dark theme](docs/images/locked-dark.png) | ![Disk Unlocker for Western Digital with an unlocked drive in the dark theme](docs/images/unlocked-dark.png) | ![Disk Unlocker for Western Digital with a locked drive in the light theme](docs/images/locked-light.png) |

## Features

- **Pure-Rust GUI & CLI** (`eframe`/`egui` + native Linux `SG_IO` ioctl) — immune to OS Python upgrades
- **Non-root disk unlock & full password management at runtime** — no `sudo` or `pkexec` password prompts when unlocking drives or setting, changing, or removing the hardware password lock
- **Accurate hardware status detection** — queries the drive's actual encryption state (`Locked`, `Unlocked`, `No lock`, `Locked — unlock blocked`) and cipher (`AES-256-XTS`, etc.) via SCSI
- **Password hint display** — reads and displays the stored Handy Store Block 1 (HSB1) password hint when a drive is locked
- **Multi-drive support** — detects all connected WD My Passport / My Book drives with a selector in the GUI and `--device` support in the CLI
- **System theme aware** — handcrafted dark and light themes with a frameless Western Digital hardware UI on Wayland and X11
- **Single-instance app** — launching the app again focuses and refreshes the existing window instead of opening duplicates
- **One-click Open in Files** — detects volume label/filesystem via UDisks2 and mounts & opens the unlocked drive directly without root
- **Memory-safe secret handling** — passwords and derived hashes are never written to temp files or passed via shell/argv, and are kept in zeroized buffers; the GUI's password fields edit one fixed buffer in place instead of using egui's `TextEdit`, which copies its text (keystroke and clipboard events from the desktop session are outside the app's control)

## Prerequisites

- Linux with the kernel `sg` (SCSI generic) driver (built-in on Ubuntu/Debian/Fedora/Arch)
- Rust toolchain (`cargo` / `rustc` ≥ 1.88) only when building from source (not required for prebuilt GitHub Release tarballs)
- `setcap` (`libcap2-bin` on Debian/Ubuntu) and `sudo` **once** during `./install.sh`

## Installation

You can install either from a prebuilt [GitHub Release](https://github.com/gautamchauhan/wd-unlocker/releases) tarball (no Rust toolchain required) or from a source checkout.

Run the installation script as your **normal user** (do not prefix with `sudo` — the script prepares/builds binaries unprivileged and prompts for `sudo` only for the one-time system setup):

```bash
# From a release tarball (uses prebuilt binaries automatically).
# Download the .tar.gz and SHA256SUMS from the same release into one directory,
# set VERSION to that release (without the leading "v"), then run this from that
# directory. Each step runs only if the previous one succeeded, so a failed
# signature or checksum check stops before anything is extracted or installed.
# Needs GitHub CLI 2.102.0 or newer, logged in with `gh auth login`:
VERSION=X.Y.Z
PKG="wd-unlocker-v${VERSION}-x86_64-unknown-linux-gnu"
gh attestation verify "${PKG}.tar.gz" \
    --repo gautamchauhan/wd-unlocker \
    --signer-workflow gautamchauhan/wd-unlocker/.github/workflows/release.yml \
    --source-ref "refs/tags/v${VERSION}" && \
  sha256sum -c SHA256SUMS && \
  tar -xzf "${PKG}.tar.gz" && \
  cd "${PKG}" && \
  ./install.sh
```

```bash
# Or from a git source checkout (builds release binaries automatically):
chmod +x install.sh
./install.sh
```

**What the signature check proves:** release tarballs are built and published only by this repository's [release workflow](.github/workflows/release.yml), which signs each one with a Sigstore-backed [GitHub artifact attestation](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) (SLSA build provenance). `gh attestation verify` succeeds only if the tarball's exact SHA-256 digest was attested by `.github/workflows/release.yml` in `gautamchauhan/wd-unlocker` running for the tag `vX.Y.Z`, that is, only if the tarball was built by this repository's release workflow from the tagged commit (the workflow only builds tags whose commit is on `main`). A modified or substituted tarball fails. `SHA256SUMS` alone does not prove this: it is published on the same release page, so anyone able to replace the tarball could replace it too. The checksum only detects corrupted or incomplete downloads.

Attestations exist only for releases built by the release workflow, starting with the first release published after it was added. A release published before then has no attestation and no `.sigstore.json` bundle, so `gh attestation verify` fails for it, and at most it has a `SHA256SUMS` checksum, which only detects corrupted downloads. No earlier GitHub Release ships a prebuilt tarball (v0.2.0 and older are source-only), so install those from a source checkout.

The command above fetches the attestation through the GitHub API, so `gh` must be logged in (`gh auth login`, or a token in `GH_TOKEN`); if it is not, `gh` exits with an error and the chain stops before anything is extracted. It needs [GitHub CLI](https://cli.github.com/) 2.102.0 or newer, because older releases match `--signer-workflow` and `--source-ref` too loosely (many distribution packages are older, so check `gh --version`). To verify without a GitHub login, also download `wd-unlocker-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz.sigstore.json` from the same release and add `--bundle`, which checks that attestation bundle instead of querying GitHub (it still downloads Sigstore's public trust root; for fully offline verification see [GitHub's offline verification guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline)):

```bash
VERSION=X.Y.Z
PKG="wd-unlocker-v${VERSION}-x86_64-unknown-linux-gnu"
gh attestation verify "${PKG}.tar.gz" \
    --bundle "${PKG}.tar.gz.sigstore.json" \
    --repo gautamchauhan/wd-unlocker \
    --signer-workflow gautamchauhan/wd-unlocker/.github/workflows/release.yml \
    --source-ref "refs/tags/v${VERSION}" && \
  sha256sum -c SHA256SUMS && \
  tar -xzf "${PKG}.tar.gz" && \
  cd "${PKG}" && \
  ./install.sh
```

If `gh attestation verify` reports an error, or `sha256sum -c SHA256SUMS` reports `FAILED` (or `No such file or directory`), the `&&` chain stops there and nothing is extracted or installed; delete the download and fetch the files again instead of extracting or installing it by hand. If verification still fails on a fresh download, do not install it, and please report it privately (see [SECURITY.md](SECURITY.md)).

`./install.sh` automatically builds from source when `Cargo.toml` is present and installs the bundled prebuilt binaries in release tarballs (you can also pass `--prebuilt` or `--from-source` explicitly).

What `./install.sh` does:
1. Uses bundled prebuilt binaries (release tarball) or builds `wd-unlocker` and `wd-unlocker-helper` via `cargo build --release --workspace` (source checkout, installing exactly the binaries cargo reports, so `CARGO_TARGET_DIR`, `.cargo/config.toml` `build.target-dir`, and a configured target triple are honored)
2. Installs `/usr/local/bin/wd-unlocker` (fully unprivileged GUI + CLI)
3. Installs `/usr/local/libexec/wd-unlocker-helper` and grants it **`cap_sys_rawio+ep`** only (not setuid root)
4. Installs `/etc/udev/rules.d/70-wd-unlocker.rules` granting your active desktop user `uaccess` ACL access to WD USB `/dev/sg*` nodes and reloads udev
5. Installs the application icons (`~/.local/share/icons/hicolor/`) and creates an Applications menu entry (`~/.local/share/applications/wd-unlocker.desktop`)

> **Note:** If your WD drive was already plugged in before running `./install.sh`, unplug and reconnect it once if you see a permission error so udev applies the `uaccess` ACL.

## Usage

### GUI

Launch **Disk Unlocker for Western Digital** from your Applications menu, or run:

```bash
wd-unlocker
```

1. Connect your WD drive (click **Refresh** if plugged in after launch)
2. Enter your WD disk password (press **Enter** or click **Unlock**)
3. No sudo/root prompt — the drive unlocks directly and partitions appear automatically

### Command Line (CLI)

The same `wd-unlocker` binary also replaces `wdpass` on the command line without `sudo`:

```bash
# List connected WD drives and lock states
wd-unlocker list
wd-unlocker list --json

# Query exact hardware encryption status, cipher, and password hint
wd-unlocker status
wd-unlocker status --device /dev/sda

# Unlock interactively (hidden password prompt) and rescan partitions
wd-unlocker unlock
wd-unlocker unlock --device /dev/sda

# Unlock non-interactively (reads password from stdin)
printf '%s\n' "$MY_PASSWORD" | wd-unlocker unlock --password-stdin

# Set a hardware password lock on an unprotected drive (interactive confirmation + optional hint)
wd-unlocker set-password
wd-unlocker set-password --device /dev/sda --hint "My mountain trail"

# Set a hardware password lock non-interactively (reads password from stdin)
printf '%s\n' "$NEW_PASSWORD" | wd-unlocker set-password --password-stdin --hint "My mountain trail"

# Change the hardware password on an unlocked drive (interactive prompts + optional hint update)
wd-unlocker change-password
wd-unlocker change-password --device /dev/sda --hint "Updated hint"
wd-unlocker change-password --device /dev/sda --clear-hint

# Change the hardware password non-interactively (line 1 = current password, line 2 = new password)
printf '%s\n%s\n' "$OLD_PASSWORD" "$NEW_PASSWORD" | wd-unlocker change-password --passwords-stdin

# Disable (remove) the hardware password lock on an unlocked drive
wd-unlocker disable-password
wd-unlocker disable-password --device /dev/sda

# Disable the hardware password lock non-interactively (reads current password from stdin)
printf '%s\n' "$CURRENT_PASSWORD" | wd-unlocker disable-password --password-stdin

# Rescan partition table of an already-unlocked drive via UDisks2 (no root needed)
wd-unlocker rescan
```

## How Non-Root Unlock Works (Security Model)

On Linux, WD's hardware unlock protocol uses vendor-specific SCSI opcodes (`0xC0`, `0xD8`, `0xDA`, `0xC1`). The Linux kernel (`drivers/scsi/scsi_ioctl.c`) restricts vendor-specific `SG_IO` opcodes to callers holding `CAP_SYS_RAWIO`, even if the user owns `/dev/sg*`.

To avoid running the GUI as root (`uid=0`) or giving `CAP_SYS_RAWIO` to a large GUI binary:

1. **`udev/70-wd-unlocker.rules`** (sorted before systemd's `73-seat-late.rules`) grants `TAG+="uaccess"` **only** to SCSI generic (`/dev/sg*`) disk nodes (`type == 0`) attached to Western Digital USB devices (`idVendor == 1058`).
2. **`wd-unlocker-helper`** is a tiny headless binary (zero GUI/network/shell dependencies) installed with **only** `cap_sys_rawio+ep` — no `uid=0`, no `CAP_DAC_OVERRIDE`, and no `CAP_SYS_ADMIN`:
   - Because it lacks `CAP_DAC_OVERRIDE`, the kernel's ACLs prevent it from opening non-WD disks (like your system NVMe/SSD).
   - Before opening any path, it validates `/dev/sg<N>`, checks sysfs (`vendor == "WD"`, `type == "0"`, USB `idVendor == "1058"`), opens with `O_NOFOLLOW | O_CLOEXEC`, and verifies via `fstat` that the descriptor is a character device with SCSI generic major number `21`.
   - It only speaks hardcoded WD security commands (`probe`, `unlock`, `set_password`, `change_password`, `disable_password`) and never accepts arbitrary SCSI CDBs.
   - Passwords are sent over a private `stdin` pipe as JSON (zeroized on drop) — never via command-line arguments, environment variables, shell interpolation, or temporary files.
3. **Partition re-enumeration via UDisks2:** Immediately after a successful unlock, the unprivileged `wd-unlocker` binary calls `org.freedesktop.UDisks2.Block.Rescan` over the system D-Bus (pure-Rust `zbus`). On Linux desktops, `org.freedesktop.udisks2.rescan` allows the active local user to trigger a kernel partition table re-read (`BLKRRPART`) without root or password prompts so the unlocked volume appears immediately in Files.

### Security & Privacy

- **100% offline:** `wd-unlocker` makes zero network connections and collects no telemetry.
- **Vulnerability disclosure:** Please report security issues privately rather than opening a public issue — see [SECURITY.md](SECURITY.md).

## Workspace Layout

```text
assets/
└── icons/hicolor/        # Application icons (16x16 through 512x512 PNG)
crates/
├── wd-core/              # Pure-Rust WD SCSI protocol, SG_IO transport, sysfs detection, IPC
├── wd-unlocker-helper/   # Minimal CAP_SYS_RAWIO helper (probe, unlock, set/change/disable password)
└── wd-unlocker/          # Unprivileged GUI (eframe/egui) and CLI
udev/
└── 70-wd-unlocker.rules  # systemd-logind uaccess rule for WD USB /dev/sg* disks
```

## Uninstalling

```bash
./uninstall.sh
```

This removes `/usr/local/bin/wd-unlocker`, `/usr/local/libexec/wd-unlocker-helper`, `/etc/udev/rules.d/70-wd-unlocker.rules`, the desktop entry, and the installed application icons.

## Troubleshooting

### Permission denied opening `/dev/sg*`
- Run `./install.sh` once, then unplug and reconnect your WD drive.
- Verify the ACL on the drive's `sg` node: `getfacl /dev/sg0` should list your username with `rw-`.

### Missing `CAP_SYS_RAWIO` on `wd-unlocker-helper`
- Verify capabilities: `getcap /usr/local/libexec/wd-unlocker-helper` should output `cap_sys_rawio=ep`.
- Re-run `./install.sh` if it is missing.

### "Too many failed attempts; unlock is blocked"
- Western Digital drive firmware locks out further password attempts after 5 consecutive wrong passwords (status `0x06`). Physically unplug the drive from USB and reconnect it to reset the attempt counter.

### Drive not detected
- Check that the kernel sees the disk and `sg` node:
  ```bash
  lsblk -o NAME,VENDOR,MODEL,TRAN,SIZE
  ls -l /dev/sg*
  ```
- If `/dev/sg*` does not exist, load the SCSI generic module: `sudo modprobe sg`.

## Contributing & Releases

- Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) and [CLAUDE.md](CLAUDE.md) for development setup, coding standards, and security invariants.
- Maintainer release steps are documented in [RELEASING.md](RELEASING.md).

## License

This project is licensed under the MIT License — see [LICENSE](LICENSE) for details.
