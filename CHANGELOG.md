# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-26

### Changed
- **App icon:** a new flat icon replaces the glossy one: a blue shield with a lighter border, around an open white padlock whose body is a drive. Sizes from 16 to 32 px use a simplified version. The SVG sources and `scripts/render-icons.sh` are now in the repository.
- **Applications menu name:** the menu entry is now called **Disk Unlocker**, because GNOME cut the full name off under the icon. GNOME's search still finds the app by its full name, and the window title and About dialog still show it.
- **Project name in docs and scripts:** the README, `CONTRIBUTING.md`, `RELEASING.md`, `SECURITY.md`, the issue forms, and the `install.sh` / `uninstall.sh` banners and messages now call the project **Disk Unlocker for Western Digital**, matching the app, instead of "WD Unlocker". The README no longer describes the window as a "Western Digital hardware UI", and the Applications menu entry's description now matches the About dialog ("Unlock Western Digital hardware-encrypted drives without root access"). `wd-unlocker` stays as the repository, package, command, and file name, so signed releases keep verifying against `gautamchauhan/wd-unlocker`.
- **Password hints:** a new hint with an invisible character is now refused, in the GUI and by `set-password --hint` and `change-password --hint`, as control and text-direction characters already were. Invisible characters that ordinary text needs, such as joiners in emoji, are still accepted. The GUI now says "Invisible or control character" instead of "Invalid character".

### Fixed
- **Different drive under the same name:** if another drive takes the same device name (such as `/dev/sda`) while you enter a password, the typed password is now cleared, an open password panel closes, and the password is not sent to the new drive. Unplugging and reconnecting the same drive does the same. The CLI commands that ask for a password now also check this before they send it.
- **Drive scanned too early:** a drive that was scanned before the system had finished setting it up is now scanned again automatically, so the setup note or a missing volume no longer stays until you click **Refresh**. This includes a drive connected just before the app is started.
- **Keyboard focus:** buttons now show a visible focus ring when reached with the keyboard, in both the light and dark themes. Tab no longer stops at the title bar, where nothing was highlighted, and the focus stays on **Refresh** and the other scan buttons while they scan.
- **Text fields:** they now line up with the drive card and the buttons, and nothing moves when a field gets the focus.
- **Open in Files:** a drive that is already mounted is now found if another mount path on the system is not valid UTF-8, or if its own path contains a space other than the usual one, such as a no-break space.
- **Narrow layouts:** volume names that have no room are left out of the volume summary row instead of overflowing, and out of the **Open in Files** button instead of cutting off the rest of its label.
- **`--preview` errors:** the error for a missing `--preview` state now lists every state, including `about`.

### Security
- **Drive-reported text:** control, text-direction, and invisible characters in the drive model, USB serial, volume label, and UDisks2 error messages are now shown as `U+FFFD`, in the GUI, the CLI, and `--json` output, as password hints already were. The set of replaced characters now includes all invisible ones. Those that ordinary text needs are kept, such as word breaks in Khmer, Thai, Lao, and Myanmar, and joiners in emoji.
- **`install.sh` architecture check:** the installer now refuses binaries built for another architecture, before installing them or granting `cap_sys_rawio`.
- **Release binaries:** they no longer contain paths from the machine that built them, and `scripts/package-release.sh` fails if they do.
- **Helper dependencies:** CI and release packaging now fail if `wd-unlocker-helper` is built from a crate that is not on a short list in `scripts/check-helper-linkage.sh`. The previous check could not see GUI libraries that are loaded at run time.

## [0.3.0] - 2026-12-07

### Added
- Native CLI subcommands in the same binary (`wd-unlocker list`, `wd-unlocker status`, `wd-unlocker unlock`, `wd-unlocker rescan`, with `--device`, `--password-stdin`, and `--json` support).
- Automatic post-unlock partition table rescanning via UDisks2 (`org.freedesktop.UDisks2.Block.Rescan` over pure-Rust `zbus`), plus a manual **Rescan Partitions** button in the GUI when an unlocked drive has unscanned partitions, so unlocked volumes appear immediately in Files without root privileges.
- Custom vector status icons and WD My Passport hardware illustration rendered via `egui::Painter`, frameless rounded window (fixing mismatched light Wayland CSD titlebars under dark mode), single-instance enforcement with focus/refresh signaling, one-click **Open in Files** (mounting via UDisks2 without root), and built-in `--screenshot` / `--preview` / `--theme` capture support.
- Direct hardware encryption status (`0xC0 0x45`) and cipher reporting, including explicit detection of the 5-attempt lockout state (`0x06`, *unlock blocked*).
- Display of the drive's stored password hint from Handy Store Block 1 (HSB1).
- Multi-drive selector in the GUI when more than one WD drive is connected, plus support for WD `My Book` drives alongside `My Passport`.
- Comprehensive unit test suite covering key derivation vectors, HSB1 parsing, SCSI unlock state machine, sense decoding, sysfs discovery, path validation, and helper JSON IPC.
- Hardware password lock removal for unlocked Western Digital drives via `wd-unlocker disable-password` CLI (`--device`, `--password-stdin`) and an inline **Remove Password** GUI confirmation panel, backed by `0xC1 0xE2` (`NEWDEF = 0x10`) and post-success HSB1 hint clearing (`0xDA`) in `wd-core` / `wd-unlocker-helper`.
- Hardware password change (with optional password hint keep, update, or clear) for unlocked Western Digital drives via `wd-unlocker change-password` CLI (`--device`, `--hint`, `--clear-hint`, `--passwords-stdin`) and an inline **Change Password** GUI panel, backed by `0xC1 0xE2` (flags `0x00`) and post-success HSB1 updates (`0xDA`) in `wd-core` / `wd-unlocker-helper`.
- Hardware password lock setup for unprotected (`NoLock`) Western Digital drives via `wd-unlocker set-password` CLI (`--device`, `--hint`, `--password-stdin`) and an inline **Set Password Lock** GUI panel, backed by Handy Store Block 1 verification (`0xDA`/`0xD8`) and `0xC1 0xE2` (`OLDDEF`) in `wd-core` / `wd-unlocker-helper`.
- **Signed, CI-built releases:** release tarballs are now built, packaged, and published only by a tag-triggered `Release` GitHub Actions workflow (`.github/workflows/release.yml`), which fails unless the tagged commit is on `main`, the tag matches the `Cargo.toml` version, and `CHANGELOG.md` has a non-empty section for it, publishes pre-release versions as GitHub pre-releases, signs the tarball with a Sigstore-backed GitHub build provenance attestation (`actions/attest`), and attaches the attestation bundle (`.tar.gz.sigstore.json`) next to the tarball and `SHA256SUMS`. `README.md` now verifies a download with `gh attestation verify` (pinned to this repository's release workflow and tag, plus a `--bundle` variant that checks the attached bundle and needs no GitHub login) before anything is extracted or installed, since `SHA256SUMS` alone only detects corrupted downloads, not a replaced release. Packaging, `SHA256SUMS`, and the tarball smoke check moved into `scripts/package-release.sh`, which the workflow runs for every tag and as a pull-request dry run and maintainers run locally before tagging; `RELEASING.md` no longer builds or uploads release artifacts by hand.
- **Release publishing protection:** the `Release` workflow's publish job now runs in a protected `release` environment that only `v*` tags can deploy to and that waits for a required reviewer's approval before anything is attested or published; a `Release tags` ruleset lets only repository admins create, move, or delete `v*` tags; and releases published from now on are immutable, so their assets and tag can't be changed afterwards. `RELEASING.md` documents the settings and their limits, how to check them, a pre-tag check that the commit's workflow has the approval gate, and what to compare before approving.
- Custom WD-blue shield-and-padlock desktop application icon (`assets/icons/hicolor/`, 16x16 through 512x512 PNGs), embedded as the runtime window icon in `wd-unlocker` and installed into the user's `hicolor` icon theme by `install.sh` (and cleaned up by `uninstall.sh`).
- GitHub Actions CI workflow (`Rust (test, clippy, build)` and `Scripts & hygiene`) with pinned action SHAs, helper minimal-linkage check, `shellcheck`, udev rule invariant checks, and local-path hygiene check.
- **Unofficial app name and About dialog:** the GUI is now named **Disk Unlocker for Western Digital** (window title, header, and Applications menu entry; previously "WD Disk Unlocker", which read as Western Digital's own software), shows the project's shield-and-padlock logo in its header, and has an **About** dialog (header ⓘ button, `--preview about`) stating that it is an unofficial community project not affiliated with Western Digital, with a link to the project repository.
- GitHub issue forms (bug report, feature request, config) and pull request template.
- Security disclosure policy (`SECURITY.md`), release guide (`RELEASING.md`), and repository engineering guidelines (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`).
- Sanitized dark and light mode UI screenshots in `docs/images/` embedded in `README.md`, along with CI/release badges, trademark disclaimer, and security callout.
- Release tarball `SHA256SUMS` verification steps (`sha256sum -c SHA256SUMS`) in `README.md`.
- **Automatic drive hotplug detection in the GUI:** a background watcher polls a cheap sysfs fingerprint of attached WD drives (`wd_core::detect::wd_drive_fingerprint`: block name, kernel `diskseq`, `/dev/sg*` node, partitions) every 2 seconds and refreshes the drive list when drives are connected, removed, or replugged, without clicking **Scan for WD Drives**. Refreshes wait for running operations and for open password panels (unless the panel's drive was removed). The empty state now says a connected drive appears automatically.

### Changed
- **Complete pure-Rust rewrite** as a Cargo workspace (`wd-core`, `wd-unlocker-helper`, `wd-unlocker`), replacing Python 3, GTK 3, `pipx`, `wdpass`, `py3_sg`, `lsscsi`, and `sg3-utils`.
- **Non-root disk unlock at runtime:** no `sudo` or `pkexec` password prompts when unlocking drives. One-time `./install.sh` installs a udev `uaccess` rule (`70-wd-unlocker.rules`) for WD USB `/dev/sg*` disks and grants minimal `cap_sys_rawio+ep` to the tiny headless `wd-unlocker-helper` binary while the GUI and CLI run completely unprivileged.
- Replaced GTK 3 frontend with a pure-Rust `eframe`/`egui` GUI that automatically follows the system light/dark theme on Wayland and X11.
- **Hardened secret memory zeroization:** upgraded `sha2` to `0.11` with its `zeroize` feature (`Sha256` state and block buffer zeroized on drop, writing digests directly into `Zeroizing<[u8; 32]>` via `finalize_into_reset`, raising MSRV to Rust 1.88) and replaced growing stdin/IPC secret buffers with fixed-capacity pre-allocated `Zeroizing<Vec<u8>>` buffers that never reallocate.
- Formatted the workspace with `rustfmt` and added a `cargo fmt --all -- --check` step to the `Rust (test, clippy, build)` CI job and to the `CLAUDE.md` / `RELEASING.md` verification lists.
- **Fixed-capacity GUI password fields:** the GUI's password inputs keep the password in a `SecretInput` buffer (`crates/wd-unlocker/src/secret_input.rs`) that is pre-allocated to `MAX_PASSWORD_BYTES` and refuses edits that would exceed it, so typing or pasting never reallocates the buffer (which would leave an unzeroized copy of the password behind). Oversized edits are rejected whole (never silently truncated) and the user sees "Password is too long (maximum 4096 bytes)."
- **Data-loss warning when setting or changing a password:** the GUI **Set Hardware Password** and **Change Hardware Password** panels and the `wd-unlocker set-password` / `change-password` CLI commands (their `--help` and, on stderr, before passwords are read) now warn that a forgotten hardware password makes the drive's data unrecoverable.
- Sanitized built-in GUI preview fixture data in `crates/wd-unlocker/src/gui.rs` to use generic placeholder serial, volume label, and mount path.
- **Checksum-gated release commands:** the release tarball install steps in `README.md` are chained with `&&`, so a failed verification or checksum stops a pasted command block before anything is extracted or installed.
- Hardened `install.sh` and `uninstall.sh` for clean `shellcheck` compliance.
- **Zeroized helper request parsing:** `wd-unlocker-helper` requests now carry secrets hex-encoded under `password_hex` / `current_password_hex` / `new_password_hex`, and are deserialized through a flat, strict (`deny_unknown_fields`, per-op field checks) wire struct instead of serde's internally tagged enum, so passwords are decoded straight from the zeroizing stdin buffer into `Zeroizing` storage and never pass through serde_json's unescape scratch buffer or serde's `Content` buffering. The renamed fields make GUI/CLI and helper version skew fail closed; `./install.sh` updates both binaries together.
- **Stricter helper request fields:** `wd-unlocker-helper` now rejects any field an operation does not use even when it is sent as `null` (previously only `hint` tracked presence), and required fields sent as `null` are reported as `missing or null`. The `MAX_HELPER_STDIN_BYTES` documentation now describes the hex-encoded wire format.

### Fixed
- **False-positive unlock on wrong password:** upstream `wdpass` caught SCSI errors and exited with code `0`, causing the old GUI to report *"Device unlocked successfully!"* on every incorrect password. The native SCSI transport now checks SCSI status/sense directly and accurately distinguishes wrong password vs. lockout.
- **Shell injection and password corruption:** eliminated the temporary bash script (`echo "$password" | wdpass`) run via `pkexec`; passwords containing `"`, `$`, `` ` ``, `\`, `-n`, or Unicode are passed verbatim over a private stdin JSON pipe and zeroized from memory on drop.
- **128-bit cipher unlock payload length mismatch:** payload now strictly matches the CDB length (`24` bytes for 128-bit ciphers, `40` bytes for 256-bit / FDE).
- **Broken `sudo -S` fallback and `py3_sg.wdpass` module fallback:** removed along with the subprocess wrapper.
- **Unescaped markup in status messages:** eliminated GTK Pango markup rendering bugs.
- **UI race conditions and password hygiene:** disabled Refresh/controls during in-flight operations, added generation-guarded background worker updates, cleared and zeroized the password input immediately on unlock/exit, and replaced the fixed 3-second post-unlock timer with bounded non-blocking refresh polling.
- **GUI status banner wrapping:** wrapped long transient status and busy messages within the available window width (with vertical scroll clipping above the footer bar and an updated `520x580` layout) so warnings and verbose SCSI/helper errors remain fully readable without horizontal clipping or footer overlap, and added `--preview unlocked-warning`.
- **Password copies left by egui's `TextEdit`** (#41): the GUI's password inputs now use a custom `PasswordField` widget (`crates/wd-unlocker/src/secret_input/password_field.rs`). `TextEdit` copied the whole password every frame, into its undo history, and into a text layout while it was shown, and freed those copies without zeroizing them. The new widget edits the `SecretInput` buffer in place, draws a hidden password as dots without laying out text, lays out a shown password one character at a time, ignores Copy and Cut, and keeps IME off. `SecretInput` also wipes bytes vacated by deletes. A pasted password's trailing line break is dropped (as with `--password-stdin`), and pasted text with other line breaks is rejected with a message instead of having them turned into spaces. The field reports itself to screen readers as a password input, without its contents. Test allocators scan freed memory (as UTF-8, UTF-16, and UTF-32) while passwords are typed, edited with keys and the mouse, pasted, shown, and cleared, in the widget and in every GUI password panel, and find no password fragments.
- **Locked-view password hint wrapping:** the password hint card now wraps long hints (up to the 101 UTF-16 code unit Handy Store Block 1 maximum, including hints without spaces) beneath a top-aligned info icon instead of rendering one fixed-height row that overflowed the `520px` window and clipped the password field and **Unlock Drive** button.
- **Password hint control characters:** setting a hint now rejects control characters and Unicode bidirectional formatting characters (previously only NUL was rejected), and hints read from a drive's Handy Store Block 1, including ones written by other tools, have those characters replaced with `U+FFFD`. This stops a crafted drive from sending terminal control sequences through `wd-unlocker list`/`status` output or breaking the GUI hint card layout.
- **Aligned CLI and helper stdin size limits:** shared `MAX_PASSWORD_BYTES` (4 KiB) and `MAX_HELPER_STDIN_BYTES` (64 KiB) limits, exported from `wd-core::ipc`, so valid CLI passwords (including two-password change requests) are never rejected by `wd-unlocker-helper`, and fixed trailing `\n`/`\r\n` boundary handling on stdin readers.
- **Consistent password length limit:** `MAX_PASSWORD_BYTES` (4 KiB, now defined in `wd-core::protocol` and re-exported from `wd-core::ipc`) is enforced by every password operation (`unlock`, `set_password`, `change_password`, `disable_password`) before any SCSI command, by the `wd-core::ipc` entry points before the direct-root path or helper launch, and by `wd-unlocker-helper` before opening a device, so the GUI and root callers can no longer set a password the CLI would later reject (`InvalidInput`: "Password is too long (maximum 4096 bytes)").
- **Empty unlock passwords rejected before reaching the drive:** `protocol::unlock` now returns `PasswordEmpty` (`InvalidInput`) for an empty password before issuing any SCSI command, matching `set_password` / `change_password` / `disable_password`, so callers that bypass the GUI/CLI checks (`wd-unlocker-helper`, the direct-root path) cannot spend one of the drive's five unlock attempts on it. The `wd-core::ipc` entry points and `wd-unlocker-helper` now reject empty passwords up front (with the length limit) before launching the helper or opening a device.
- **SCSI short-write detection:** `SgDevice::scsi_write` now verifies that the actual transferred byte count (`data.len()` minus `SG_IO` residual `resid`) matches the full payload length, returning an error on short writes instead of treating them as success.
- **Muted text contrast:** raised the GUI's muted text color (footer, volume status, input placeholders) to at least the WCAG 2.1 AA 4.5:1 contrast ratio on every surface in both themes (previously 3.4–4.2:1), with a unit test covering primary, secondary, and muted text against all background surfaces.
- **Status color contrast:** status pills (**UNLOCKED** / **UNENCRYPTED** / **LOCKED** / **LOCKOUT**) and success/error/info banner text now meet WCAG 2.1 AA (≥ 4.5:1) in both themes. Light theme: darkened `success` from `(18,138,75)` to `(16,124,67)` and `warn` from `(184,108,0)` to `(154,90,0)`. Dark theme: lowered the status tint alpha to 12 and lightened `error` to `(250,130,120)` and `info` to `(112,182,255)`. Previously some pills were as low as 3.05:1. A test checks every status color against its tint (composited exactly as egui renders it), cards, and the window background.
- **Long volume labels in the GUI:** the Unlocked drive card's volume summary row now elides long filesystem labels (with the full label on hover) so the FS chip and `Mounted` / `Ready in Files` status stay inside the card, and the **Open … in Files** button elides just the label portion. Filled action buttons now elide any label that would not fit instead of painting past their bounds.
- **Label elision polish:** elided labels no longer leave a gap before the ellipsis when the cut lands after whitespace (`Foo …` is now `Foo…`), and the **Open … in Files** label is now verified to fit its button so it can never be elided twice and show two tooltips. The Open-label composition and the volume summary row's name width are covered by tests, along with zero/negative widths and empty labels.
- **`install.sh` prebuilt release tarball support:** automatically installs bundled `wd-unlocker` and `wd-unlocker-helper` binaries from extracted release tarballs without requiring `cargo`, while continuing to build from source in git checkouts (with optional `--prebuilt` and `--from-source` overrides).
- **`install.sh` custom Cargo target directories:** source builds no longer hardcode `target/release/` (honoring `CARGO_TARGET_DIR`, `CARGO_BUILD_TARGET_DIR`, and `.cargo/config.toml` `build.target-dir`), so freshly built binaries are installed rather than stale ones or none at all.
- **`install.sh` cross-compilation target triples:** source builds now install the exact `wd-unlocker` and `wd-unlocker-helper` executables reported by `cargo build --message-format=json-render-diagnostics` instead of assuming `<target-dir>/release/`, so a configured target triple (`CARGO_BUILD_TARGET` or `.cargo/config.toml` `build.target`, which place artifacts under `<target-dir>/<triple>/release/`) no longer fails validation or installs stale native binaries. Multiple configured triples, and executable paths that are not absolute or contain double quotes or backslashes, are rejected with a clear error.
- **Linux system light/dark theme detection:** queried the XDG Desktop Portal (`org.freedesktop.portal.Settings`) over session D-Bus with `GTK_THEME`, GTK `settings.ini`, and KDE `kdeglobals` fallbacks plus live `SettingChanged` updates, fixing the GUI always opening in dark mode on Ubuntu/Linux light desktops (`winit 0.30` returns `None` for `system_theme()` on Linux).

## [0.2.0] - 2026-05-10

### Added
- Detect the WD My Passport's lock state on launch via sysfs and skip the
  password prompt when the disk is already unlocked.
- Show the detected drive's model and capacity in the main window.
- "Refresh" button to re-detect the drive without restarting the app.
- Auto-refresh the displayed state about three seconds after a successful unlock
  so the form disappears once the kernel has re-enumerated the device.
- Pass `-d <device>` to `wdpass` based on the detected sysfs path instead of
  relying on the tool's own auto-detection.

### Fixed
- Respect the system GTK theme so labels remain readable under Ubuntu's dark
  mode. Previously a hardcoded light window background made the title,
  subtitle, and "Password:" label render as white-on-white.
- `install.sh` now detects when the `wdpass` pipx venv points at a Python
  interpreter that no longer exists (e.g. after an Ubuntu major-version
  upgrade) and rebuilds the venv. The previous "already installed → `pipx
  upgrade`" path could not recover from a dead interpreter and left the app
  silently broken.

## [0.1.0] - 2025-12-06

### Added
- Initial GTK3 GUI for unlocking Western Digital My Passport drives on
  Ubuntu/Linux, wrapping the `wdpass` command-line tool.
- `install.sh` and `uninstall.sh` for one-shot setup, including a desktop
  entry under the Applications menu.
