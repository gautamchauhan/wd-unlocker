# Project Engineering Guidelines

This file defines the repository workflow, code standards, and security invariants for `wd-unlocker`.

## Git & GitHub Workflow

- **Protected `main` branch:** Never push directly to `main`. Every change goes through a branch and pull request with passing CI checks.
- **One issue, one branch, one PR:** Create or reference a GitHub issue for non-trivial changes, work on a focused branch (`feat/...`, `fix/...`, `chore/...`, `docs/...`), and close the issue via `Fixes #<N>` in the PR description.
- **Conventional Commits:** Use clear prefixes (`feat:`, `fix:`, `chore:`, `docs:`, `refactor:`, `test:`). Keep commits atomic and scoped.
- **No AI attribution anywhere:** Do not include `Co-Authored-By:` AI trailers, "Generated with..." footers, or AI tool references in commit messages, PR titles/descriptions, issues, release notes, or documentation.
- **No personal data in the repository:** Never commit local home directory paths, real drive serial numbers, personal volume labels, or real password hints. Preview fixtures in `crates/wd-unlocker/src/gui.rs` and screenshots in `docs/images/` must use generic placeholders (`0000000000000000`, `My Passport`, etc.).

## Workspace Architecture

- `crates/wd-core` — Pure-Rust Western Digital SCSI encryption protocol (`protocol.rs`), Linux `SG_IO` transport and device validation (`sg.rs`), sysfs drive discovery (`detect.rs`), and helper stdin/stdout JSON IPC (`ipc.rs`).
- `crates/wd-unlocker-helper` — Minimal headless binary granted `cap_sys_rawio+ep` at install time. Executes only hardcoded WD security SCSI commands (`probe`, `unlock`, `set_password`, `change_password`, `disable_password`).
- `crates/wd-unlocker` — Unprivileged `eframe`/`egui` desktop GUI, CLI subcommands, UDisks2 D-Bus partition rescan/mount (`udisks.rs`), and single-instance enforcement (`single_instance.rs`).
- `udev/70-wd-unlocker.rules` — Grants `TAG+="uaccess"` to WD USB (`idVendor=="1058"`) SCSI disk (`type=="0"`) generic nodes (`/dev/sg*`).

## Security Invariants (Non-Negotiable)

1. **Least-privilege helper linkage:** `wd-unlocker-helper` must remain headless with zero GUI, X11, Wayland, OpenGL, GTK, D-Bus, or scripting dependencies (`scripts/check-helper-linkage.sh` checks this; it should link only `libc` / `libgcc_s` and be built only from the crates listed there).
2. **Strict `/dev/sg*` validation:** Before issuing `SG_IO`, validate the `/dev/sg<N>` path format, verify sysfs attributes (`vendor == "WD"`, `type == "0"`, USB `idVendor == "1058"`), open with `O_NOFOLLOW | O_CLOEXEC`, and verify via `fstat` that the fd is a character device with major number `21`.
3. **No arbitrary SCSI pass-through:** `wd-unlocker-helper` only performs typed, hardcoded WD protocol operations. Never accept raw SCSI CDBs over IPC.
4. **Secret hygiene:** Never pass passwords through command-line arguments, environment variables, shell interpolation, or temp files. Always pass secrets over private `stdin` pipes and wrap secret buffers in `zeroize::Zeroizing`.
5. **udev rule ordering & matching:** Keep the rule filename sorting before `73-seat-late.rules` (`70-wd-unlocker.rules`) so `systemd-logind` applies `uaccess`. Never combine `ATTRS{idVendor}` and `ATTRS{type}` in a single rule line (they belong to different parent devices in sysfs).

## Required Verification Before Opening a PR

Run all checks locally before pushing:

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --workspace
scripts/check-helper-linkage.sh
printf '%s\0' install.sh uninstall.sh scripts/*.sh | xargs -0 -n1 bash -n
```

CI runs both `Rust (test, clippy, build)` and `Scripts & hygiene` (including `shellcheck`, udev rule invariant checks, and local-path checks) on every PR and push to `main`.
