## Summary

Fixes #

<!-- Briefly describe what changed and why. -->

## Changes

-

## Verification

- [ ] `cargo test --workspace` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo build --release --workspace` succeeds
- [ ] `printf '%s\0' install.sh uninstall.sh scripts/*.sh | xargs -0 -n1 bash -n` passes
- [ ] If touching `wd-unlocker-helper`, `wd-core`, or `udev/70-wd-unlocker.rules`, verified least-privilege boundary (`ldd` has no GUI/D-Bus deps, strict `/dev/sg<N>` + sysfs + `O_NOFOLLOW` + `fstat` major 21 validation, zeroized secret buffers)
- [ ] Updated `README.md` / `CHANGELOG.md` if user-facing behavior changed
