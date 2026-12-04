# Releasing WD Unlocker

This document describes the release process for `wd-unlocker`. All changes to `main` go through a pull request with passing CI checks.

## 1. Open a Release Tracking Issue

Open an issue titled `Release vX.Y.Z` listing the highlights and target version.

## 2. Prepare the Release PR

Create a branch from up-to-date `main`:

```bash
git checkout main
git pull --ff-only origin main
git checkout -b release/vX.Y.Z
```

Update release metadata:

1. Bump `version` in `Cargo.toml` (`[workspace.package]`).
2. Update `Cargo.lock` by running `cargo test --workspace`.
3. Move entries under `## [Unreleased]` in `CHANGELOG.md` into `## [X.Y.Z] - YYYY-MM-DD` (Keep a Changelog format), leaving a fresh `## [Unreleased]` heading at the top.

Run full local verification:

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --workspace
ldd target/release/wd-unlocker-helper
bash -n install.sh uninstall.sh
```

Commit and open a PR referencing the tracking issue (`Fixes #<issue>`):

```bash
git commit -m "chore(release): prepare vX.Y.Z"
git push -u origin release/vX.Y.Z
gh pr create --title "Release vX.Y.Z" --body "Fixes #<issue>"
```

Wait for all required CI checks (`Rust (test, clippy, build)` and `Scripts & hygiene`) to pass, then squash-merge the PR into `main`.

## 3. Tag and Build Release Artifacts

Pull the merged commit on `main` and create an annotated tag:

```bash
git checkout main
git pull --ff-only origin main
git tag -a vX.Y.Z -m "Release vX.Y.Z"
git push origin vX.Y.Z
```

Build release binaries and package the Linux `x86_64` tarball with checksums:

```bash
cargo build --release --workspace
mkdir -p dist/wd-unlocker-vX.Y.Z-x86_64-unknown-linux-gnu
cp target/release/wd-unlocker target/release/wd-unlocker-helper \
   install.sh uninstall.sh README.md LICENSE \
   dist/wd-unlocker-vX.Y.Z-x86_64-unknown-linux-gnu/
cp -r udev assets dist/wd-unlocker-vX.Y.Z-x86_64-unknown-linux-gnu/
tar -C dist -czf dist/wd-unlocker-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz \
    wd-unlocker-vX.Y.Z-x86_64-unknown-linux-gnu
(cd dist && sha256sum wd-unlocker-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz > SHA256SUMS)
```

## 4. Publish the GitHub Release

Create the GitHub Release from the tag, attaching the tarball and `SHA256SUMS`, with release notes matching `CHANGELOG.md`:

```bash
gh release create vX.Y.Z \
  dist/wd-unlocker-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz \
  dist/SHA256SUMS \
  --title "vX.Y.Z" \
  --notes-file <(awk '/^## \[X\.Y\.Z\]/{f=1;next}/^## \[/{f=0}f' CHANGELOG.md)
```

Remove the temporary `dist/` directory after verifying the published release page.
