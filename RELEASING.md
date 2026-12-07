# Releasing WD Unlocker

This document describes the release process for `wd-unlocker`. All changes to `main` go through a pull request with passing CI checks.

## Release Protection

A release's attestation vouches for its tarball to every user who runs `gh attestation verify`, so publishing one is limited by these repository settings (one-time setup, already configured):

- **`Release tags` tag ruleset** (Settings → Rules → Rulesets): only repository admins can create, move, or delete `v*` tags. Anyone else with write access, and the workflow's own `GITHUB_TOKEN`, is refused.
- **Protected `release` environment** (Settings → Environments): the `Release` workflow's publish job runs in it, so it can't attest or publish until a required reviewer approves the deployment. Only `v*` tags can deploy to it, and administrators can't bypass the approval.
- **Immutable releases** (Settings → General → Releases → Enable release immutability): once a release is published, its assets can't be changed or deleted and its tag can't be moved or deleted. Deleting the release frees the tag, but GitHub never lets that tag name be used for a release again.

Check the settings with:

```bash
gh api repos/gautamchauhan/wd-unlocker/rulesets --jq '.[] | select(.target == "tag") | .name'
gh api repos/gautamchauhan/wd-unlocker/environments/release \
  --jq '[.can_admins_bypass, [.protection_rules[].type]]'
gh api repos/gautamchauhan/wd-unlocker/environments/release/deployment-branch-policies \
  --jq '.branch_policies[] | "\(.type) \(.name)"'
gh api repos/gautamchauhan/wd-unlocker/immutable-releases --jq .enabled
```

They should print `Release tags`, `[false,["required_reviewers","branch_policy"]]`, `tag v*`, and `true`.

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
cargo fmt --all -- --check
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

## 3. Dry-Run the Release Packaging

Release artifacts are built, packaged, signed, and published only by the `Release` workflow (`.github/workflows/release.yml`). Before tagging, run the same packaging script the workflow runs on the merged commit, so problems surface while no tag exists yet:

```bash
git checkout main
git pull --ff-only origin main
rm -rf dist
scripts/package-release.sh X.Y.Z
```

`scripts/package-release.sh` checks that `X.Y.Z` equals the `[workspace.package]` version in `Cargo.toml` and that `CHANGELOG.md` has a non-empty `## [X.Y.Z]` section, builds the release binaries for `x86_64-unknown-linux-gnu`, checks that `wd-unlocker-helper` links no GUI/D-Bus libraries, and packages `dist/wd-unlocker-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` (both binaries, `install.sh`, `uninstall.sh`, `README.md`, `LICENSE`, `udev/`, and `assets/`). It writes `dist/SHA256SUMS` and `dist/release-notes.md` (the `CHANGELOG.md` section the workflow will publish as release notes), then smoke-checks the tarball exactly as users receive it: checksum, extraction into a fresh directory, the layout that `install.sh --prebuilt` expects, ELF binaries, `--help`, `wd-unlocker --version`, and helper linkage. It prints `Tarball smoke check passed` on success; on any failure it exits non-zero and removes `dist/`.

The local `dist/` is only for checking. Never upload it; remove it when done:

```bash
rm -rf dist
```

The `Release` workflow also runs this dry run, without attesting or publishing anything, on pull requests that change `.github/workflows/release.yml`, `scripts/package-release.sh`, `Cargo.toml`, or `Cargo.lock`, so the release PR that bumps the version gets one too.

## 4. Tag and Watch the Release Workflow

Create an annotated tag on the merged commit on `main` and push it (only repository admins can push `v*` tags; see [Release Protection](#release-protection)). The workflow refuses to build a tag whose commit is not on `main`:

```bash
git tag -a vX.Y.Z -m "Release vX.Y.Z"
git push origin vX.Y.Z
```

Pushing the tag starts the `Release` workflow:

1. **Build, package & smoke-check** (read-only token): fails unless the tagged commit is on `main` and the tag is exactly `v` followed by the `[workspace.package]` version, runs `cargo test --workspace`, then runs `scripts/package-release.sh`.
2. **Attest & publish GitHub Release**: waits in the protected `release` environment until a required reviewer approves it, then signs the tarball with a Sigstore-backed GitHub build provenance attestation (`actions/attest`), verifies the resulting bundle with `gh attestation verify`, and creates the GitHub Release `vX.Y.Z` with the `CHANGELOG.md` section as its notes, attaching the tarball, `SHA256SUMS`, and the attestation bundle `wd-unlocker-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz.sigstore.json`. A version with a pre-release suffix (for example `vX.Y.Z-rc.1`, which needs its own `## [X.Y.Z-rc.1]` section in `CHANGELOG.md`) is published as a GitHub pre-release, so it never becomes the latest release.

Find the run (it can take a few seconds to appear) and watch it until it finishes:

```bash
gh run list --workflow release.yml --branch vX.Y.Z
gh run watch <run-id> --exit-status
```

When the build job passes, the run waits for approval (`gh run watch` keeps waiting too). Approve it only if the build job passed for the tag you just pushed: open the run (`gh run view <run-id> --web`), click **Review deployments**, select `release`, and click **Approve and deploy**. Rejecting the deployment publishes nothing.

**Do not upload release artifacts by hand** (no `gh release create` or `gh release upload` with locally built files, and no uploads through the web UI). A hand-built upload has no attestation, so it defeats the point of signing releases, and users' `gh attestation verify` rejects it. If the workflow fails:

- If only the publish job failed for a transient reason and no release was created, re-run it within a day (the packaged files are kept for one day): `gh run rerun <run-id> --failed`. The re-run waits for approval again.
- If the build job failed (so nothing was attested), fix the problem through a normal pull request, delete the tag (`git push --delete origin vX.Y.Z` and `git tag -d vX.Y.Z`; only admins can delete `v*` tags), and tag the fixed commit on `main` again.
- If the publish job failed after its `Attest build provenance` step succeeded, that build is already attested for `vX.Y.Z`: do not move the tag. Fix the problem and release a new patch version instead, so each tag only ever has one attested build.

## 5. Verify the Published Release

Download the published files into a fresh directory and verify them exactly as a user would, with both verification commands from `README.md` (through the GitHub API, and against the attached `.sigstore.json` bundle), and check that GitHub recorded the release as immutable (`gh release verify` fails for a release without GitHub's release attestation, which only immutable releases get). This needs GitHub CLI 2.102.0 or newer, logged in with `gh auth login`. Every step runs inside a `set -e` subshell, so any failure stops the block before `Published release verified` is printed:

```bash
VERSION=X.Y.Z
PKG="wd-unlocker-v${VERSION}-x86_64-unknown-linux-gnu"
VERIFY_DIR="$(mktemp -d)"
(
  set -e
  cd "$VERIFY_DIR"
  gh release download "v${VERSION}" --repo gautamchauhan/wd-unlocker
  ls -l
  gh release verify "v${VERSION}" --repo gautamchauhan/wd-unlocker
  gh release verify-asset "v${VERSION}" "${PKG}.tar.gz" --repo gautamchauhan/wd-unlocker
  gh attestation verify "${PKG}.tar.gz" \
    --repo gautamchauhan/wd-unlocker \
    --signer-workflow gautamchauhan/wd-unlocker/.github/workflows/release.yml \
    --source-ref "refs/tags/v${VERSION}"
  gh attestation verify "${PKG}.tar.gz" \
    --bundle "${PKG}.tar.gz.sigstore.json" \
    --repo gautamchauhan/wd-unlocker \
    --signer-workflow gautamchauhan/wd-unlocker/.github/workflows/release.yml \
    --source-ref "refs/tags/v${VERSION}"
  sha256sum -c SHA256SUMS
  echo "Published release verified"
)
rm -rf "$VERIFY_DIR"
```

The release must list exactly the tarball, `SHA256SUMS`, and the `.sigstore.json` bundle, and its notes must match the `## [X.Y.Z]` section of `CHANGELOG.md`. If any check fails, delete the release (`gh release delete vX.Y.Z`) and investigate. Because releases are immutable, the `vX.Y.Z` tag name can't be used for a release again: publish the fix as a new patch version.
