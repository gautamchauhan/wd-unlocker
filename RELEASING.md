# Releasing Disk Unlocker for Western Digital

This document describes the release process for `wd-unlocker`. All changes to `main` go through a pull request with passing CI checks.

## Release Protection

A release's attestation vouches for its tarball to every user who runs `gh attestation verify`, so publishing one is limited by these repository settings (one-time setup, already configured):

- **`Release tags` tag ruleset** (Settings → Rules → Rulesets): only repository admins can create, move, or delete `v*` tags. Anyone else with write access, and the workflow's own `GITHUB_TOKEN`, is refused.
- **Protected `release` environment** (Settings → Environments): the `Release` workflow's publish job runs in it, so it can't attest or publish until a required reviewer (the repository owner) approves the deployment. The person who pushed the tag may approve it, since the owner both tags and approves releases. Only `v*` tags can deploy to it, and administrators can't bypass the approval.
- **Immutable releases** (Settings → General → Releases → Enable release immutability): once a release is published, its assets can't be changed or deleted and its tag can't be moved or deleted. Its title and notes can still be edited. After deleting an immutable release you can delete its tag, but that tag name can never be used again. This applies only to releases published after it was enabled, so `v0.2.0` and earlier are not immutable.

These settings have limits:

- **The approval gate lives in the tagged commit's workflow file.** A tag runs the `release.yml` of the commit it points at, so a commit from before the gate was added (anything before v0.3.0's release commit) would attest and publish without approval. Check the commit before tagging it (step 4). The signing certificate records the environment, so an attestation made without approval is caught after publishing (step 5).
- **Approval is the only check on an admin.** Admins bypass the tag ruleset, so before approving, confirm that the run is for the commit you tagged (step 4).
- **Anyone with write access can create a GitHub Release for an existing tag.** Such a release has no attestation, so `gh attestation verify` rejects it, but it would use up the tag name and make the real publish job fail. Keep write access limited to admins.

Check the settings with:

```bash
gh api repos/gautamchauhan/wd-unlocker/rulesets --jq '.[] | select(.target == "tag") | .id' \
  | xargs -I{} gh api repos/gautamchauhan/wd-unlocker/rulesets/{} \
      --jq '[.name, .enforcement, .conditions.ref_name.include, [.rules[].type], [.bypass_actors[] | "\(.actor_type) \(.actor_id) \(.bypass_mode)"]]'
gh api repos/gautamchauhan/wd-unlocker/environments/release \
  --jq '{can_admins_bypass, rules: [.protection_rules[].type], reviewers: [.protection_rules[].reviewers[]?.reviewer.login]}'
gh api repos/gautamchauhan/wd-unlocker/environments/release/deployment-branch-policies \
  --jq '.branch_policies[] | "\(.type) \(.name)"'
gh api repos/gautamchauhan/wd-unlocker/immutable-releases --jq .enabled
```

They should print:

```text
["Release tags","active",["refs/tags/v*"],["creation","update","deletion","non_fast_forward"],["RepositoryRole 5 always"]]
{"can_admins_bypass":false,"reviewers":["gautamchauhan"],"rules":["required_reviewers","branch_policy"]}
tag v*
true
```

(`RepositoryRole 5` is the repository admin role.)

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
4. For a new minor or major version, update the supported versions in `SECURITY.md`.
5. Update the version shown elsewhere: the placeholder in `.github/ISSUE_TEMPLATE/bug_report.yml`, and the footer in the `docs/images/` screenshots (retake them with `--screenshot`: `--preview locked-filled` with `--theme dark` and `--theme light`, and `--preview unlocked` with `--theme dark`).

Run full local verification:

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --workspace
scripts/check-helper-linkage.sh
printf '%s\0' install.sh uninstall.sh scripts/*.sh | xargs -0 -n1 bash -n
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

`scripts/package-release.sh` checks that `X.Y.Z` equals the `[workspace.package]` version in `Cargo.toml` and that `CHANGELOG.md` has a non-empty `## [X.Y.Z]` section as its newest release, builds the release binaries for `x86_64-unknown-linux-gnu`, checks that `wd-unlocker-helper` links no GUI/D-Bus libraries, and packages `dist/wd-unlocker-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz` (both binaries, `install.sh`, `uninstall.sh`, `README.md`, `LICENSE`, `udev/`, and `assets/`). It writes `dist/SHA256SUMS` and `dist/release-notes.md` (the `CHANGELOG.md` section the workflow will publish as release notes), then smoke-checks the tarball exactly as users receive it: checksum, extraction into a fresh directory, the layout that `install.sh --prebuilt` expects, ELF binaries, `--help`, `wd-unlocker --version`, helper linkage, and that neither binary embeds a home directory path (the build maps the builder's source paths to neutral names). It prints `Tarball smoke check passed` on success; on any failure it exits non-zero and removes `dist/`.

The local `dist/` is only for checking. Never upload it; remove it when done:

```bash
rm -rf dist
```

The `Release` workflow also runs this dry run, without attesting or publishing anything, on pull requests that change `.github/workflows/release.yml`, a script in `scripts/`, `Cargo.toml`, `Cargo.lock`, or `CHANGELOG.md`, so every release PR gets one too.

## 4. Tag and Watch the Release Workflow

Create an annotated tag on the merged commit on `main` and push it (only repository admins can push `v*` tags; see [Release Protection](#release-protection)). The workflow refuses to build a tag whose commit is not on `main`:

```bash
git checkout main
git pull --ff-only origin main
git show HEAD:.github/workflows/release.yml | grep -qx '    environment: release' \
  && git tag -a vX.Y.Z -m "Release vX.Y.Z" \
  && git push origin vX.Y.Z
```

The `grep` stops the chain unless the commit's `release.yml` runs the publish job in the `release` environment, so the tag can't start a release that skips approval.

Pushing the tag starts the `Release` workflow:

1. **Build, package & smoke-check** (read-only token): fails unless the tagged commit is on `main` and the tag is exactly `v` followed by the `[workspace.package]` version, runs `cargo test --workspace`, then runs `scripts/package-release.sh`.
2. **Attest & publish GitHub Release**: waits in the protected `release` environment until a required reviewer approves it, then signs the tarball with a Sigstore-backed GitHub build provenance attestation (`actions/attest`), verifies the resulting bundle with `gh attestation verify`, and creates the GitHub Release `vX.Y.Z` with the `CHANGELOG.md` section as its notes, attaching the tarball, `SHA256SUMS`, and the attestation bundle `wd-unlocker-vX.Y.Z-x86_64-unknown-linux-gnu.tar.gz.sigstore.json`. A version with a pre-release suffix (for example `vX.Y.Z-rc.1`, which needs its own `## [X.Y.Z-rc.1]` section in `CHANGELOG.md`) is published as a GitHub pre-release, so it never becomes the latest release.

Find the run (it can take a few seconds to appear) and watch it until it finishes:

```bash
gh run list --workflow release.yml --branch vX.Y.Z
gh run watch <run-id> --exit-status
```

When the build job passes, the run waits for approval (`gh run watch` keeps waiting too). Before approving, check that the run is for the commit you tagged:

```bash
gh run view <run-id> --json event,headBranch,headSha --jq '"\(.event) \(.headBranch) \(.headSha)"'
git rev-parse 'vX.Y.Z^{commit}'
```

The first command must print `push vX.Y.Z` followed by the commit the second one prints. Then open the run (`gh run view <run-id> --web`), click **Review deployments**, select `release`, and click **Approve and deploy**.

Approve within a day of the build job finishing: the publish job downloads the files the build job stored, which are kept for one day. If that has passed, re-run the whole workflow with `gh run rerun <run-id>` (without `--failed`); it rebuilds and asks for approval again. Rejecting the deployment publishes nothing. If you rejected it by mistake, re-run it the same way. If the run isn't yours, don't approve it, and delete the tag.

**Do not upload release artifacts by hand** (no `gh release create` or `gh release upload` with locally built files, and no uploads through the web UI). A hand-built upload has no attestation, so it defeats the point of signing releases, and users' `gh attestation verify` rejects it. If the workflow fails:

- If only the publish job failed for a transient reason and no release was created, re-run it within a day (the packaged files are kept for one day): `gh run rerun <run-id> --failed`. The re-run waits for approval again.
- If the build job failed (so nothing was attested), fix the problem through a normal pull request, delete the tag (`git push --delete origin vX.Y.Z` and `git tag -d vX.Y.Z`; only admins can delete `v*` tags), and tag the fixed commit on `main` again.
- If the publish job failed after its `Attest build provenance` step succeeded, that build is already attested for `vX.Y.Z`: do not move the tag. Fix the problem and release a new patch version instead, so each tag only ever has one attested build.

## 5. Verify the Published Release

Download the published files into a fresh directory and verify them exactly as a user would, with both verification commands from `README.md` (through the GitHub API, and against the attached `.sigstore.json` bundle), and check that GitHub recorded the release as immutable (`gh release verify` fails for a release without GitHub's release attestation, which only immutable releases get). The last check reads the signing certificate's deployment environment (extension `1.3.6.1.4.1.57264.1.23`), which `gh attestation verify` doesn't check: it must be `release`, or the release was attested without going through the approval gate. This needs `jq`, `openssl`, and GitHub CLI 2.102.0 or newer, logged in with `gh auth login`. Every step runs inside a `set -e` subshell, so any failure stops the block before `Published release verified` is printed:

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
  jq -r .verificationMaterial.certificate.rawBytes "${PKG}.tar.gz.sigstore.json" | base64 -d > cert.der
  openssl x509 -inform DER -in cert.der -noout -text > cert.txt
  grep -A1 -F '1.3.6.1.4.1.57264.1.23:' cert.txt | grep -x ' *\.\.release' \
    || { echo "The certificate does not name the release environment"; exit 1; }
  echo "Published release verified"
)
STATUS=$?
rm -rf "$VERIFY_DIR"
(exit "$STATUS")
```

The release must list exactly the tarball, `SHA256SUMS`, and the `.sigstore.json` bundle, and its notes must match the `## [X.Y.Z]` section of `CHANGELOG.md`. Wrong notes or a wrong title can be fixed in place (`gh release edit vX.Y.Z --notes-file <file>`). If any other check fails, delete the release (`gh release delete vX.Y.Z`) and investigate. Because releases are immutable, the `vX.Y.Z` tag name can never be used again: publish the fix as a new patch version.
