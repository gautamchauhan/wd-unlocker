#!/usr/bin/env bash

# Build, package, checksum, and smoke-check a wd-unlocker release tarball.
#
# This is the single source of truth for release packaging: the release
# workflow (.github/workflows/release.yml) runs it for every tag and as a
# pull-request dry run, and maintainers run it locally before tagging. It never
# signs, tags, uploads, or publishes anything.

set -euo pipefail

TARGET_TRIPLE="x86_64-unknown-linux-gnu"

usage() {
    cat << 'EOF'
Usage: scripts/package-release.sh <version>

Build the release binaries and write to dist/ (at the repository root):
  wd-unlocker-v<version>-x86_64-unknown-linux-gnu.tar.gz
  SHA256SUMS
  release-notes.md   (the CHANGELOG.md section for <version>)

<version> is the release version without the leading "v" (for example 0.4.0).
It must equal the [workspace.package] version in Cargo.toml, and CHANGELOG.md
must have a non-empty "## [<version>]" section as its newest release. The script
then smoke-checks the tarball exactly as users receive it and exits non-zero on
any problem.

dist/ must not exist yet; remove it first (rm -rf dist).
EOF
}

die() {
    echo "Error: $*" >&2
    exit 1
}

if [ "$#" -ne 1 ]; then
    usage >&2
    exit 2
fi
case "$1" in
    -h|--help)
        usage
        exit 0
        ;;
esac

VERSION="$1"
if ! [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
    die "'$VERSION' is not a release version like 0.4.0 (do not include the leading 'v')."
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$REPO_ROOT"

PKG_NAME="wd-unlocker-v${VERSION}-${TARGET_TRIPLE}"
TARBALL="${PKG_NAME}.tar.gz"
DIST_DIR="$REPO_ROOT/dist"
BUILD_DIR="$REPO_ROOT/target/$TARGET_TRIPLE/release"

# --- Release metadata checks -------------------------------------------------

cargo_version="$(awk '
    /^[[:space:]]*\[/ {
        in_section = ($0 ~ /^[[:space:]]*\[workspace\.package\][[:space:]]*(#.*)?$/)
        next
    }
    in_section && /^[[:space:]]*version[[:space:]]*=/ {
        value = $0
        sub(/^[^=]*=[[:space:]]*"/, "", value)
        sub(/".*$/, "", value)
        print value
        exit
    }
' Cargo.toml)"
[ -n "$cargo_version" ] || die "Could not read the [workspace.package] version from Cargo.toml."
if [ "$VERSION" != "$cargo_version" ]; then
    die "Release version '$VERSION' does not match the [workspace.package] version '$cargo_version' in Cargo.toml."
fi

if [ -e "$DIST_DIR" ] || [ -L "$DIST_DIR" ]; then
    die "'$DIST_DIR' already exists; remove it first (rm -rf dist) so no stale files are published."
fi

# Collect the body of the "## [<version>]" section (up to the next "## " heading),
# trimming leading and trailing blank lines. Fail if it has no content besides
# sub-headings.
release_notes="$(awk -v heading="## [${VERSION}]" '
    index($0, heading) == 1 { found = 1; in_section = 1; next }
    in_section && /^## / { in_section = 0 }
    in_section { lines[++n] = $0 }
    END {
        if (!found) exit 3
        first = 1
        while (first <= n && lines[first] ~ /^[[:space:]]*$/) first++
        last = n
        while (last >= first && lines[last] ~ /^[[:space:]]*$/) last--
        content = 0
        for (i = first; i <= last; i++) {
            print lines[i]
            if (lines[i] !~ /^[[:space:]]*$/ && lines[i] !~ /^[[:space:]]*#/) content = 1
        }
        if (!content) exit 4
    }
' CHANGELOG.md)" || {
    status=$?
    case "$status" in
        3) die "CHANGELOG.md has no '## [${VERSION}]' section." ;;
        4) die "The '## [${VERSION}]' section in CHANGELOG.md is empty." ;;
        *) die "Could not read CHANGELOG.md (awk exit status $status)." ;;
    esac
}

# A release PR that adds a new section but forgets to bump Cargo.toml would
# otherwise be checked against the previous release's section, and pass.
newest_heading="$(awk '/^## / && !/^## \[Unreleased\]/ { print; exit }' CHANGELOG.md)"
if [[ "$newest_heading" != "## [${VERSION}]"* ]]; then
    die "The newest release in CHANGELOG.md is '${newest_heading}', not '## [${VERSION}]'. Does the version in Cargo.toml need a bump?"
fi

# --- Build -------------------------------------------------------------------

# An explicit --target and --target-dir pin where the binaries land, so a
# configured CARGO_TARGET_DIR, build.target-dir, or build.target can never make
# this script package stale binaries or binaries built for another triple.
#
# Panic messages embed source paths, so map the builder's directories to neutral
# names. rustc applies the last mapping that matches. The encoded form is split
# only on \x1f, so paths may contain spaces, and it overrides any other
# configured rustflags.
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
sysroot="$(rustc --print sysroot)"
remap_flags=(
    "--remap-path-prefix=$HOME=/builder"
    "--remap-path-prefix=$cargo_home=/cargo"
    "--remap-path-prefix=$sysroot=/rust"
    "--remap-path-prefix=$REPO_ROOT=/wd-unlocker"
)
CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; printf '%s' "${remap_flags[*]}")" \
cargo build --release --locked --workspace \
    --target "$TARGET_TRIPLE" \
    --target-dir "$REPO_ROOT/target"

for bin in wd-unlocker wd-unlocker-helper; do
    if [ -L "$BUILD_DIR/$bin" ] || [ ! -f "$BUILD_DIR/$bin" ]; then
        die "Built binary missing: $BUILD_DIR/$bin"
    fi
done

echo "Checking wd-unlocker-helper linkage before packaging:"
scripts/check-helper-linkage.sh "$BUILD_DIR/wd-unlocker-helper"

# --- Package -----------------------------------------------------------------

WORK_DIR="$(mktemp -d)"
DIST_CREATED=0
cleanup() {
    local status=$?
    rm -rf "$WORK_DIR"
    # dist/ did not exist before this run, so on failure remove it entirely:
    # a tarball that failed any check must never be left around to publish.
    if [ "$status" -ne 0 ] && [ "$DIST_CREATED" -eq 1 ]; then
        rm -rf "$DIST_DIR"
        echo "Removed $DIST_DIR because packaging or the smoke check failed." >&2
    fi
}
trap cleanup EXIT
STAGE_DIR="$WORK_DIR/stage/$PKG_NAME"
SMOKE_DIR="$WORK_DIR/smoke"
mkdir -p "$STAGE_DIR" "$SMOKE_DIR"

cp "$BUILD_DIR/wd-unlocker" "$BUILD_DIR/wd-unlocker-helper" \
   install.sh uninstall.sh README.md LICENSE \
   "$STAGE_DIR/"
cp -R udev assets "$STAGE_DIR/"
# Normalize permissions so the tarball does not depend on the builder's umask.
chmod -R u=rwX,go=rX "$STAGE_DIR"

mkdir "$DIST_DIR"
DIST_CREATED=1
# Record root ownership instead of the builder's user and group names.
tar -C "$WORK_DIR/stage" --sort=name --owner=0 --group=0 --numeric-owner \
    -czf "$DIST_DIR/$TARBALL" "$PKG_NAME"
(cd "$DIST_DIR" && sha256sum "$TARBALL" > SHA256SUMS)
printf '%s\n' "$release_notes" > "$DIST_DIR/release-notes.md"

# --- Smoke check -------------------------------------------------------------

# Check the packaged tarball exactly as users receive it: verify the checksum,
# extract it into a fresh directory, and confirm the layout that
# `install.sh --prebuilt` expects.
(
    set -e
    cd "$DIST_DIR"
    sha256sum -c SHA256SUMS
    outside="$(tar -tzf "$TARBALL" | awk -v prefix="$PKG_NAME/" 'index($0, prefix) != 1')"
    test -z "$outside" || { echo "tarball entries outside $PKG_NAME/:"; echo "$outside"; exit 1; }
    tar -C "$SMOKE_DIR" -xzf "$TARBALL"
    cd "$SMOKE_DIR/$PKG_NAME"
    for f in wd-unlocker wd-unlocker-helper install.sh uninstall.sh; do
        test -x "$f" || { echo "missing or not executable: $f"; exit 1; }
    done
    for f in README.md LICENSE udev/70-wd-unlocker.rules; do
        test -f "$f" || { echo "missing: $f"; exit 1; }
    done
    for size in 16x16 24x24 32x32 48x48 64x64 128x128 256x256 512x512; do
        test -f "assets/icons/hicolor/$size/apps/wd-unlocker.png" || { echo "missing icon: $size"; exit 1; }
    done
    for f in wd-unlocker wd-unlocker-helper; do
        test "$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n')" = "7f454c46" || { echo "not an ELF binary: $f"; exit 1; }
    done
    for f in wd-unlocker wd-unlocker-helper; do
        if grep -aoE '/(home|Users)/[A-Za-z0-9._-]+/' "$f" \
            || grep -aoF -e "$cargo_home/registry/" -e "$sysroot/lib/" \
                -e "$REPO_ROOT/crates/" -e "$REPO_ROOT/target/" "$f"; then
            echo "$f embeds the build machine's paths above"
            exit 1
        fi
    done
    ./install.sh --help >/dev/null
    ./wd-unlocker --help >/dev/null
    reported="$(./wd-unlocker --version)"
    test "$reported" = "wd-unlocker $VERSION" || { echo "wd-unlocker --version reported '$reported', expected 'wd-unlocker $VERSION'"; exit 1; }
    "$REPO_ROOT/scripts/check-helper-linkage.sh" ./wd-unlocker-helper
    echo "Tarball smoke check passed"
)

echo ""
echo "Release artifacts in $DIST_DIR:"
(cd "$DIST_DIR" && ls -l "$TARBALL" SHA256SUMS release-notes.md && cat SHA256SUMS)
