#!/usr/bin/env bash

# Check that wd-unlocker-helper, which is granted cap_sys_rawio, links no GUI,
# D-Bus, or scripting libraries (CLAUDE.md, security invariant 1).
#
# Usage: scripts/check-helper-linkage.sh [helper-binary]
#
# Without an argument it builds the release workspace and checks the helper
# binary cargo reports, so a configured CARGO_TARGET_DIR, build.target-dir, or
# build.target can't make it check a stale binary or none at all.

set -euo pipefail

FORBIDDEN_LIBS='x11|wayland|gl|gtk|dbus|python'

die() {
    echo "Error: $*" >&2
    exit 1
}

if [ "$#" -gt 1 ]; then
    die "usage: scripts/check-helper-linkage.sh [helper-binary]"
elif [ "$#" -eq 1 ]; then
    helpers="$1"
else
    cd "$(dirname "${BASH_SOURCE[0]}")/.."
    messages="$(cargo build --release --workspace --message-format=json-render-diagnostics)" \
        || die "cargo build failed."
    # One path per configured target triple. Cargo reports up-to-date binaries too.
    helpers="$(printf '%s\n' "$messages" | sed -n \
        -e '/"reason":"compiler-artifact"/!d' \
        -e '/"name":"wd-unlocker-helper"[,}]/!d' \
        -e 's/.*"executable":"\([^"\\]*\)".*/\1/p')"
    [ -n "$helpers" ] || die "cargo build did not report a wd-unlocker-helper executable."
fi

while IFS= read -r helper; do
    deps="$(ldd "$helper")" || die "ldd failed for '$helper'."
    printf '%s:\n%s\n' "$helper" "$deps"
    # Match library names only: a path may contain "gl" (glibc-hwcaps, for example).
    if printf '%s\n' "$deps" | awk '{ print $1 }' | grep -iE "$FORBIDDEN_LIBS" >&2; then
        die "'$helper' links the forbidden libraries above."
    fi
done <<< "$helpers"
echo "Helper linkage check passed"
