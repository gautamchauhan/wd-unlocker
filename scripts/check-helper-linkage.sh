#!/usr/bin/env bash

# Check that wd-unlocker-helper, which is granted cap_sys_rawio, links no GUI,
# D-Bus, or scripting libraries and is built only from known crates (CLAUDE.md,
# security invariant 1).
#
# Usage: scripts/check-helper-linkage.sh [helper-binary]
#
# Without an argument it checks the helper's crates, builds the release
# workspace, and checks the helper binary cargo reports, so a configured
# CARGO_TARGET_DIR, build.target-dir, or build.target can't make it check a
# stale binary or none at all. With an argument it checks only that binary.

set -euo pipefail

FORBIDDEN_LIBS='x11|wayland|gl|gtk|dbus|python'

# Every crate the helper is built from, with proc macros and build dependencies.
# Before adding one, check that a program with cap_sys_rawio should contain it:
# no GUI, windowing, D-Bus, networking, or scripting code.
ALLOWED_CRATES="
    block-buffer cfg-if cpufeatures crypto-common digest hybrid-array itoa libc
    memchr proc-macro2 quote serde serde_core serde_derive serde_json sha2 syn
    thiserror thiserror-impl typenum unicode-ident wd-core wd-unlocker-helper
    zeroize zeroize_derive zmij
"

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

    # ldd lists only libraries that are linked directly, and GUI crates load
    # theirs at run time, so check the crates too. Listing the whole workspace
    # includes the features its other crates turn on, as in the build below.
    crates="$(cargo tree --workspace --no-dedupe --prefix depth --edges normal,build --target all \
        | awk '/^0/ { in_helper = ($1 == "0wd-unlocker-helper") }
               in_helper { sub(/^[0-9]+/, "", $1); print $1 }' | sort -u)" \
        || die "could not list the crates wd-unlocker-helper is built from."
    [ -n "$crates" ] || die "cargo tree did not list wd-unlocker-helper."
    # shellcheck disable=SC2086 # one crate name per word
    unexpected="$(printf '%s\n' "$crates" | grep -vxF "$(printf '%s\n' $ALLOWED_CRATES)" || [ $? -eq 1 ])" \
        || die "could not compare the crates with ALLOWED_CRATES."
    if [ -n "$unexpected" ]; then
        printf '%s\n' "$unexpected" >&2
        die "wd-unlocker-helper is built from the crates above, which are not in ALLOWED_CRATES in this script."
    fi
    echo "wd-unlocker-helper is built from known crates only"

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
