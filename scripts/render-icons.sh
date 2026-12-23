#!/usr/bin/env bash

# Render the application icon PNGs in assets/icons/hicolor/ from their SVG
# sources. Run it after editing an SVG, and commit the PNGs it writes.
#
# Needs resvg (cargo install resvg); set RESVG to use a binary outside PATH.

set -euo pipefail

RESVG="${RESVG:-resvg}"
if ! RESVG_PATH="$(command -v "$RESVG")"; then
    echo "Error: '$RESVG' not found. Install it with 'cargo install resvg', or set RESVG." >&2
    exit 1
fi
# Absolute, because the script changes directory below.
RESVG_PATH="$(realpath "$RESVG_PATH")"

cd "$(dirname "${BASH_SOURCE[0]}")/../assets/icons"

for size in 16 24 32 48 64 128 256 512; do
    source_svg=wd-unlocker.svg
    if [ "$size" -le 32 ]; then
        source_svg=wd-unlocker-small.svg
    fi
    out="hicolor/${size}x${size}/apps/wd-unlocker.png"
    "$RESVG_PATH" --width "$size" --height "$size" "$source_svg" "$out"
    echo "Rendered assets/icons/$out from $source_svg"
done
