#!/usr/bin/env bash

# Uninstall script for WD Unlocker

set -euo pipefail

echo "======================================"
echo "WD Unlocker Uninstall Script"
echo "======================================"
echo ""

DESKTOP_FILE="$HOME/.local/share/applications/wd-unlocker.desktop"
if [ -f "$DESKTOP_FILE" ]; then
    echo "Removing desktop entry..."
    rm -f "$DESKTOP_FILE"
fi

BIN_PATH="/usr/local/bin/wd-unlocker"
HELPER_PATH="/usr/local/libexec/wd-unlocker-helper"
UDEV_RULE="/etc/udev/rules.d/70-wd-unlocker.rules"

NEEDS_SUDO=0
for p in "$BIN_PATH" "$HELPER_PATH" "$UDEV_RULE"; do
    if [ -e "$p" ]; then
        NEEDS_SUDO=1
        break
    fi
done

if [ "$NEEDS_SUDO" -eq 1 ]; then
    echo "Removing system binaries and udev rule (requires sudo)..."
    [ -e "$BIN_PATH" ] && sudo rm -f "$BIN_PATH"
    [ -e "$HELPER_PATH" ] && sudo rm -f "$HELPER_PATH"
    if [ -e "$UDEV_RULE" ]; then
        sudo rm -f "$UDEV_RULE"
        sudo udevadm control --reload-rules
        sudo udevadm trigger --subsystem-match=scsi_generic
    fi
fi

echo ""
echo "WD Unlocker has been uninstalled."
echo ""
