#!/usr/bin/env bash

# Uninstall script for WD Unlocker

set -euo pipefail

echo "======================================"
echo "WD Unlocker Uninstall Script"
echo "======================================"
echo ""

if [ "${EUID}" -eq 0 ]; then
    echo "Error: Please run ./uninstall.sh as your normal user (not with sudo)."
    echo "The script removes your desktop entry and invokes sudo only for system files."
    exit 1
fi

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
    if [ -e "$BIN_PATH" ]; then
        sudo rm -f "$BIN_PATH"
    fi
    if [ -e "$HELPER_PATH" ]; then
        sudo rm -f "$HELPER_PATH"
    fi
    if [ -e "$UDEV_RULE" ]; then
        sudo rm -f "$UDEV_RULE"
        sudo udevadm control --reload-rules
        sudo udevadm trigger --subsystem-match=scsi_generic
        sudo udevadm settle
    fi
fi

echo ""
echo "WD Unlocker has been uninstalled."
echo ""
