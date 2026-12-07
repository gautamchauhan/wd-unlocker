#!/usr/bin/env bash

# Uninstall script for Disk Unlocker for Western Digital

set -euo pipefail

echo "==================================================="
echo "Disk Unlocker for Western Digital: Uninstall Script"
echo "==================================================="
echo ""

if [ "${EUID}" -eq 0 ]; then
    echo "Error: Please run ./uninstall.sh as your normal user (not with sudo)."
    echo "The script removes your desktop entry and application icons, and invokes sudo only for system files."
    exit 1
fi

if [[ "${XDG_DATA_HOME:-}" == /* ]]; then
    DATA_HOME="${XDG_DATA_HOME%/}"
else
    DATA_HOME="$HOME/.local/share"
fi
APPS_DIR="$DATA_HOME/applications"
DESKTOP_FILE="$APPS_DIR/wd-unlocker.desktop"
if [ -f "$DESKTOP_FILE" ] || [ -L "$DESKTOP_FILE" ]; then
    echo "Removing desktop entry..."
    rm -f "$DESKTOP_FILE"
    if command -v update-desktop-database >/dev/null 2>&1; then
        update-desktop-database "$APPS_DIR" >/dev/null 2>&1 || true
    fi
fi

ICON_DEST_ROOT="$DATA_HOME/icons/hicolor"
ICON_SIZES=(16x16 24x24 32x32 48x48 64x64 128x128 256x256 512x512)
REMOVED_ICONS=0
for size in "${ICON_SIZES[@]}"; do
    icon_file="$ICON_DEST_ROOT/$size/apps/wd-unlocker.png"
    if [ -f "$icon_file" ] || [ -L "$icon_file" ]; then
        rm -f "$icon_file"
        REMOVED_ICONS=1
    fi
done
if [ "$REMOVED_ICONS" -eq 1 ]; then
    echo "Removing application icons..."
    if [ -d "$ICON_DEST_ROOT" ]; then
        touch "$ICON_DEST_ROOT" 2>/dev/null || true
    fi
    if command -v gtk-update-icon-cache >/dev/null 2>&1; then
        gtk-update-icon-cache -f -t "$ICON_DEST_ROOT" >/dev/null 2>&1 || true
    elif command -v gtk4-update-icon-cache >/dev/null 2>&1; then
        gtk4-update-icon-cache -f -t "$ICON_DEST_ROOT" >/dev/null 2>&1 || true
    fi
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
echo "Disk Unlocker for Western Digital has been uninstalled."
echo ""
