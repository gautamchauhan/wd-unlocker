#!/usr/bin/env bash

# WD Unlocker Installation Script
# Builds the pure-Rust binaries and performs the one-time system setup
# required for passwordless, non-root disk unlocking at runtime.

set -euo pipefail

echo "======================================"
echo "WD Unlocker Installation Script"
echo "======================================"
echo ""

if [ "${EUID}" -eq 0 ]; then
    echo "Error: Please run ./install.sh as your normal user (not with sudo)."
    echo "The script builds with cargo as your user and invokes sudo only for the"
    echo "one-time system setup (binaries, udev rule, and helper capability)."
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: 'cargo' (Rust toolchain) was not found in PATH."
    echo "Install Rust via https://rustup.rs/ or your distribution's package manager:"
    echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    exit 1
fi

find_setcap() {
    if command -v setcap >/dev/null 2>&1; then
        command -v setcap
    elif [ -x /usr/sbin/setcap ]; then
        echo "/usr/sbin/setcap"
    elif [ -x /sbin/setcap ]; then
        echo "/sbin/setcap"
    else
        return 1
    fi
}

echo "[1/4] Building wd-unlocker and wd-unlocker-helper (release)..."
(cd "$SCRIPT_DIR" && cargo build --release --workspace)

SETCAP_BIN=""
if ! SETCAP_BIN="$(find_setcap)"; then
    if command -v apt-get >/dev/null 2>&1; then
        echo "setcap not found; installing libcap2-bin via apt..."
        sudo apt-get update
        sudo apt-get install -y libcap2-bin
        SETCAP_BIN="$(find_setcap)"
    else
        echo "Error: 'setcap' not found. Please install 'libcap2-bin' / 'libcap' and re-run ./install.sh."
        exit 1
    fi
fi

echo ""
echo "[2/4] Installing binaries and granting CAP_SYS_RAWIO to wd-unlocker-helper..."
echo "      (sudo is required once here; unlocking disks afterwards needs no root access)"
sudo install -D -m 0755 -o root -g root \
    "$SCRIPT_DIR/target/release/wd-unlocker" \
    /usr/local/bin/wd-unlocker
sudo install -D -m 0755 -o root -g root \
    "$SCRIPT_DIR/target/release/wd-unlocker-helper" \
    /usr/local/libexec/wd-unlocker-helper
sudo "$SETCAP_BIN" cap_sys_rawio+ep /usr/local/libexec/wd-unlocker-helper

echo "[3/4] Installing udev rule for non-root WD /dev/sg* access..."
sudo install -D -m 0644 -o root -g root \
    "$SCRIPT_DIR/udev/70-wd-unlocker.rules" \
    /etc/udev/rules.d/70-wd-unlocker.rules
sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=scsi_generic
sudo udevadm settle

echo "[4/4] Creating desktop application entry..."
DESKTOP_FILE="$HOME/.local/share/applications/wd-unlocker.desktop"
mkdir -p "$HOME/.local/share/applications"

cat > "$DESKTOP_FILE" << 'EOF'
[Desktop Entry]
Name=WD Disk Unlocker
Comment=Unlock Western Digital Hard Disks without root access
Exec=/usr/local/bin/wd-unlocker
Icon=drive-harddisk
Terminal=false
Type=Application
Categories=System;Utility;
Keywords=western;digital;unlock;disk;drive;passport;
StartupWMClass=wd-unlocker
SingleMainWindow=true
EOF

echo ""
echo "======================================"
echo "Installation Complete!"
echo "======================================"
echo ""
echo "You can now run WD Unlocker without sudo:"
echo "  1. GUI: Search for 'WD Disk Unlocker' in your applications menu, or run: wd-unlocker"
echo "  2. CLI: wd-unlocker list | wd-unlocker status | wd-unlocker unlock"
echo ""
echo "If a WD drive is already plugged in and access is denied, unplug and reconnect it once"
echo "so the new udev uaccess ACL is applied."
echo ""
