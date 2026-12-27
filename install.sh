#!/usr/bin/env bash

# Disk Unlocker for Western Digital installation script
# Builds the pure-Rust binaries from source (or installs prebuilt binaries from
# a release tarball) and performs the one-time system setup required for
# passwordless, non-root disk unlocking at runtime.

set -euo pipefail

usage() {
    cat << 'EOF'
Usage: ./install.sh [--prebuilt | --from-source]

Install wd-unlocker, wd-unlocker-helper (with cap_sys_rawio+ep), udev rules,
application icons, and the desktop entry.

Options:
  --prebuilt      Install prebuilt wd-unlocker and wd-unlocker-helper
                  binaries located alongside install.sh without running cargo
  --from-source   Build release binaries from source with cargo
  -h, --help      Show this help message and exit

By default, ./install.sh builds from source when Cargo.toml is present and
uses prebuilt binaries when run from an extracted release tarball.
EOF
}

INSTALL_MODE="auto"
for arg in "$@"; do
    case "$arg" in
        -h|--help)
            usage
            exit 0
            ;;
        --prebuilt)
            if [ "$INSTALL_MODE" = "source" ]; then
                echo "Error: --prebuilt and --from-source cannot be used together." >&2
                exit 2
            fi
            INSTALL_MODE="prebuilt"
            ;;
        --from-source)
            if [ "$INSTALL_MODE" = "prebuilt" ]; then
                echo "Error: --prebuilt and --from-source cannot be used together." >&2
                exit 2
            fi
            INSTALL_MODE="source"
            ;;
        *)
            echo "Error: Unknown option '$arg'. Run './install.sh --help' for usage." >&2
            exit 2
            ;;
    esac
done

echo "======================================================"
echo "Disk Unlocker for Western Digital: Installation Script"
echo "======================================================"
echo ""

if [ "${EUID}" -eq 0 ]; then
    echo "Error: Please run ./install.sh as your normal user (not with sudo)."
    echo "The script prepares/builds binaries as your user and invokes sudo only for the"
    echo "one-time system setup (binaries, udev rule, and helper capability)."
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
ICON_SRC_ROOT="$SCRIPT_DIR/assets/icons/hicolor"
ICON_SIZES=(16x16 24x24 32x32 48x48 64x64 128x128 256x256 512x512)
UDEV_RULE_SRC="$SCRIPT_DIR/udev/70-wd-unlocker.rules"

if [ ! -d "$ICON_SRC_ROOT" ]; then
    echo "Error: Icon assets directory not found at '$ICON_SRC_ROOT'."
    exit 1
fi

for size in "${ICON_SIZES[@]}"; do
    src_icon="$ICON_SRC_ROOT/$size/apps/wd-unlocker.png"
    if [ ! -f "$src_icon" ]; then
        echo "Error: Expected icon file missing: '$src_icon'."
        exit 1
    fi
done

if [ -L "$UDEV_RULE_SRC" ] || [ ! -f "$UDEV_RULE_SRC" ] || [ ! -r "$UDEV_RULE_SRC" ] || [ ! -s "$UDEV_RULE_SRC" ]; then
    echo "Error: Expected regular readable udev rule file missing or invalid: '$UDEV_RULE_SRC'." >&2
    exit 1
fi

is_elf_binary() {
    local target="$1"
    local magic
    magic="$(LC_ALL=C od -An -tx1 -N4 -- "$target" 2>/dev/null | tr -d '[:space:]')" || return 1
    [ "$magic" = "7f454c46" ]
}

elf_arch() {
    # Print the ELF class, byte order, and machine of "$1" as raw header bytes.
    LC_ALL=C od -An -v -tx1 -N20 -- "$1" 2>/dev/null | tr -d '[:space:]' \
        | sed -n 's/^.\{8\}\(.\{4\}\).\{24\}\(.\{4\}\)$/\1\2/p'
}

elf_arch_name() {
    case "$1" in
        02013e00) echo "x86_64" ;;
        01010300) echo "i386" ;;
        0201b700) echo "aarch64" ;;
        01012800) echo "arm" ;;
        0201f300) echo "riscv64" ;;
        "") echo "an unknown architecture (truncated ELF header)" ;;
        *) echo "an unknown architecture (ELF header $1)" ;;
    esac
}

validate_binary() {
    local target="$1"
    local kind="$2"
    if [ -L "$target" ] || [ ! -f "$target" ] || [ ! -r "$target" ] || [ ! -s "$target" ]; then
        echo "Error: ${kind} binary not found, unreadable, empty, or is a symlink: '$target'." >&2
        if [ "$kind" = "Prebuilt" ]; then
            echo "Extract a complete release tarball or run ./install.sh from a source checkout." >&2
        fi
        exit 1
    fi
    if ! is_elf_binary "$target"; then
        echo "Error: ${kind} binary is not a valid Linux ELF executable: '$target'." >&2
        exit 1
    fi
    # Compare with the bash running this script, which is native to this system.
    local host_arch target_arch
    host_arch="$(elf_arch "/proc/$$/exe")" || host_arch=""
    target_arch="$(elf_arch "$target")"
    if [ -z "$host_arch" ]; then
        echo "Error: Could not determine this system's architecture from /proc/$$/exe." >&2
        exit 1
    fi
    if [ "$target_arch" != "$host_arch" ]; then
        echo "Error: ${kind} binary is for $(elf_arch_name "$target_arch"), but this system is $(elf_arch_name "$host_arch"): '$target'." >&2
        if [ "$kind" = "Prebuilt" ]; then
            echo "Run ./install.sh from a source checkout to build it for this system." >&2
        else
            echo "Check CARGO_BUILD_TARGET and 'build.target' in your cargo configuration." >&2
        fi
        exit 1
    fi
}

cargo_built_executable() {
    # Print the executable path that Cargo's JSON build messages ("$1") report for the
    # workspace binary target named "$2". Cargo emits a compiler-artifact message for
    # fresh and rebuilt artifacts alike, so this is exactly the binary the build just
    # produced, wherever CARGO_TARGET_DIR, `build.target-dir`, or a configured target
    # triple (CARGO_BUILD_TARGET, `build.target`) placed it.
    local messages="$1" name="$2" artifact path
    # Libraries and build scripts report "executable":null, so this keeps only the
    # compiler-artifact message(s) for the named binary target.
    artifact="$(printf '%s\n' "$messages" | sed \
        -e '/"reason":"compiler-artifact"/!d' \
        -e '/"name":"'"$name"'"[,}]/!d' \
        -e '/"executable":"/!d')"
    if [ -z "$artifact" ]; then
        echo "Error: 'cargo build' did not report a built '$name' executable." >&2
        return 1
    fi
    if [[ "$artifact" == *$'\n'* ]]; then
        echo "Error: 'cargo build' reported more than one '$name' executable (are multiple" >&2
        echo "build target triples configured?); refusing to guess which one to install." >&2
        return 1
    fi
    # Paths containing '"' or '\' are JSON-escaped by cargo; reject them rather than mis-parse.
    path="$(printf '%s\n' "$artifact" | sed -n 's/.*"executable":"\([^"\\]*\)".*/\1/p')"
    case "$path" in
        /*) printf '%s\n' "$path" ;;
        *)
            echo "Error: Could not parse the built '$name' executable path from 'cargo build'" >&2
            echo "output (paths must be absolute and must not contain double quotes or backslashes)." >&2
            return 1
            ;;
    esac
}

if [ "$INSTALL_MODE" = "auto" ]; then
    if [ -f "$SCRIPT_DIR/Cargo.toml" ]; then
        INSTALL_MODE="source"
    else
        INSTALL_MODE="prebuilt"
    fi
fi

if [ "$INSTALL_MODE" = "source" ]; then
    if [ ! -f "$SCRIPT_DIR/Cargo.toml" ]; then
        echo "Error: '--from-source' requested, but '$SCRIPT_DIR/Cargo.toml' was not found." >&2
        exit 1
    fi
    if ! command -v cargo >/dev/null 2>&1; then
        echo "Error: 'cargo' (Rust toolchain) was not found in PATH." >&2
        echo "Install Rust via https://rustup.rs/ or your distribution's package manager:" >&2
        echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
        exit 1
    fi
else
    BIN_MAIN="$SCRIPT_DIR/wd-unlocker"
    BIN_HELPER="$SCRIPT_DIR/wd-unlocker-helper"
    validate_binary "$BIN_MAIN" "Prebuilt"
    validate_binary "$BIN_HELPER" "Prebuilt"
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

if [ "$INSTALL_MODE" = "source" ]; then
    echo "[1/4] Building wd-unlocker and wd-unlocker-helper (release)..."
    # JSON build messages go to stdout; progress and rendered diagnostics stay on stderr.
    if ! BUILD_MESSAGES="$(cd "$SCRIPT_DIR" \
        && cargo build --release --workspace --message-format=json-render-diagnostics)"; then
        echo "Error: 'cargo build' failed; see the errors above." >&2
        exit 1
    fi
    if ! BIN_MAIN="$(cargo_built_executable "$BUILD_MESSAGES" wd-unlocker)" \
        || ! BIN_HELPER="$(cargo_built_executable "$BUILD_MESSAGES" wd-unlocker-helper)"; then
        exit 1
    fi
    validate_binary "$BIN_MAIN" "Built"
    validate_binary "$BIN_HELPER" "Built"
else
    echo "[1/4] Using prebuilt wd-unlocker and wd-unlocker-helper binaries..."
fi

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
    "$BIN_MAIN" \
    /usr/local/bin/wd-unlocker
sudo install -D -m 0755 -o root -g root \
    "$BIN_HELPER" \
    /usr/local/libexec/wd-unlocker-helper
sudo "$SETCAP_BIN" cap_sys_rawio+ep /usr/local/libexec/wd-unlocker-helper

echo "[3/4] Installing udev rule for non-root WD /dev/sg* access..."
sudo install -D -m 0644 -o root -g root \
    "$UDEV_RULE_SRC" \
    /etc/udev/rules.d/70-wd-unlocker.rules
sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=scsi_generic
sudo udevadm settle

echo "[4/4] Installing application icons and desktop entry..."
if [[ "${XDG_DATA_HOME:-}" == /* ]]; then
    DATA_HOME="${XDG_DATA_HOME%/}"
else
    DATA_HOME="$HOME/.local/share"
fi
ICON_DEST_ROOT="$DATA_HOME/icons/hicolor"

for size in "${ICON_SIZES[@]}"; do
    src_icon="$ICON_SRC_ROOT/$size/apps/wd-unlocker.png"
    install -D -m 0644 "$src_icon" "$ICON_DEST_ROOT/$size/apps/wd-unlocker.png"
done

touch "$ICON_DEST_ROOT" 2>/dev/null || true
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t "$ICON_DEST_ROOT" >/dev/null 2>&1 || true
elif command -v gtk4-update-icon-cache >/dev/null 2>&1; then
    gtk4-update-icon-cache -f -t "$ICON_DEST_ROOT" >/dev/null 2>&1 || true
fi

APPS_DIR="$DATA_HOME/applications"
DESKTOP_FILE="$APPS_DIR/wd-unlocker.desktop"
mkdir -p "$APPS_DIR"

# GNOME cuts a long name off under the icon, so Name is the short one. X-GNOME-FullName
# lets GNOME's search still find the app by its full name.
cat > "$DESKTOP_FILE" << 'EOF'
[Desktop Entry]
Name=Disk Unlocker
X-GNOME-FullName=Disk Unlocker for Western Digital
Comment=Unlock Western Digital hardware-encrypted drives without root access
Exec=/usr/local/bin/wd-unlocker
Icon=wd-unlocker
Terminal=false
Type=Application
Categories=System;Utility;
Keywords=western;digital;unlock;disk;drive;passport;
StartupWMClass=wd-unlocker
SingleMainWindow=true
EOF

if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database "$APPS_DIR" >/dev/null 2>&1 || true
fi

echo ""
echo "======================================================"
echo "Installation Complete!"
echo "======================================================"
echo ""
echo "You can now run Disk Unlocker for Western Digital without sudo:"
echo "  1. GUI: Search for 'Disk Unlocker' in your applications menu, or run: wd-unlocker"
echo "  2. CLI: wd-unlocker list | wd-unlocker status | wd-unlocker unlock"
echo ""
echo "If a WD drive is already plugged in and access is denied, unplug and reconnect it once"
echo "so the new udev uaccess ACL is applied."
echo ""
