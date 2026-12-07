# Quick Start Guide

## First Time Setup

1. **Ensure Rust (`cargo`) is installed** (if not, install via [rustup.rs](https://rustup.rs/)).

2. **Build and install (one-time setup):**
   ```bash
   chmod +x install.sh
   ./install.sh
   ```
   `sudo` is only used once during installation to set up the udev rule and `CAP_SYS_RAWIO` helper.

3. **Launch the application (no sudo needed!):**
   ```bash
   wd-unlocker
   ```
   Or search for **"Disk Unlocker for Western Digital"** in your applications menu.

4. **Unlock your disk:**
   - Connect your WD My Passport or My Book drive (click **Refresh** if needed)
   - Enter your WD disk password
   - Press **Enter** or click **Unlock**

## Command Line Alternative (No Root Needed)

```bash
wd-unlocker list
wd-unlocker status
wd-unlocker unlock
```

## Uninstall

```bash
./uninstall.sh
```
