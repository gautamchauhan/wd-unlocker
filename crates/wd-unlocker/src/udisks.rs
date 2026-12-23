use std::collections::HashMap;
use std::fmt::Display;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use wd_core::text::sanitize_for_display;
use zbus::blocking::Connection;
use zbus::zvariant::{OwnedValue, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeInfo {
    pub part_name: String,
    /// Only for display: sanitized, so it can differ from the filesystem's real label.
    pub label: Option<String>,
    pub fs_type: Option<String>,
    /// The real path, not sanitized: sanitize a copy before showing it.
    pub mount_point: Option<String>,
}

impl VolumeInfo {
    fn new(
        part_name: &str,
        label: Option<String>,
        fs_type: Option<String>,
        mount_point: Option<String>,
    ) -> Self {
        Self {
            part_name: part_name.to_string(),
            label: label.as_deref().map(sanitize_for_display),
            fs_type,
            mount_point,
        }
    }
}

/// UDisks2 error text for display. It can quote the mount point, which is named after the
/// volume label, and the output of a mount helper, which can span several lines.
fn display_error(err: impl Display) -> String {
    let text = err.to_string().replace('\t', " ");
    let lines: Vec<String> = text.lines().map(sanitize_for_display).collect();
    lines.join("\n")
}

pub fn validate_block_name(block_name: &str) -> Result<(), String> {
    if block_name.is_empty()
        || !block_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!("invalid block device name: '{block_name}'"));
    }
    Ok(())
}

pub fn udisks_block_object_path(block_name: &str) -> Result<String, String> {
    validate_block_name(block_name)?;
    Ok(format!(
        "/org/freedesktop/UDisks2/block_devices/{block_name}"
    ))
}

/// Ask UDisks2 (`org.freedesktop.UDisks2.Block.Rescan`) to trigger `BLKRRPART`
/// and refresh udev metadata on the given block device without root privileges.
pub fn rescan_block_device(block_name: &str) -> Result<(), String> {
    let object_path = udisks_block_object_path(block_name)?;
    let conn = Connection::system().map_err(|e| format!("D-Bus system bus error: {e}"))?;
    let options: HashMap<&str, Value<'_>> = HashMap::new();
    conn.call_method(
        Some("org.freedesktop.UDisks2"),
        object_path.as_str(),
        Some("org.freedesktop.UDisks2.Block"),
        "Rescan",
        &(options,),
    )
    .map_err(|e| {
        let e = display_error(e);
        format!("UDisks2 Block.Rescan failed for /dev/{block_name}: {e}")
    })?;
    Ok(())
}

/// Return partition names (e.g. `sda1`, `sda2`, `sda10`) sorted numerically by partition number.
pub fn find_partition_names(block_name: &str) -> Vec<String> {
    if validate_block_name(block_name).is_err() {
        return Vec::new();
    }
    let block_dir = Path::new("/sys/block").join(block_name);
    let Ok(entries) = fs::read_dir(block_dir) else {
        return Vec::new();
    };
    let mut parts: Vec<(u32, String)> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|name| {
            let suffix = name.strip_prefix(block_name)?;
            if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
                let num = suffix.parse::<u32>().ok()?;
                Some((num, name))
            } else {
                None
            }
        })
        .collect();
    parts.sort_by_key(|(num, _)| *num);
    parts.into_iter().map(|(_, name)| name).collect()
}

pub fn has_sysfs_partitions(block_name: &str) -> bool {
    !find_partition_names(block_name).is_empty()
}

/// Trigger UDisks2 partition table rescan after hardware unlock and wait briefly
/// for kernel partition nodes (e.g. `/dev/sda1`) to appear.
///
/// Returns `Ok(true)` if partition nodes appeared, `Ok(false)` if rescan succeeded
/// without partition subdirs (e.g. whole-disk filesystem), or `Err` if UDisks2 failed.
pub fn rescan_after_unlock(block_name: &str) -> Result<bool, String> {
    validate_block_name(block_name)?;

    // Give WD firmware a brief settle window to expose LBA 0 after 0xC1 0xE1.
    thread::sleep(Duration::from_millis(250));
    rescan_block_device(block_name)?;

    for attempt in 0..10 {
        if has_sysfs_partitions(block_name) {
            return Ok(true);
        }
        thread::sleep(Duration::from_millis(250));
        // Retry once around ~1 s in case firmware needed extra time to become ready.
        if attempt == 3 {
            let _ = rescan_block_device(block_name);
        }
    }

    Ok(has_sysfs_partitions(block_name))
}

fn dbus_get_property(
    conn: &Connection,
    object_path: &str,
    interface: &str,
    property: &str,
) -> Option<OwnedValue> {
    let reply = conn
        .call_method(
            Some("org.freedesktop.UDisks2"),
            object_path,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(interface, property),
        )
        .ok()?;
    reply.body().deserialize::<OwnedValue>().ok()
}

fn find_mount_in_proc(dev_path: &str) -> Option<String> {
    find_mount_in(&fs::read("/proc/mounts").ok()?, dev_path)
}

/// Where `dev_path` is mounted according to `mounts`, in the format of `/proc/mounts`. A line that
/// is not valid UTF-8 is skipped, so it cannot hide the others.
fn find_mount_in(mounts: &[u8], dev_path: &str) -> Option<String> {
    mounts
        .split(|&b| b == b'\n')
        .filter_map(|line| std::str::from_utf8(line).ok())
        .find_map(|line| {
            let mut fields = line.split(' ');
            let is_dev = fields.next() == Some(dev_path);
            let mount_point = fields.next()?;
            is_dev.then(|| unescape_mount_path(mount_point))
        })
}

fn unescape_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// `text` without surrounding whitespace, or `None` if nothing else is left.
fn non_blank(text: &str) -> Option<String> {
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn query_single_volume(conn: &Connection, target_name: &str) -> Option<(VolumeInfo, bool)> {
    let object_path = udisks_block_object_path(target_name).ok()?;

    let id_usage = dbus_get_property(
        conn,
        &object_path,
        "org.freedesktop.UDisks2.Block",
        "IdUsage",
    )
    .and_then(|v| String::try_from(v).ok())
    .unwrap_or_default();

    let label = dbus_get_property(
        conn,
        &object_path,
        "org.freedesktop.UDisks2.Block",
        "IdLabel",
    )
    .and_then(|v| String::try_from(v).ok())
    .and_then(|s| non_blank(&s));

    let fs_type = dbus_get_property(
        conn,
        &object_path,
        "org.freedesktop.UDisks2.Block",
        "IdType",
    )
    .and_then(|v| String::try_from(v).ok())
    .and_then(|s| non_blank(&s));

    let hint_ignore = dbus_get_property(
        conn,
        &object_path,
        "org.freedesktop.UDisks2.Block",
        "HintIgnore",
    )
    .and_then(|v| bool::try_from(v).ok())
    .unwrap_or(false);

    let mut mount_point = dbus_get_property(
        conn,
        &object_path,
        "org.freedesktop.UDisks2.Filesystem",
        "MountPoints",
    )
    .and_then(|v| Vec::<Vec<u8>>::try_from(v).ok())
    .and_then(|list| {
        list.into_iter().find_map(|bytes| {
            let trimmed = match bytes.iter().position(|&b| b == 0) {
                Some(idx) => &bytes[..idx],
                None => &bytes[..],
            };
            let s = String::from_utf8(trimmed.to_vec()).ok()?;
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        })
    });

    if mount_point.is_none() {
        mount_point = find_mount_in_proc(&format!("/dev/{target_name}"));
    }

    let is_filesystem = id_usage == "filesystem" || fs_type.is_some() || mount_point.is_some();
    if !is_filesystem {
        return None;
    }

    let is_efi = label
        .as_deref()
        .is_some_and(|l| l.eq_ignore_ascii_case("EFI"));
    let preferred = !hint_ignore && !is_efi;

    Some((
        VolumeInfo::new(target_name, label, fs_type, mount_point),
        preferred,
    ))
}

/// Query UDisks2 for the primary data volume on `block_name` (skipping GPT MSR/EFI
/// partitions when a real data filesystem partition exists, and supporting whole-disk
/// filesystems when no partition table is present).
pub fn query_primary_volume(block_name: &str) -> Option<VolumeInfo> {
    validate_block_name(block_name).ok()?;
    let conn = Connection::system().ok()?;

    let parts = find_partition_names(block_name);
    let candidates: Vec<String> = if parts.is_empty() {
        vec![block_name.to_string()]
    } else {
        parts
    };

    let mut fallback: Option<VolumeInfo> = None;
    let mut first_preferred: Option<VolumeInfo> = None;

    for cand in &candidates {
        if let Some((vol, preferred)) = query_single_volume(&conn, cand) {
            // Immediately prefer an already-mounted non-EFI volume.
            if preferred && vol.mount_point.is_some() {
                return Some(vol);
            }
            if preferred && first_preferred.is_none() {
                first_preferred = Some(vol);
            } else if fallback.is_none() {
                fallback = Some(vol);
            }
        }
    }

    first_preferred.or(fallback)
}

/// Mount `part_name` via UDisks2 (non-root for removable USB drives) if not already
/// mounted, returning its mount path.
pub fn mount_and_get_path(part_name: &str) -> Result<String, String> {
    validate_block_name(part_name)?;
    let dev_path = format!("/dev/{part_name}");
    if let Some(existing) = find_mount_in_proc(&dev_path) {
        return Ok(existing);
    }

    let object_path = udisks_block_object_path(part_name)?;
    let conn = Connection::system().map_err(|e| format!("D-Bus system bus error: {e}"))?;
    let options: HashMap<&str, Value<'_>> = HashMap::new();
    match conn.call_method(
        Some("org.freedesktop.UDisks2"),
        object_path.as_str(),
        Some("org.freedesktop.UDisks2.Filesystem"),
        "Mount",
        &(options,),
    ) {
        Ok(reply) => reply
            .body()
            .deserialize::<String>()
            .map_err(|e| format!("unexpected UDisks2 Mount response: {e}")),
        Err(err) => {
            // Handle race where the desktop environment automounted the partition concurrently.
            if let Some(existing) = find_mount_in_proc(&dev_path) {
                return Ok(existing);
            }
            let err = display_error(err);
            Err(format!(
                "UDisks2 Filesystem.Mount failed for /dev/{part_name}: {err}"
            ))
        }
    }
}

pub fn open_in_files(mount_path: &str) -> Result<(), String> {
    let mut child = Command::new("xdg-open")
        .arg(mount_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to launch file manager via xdg-open: {e}"))?;

    // Reap xdg-open in a detached thread so it does not linger as a zombie.
    thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_info_sanitizes_the_label_but_keeps_the_real_mount_point() {
        let mount_point = "/media/user/Photos\u{202e}gnp\u{1b}";
        let vol = VolumeInfo::new(
            "sda1",
            Some("Photos\u{202e}gnp\u{1b}".to_string()),
            None,
            Some(mount_point.to_string()),
        );
        assert_eq!(vol.label.as_deref(), Some("Photos\u{fffd}gnp\u{fffd}"));
        assert_eq!(vol.mount_point.as_deref(), Some(mount_point));
    }

    #[test]
    fn display_error_replaces_unsafe_characters_but_keeps_lines() {
        assert_eq!(
            display_error("Error at /media/user/A\u{1b}[2J\u{202e}B:\texit 14:\nunclean\n"),
            "Error at /media/user/A\u{fffd}[2J\u{fffd}B: exit 14:\nunclean"
        );
    }

    #[test]
    fn validate_and_build_udisks_object_path() {
        assert_eq!(
            udisks_block_object_path("sda").unwrap(),
            "/org/freedesktop/UDisks2/block_devices/sda"
        );
        assert_eq!(
            udisks_block_object_path("sdb").unwrap(),
            "/org/freedesktop/UDisks2/block_devices/sdb"
        );

        for bad in ["", "../sda", "/dev/sda", "sda/1", "sda-1", "sda 1"] {
            assert!(
                validate_block_name(bad).is_err(),
                "expected error for invalid block name '{bad}'"
            );
            assert!(udisks_block_object_path(bad).is_err());
        }
    }

    #[test]
    fn a_mount_path_that_is_not_utf8_does_not_hide_the_other_mounts() {
        let mounts = b"/dev/sda1 /boot ext4 rw 0 0\n\
            /dev/sdc1 /media/user/Caf\xe9 ext4 rw 0 0\n\
            /dev/sdb1 /media/user/My\\040Passport ntfs3 rw 0 0\n";
        assert_eq!(
            find_mount_in(mounts, "/dev/sdb1").as_deref(),
            Some("/media/user/My Passport")
        );
        assert_eq!(find_mount_in(mounts, "/dev/sda1").as_deref(), Some("/boot"));
        assert_eq!(find_mount_in(mounts, "/dev/sdc1"), None);
        assert_eq!(find_mount_in(mounts, "/dev/sdb"), None);
    }

    #[test]
    fn only_ascii_spaces_separate_the_fields_of_a_mount() {
        // The kernel escapes space, tab, newline, and backslash in a path, but no other whitespace.
        let mounts = "/dev/sdb1 /media/user/My\u{3000}Photos\u{a0}2020 exfat rw 0 0\n";
        assert_eq!(
            find_mount_in(mounts.as_bytes(), "/dev/sdb1").as_deref(),
            Some("/media/user/My\u{3000}Photos\u{a0}2020")
        );
    }

    #[test]
    fn unescape_mount_path_handles_spaces() {
        assert_eq!(
            unescape_mount_path("/media/user/My\\040Passport"),
            "/media/user/My Passport"
        );
    }

    #[test]
    fn non_blank_treats_whitespace_only_labels_as_missing() {
        for blank in ["", " ", "    ", "\t\n", "\u{a0}\u{3000}"] {
            assert_eq!(non_blank(blank), None, "{blank:?}");
        }
        assert_eq!(
            non_blank("  My  Passport ").as_deref(),
            Some("My  Passport")
        );
    }
}
