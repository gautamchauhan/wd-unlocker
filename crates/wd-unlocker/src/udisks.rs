use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use zbus::blocking::Connection;
use zbus::zvariant::{OwnedValue, Value};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeInfo {
    pub part_name: String,
    pub label: Option<String>,
    pub fs_type: Option<String>,
    pub mount_point: Option<String>,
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
    Ok(format!("/org/freedesktop/UDisks2/block_devices/{block_name}"))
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
    .map_err(|e| format!("UDisks2 Block.Rescan failed for /dev/{block_name}: {e}"))?;
    Ok(())
}

pub fn find_partition_names(block_name: &str) -> Vec<String> {
    let block_dir = Path::new("/sys/block").join(block_name);
    let Ok(entries) = fs::read_dir(block_dir) else {
        return Vec::new();
    };
    let mut parts: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| {
            name.strip_prefix(block_name)
                .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect();
    parts.sort();
    parts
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
    let content = fs::read_to_string("/proc/mounts").ok()?;
    for line in content.lines() {
        let mut cols = line.split_whitespace();
        let Some(dev) = cols.next() else {
            continue;
        };
        let Some(mnt) = cols.next() else {
            continue;
        };
        if dev == dev_path {
            return Some(unescape_mount_path(mnt));
        }
    }
    None
}

fn unescape_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Query UDisks2 for the primary partition's volume label, filesystem type, and mount point.
pub fn query_primary_volume(block_name: &str) -> Option<VolumeInfo> {
    validate_block_name(block_name).ok()?;
    let parts = find_partition_names(block_name);
    let target_name = parts
        .into_iter()
        .next()
        .unwrap_or_else(|| block_name.to_string());

    let object_path = udisks_block_object_path(&target_name).ok()?;
    let conn = Connection::system().ok()?;

    let label = dbus_get_property(&conn, &object_path, "org.freedesktop.UDisks2.Block", "IdLabel")
        .and_then(|v| String::try_from(v).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let fs_type =
        dbus_get_property(&conn, &object_path, "org.freedesktop.UDisks2.Block", "IdType")
            .and_then(|v| String::try_from(v).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

    let mut mount_point = dbus_get_property(
        &conn,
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
            if s.is_empty() { None } else { Some(s) }
        })
    });

    if mount_point.is_none() {
        mount_point = find_mount_in_proc(&format!("/dev/{target_name}"));
    }

    // If querying whole disk and it has neither filesystem nor label, nothing to report.
    if target_name == block_name && label.is_none() && fs_type.is_none() && mount_point.is_none() {
        return None;
    }

    Some(VolumeInfo {
        part_name: target_name,
        label,
        fs_type,
        mount_point,
    })
}

/// Mount `part_name` via UDisks2 (non-root for removable USB drives) if not already
/// mounted, returning its mount path.
pub fn mount_and_get_path(part_name: &str) -> Result<String, String> {
    validate_block_name(part_name)?;
    if let Some(existing) = find_mount_in_proc(&format!("/dev/{part_name}")) {
        return Ok(existing);
    }

    let object_path = udisks_block_object_path(part_name)?;
    let conn = Connection::system().map_err(|e| format!("D-Bus system bus error: {e}"))?;
    let options: HashMap<&str, Value<'_>> = HashMap::new();
    let reply = conn
        .call_method(
            Some("org.freedesktop.UDisks2"),
            object_path.as_str(),
            Some("org.freedesktop.UDisks2.Filesystem"),
            "Mount",
            &(options,),
        )
        .map_err(|e| format!("UDisks2 Filesystem.Mount failed for /dev/{part_name}: {e}"))?;

    reply
        .body()
        .deserialize::<String>()
        .map_err(|e| format!("unexpected UDisks2 Mount response: {e}"))
}

pub fn open_in_files(mount_path: &str) -> Result<(), String> {
    Command::new("xdg-open")
        .arg(mount_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("failed to launch file manager via xdg-open: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn unescape_mount_path_handles_spaces() {
        assert_eq!(
            unescape_mount_path("/media/user/My\\040Passport"),
            "/media/user/My Passport"
        );
    }
}
