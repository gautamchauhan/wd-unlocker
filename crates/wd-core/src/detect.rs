use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::text::sanitize_for_display;

pub const SUPPORTED_MODEL_PREFIXES: &[&str] = &["My Passport", "My Book"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedDrive {
    pub block_device: String,
    pub block_name: String,
    pub sg_device: Option<String>,
    /// Only for display: sanitized, so it can differ from what the drive reported.
    pub model: String,
    /// Only for display, like `model`.
    pub serial: Option<String>,
    pub size_sectors: u64,
    pub usb_vid: Option<String>,
    pub usb_pid: Option<String>,
    pub has_partitions: bool,
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn has_readable_partition_table(block_dir: &Path, block_name: &str) -> bool {
    let Ok(entries) = fs::read_dir(block_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(suffix) = name_str.strip_prefix(block_name) {
            if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}

fn find_sg_device(device_dir: &Path) -> Option<String> {
    let sg_dir = device_dir.join("scsi_generic");
    let entries = fs::read_dir(sg_dir).ok()?;
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| {
            n.strip_prefix("sg")
                .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect();
    names.sort();
    names.into_iter().next().map(|sg| format!("/dev/{sg}"))
}

fn find_usb_metadata(device_dir: &Path) -> (Option<String>, Option<String>, Option<String>) {
    let Ok(canon) = fs::canonicalize(device_dir) else {
        return (None, None, None);
    };
    let mut cur = canon.as_path();
    while let Some(parent) = cur.parent() {
        let vid_path = parent.join("idVendor");
        if vid_path.exists() {
            let vid = read_trimmed(&vid_path);
            let pid = read_trimmed(&parent.join("idProduct"));
            let serial = read_trimmed(&parent.join("serial")).filter(|s| !s.is_empty());
            return (vid, pid, serial);
        }
        cur = parent;
    }
    (None, None, None)
}

fn model_is_supported(model: &str) -> bool {
    let lower = model.to_ascii_lowercase();
    SUPPORTED_MODEL_PREFIXES
        .iter()
        .any(|p| lower.starts_with(&p.to_ascii_lowercase()))
}

pub fn detect_wd_drives() -> Vec<DetectedDrive> {
    detect_wd_drives_in(Path::new("/sys"))
}

pub fn detect_wd_drives_in(sys_root: &Path) -> Vec<DetectedDrive> {
    let sys_block = sys_root.join("block");
    let Ok(entries) = fs::read_dir(&sys_block) else {
        return Vec::new();
    };

    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("sd"))
        .collect();
    names.sort();

    let mut drives = Vec::new();
    for name in names {
        let block_dir = sys_block.join(&name);
        let device_dir = block_dir.join("device");

        let Some(vendor) = read_trimmed(&device_dir.join("vendor")) else {
            continue;
        };
        let Some(model) = read_trimmed(&device_dir.join("model")) else {
            continue;
        };
        let Some(scsi_type) = read_trimmed(&device_dir.join("type")) else {
            continue;
        };
        let Some(size_sectors) =
            read_trimmed(&block_dir.join("size")).and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };

        if vendor != "WD" || scsi_type != "0" || !model_is_supported(&model) {
            continue;
        }

        let sg_device = find_sg_device(&device_dir);
        let (usb_vid, usb_pid, serial) = find_usb_metadata(&device_dir);
        let has_partitions = has_readable_partition_table(&block_dir, &name);

        drives.push(DetectedDrive {
            block_device: format!("/dev/{name}"),
            block_name: name,
            sg_device,
            model: sanitize_for_display(&model),
            serial: serial.as_deref().map(sanitize_for_display),
            size_sectors,
            usb_vid,
            usb_pid,
            has_partitions,
        });
    }

    // Prefer likely-locked drives (no readable partitions) first, then alphabetical by device.
    drives.sort_by(|a, b| {
        a.has_partitions
            .cmp(&b.has_partitions)
            .then_with(|| a.block_name.cmp(&b.block_name))
    });
    drives
}

/// Identity of the currently attached WD drives, for detecting hotplug changes cheaply
/// without probing them: per drive, its block name, the kernel's `diskseq` (unique per
/// attach, so a quick unplug/replug under the same `sdX` name is still noticed), whether its
/// `/dev/sg*` node exists yet, and whether partitions are visible.
pub type DriveFingerprint = Vec<(String, Option<String>, Option<String>, bool)>;

pub fn wd_drive_fingerprint() -> DriveFingerprint {
    wd_drive_fingerprint_in(Path::new("/sys"))
}

pub fn wd_drive_fingerprint_in(sys_root: &Path) -> DriveFingerprint {
    let mut fingerprint: DriveFingerprint = detect_wd_drives_in(sys_root)
        .into_iter()
        .map(|drive| {
            let diskseq = read_trimmed(
                &sys_root
                    .join("block")
                    .join(&drive.block_name)
                    .join("diskseq"),
            );
            (
                drive.block_name,
                diskseq,
                drive.sg_device,
                drive.has_partitions,
            )
        })
        .collect();
    fingerprint.sort();
    fingerprint
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_sysfs(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wd_unlocker_test_{label}_{}_{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct MockBlock<'a> {
        name: &'a str,
        vendor: &'a str,
        model: &'a str,
        scsi_type: &'a str,
        size: u64,
        sg: Option<&'a str>,
        partitions: &'a [&'a str],
    }

    fn create_mock_block(sys_root: &Path, spec: MockBlock<'_>) {
        let block_dir = sys_root.join("block").join(spec.name);
        let device_dir = block_dir.join("device");
        fs::create_dir_all(&device_dir).unwrap();
        fs::write(device_dir.join("vendor"), format!("{}   \n", spec.vendor)).unwrap();
        fs::write(device_dir.join("model"), format!("{}  \n", spec.model)).unwrap();
        fs::write(device_dir.join("type"), format!("{}\n", spec.scsi_type)).unwrap();
        fs::write(block_dir.join("size"), format!("{}\n", spec.size)).unwrap();
        if let Some(sg_name) = spec.sg {
            fs::create_dir_all(device_dir.join("scsi_generic").join(sg_name)).unwrap();
        }
        for part in spec.partitions {
            fs::create_dir_all(block_dir.join(part)).unwrap();
        }
    }

    #[test]
    fn detect_wd_drives_filters_and_sorts_locked_first() {
        let sys = make_temp_sysfs("detect");

        // Unlocked WD My Passport on sda
        create_mock_block(
            &sys,
            MockBlock {
                name: "sda",
                vendor: "WD",
                model: "My Passport 2626",
                scsi_type: "0",
                size: 3_907_029_168,
                sg: Some("sg0"),
                partitions: &["sda1"],
            },
        );
        // Locked WD My Passport on sdb (no partitions)
        create_mock_block(
            &sys,
            MockBlock {
                name: "sdb",
                vendor: "WD",
                model: "My Passport Ultra",
                scsi_type: "0",
                size: 1_953_525_168,
                sg: Some("sg1"),
                partitions: &[],
            },
        );
        // Locked WD My Book on sdc
        create_mock_block(
            &sys,
            MockBlock {
                name: "sdc",
                vendor: "WD",
                model: "My Book 25EE",
                scsi_type: "0",
                size: 7_814_037_168,
                sg: Some("sg2"),
                partitions: &[],
            },
        );
        // Non-WD drive ignored
        create_mock_block(
            &sys,
            MockBlock {
                name: "sdd",
                vendor: "Samsung",
                model: "Portable SSD T7",
                scsi_type: "0",
                size: 1_953_525_168,
                sg: Some("sg3"),
                partitions: &["sdd1"],
            },
        );
        // Virtual CD-ROM (type 5) ignored
        create_mock_block(
            &sys,
            MockBlock {
                name: "sde",
                vendor: "WD",
                model: "My Passport Virtual CD",
                scsi_type: "5",
                size: 1000,
                sg: Some("sg4"),
                partitions: &[],
            },
        );

        let drives = detect_wd_drives_in(&sys);
        assert_eq!(drives.len(), 3);

        // Locked drives (has_partitions = false) come first, ordered by name.
        assert_eq!(drives[0].block_name, "sdb");
        assert_eq!(drives[0].sg_device.as_deref(), Some("/dev/sg1"));
        assert!(!drives[0].has_partitions);

        assert_eq!(drives[1].block_name, "sdc");
        assert_eq!(drives[1].model, "My Book 25EE");
        assert!(!drives[1].has_partitions);

        assert_eq!(drives[2].block_name, "sda");
        assert!(drives[2].has_partitions);

        let _ = fs::remove_dir_all(&sys);
    }

    #[test]
    fn detect_wd_drives_sanitizes_model_and_serial_but_matches_the_reported_model() {
        let sys = make_temp_sysfs("sanitize");
        let wd = |name: &'static str, model: &'static str| MockBlock {
            name,
            vendor: "WD",
            model,
            scsi_type: "0",
            size: 1000,
            sg: Some("sg0"),
            partitions: &[],
        };
        create_mock_block(&sys, wd("sda", "My Passport\u{1b}[2J\u{202e}"));
        fs::write(sys.join("block/sda/idVendor"), "1058\n").unwrap();
        fs::write(sys.join("block/sda/serial"), "00\u{9b}00\u{200b}\n").unwrap();
        // Not a supported model, although it looks like one.
        create_mock_block(&sys, wd("sdb", "My\u{200b} Passport"));

        let drives = detect_wd_drives_in(&sys);
        assert_eq!(drives.len(), 1);
        assert_eq!(drives[0].block_device, "/dev/sda");
        assert_eq!(drives[0].model, "My Passport\u{fffd}[2J\u{fffd}");
        assert_eq!(drives[0].serial.as_deref(), Some("00\u{fffd}00\u{fffd}"));

        fs::remove_dir_all(&sys).unwrap();
    }

    #[test]
    fn wd_drive_fingerprint_tracks_attach_identity_sg_node_and_partitions() {
        let sys = make_temp_sysfs("fingerprint");
        let wd = |name: &'static str,
                  sg: Option<&'static str>,
                  partitions: &'static [&'static str]| MockBlock {
            name,
            vendor: "WD",
            model: "My Passport 25E2",
            scsi_type: "0",
            size: 3_906_963_456,
            sg,
            partitions,
        };
        assert!(wd_drive_fingerprint_in(&sys).is_empty());

        // A non-WD disk never appears in the fingerprint.
        create_mock_block(
            &sys,
            MockBlock {
                name: "sda",
                vendor: "ATA",
                model: "Some SSD",
                scsi_type: "0",
                size: 1000,
                sg: Some("sg0"),
                partitions: &["sda1"],
            },
        );
        assert!(wd_drive_fingerprint_in(&sys).is_empty());

        // WD drive appears before its sg node; the node showing up changes the fingerprint.
        create_mock_block(&sys, wd("sdb", None, &[]));
        fs::write(sys.join("block/sdb/diskseq"), "7\n").unwrap();
        let attached = wd_drive_fingerprint_in(&sys);
        assert_eq!(
            attached,
            vec![("sdb".to_string(), Some("7".to_string()), None, false)]
        );
        create_mock_block(&sys, wd("sdb", Some("sg1"), &[]));
        let with_sg = wd_drive_fingerprint_in(&sys);
        assert_ne!(with_sg, attached);
        assert_eq!(with_sg[0].2.as_deref(), Some("/dev/sg1"));

        // Unlocking exposes partitions.
        create_mock_block(&sys, wd("sdb", Some("sg1"), &["sdb1"]));
        let unlocked = wd_drive_fingerprint_in(&sys);
        assert_ne!(unlocked, with_sg);

        // Unplug and replug under the same name: only diskseq differs.
        fs::write(sys.join("block/sdb/diskseq"), "8\n").unwrap();
        let replugged = wd_drive_fingerprint_in(&sys);
        assert_ne!(replugged, unlocked);
        assert_eq!(replugged[0].0, "sdb");

        // Removal empties it again.
        fs::remove_dir_all(sys.join("block/sdb")).unwrap();
        assert!(wd_drive_fingerprint_in(&sys).is_empty());

        fs::remove_dir_all(&sys).unwrap();
    }
}
