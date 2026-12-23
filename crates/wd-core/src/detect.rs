use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::sg::validate_sg_path;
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
    /// Identity of this attachment of the drive, which tells it apart from another drive (or a
    /// later attachment of the same one) that gets the same `/dev/sdX` name: the kernel's
    /// `diskseq`, or the USB device number on kernels without it (before 5.15). Internal, so
    /// never serialized.
    #[serde(skip)]
    pub attach_id: Option<String>,
}

impl DetectedDrive {
    /// Whether `other` is this same drive, not unplugged in between.
    pub fn is_same_attachment(&self, other: &DetectedDrive) -> bool {
        self.block_name == other.block_name && self.attach_id == other.attach_id
    }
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

/// The sysfs directory of the USB device that `device_dir` (a SCSI device) belongs to.
fn find_usb_device_dir(device_dir: &Path) -> Option<PathBuf> {
    let canon = fs::canonicalize(device_dir).ok()?;
    canon
        .ancestors()
        .skip(1)
        .find(|dir| dir.join("idVendor").exists())
        .map(Path::to_path_buf)
}

fn read_attach_id(block_dir: Option<&Path>, usb_dir: Option<&Path>) -> Option<String> {
    if let Some(diskseq) = block_dir.and_then(|dir| read_trimmed(&dir.join("diskseq"))) {
        return Some(diskseq);
    }
    // The kernel numbers the devices on a bus round-robin, so a reattached drive gets a new one.
    let usb_dir = usb_dir?;
    let busnum = read_trimmed(&usb_dir.join("busnum"))?;
    let devnum = read_trimmed(&usb_dir.join("devnum"))?;
    Some(format!("usb-{busnum}-{devnum}"))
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
        let usb_dir = find_usb_device_dir(&device_dir);
        let usb_attr = |attr: &str| read_trimmed(&usb_dir.as_ref()?.join(attr));
        let usb_vid = usb_attr("idVendor");
        let usb_pid = usb_attr("idProduct");
        let serial = usb_attr("serial").filter(|s| !s.is_empty());
        let attach_id = read_attach_id(Some(&block_dir), usb_dir.as_deref());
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
            attach_id,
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

/// Whether `drive` is still attached as it was when it was detected: the same drive, not
/// unplugged since, behind the same block device and `/dev/sg*` node. Only reads sysfs.
pub fn is_still_attached(drive: &DetectedDrive) -> bool {
    is_still_attached_in(Path::new("/sys"), drive)
}

pub fn is_still_attached_in(sys_root: &Path, drive: &DetectedDrive) -> bool {
    detect_wd_drives_in(sys_root)
        .iter()
        .any(|now| now.is_same_attachment(drive) && now.sg_device == drive.sg_device)
}

/// [`DetectedDrive::attach_id`] of the disk behind a `/dev/sg*` node, which need not be one that
/// [`detect_wd_drives`] lists. Only reads sysfs.
pub fn sg_attach_id(sg_device: &str) -> Option<String> {
    sg_attach_id_in(Path::new("/sys"), sg_device)
}

pub fn sg_attach_id_in(sys_root: &Path, sg_device: &str) -> Option<String> {
    let (sg_name, _) = validate_sg_path(sg_device).ok()?;
    let device_dir = sg_device_dir(sys_root, &sg_name);
    let usb_dir = find_usb_device_dir(&device_dir);
    let block_dir = find_block_for_sg_in(sys_root, &sg_name)
        .map(|block_name| device_dir.join("block").join(block_name));
    read_attach_id(block_dir.as_deref(), usb_dir.as_deref())
}

/// The block device name (`sdX`) of the disk behind the `/dev/sg*` node named `sg_name`.
pub fn find_block_for_sg(sg_name: &str) -> Option<String> {
    find_block_for_sg_in(Path::new("/sys"), sg_name)
}

fn find_block_for_sg_in(sys_root: &Path, sg_name: &str) -> Option<String> {
    let entries = fs::read_dir(sg_device_dir(sys_root, sg_name).join("block")).ok()?;
    entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("sd"))
        .min()
}

fn sg_device_dir(sys_root: &Path, sg_name: &str) -> PathBuf {
    sys_root
        .join("class/scsi_generic")
        .join(sg_name)
        .join("device")
}

/// Identity of the currently attached WD drives, for detecting hotplug changes cheaply
/// without probing them: per drive, its block name, its [`DetectedDrive::attach_id`] (so a
/// quick unplug/replug under the same `sdX` name is still noticed), whether its `/dev/sg*`
/// node exists yet, and whether partitions are visible.
pub type DriveFingerprint = Vec<(String, Option<String>, Option<String>, bool)>;

pub fn wd_drive_fingerprint() -> DriveFingerprint {
    wd_drive_fingerprint_in(Path::new("/sys"))
}

pub fn wd_drive_fingerprint_in(sys_root: &Path) -> DriveFingerprint {
    let mut fingerprint: DriveFingerprint = detect_wd_drives_in(sys_root)
        .into_iter()
        .map(|drive| {
            (
                drive.block_name,
                drive.attach_id,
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

    /// A WD disk `sdb` (`/dev/sg1`) below a USB device, as in the real sysfs layout.
    fn create_mock_usb_block(sys_root: &Path, busnum: &str, devnum: &str) {
        let usb_dir = sys_root.join("devices/usb2/2-5");
        let scsi_dir = usb_dir.join("2-5:1.0/host6/target6:0:0/6:0:0:0");
        fs::create_dir_all(scsi_dir.join("scsi_generic/sg1")).unwrap();
        fs::write(usb_dir.join("idVendor"), "1058\n").unwrap();
        fs::write(usb_dir.join("idProduct"), "25e2\n").unwrap();
        fs::write(usb_dir.join("busnum"), format!("{busnum}\n")).unwrap();
        fs::write(usb_dir.join("devnum"), format!("{devnum}\n")).unwrap();
        fs::write(scsi_dir.join("vendor"), "WD      \n").unwrap();
        fs::write(scsi_dir.join("model"), "My Passport 25E2\n").unwrap();
        fs::write(scsi_dir.join("type"), "0\n").unwrap();
        let block_dir = sys_root.join("block/sdb");
        fs::create_dir_all(&block_dir).unwrap();
        fs::write(block_dir.join("size"), "3906963456\n").unwrap();
        std::os::unix::fs::symlink(&scsi_dir, block_dir.join("device")).unwrap();
    }

    #[test]
    fn attach_id_is_the_diskseq_or_else_the_usb_device_number() {
        let sys = make_temp_sysfs("attach_id");
        create_mock_usb_block(&sys, "2", "5");
        let attach_id = || detect_wd_drives_in(&sys)[0].attach_id.clone();

        // Kernels before 5.15 have no diskseq.
        assert_eq!(attach_id().as_deref(), Some("usb-2-5"));
        assert_eq!(wd_drive_fingerprint_in(&sys)[0].1, attach_id());

        // The USB device number changes when the drive is unplugged and plugged in again.
        fs::write(sys.join("devices/usb2/2-5/devnum"), "6\n").unwrap();
        assert_eq!(attach_id().as_deref(), Some("usb-2-6"));

        fs::write(sys.join("block/sdb/diskseq"), "7\n").unwrap();
        assert_eq!(attach_id().as_deref(), Some("7"));
        assert_eq!(wd_drive_fingerprint_in(&sys)[0].1, attach_id());

        fs::remove_dir_all(&sys).unwrap();
    }

    #[test]
    fn is_still_attached_notices_a_removed_replaced_or_remapped_drive() {
        let sys = make_temp_sysfs("still_attached");
        create_mock_usb_block(&sys, "2", "5");
        let old_kernel_drive = detect_wd_drives_in(&sys).remove(0);
        assert!(is_still_attached_in(&sys, &old_kernel_drive));
        fs::write(sys.join("devices/usb2/2-5/devnum"), "6\n").unwrap();
        assert!(!is_still_attached_in(&sys, &old_kernel_drive));

        fs::write(sys.join("block/sdb/diskseq"), "7\n").unwrap();
        let drive = detect_wd_drives_in(&sys).remove(0);
        assert!(is_still_attached_in(&sys, &drive));

        // Partitions appearing (e.g. after an unlock) do not make it another drive.
        fs::create_dir_all(sys.join("block/sdb/sdb1")).unwrap();
        assert!(is_still_attached_in(&sys, &drive));

        // Another drive under the same names.
        fs::write(sys.join("block/sdb/diskseq"), "8\n").unwrap();
        assert!(!is_still_attached_in(&sys, &drive));
        fs::write(sys.join("block/sdb/diskseq"), "7\n").unwrap();

        // The /dev/sg* node scanned earlier no longer belongs to this drive.
        let sg_dir = sys.join("block/sdb/device/scsi_generic");
        fs::rename(sg_dir.join("sg1"), sg_dir.join("sg2")).unwrap();
        assert!(!is_still_attached_in(&sys, &drive));
        fs::rename(sg_dir.join("sg2"), sg_dir.join("sg1")).unwrap();
        assert!(is_still_attached_in(&sys, &drive));

        fs::remove_dir_all(sys.join("block/sdb")).unwrap();
        assert!(!is_still_attached_in(&sys, &drive));

        fs::remove_dir_all(&sys).unwrap();
    }

    #[test]
    fn attach_id_of_an_sg_node_matches_the_detected_drive() {
        let sys = make_temp_sysfs("sg_attach_id");
        create_mock_usb_block(&sys, "2", "5");
        let scsi_dir = sys.join("devices/usb2/2-5/2-5:1.0/host6/target6:0:0/6:0:0:0");
        let sg_class_dir = sys.join("class/scsi_generic/sg1");
        fs::create_dir_all(&sg_class_dir).unwrap();
        std::os::unix::fs::symlink(&scsi_dir, sg_class_dir.join("device")).unwrap();
        let sg_attach_id = || sg_attach_id_in(&sys, "/dev/sg1");

        // No block device yet, as when the 'sd' driver is still starting the disk.
        assert_eq!(sg_attach_id().as_deref(), Some("usb-2-5"));

        std::os::unix::fs::symlink(sys.join("block"), scsi_dir.join("block")).unwrap();
        assert_eq!(sg_attach_id(), detect_wd_drives_in(&sys)[0].attach_id);

        fs::write(sys.join("block/sdb/diskseq"), "7\n").unwrap();
        assert_eq!(sg_attach_id().as_deref(), Some("7"));
        assert_eq!(sg_attach_id(), detect_wd_drives_in(&sys)[0].attach_id);

        assert_eq!(sg_attach_id_in(&sys, "/dev/sg2"), None);
        assert_eq!(sg_attach_id_in(&sys, "/dev/sg1/../sg1"), None);

        fs::remove_dir_all(&sys).unwrap();
    }

    #[test]
    fn attach_id_is_not_serialized() {
        let sys = make_temp_sysfs("attach_id_json");
        create_mock_usb_block(&sys, "2", "5");
        let drive = detect_wd_drives_in(&sys).remove(0);
        assert!(drive.attach_id.is_some());
        let json = serde_json::to_value(&drive).unwrap();
        assert_eq!(json["block_name"], "sdb");
        assert!(json.get("attach_id").is_none());

        fs::remove_dir_all(&sys).unwrap();
    }
}
