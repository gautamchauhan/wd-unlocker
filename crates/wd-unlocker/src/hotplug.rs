//! Background detection of WD drives being connected or removed.

use std::time::Duration;

use wd_core::detect::{wd_drive_fingerprint, DriveFingerprint};

/// How often the attached-drive fingerprint is polled. Polling only reads a few sysfs
/// attributes per disk; drives are probed through the helper only after a change.
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Spawn a thread that polls the WD drive fingerprint and calls `on_change` with the block
/// devices (`/dev/sdX`) present whenever it changes. The thread stops once `on_change`
/// returns `false` (e.g. the GUI has gone away). If the thread cannot be spawned, hotplug
/// detection is skipped and manual scanning still works.
pub fn spawn_watcher(on_change: impl FnMut(Vec<String>) -> bool + Send + 'static) {
    let _ = spawn_watcher_with(POLL_INTERVAL, wd_drive_fingerprint, on_change);
}

fn spawn_watcher_with(
    interval: Duration,
    mut fingerprint: impl FnMut() -> DriveFingerprint + Send + 'static,
    mut on_change: impl FnMut(Vec<String>) -> bool + Send + 'static,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("wd-hotplug".into())
        .spawn(move || {
            let mut last = fingerprint();
            loop {
                std::thread::sleep(interval);
                let current = fingerprint();
                if current != last {
                    let present = block_devices(&current);
                    last = current;
                    if !on_change(present) {
                        break;
                    }
                }
            }
        })
}

fn block_devices(fingerprint: &DriveFingerprint) -> Vec<String> {
    fingerprint
        .iter()
        .map(|(name, ..)| format!("/dev/{name}"))
        .collect()
}

/// Whether a pending hotplug change should refresh the drive list right now.
///
/// Never while another operation runs (the refresh waits for it). With a password panel open
/// the refresh waits until it closes, unless the panel's own drive was removed.
pub fn refresh_due(
    busy: bool,
    panel_open: bool,
    selected_block_device: Option<&str>,
    present: &[String],
) -> bool {
    if busy {
        return false;
    }
    if !panel_open {
        return true;
    }
    match selected_block_device {
        Some(device) => !present.iter().any(|p| p == device),
        None => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn present(devices: &[&str]) -> Vec<String> {
        devices.iter().map(|d| d.to_string()).collect()
    }

    #[test]
    fn refresh_waits_for_running_operations() {
        assert!(!refresh_due(true, false, None, &present(&["/dev/sdb"])));
        assert!(!refresh_due(true, true, Some("/dev/sdb"), &present(&[])));
    }

    #[test]
    fn refresh_runs_immediately_on_the_main_view() {
        assert!(refresh_due(false, false, None, &present(&["/dev/sdb"])));
        assert!(refresh_due(false, false, Some("/dev/sdb"), &present(&[])));
    }

    #[test]
    fn open_panel_defers_refresh_unless_its_drive_was_removed() {
        let both = present(&["/dev/sdb", "/dev/sdc"]);
        assert!(!refresh_due(false, true, Some("/dev/sdb"), &both));
        assert!(refresh_due(
            false,
            true,
            Some("/dev/sdb"),
            &present(&["/dev/sdc"])
        ));
        assert!(refresh_due(false, true, None, &both));
    }

    #[test]
    fn watcher_reports_each_change_and_stops_when_told_to() {
        use std::sync::{Arc, Mutex};

        let entry = |name: &str, seq: &str, sg: Option<&str>| {
            (
                name.to_string(),
                Some(seq.to_string()),
                sg.map(str::to_string),
                false,
            )
        };
        // Initial state, then: no change, drive attached (no sg node yet), sg node appears,
        // no change, drive removed. Afterwards the source keeps returning the last state.
        let script: Vec<DriveFingerprint> = vec![
            vec![],
            vec![],
            vec![entry("sdb", "7", None)],
            vec![entry("sdb", "7", Some("/dev/sg1"))],
            vec![entry("sdb", "7", Some("/dev/sg1"))],
            vec![],
        ];
        let mut step = 0;
        let source = move || {
            let fp = script[step.min(script.len() - 1)].clone();
            step += 1;
            fp
        };

        let seen: Arc<Mutex<Vec<Vec<String>>>> = Arc::default();
        let seen_in_watcher = Arc::clone(&seen);
        let handle = spawn_watcher_with(Duration::from_millis(1), source, move |present| {
            let mut seen = seen_in_watcher.lock().unwrap();
            seen.push(present);
            seen.len() < 3
        })
        .unwrap();
        handle.join().unwrap();

        assert_eq!(
            *seen.lock().unwrap(),
            vec![present(&["/dev/sdb"]), present(&["/dev/sdb"]), present(&[])]
        );
    }

    #[test]
    fn block_devices_maps_fingerprint_names() {
        let fingerprint: DriveFingerprint = vec![
            (
                "sdb".into(),
                Some("7".into()),
                Some("/dev/sg1".into()),
                false,
            ),
            ("sdc".into(), None, None, true),
        ];
        assert_eq!(
            block_devices(&fingerprint),
            present(&["/dev/sdb", "/dev/sdc"])
        );
    }
}
