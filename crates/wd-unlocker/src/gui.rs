use std::fs::{self, File};
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Pos2, Rect,
    RichText, Sense, Stroke, StrokeKind, Vec2,
};
use wd_core::detect::{
    detect_wd_drives, is_still_attached, wd_drive_fingerprint, DetectedDrive, DriveFingerprint,
};
use wd_core::format_size;
use wd_core::ipc::{
    change_drive_password, disable_drive_password, probe_drive, set_drive_password, unlock_drive,
    ErrorKind, HelperError, ProbeResult, MAX_PASSWORD_BYTES,
};
use wd_core::protocol::{
    hint_has_unsafe_chars, normalize_and_validate_hint, ChangePasswordOutcome, CipherId,
    DisablePasswordOutcome, HintUpdate, SecurityStatus, SetPasswordOutcome, UnlockOutcome,
    MAX_HINT_UTF16_UNITS,
};
use zeroize::{Zeroize, Zeroizing};

use crate::hotplug;
use crate::secret_input::SecretInput;
use crate::single_instance::{self, InstanceAcquire, SingleInstanceGuard};
use crate::theme;
use crate::udisks::{self, VolumeInfo};
use crate::VERSION;
use focus_ring::paint_focus_ring;

mod about;
mod focus_ring;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewMode {
    Locked,
    LockedFilled,
    LockedError,
    Unlocked,
    UnlockedWarning,
    NoLock,
    SetPassword,
    ChangePassword,
    DisablePassword,
    Blocked,
    Empty,
    About,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeOverride {
    Dark,
    Light,
}

#[derive(Debug, Default, Clone)]
pub struct GuiOptions {
    pub screenshot_path: Option<PathBuf>,
    pub preview: Option<PreviewMode>,
    pub theme: Option<ThemeOverride>,
}

#[derive(Debug, Clone)]
enum SetupIssue {
    HelperNotFound,
    OpenDenied,
    RawIoDenied,
}

#[derive(Debug, Clone)]
enum DriveProbeState {
    Hardware(ProbeResult),
    SysfsFallback {
        likely_unlocked: bool,
        setup_issue: Option<SetupIssue>,
    },
    NoSgDevice,
}

#[derive(Debug, Clone)]
struct DriveEntry {
    drive: DetectedDrive,
    probe: DriveProbeState,
    volume: Option<VolumeInfo>,
    /// `hotplug::was_just_attached` when the scan found the drive.
    just_attached: bool,
}

const PW_INPUT_ID_KEY: &str = "wd_unlocker_password_input";
const CURRENT_PW_INPUT_ID_KEY: &str = "wd_unlocker_current_password_input";
const NEW_PW_INPUT_ID_KEY: &str = "wd_unlocker_new_password_input";
const CONFIRM_PW_INPUT_ID_KEY: &str = "wd_unlocker_confirm_password_input";
const HINT_INPUT_ID_KEY: &str = "wd_unlocker_hint_input";

/// Shown next to the title of a hint field whose text [`hint_has_unsafe_chars`].
const UNSAFE_HINT_MESSAGE: &str = "Invisible or control character";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ActivePanel {
    #[default]
    Main,
    SetPassword,
    ChangePassword,
    DisablePassword,
}

impl DriveEntry {
    fn is_locked(&self) -> bool {
        match &self.probe {
            DriveProbeState::Hardware(p) => p.status == SecurityStatus::Locked,
            DriveProbeState::SysfsFallback {
                likely_unlocked, ..
            } => !*likely_unlocked,
            DriveProbeState::NoSgDevice => false,
        }
    }

    fn is_unlocked(&self) -> bool {
        match &self.probe {
            DriveProbeState::Hardware(p) => {
                matches!(p.status, SecurityStatus::Unlocked | SecurityStatus::NoLock)
            }
            DriveProbeState::SysfsFallback {
                likely_unlocked, ..
            } => *likely_unlocked,
            DriveProbeState::NoSgDevice => self.drive.has_partitions,
        }
    }

    fn is_no_lock(&self) -> bool {
        matches!(
            &self.probe,
            DriveProbeState::Hardware(p) if p.status == SecurityStatus::NoLock
        )
    }

    fn is_password_unlocked(&self) -> bool {
        matches!(
            &self.probe,
            DriveProbeState::Hardware(p) if p.status == SecurityStatus::Unlocked
        )
    }

    fn is_blocked(&self) -> bool {
        matches!(
            &self.probe,
            DriveProbeState::Hardware(p) if p.status == SecurityStatus::LockedUnlockBlocked
        )
    }

    fn hint(&self) -> Option<&str> {
        match &self.probe {
            DriveProbeState::Hardware(p) => p.hint.as_deref(),
            _ => None,
        }
    }

    fn cipher_label(&self) -> Option<String> {
        match &self.probe {
            DriveProbeState::Hardware(p) => Some(p.cipher.to_string()),
            _ => None,
        }
    }

    fn setup_issue(&self) -> Option<&SetupIssue> {
        match &self.probe {
            DriveProbeState::SysfsFallback { setup_issue, .. } => setup_issue.as_ref(),
            _ => None,
        }
    }

    /// Whether this may only be the state of a drive scanned right after it was attached: it
    /// could not be probed (yet), or it is unlocked but has no volume (yet). A missing helper
    /// or capability is left out, as only an install fixes those.
    fn may_not_be_ready(&self) -> bool {
        let probe_may_succeed_later = matches!(
            &self.probe,
            DriveProbeState::SysfsFallback {
                setup_issue: None | Some(SetupIssue::OpenDenied),
                ..
            }
        );
        probe_may_succeed_later || (self.is_unlocked() && self.volume.is_none())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusTone {
    Info,
    Success,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusIcon {
    Check,
    Cross,
    Lock,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ButtonIcon {
    Unlock,
    Lock,
    Folder,
    Scan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DriveVisualState {
    Locked,
    Unlocked,
    Blocked,
    Empty,
}

struct WdPalette {
    dark: bool,
    bg: Color32,
    window_border: Color32,
    header_bg: Color32,
    header_fg: Color32,
    header_sub: Color32,
    header_btn_hover: Color32,
    card_bg: Color32,
    card_border: Color32,
    recessed_bg: Color32,
    chip_bg: Color32,
    input_bg: Color32,
    input_border: Color32,
    input_focus: Color32,
    /// Keyboard focus ring of buttons in the window body, legible against the window and next
    /// to the blue and red button fills. (Header buttons use `header_fg`.)
    focus_ring: Color32,
    wd_blue: Color32,
    wd_blue_hover: Color32,
    wd_blue_disabled: Color32,
    wd_blue_disabled_border: Color32,
    secondary_bg: Color32,
    secondary_hover: Color32,
    text_primary: Color32,
    text_secondary: Color32,
    text_muted: Color32,
    divider: Color32,
    success: Color32,
    success_bg: Color32,
    warn: Color32,
    warn_bg: Color32,
    error: Color32,
    error_bg: Color32,
    info: Color32,
    info_bg: Color32,
}

impl WdPalette {
    fn for_mode(dark: bool) -> Self {
        if dark {
            Self {
                dark: true,
                bg: Color32::from_rgb(12, 17, 24),
                window_border: Color32::from_rgb(38, 52, 72),
                header_bg: Color32::from_rgb(17, 25, 37),
                header_fg: Color32::from_rgb(242, 246, 252),
                header_sub: Color32::from_rgb(88, 172, 255),
                header_btn_hover: Color32::from_rgba_unmultiplied(255, 255, 255, 22),
                card_bg: Color32::from_rgb(20, 29, 42),
                card_border: Color32::from_rgb(36, 51, 73),
                recessed_bg: Color32::from_rgb(15, 22, 32),
                chip_bg: Color32::from_rgb(26, 37, 54),
                input_bg: Color32::from_rgb(10, 15, 22),
                input_border: Color32::from_rgb(44, 60, 86),
                input_focus: Color32::from_rgb(46, 144, 240),
                focus_ring: Color32::from_rgb(240, 245, 252),
                wd_blue: Color32::from_rgb(0, 106, 184),
                wd_blue_hover: Color32::from_rgb(16, 126, 212),
                wd_blue_disabled: Color32::from_rgb(22, 36, 54),
                wd_blue_disabled_border: Color32::from_rgb(38, 58, 84),
                secondary_bg: Color32::from_rgb(26, 37, 54),
                secondary_hover: Color32::from_rgb(36, 50, 72),
                text_primary: Color32::from_rgb(240, 245, 252),
                text_secondary: Color32::from_rgb(154, 170, 194),
                text_muted: Color32::from_rgb(126, 142, 167),
                divider: Color32::from_rgb(30, 42, 60),
                success: Color32::from_rgb(48, 212, 124),
                success_bg: Color32::from_rgba_unmultiplied(48, 212, 124, 12),
                warn: Color32::from_rgb(245, 176, 65),
                warn_bg: Color32::from_rgba_unmultiplied(245, 176, 65, 12),
                error: Color32::from_rgb(250, 130, 120),
                error_bg: Color32::from_rgba_unmultiplied(242, 102, 92, 12),
                info: Color32::from_rgb(112, 182, 255),
                info_bg: Color32::from_rgba_unmultiplied(80, 166, 255, 12),
            }
        } else {
            Self {
                dark: false,
                bg: Color32::from_rgb(243, 246, 251),
                window_border: Color32::from_rgb(196, 209, 226),
                header_bg: Color32::from_rgb(0, 74, 140),
                header_fg: Color32::WHITE,
                header_sub: Color32::from_rgb(184, 222, 255),
                header_btn_hover: Color32::from_rgba_unmultiplied(255, 255, 255, 34),
                card_bg: Color32::WHITE,
                card_border: Color32::from_rgb(213, 223, 236),
                recessed_bg: Color32::from_rgb(237, 242, 249),
                chip_bg: Color32::from_rgb(236, 242, 250),
                input_bg: Color32::from_rgb(252, 253, 255),
                input_border: Color32::from_rgb(190, 204, 222),
                input_focus: Color32::from_rgb(0, 103, 179),
                focus_ring: Color32::from_rgb(0, 8, 20),
                wd_blue: Color32::from_rgb(0, 96, 172),
                wd_blue_hover: Color32::from_rgb(0, 114, 202),
                wd_blue_disabled: Color32::from_rgb(218, 228, 240),
                wd_blue_disabled_border: Color32::from_rgb(194, 208, 224),
                secondary_bg: Color32::from_rgb(229, 236, 245),
                secondary_hover: Color32::from_rgb(215, 225, 238),
                text_primary: Color32::from_rgb(16, 26, 42),
                text_secondary: Color32::from_rgb(72, 89, 114),
                text_muted: Color32::from_rgb(92, 106, 128),
                divider: Color32::from_rgb(216, 225, 237),
                success: Color32::from_rgb(16, 124, 67),
                success_bg: Color32::from_rgba_unmultiplied(18, 138, 75, 20),
                warn: Color32::from_rgb(154, 90, 0),
                warn_bg: Color32::from_rgba_unmultiplied(184, 108, 0, 22),
                error: Color32::from_rgb(202, 50, 42),
                error_bg: Color32::from_rgba_unmultiplied(202, 50, 42, 20),
                info: Color32::from_rgb(0, 94, 168),
                info_bg: Color32::from_rgba_unmultiplied(0, 94, 168, 18),
            }
        }
    }
}

enum WorkerMsg {
    Activate,
    SystemThemeChanged(bool),
    /// The set of attached WD drives changed; carries their new fingerprint.
    DrivesChanged {
        fingerprint: DriveFingerprint,
    },
    Refreshed {
        gen: u64,
        drives: Vec<DriveEntry>,
        clear_banner: bool,
        /// Drive fingerprint taken when the scan started (see `hotplug::decide`).
        fingerprint: DriveFingerprint,
    },
    UnlockFinished {
        gen: u64,
        result: Result<UnlockOutcome, HelperError>,
        rescan_warning: Option<String>,
    },
    SetPasswordFinished {
        gen: u64,
        result: Result<SetPasswordOutcome, HelperError>,
    },
    ChangePasswordFinished {
        gen: u64,
        result: Result<ChangePasswordOutcome, HelperError>,
    },
    DisablePasswordFinished {
        gen: u64,
        result: Result<DisablePasswordOutcome, HelperError>,
    },
    RescanFinished {
        gen: u64,
        result: Result<bool, String>,
    },
    OpenFilesFinished {
        gen: u64,
        result: Result<String, String>,
    },
}

/// The drives found by a scan, and their fingerprint from when it started.
type ScanResult = (Vec<DriveEntry>, DriveFingerprint);

/// Lets one thread at a time talk to a drive through the helper: a retry scan does not set
/// `busy`, so an operation can start while it is probing. Only worker threads may wait for it.
#[derive(Clone, Default)]
struct HelperLock(Arc<Mutex<()>>);

impl HelperLock {
    /// `call` must not use the lock itself, nor wait for anything but the helper, which
    /// `wd_core::ipc` stops if it takes too long.
    fn run<T>(&self, call: impl FnOnce() -> T) -> T {
        // The lock guards no data, so a thread that panicked while holding it broke nothing.
        let _guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        call()
    }
}

struct WdUnlockerApp {
    drives: Vec<DriveEntry>,
    selected_idx: usize,
    active_panel: ActivePanel,
    password: SecretInput,
    show_password: bool,
    focus_password_next_frame: bool,
    current_password: SecretInput,
    new_password: SecretInput,
    confirm_password: SecretInput,
    hint_input: String,
    initial_hint: Option<String>,
    show_new_password: bool,
    focus_panel_input_next_frame: bool,
    hide_form_until_unlocked: bool,
    status_banner: Option<(StatusTone, String)>,
    app_logo: egui::TextureHandle,
    show_about: bool,
    busy: bool,
    busy_label: String,
    post_unlock_polls: Vec<Instant>,
    op_gen: u64,
    /// `wd_core::detect::is_still_attached`, except in tests, which have no real drive.
    is_still_attached: fn(&DetectedDrive) -> bool,
    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,
    _instance_guard: Option<SingleInstanceGuard>,
    preview_mode: Option<PreviewMode>,
    theme_override: Option<ThemeOverride>,
    system_dark_mode: bool,
    screenshot_target: Option<PathBuf>,
    screenshot_requested: bool,
    settled_frames: u32,
    /// Latest hotplug change not yet acted on (see `hotplug::decide`).
    hotplug_pending: Option<DriveFingerprint>,
    /// Drive fingerprint taken at the start of the last completed scan.
    scanned_fingerprint: Option<DriveFingerprint>,
    /// The extra scans still to make for a drive that was not ready, and when to make the next
    /// one if its delay has started (see `hotplug::decide_retry`).
    retries: hotplug::Retries,
    retry_due: Option<Instant>,
    /// The `gen` of the retry whose scan is running (see `start_retry_scan`).
    running_retry: Option<u64>,
    helper: HelperLock,
    /// `scan_drives`, except in tests, which must not touch real drives.
    scan: Arc<dyn Fn() -> ScanResult + Send + Sync>,
}

impl Drop for WdUnlockerApp {
    fn drop(&mut self) {
        self.password.zeroize();
        self.current_password.zeroize();
        self.new_password.zeroize();
        self.confirm_password.zeroize();
    }
}

/// The data-loss warning on its own, for panels that set a new password.
fn password_loss_warning_job(palette: &WdPalette) -> egui::text::LayoutJob {
    egui::text::LayoutJob::single_section(
        crate::PASSWORD_LOSS_WARNING.to_owned(),
        egui::TextFormat::simple(bold_font(12.0), palette.text_primary),
    )
}

/// Intro text for the Set Hardware Password panel, ending with the data-loss warning.
fn set_password_intro(palette: &WdPalette) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    job.append(
        "Your drive stays accessible now and will require this password on next reconnect.\n",
        0.0,
        egui::TextFormat::simple(regular_font(12.0), palette.text_secondary),
    );
    job.append(
        crate::PASSWORD_LOSS_WARNING,
        0.0,
        egui::TextFormat::simple(bold_font(12.0), palette.text_primary),
    );
    job
}

fn bold_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

fn regular_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

fn mono_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

fn load_first_existing(paths: &[&str]) -> Option<Vec<u8>> {
    for p in paths {
        if let Ok(bytes) = fs::read(p) {
            return Some(bytes);
        }
    }
    None
}

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let regular_bytes = load_first_existing(&[
        "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ]);
    let bold_bytes = load_first_existing(&[
        "/usr/share/fonts/truetype/noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/noto/NotoSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ]);
    let mono_bytes = load_first_existing(&[
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    ]);

    if let Some(bytes) = regular_bytes {
        fonts.font_data.insert(
            "wd_regular".to_owned(),
            Arc::new(FontData::from_owned(bytes)),
        );
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "wd_regular".to_owned());
    }

    let mut bold_chain = Vec::new();
    if let Some(bytes) = bold_bytes {
        fonts
            .font_data
            .insert("wd_bold".to_owned(), Arc::new(FontData::from_owned(bytes)));
        bold_chain.push("wd_bold".to_owned());
    }
    if let Some(prop) = fonts.families.get(&FontFamily::Proportional) {
        bold_chain.extend(prop.iter().cloned());
    }
    fonts
        .families
        .insert(FontFamily::Name("bold".into()), bold_chain);

    if let Some(bytes) = mono_bytes {
        fonts
            .font_data
            .insert("wd_mono".to_owned(), Arc::new(FontData::from_owned(bytes)));
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "wd_mono".to_owned());
    }

    ctx.set_fonts(fonts);
}

fn build_preview_drives(mode: PreviewMode) -> Vec<DriveEntry> {
    if mode == PreviewMode::Empty {
        return Vec::new();
    }
    let unlocked = matches!(
        mode,
        PreviewMode::Unlocked
            | PreviewMode::UnlockedWarning
            | PreviewMode::NoLock
            | PreviewMode::SetPassword
            | PreviewMode::ChangePassword
            | PreviewMode::DisablePassword
    );
    let drive = DetectedDrive {
        block_device: "/dev/sda".to_string(),
        block_name: "sda".to_string(),
        sg_device: Some("/dev/sg0".to_string()),
        model: "My Passport 25E2".to_string(),
        serial: Some("0000000000000000".to_string()),
        size_sectors: 3_906_963_456,
        usb_vid: Some("1058".to_string()),
        usb_pid: Some("25e2".to_string()),
        has_partitions: unlocked,
        attach_id: None,
    };

    let (status, hint, volume) = match mode {
        PreviewMode::Locked
        | PreviewMode::LockedFilled
        | PreviewMode::LockedError
        | PreviewMode::About => (
            SecurityStatus::Locked,
            Some("My favorite mountain trail".to_string()),
            None,
        ),
        PreviewMode::Unlocked
        | PreviewMode::UnlockedWarning
        | PreviewMode::ChangePassword
        | PreviewMode::DisablePassword => (
            SecurityStatus::Unlocked,
            Some("My favorite mountain trail".to_string()),
            Some(VolumeInfo {
                part_name: "sda1".to_string(),
                label: Some("My Passport".to_string()),
                fs_type: Some("ntfs".to_string()),
                mount_point: Some("/media/user/My Passport".to_string()),
            }),
        ),
        PreviewMode::NoLock | PreviewMode::SetPassword => (
            SecurityStatus::NoLock,
            None,
            Some(VolumeInfo {
                part_name: "sda1".to_string(),
                label: Some("My Passport".to_string()),
                fs_type: Some("ntfs".to_string()),
                mount_point: Some("/media/user/My Passport".to_string()),
            }),
        ),
        PreviewMode::Blocked => (SecurityStatus::LockedUnlockBlocked, None, None),
        PreviewMode::Empty => unreachable!(),
    };

    let mut entries = vec![DriveEntry {
        drive,
        probe: DriveProbeState::Hardware(ProbeResult {
            status,
            cipher: CipherId::FullDiskEncryption,
            hint,
        }),
        volume,
        just_attached: false,
    }];

    if mode == PreviewMode::UnlockedWarning {
        entries.push(DriveEntry {
            drive: DetectedDrive {
                block_device: "/dev/sdb".to_string(),
                block_name: "sdb".to_string(),
                sg_device: Some("/dev/sg1".to_string()),
                model: "My Book 25EE".to_string(),
                serial: Some("0000000000000001".to_string()),
                size_sectors: 7_814_037_168,
                usb_vid: Some("1058".to_string()),
                usb_pid: Some("25ee".to_string()),
                has_partitions: false,
                attach_id: None,
            },
            probe: DriveProbeState::Hardware(ProbeResult {
                status: SecurityStatus::Locked,
                cipher: CipherId::Aes256Xts,
                hint: Some("Backup archive".to_string()),
            }),
            volume: None,
            just_attached: false,
        });
    }

    entries
}

/// Run a password operation on `drive` unless it was removed or replaced since it was scanned.
/// The hotplug watcher only polls, so a password can be submitted before it notices that
/// another drive now has the same `/dev/sg*` node.
fn if_still_attached<T>(
    is_still_attached: fn(&DetectedDrive) -> bool,
    drive: &DetectedDrive,
    op: impl FnOnce() -> Result<T, HelperError>,
) -> Result<T, HelperError> {
    if is_still_attached(drive) {
        op()
    } else {
        Err(HelperError {
            kind: ErrorKind::DeviceNotFound,
            message: "The drive was disconnected or replaced, so the password was not sent."
                .to_string(),
        })
    }
}

fn save_screenshot_png(path: &Path, image: &egui::ColorImage) -> Result<(), String> {
    let width = image.size[0] as u32;
    let height = image.size[1] as u32;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create_dir_all: {e}"))?;
        }
    }
    let file = File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    let mut encoder = png::Encoder::new(BufWriter::new(file), width, height);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder
        .write_header()
        .map_err(|e| format!("png header: {e}"))?;
    let mut rgba = Vec::with_capacity(image.pixels.len() * 4);
    for px in &image.pixels {
        rgba.extend_from_slice(&px.to_array());
    }
    writer
        .write_image_data(&rgba)
        .map_err(|e| format!("png data: {e}"))?;
    Ok(())
}

fn probe_state(helper: &HelperLock, drive: &DetectedDrive) -> DriveProbeState {
    match drive.sg_device.as_deref() {
        Some(sg) => match helper.run(|| probe_drive(sg)) {
            Ok(res) => DriveProbeState::Hardware(res),
            Err(err) => {
                let setup_issue = match err.kind {
                    ErrorKind::HelperNotFound => Some(SetupIssue::HelperNotFound),
                    ErrorKind::PermissionDeniedOpen => Some(SetupIssue::OpenDenied),
                    ErrorKind::PermissionDeniedRawIo => Some(SetupIssue::RawIoDenied),
                    _ => None,
                };
                DriveProbeState::SysfsFallback {
                    likely_unlocked: drive.has_partitions,
                    setup_issue,
                }
            }
        },
        None => DriveProbeState::NoSgDevice,
    }
}

/// Find the attached WD drives, probe them, and look up their volumes.
fn scan_drives(helper: &HelperLock) -> ScanResult {
    // Taken before detection so any change after this point is still rescanned.
    let fingerprint = wd_drive_fingerprint();
    let drives = probe_drives(detect_wd_drives(), |drive| probe_state(helper, drive));
    (drives, fingerprint)
}

fn probe_drives(
    detected: Vec<DetectedDrive>,
    probe: impl Fn(&DetectedDrive) -> DriveProbeState,
) -> Vec<DriveEntry> {
    // Probes can take many seconds, so look at the age of every drive before the first one.
    let detected: Vec<(DetectedDrive, bool)> = detected
        .into_iter()
        .map(|drive| {
            let just_attached = hotplug::was_just_attached(&drive);
            (drive, just_attached)
        })
        .collect();
    let mut entries: Vec<DriveEntry> = detected
        .into_iter()
        .map(|(drive, just_attached)| {
            let probe = probe(&drive);
            let is_hw_unlocked = matches!(
                &probe,
                DriveProbeState::Hardware(p)
                    if matches!(p.status, SecurityStatus::Unlocked | SecurityStatus::NoLock)
            );
            let volume = if drive.has_partitions || is_hw_unlocked {
                udisks::query_primary_volume(&drive.block_name)
            } else {
                None
            };
            DriveEntry {
                drive,
                probe,
                volume,
                just_attached,
            }
        })
        .collect();

    entries.sort_by(|a, b| {
        let rank = |e: &DriveEntry| {
            if e.is_locked() {
                0u8
            } else if e.is_blocked() {
                1u8
            } else {
                2u8
            }
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.drive.block_name.cmp(&b.drive.block_name))
    });
    entries
}

impl WdUnlockerApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        opts: GuiOptions,
        mut guard: Option<SingleInstanceGuard>,
    ) -> Self {
        setup_fonts(&cc.egui_ctx);

        let system_dark_mode = match opts.theme {
            Some(ThemeOverride::Dark) => true,
            Some(ThemeOverride::Light) => false,
            None => theme::detect_system_dark_mode(),
        };
        cc.egui_ctx.set_theme(if system_dark_mode {
            egui::Theme::Dark
        } else {
            egui::Theme::Light
        });

        let (tx, rx) = mpsc::channel();
        if let Some(ref mut g) = guard {
            let tx_act = tx.clone();
            let ctx_act = cc.egui_ctx.clone();
            g.spawn_listener(move || {
                let _ = tx_act.send(WorkerMsg::Activate);
                ctx_act.request_repaint();
            });
        }
        if opts.theme.is_none() && opts.screenshot_path.is_none() && opts.preview.is_none() {
            let tx_theme = tx.clone();
            let ctx_theme = cc.egui_ctx.clone();
            theme::spawn_theme_watcher(move |dark| {
                let _ = tx_theme.send(WorkerMsg::SystemThemeChanged(dark));
                ctx_theme.request_repaint();
            });
        }
        if opts.screenshot_path.is_none() && opts.preview.is_none() {
            let tx_hotplug = tx.clone();
            let ctx_hotplug = cc.egui_ctx.clone();
            hotplug::spawn_watcher(move |fingerprint| {
                let sent = tx_hotplug
                    .send(WorkerMsg::DrivesChanged { fingerprint })
                    .is_ok();
                ctx_hotplug.request_repaint();
                sent
            });
        }

        let mut initial_password = SecretInput::new();
        if matches!(
            opts.preview,
            Some(PreviewMode::LockedFilled | PreviewMode::LockedError)
        ) {
            initial_password.replace_with("preview-pass");
        }
        let initial_banner = match opts.preview {
            Some(PreviewMode::LockedError) => Some((
                StatusTone::Error,
                "Incorrect password. Please try again.".to_string(),
            )),
            Some(PreviewMode::UnlockedWarning) => Some((
                StatusTone::Info,
                "Password changed, but updating the stored hint failed: SCSI check condition (status=0x02, sense_key=0x05, asc=0x26, ascq=0x02).".to_string(),
            )),
            _ => None,
        };

        let initial_panel = match opts.preview {
            Some(PreviewMode::SetPassword) => ActivePanel::SetPassword,
            Some(PreviewMode::ChangePassword) => ActivePanel::ChangePassword,
            Some(PreviewMode::DisablePassword) => ActivePanel::DisablePassword,
            _ => ActivePanel::Main,
        };
        let mut initial_current_pw = SecretInput::new();
        let mut initial_new_pw = SecretInput::new();
        let mut initial_confirm_pw = SecretInput::new();
        let mut initial_hint_text = String::new();
        let mut initial_hint_opt = None;
        if opts.preview == Some(PreviewMode::SetPassword) {
            initial_new_pw.replace_with("preview-pass");
            initial_confirm_pw.replace_with("preview-pass");
            initial_hint_text.push_str("My favorite mountain trail");
        } else if opts.preview == Some(PreviewMode::ChangePassword) {
            initial_current_pw.replace_with("current-pass");
            initial_new_pw.replace_with("updated-pass");
            initial_confirm_pw.replace_with("updated-pass");
            initial_hint_text.push_str("My favorite mountain trail");
            initial_hint_opt = Some("My favorite mountain trail".to_string());
        } else if opts.preview == Some(PreviewMode::DisablePassword) {
            initial_current_pw.replace_with("current-pass");
        }

        let helper = HelperLock::default();
        let mut app = Self {
            drives: Vec::new(),
            selected_idx: 0,
            active_panel: initial_panel,
            password: initial_password,
            show_password: false,
            focus_password_next_frame: true,
            current_password: initial_current_pw,
            new_password: initial_new_pw,
            confirm_password: initial_confirm_pw,
            hint_input: initial_hint_text,
            initial_hint: initial_hint_opt,
            show_new_password: false,
            focus_panel_input_next_frame: false,
            hide_form_until_unlocked: false,
            status_banner: initial_banner,
            app_logo: about::load_app_logo(&cc.egui_ctx),
            show_about: opts.preview == Some(PreviewMode::About),
            busy: false,
            busy_label: String::new(),
            post_unlock_polls: Vec::new(),
            op_gen: 0,
            is_still_attached,
            tx,
            rx,
            _instance_guard: guard,
            preview_mode: opts.preview,
            theme_override: opts.theme,
            system_dark_mode,
            screenshot_target: opts.screenshot_path,
            screenshot_requested: false,
            settled_frames: 0,
            hotplug_pending: None,
            scanned_fingerprint: None,
            retries: hotplug::Retries::default(),
            retry_due: None,
            running_retry: None,
            scan: {
                let helper = helper.clone();
                Arc::new(move || scan_drives(&helper))
            },
            helper,
        };

        if let Some(mode) = opts.preview {
            app.drives = build_preview_drives(mode);
            app.focus_password_next_frame = false;
        } else {
            app.start_refresh(&cc.egui_ctx, true);
        }

        app
    }

    fn selected_drive(&self) -> Option<&DriveEntry> {
        self.drives.get(self.selected_idx)
    }

    fn clear_password(&mut self) {
        self.password.zeroize();
        self.show_password = false;
    }

    fn clear_panel_secrets(&mut self, ctx: &egui::Context) {
        self.current_password.zeroize();
        self.new_password.zeroize();
        self.confirm_password.zeroize();
        self.hint_input.clear();
        self.initial_hint = None;
        self.show_new_password = false;
        self.focus_panel_input_next_frame = false;
        ctx.memory_mut(|m| {
            m.data
                .remove::<egui::text_edit::TextEditState>(egui::Id::new(HINT_INPUT_ID_KEY));
        });
    }

    fn close_panel(&mut self, ctx: &egui::Context) {
        self.clear_panel_secrets(ctx);
        self.active_panel = ActivePanel::Main;
    }

    /// Whether a rescan would disturb the user. A typed password counts too: a rescan sets
    /// `busy`, which would make the password field read-only (dropping keystrokes) until the
    /// scan finishes.
    fn form_in_use(&self) -> bool {
        self.active_panel != ActivePanel::Main || !self.password.is_empty()
    }

    /// Refresh the drive list after a hotplug change once nothing would be disturbed by it.
    fn apply_pending_hotplug(&mut self, ctx: &egui::Context) {
        let Some(pending) = self.hotplug_pending.as_ref() else {
            return;
        };
        let form_in_use = self.form_in_use();
        let action = hotplug::decide(
            pending,
            self.scanned_fingerprint.as_ref(),
            self.busy,
            form_in_use,
            self.selected_drive().map(|d| &d.drive),
        );
        match action {
            hotplug::Action::Discard => self.hotplug_pending = None,
            hotplug::Action::Wait => {}
            hotplug::Action::Refresh => {
                self.hotplug_pending = None;
                self.start_refresh(ctx, false);
            }
        }
    }

    /// Decide which retries to make after a completed scan. The delay of the next one starts now.
    fn plan_retries(
        &mut self,
        was_retry: bool,
        drives: &[DriveEntry],
        fingerprint: &DriveFingerprint,
    ) {
        // The first scan has no earlier one to compare with, so there the age of the drive counts.
        let is_first_scan = self.scanned_fingerprint.is_none();
        let no_drives = DriveFingerprint::new();
        let previous = self.scanned_fingerprint.as_ref().unwrap_or(&no_drives);
        let unready: Vec<&str> = drives
            .iter()
            .filter(|entry| entry.may_not_be_ready())
            .filter(|entry| !is_first_scan || entry.just_attached)
            .map(|entry| entry.drive.block_name.as_str())
            .collect();
        self.retries = if self.post_unlock_polls.is_empty() {
            self.retries
                .after_scan(was_retry, previous, fingerprint, &unready)
        } else {
            // These already scan again a few times.
            hotplug::Retries::default()
        };
        self.retry_due = None;
    }

    fn run_due_retry(&mut self, ctx: &egui::Context) {
        if self.running_retry.is_some() {
            return;
        }
        let now = Instant::now();
        match hotplug::decide_retry(
            self.retries.next_delay(),
            self.retry_due,
            now,
            self.busy,
            self.form_in_use(),
        ) {
            hotplug::RetryAction::Idle | hotplug::RetryAction::Postpone => self.retry_due = None,
            hotplug::RetryAction::WaitUntil(due) => {
                self.retry_due = Some(due);
                ctx.request_repaint_after(due - now);
            }
            hotplug::RetryAction::Scan => self.start_retry_scan(ctx),
        }
    }

    /// Scan again in the background. Unlike `start_refresh` this does not set `busy`, so the
    /// window does not flicker and the password field keeps accepting input. If the user starts
    /// an operation or a form meanwhile, the result is dropped and the retry is made again.
    fn start_retry_scan(&mut self, ctx: &egui::Context) {
        self.retry_due = None;
        self.retries = self.retries.after_start();
        self.running_retry = Some(self.op_gen);
        self.spawn_scan(ctx, false);
    }

    fn start_refresh(&mut self, ctx: &egui::Context, clear_banner: bool) {
        if let Some(mode) = self.preview_mode {
            self.drives = build_preview_drives(mode);
            if clear_banner {
                self.status_banner = None;
            }
            return;
        }

        self.op_gen = self.op_gen.wrapping_add(1);
        self.busy = true;
        self.busy_label = "Scanning for WD drives...".to_string();
        if clear_banner {
            self.status_banner = None;
            self.post_unlock_polls.clear();
            self.hide_form_until_unlocked = false;
        }
        self.spawn_scan(ctx, clear_banner);
    }

    /// Scan on a background thread, which reports with `WorkerMsg::Refreshed`.
    fn spawn_scan(&self, ctx: &egui::Context, clear_banner: bool) {
        let gen = self.op_gen;
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        let scan = Arc::clone(&self.scan);
        std::thread::spawn(move || {
            let (drives, fingerprint) = scan();
            let _ = tx.send(WorkerMsg::Refreshed {
                gen,
                drives,
                clear_banner,
                fingerprint,
            });
            ctx_clone.request_repaint();
        });
    }

    fn start_unlock(&mut self, ctx: &egui::Context) {
        if self.busy || self.preview_mode.is_some() {
            return;
        }
        if self.password.is_empty() {
            self.status_banner =
                Some((StatusTone::Error, "Please enter your password.".to_string()));
            return;
        }
        let Some(entry) = self.selected_drive() else {
            self.status_banner = Some((StatusTone::Error, "No WD drive selected.".to_string()));
            return;
        };
        let Some(sg_device) = entry.drive.sg_device.clone() else {
            self.status_banner = Some((
                StatusTone::Error,
                "No /dev/sg* SCSI generic node found for this drive.".to_string(),
            ));
            return;
        };
        let drive = entry.drive.clone();
        let is_still_attached = self.is_still_attached;

        self.op_gen = self.op_gen.wrapping_add(1);
        let gen = self.op_gen;
        self.busy = true;
        self.busy_label = "Unlocking drive & scanning volume...".to_string();
        self.post_unlock_polls.clear();
        self.status_banner = None;

        let password = Zeroizing::new(self.password.as_str().to_string());
        let helper = self.helper.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let block_name = &drive.block_name;
            let result = helper.run(|| {
                if_still_attached(is_still_attached, &drive, || {
                    unlock_drive(&sg_device, password)
                })
            });
            let rescan_warning = match &result {
                Ok(UnlockOutcome::Unlocked) => udisks::rescan_after_unlock(block_name).err(),
                Ok(UnlockOutcome::AlreadyUnlocked) if !udisks::has_sysfs_partitions(block_name) => {
                    udisks::rescan_after_unlock(block_name).err()
                }
                _ => None,
            };
            let _ = tx.send(WorkerMsg::UnlockFinished {
                gen,
                result,
                rescan_warning,
            });
            ctx_clone.request_repaint();
        });
    }

    fn start_set_password(&mut self, ctx: &egui::Context) {
        if self.busy || self.preview_mode.is_some() {
            return;
        }
        if self.new_password.is_empty() {
            self.status_banner = Some((
                StatusTone::Error,
                "Please enter a new password.".to_string(),
            ));
            return;
        }
        if *self.new_password != *self.confirm_password {
            self.status_banner = Some((StatusTone::Error, "Passwords do not match.".to_string()));
            return;
        }
        let normalized_hint = match normalize_and_validate_hint(Some(&self.hint_input)) {
            Ok(h) => h,
            Err(err) => {
                self.status_banner = Some((StatusTone::Error, err.to_string()));
                return;
            }
        };
        let Some(entry) = self.selected_drive() else {
            self.status_banner = Some((StatusTone::Error, "No WD drive selected.".to_string()));
            return;
        };
        if !entry.is_no_lock() {
            self.status_banner = Some((
                StatusTone::Error,
                "Password lock can only be set on an unprotected drive.".to_string(),
            ));
            return;
        }
        let Some(sg_device) = entry.drive.sg_device.clone() else {
            self.status_banner = Some((
                StatusTone::Error,
                "No /dev/sg* SCSI generic node found for this drive.".to_string(),
            ));
            return;
        };
        let drive = entry.drive.clone();
        let is_still_attached = self.is_still_attached;

        self.op_gen = self.op_gen.wrapping_add(1);
        let gen = self.op_gen;
        self.busy = true;
        self.busy_label = "Enabling hardware password lock...".to_string();
        self.post_unlock_polls.clear();
        self.status_banner = None;

        let new_password = Zeroizing::new(self.new_password.as_str().to_string());
        let helper = self.helper.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let result = helper.run(|| {
                if_still_attached(is_still_attached, &drive, || {
                    set_drive_password(&sg_device, new_password, normalized_hint)
                })
            });
            let _ = tx.send(WorkerMsg::SetPasswordFinished { gen, result });
            ctx_clone.request_repaint();
        });
    }

    fn start_change_password(&mut self, ctx: &egui::Context) {
        if self.busy || self.preview_mode.is_some() {
            return;
        }
        if self.current_password.is_empty() {
            self.status_banner = Some((
                StatusTone::Error,
                "Please enter your current password.".to_string(),
            ));
            return;
        }
        if self.new_password.is_empty() {
            self.status_banner = Some((
                StatusTone::Error,
                "Please enter a new password.".to_string(),
            ));
            return;
        }
        if *self.new_password != *self.confirm_password {
            self.status_banner = Some((StatusTone::Error, "Passwords do not match.".to_string()));
            return;
        }
        let normalized_hint = match normalize_and_validate_hint(Some(&self.hint_input)) {
            Ok(h) => h,
            Err(err) => {
                self.status_banner = Some((StatusTone::Error, err.to_string()));
                return;
            }
        };
        let hint_update = if normalized_hint == self.initial_hint {
            HintUpdate::Keep
        } else if let Some(h) = normalized_hint {
            HintUpdate::Set(h)
        } else {
            HintUpdate::Clear
        };

        let Some(entry) = self.selected_drive() else {
            self.status_banner = Some((StatusTone::Error, "No WD drive selected.".to_string()));
            return;
        };
        if !entry.is_password_unlocked() {
            self.status_banner = Some((
                StatusTone::Error,
                "Drive must be unlocked with an active password before changing it.".to_string(),
            ));
            return;
        }
        let Some(sg_device) = entry.drive.sg_device.clone() else {
            self.status_banner = Some((
                StatusTone::Error,
                "No /dev/sg* SCSI generic node found for this drive.".to_string(),
            ));
            return;
        };
        let drive = entry.drive.clone();
        let is_still_attached = self.is_still_attached;

        self.op_gen = self.op_gen.wrapping_add(1);
        let gen = self.op_gen;
        self.busy = true;
        self.busy_label = "Changing hardware password...".to_string();
        self.post_unlock_polls.clear();
        self.status_banner = None;

        let current_password = Zeroizing::new(self.current_password.as_str().to_string());
        let new_password = Zeroizing::new(self.new_password.as_str().to_string());
        let helper = self.helper.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let result = helper.run(|| {
                if_still_attached(is_still_attached, &drive, || {
                    change_drive_password(&sg_device, current_password, new_password, hint_update)
                })
            });
            let _ = tx.send(WorkerMsg::ChangePasswordFinished { gen, result });
            ctx_clone.request_repaint();
        });
    }

    fn start_disable_password(&mut self, ctx: &egui::Context) {
        if self.busy || self.preview_mode.is_some() {
            return;
        }
        if self.current_password.is_empty() {
            self.status_banner = Some((
                StatusTone::Error,
                "Please enter your current password.".to_string(),
            ));
            return;
        }
        let Some(entry) = self.selected_drive() else {
            self.status_banner = Some((StatusTone::Error, "No WD drive selected.".to_string()));
            return;
        };
        if !entry.is_password_unlocked() {
            self.status_banner = Some((
                StatusTone::Error,
                "Drive must be unlocked with an active password before removing it.".to_string(),
            ));
            return;
        }
        let Some(sg_device) = entry.drive.sg_device.clone() else {
            self.status_banner = Some((
                StatusTone::Error,
                "No /dev/sg* SCSI generic node found for this drive.".to_string(),
            ));
            return;
        };
        let drive = entry.drive.clone();
        let is_still_attached = self.is_still_attached;

        self.op_gen = self.op_gen.wrapping_add(1);
        let gen = self.op_gen;
        self.busy = true;
        self.busy_label = "Removing hardware password lock...".to_string();
        self.post_unlock_polls.clear();
        self.status_banner = None;

        let current_password = Zeroizing::new(self.current_password.as_str().to_string());
        let helper = self.helper.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let result = helper.run(|| {
                if_still_attached(is_still_attached, &drive, || {
                    disable_drive_password(&sg_device, current_password)
                })
            });
            let _ = tx.send(WorkerMsg::DisablePasswordFinished { gen, result });
            ctx_clone.request_repaint();
        });
    }

    fn start_rescan(&mut self, ctx: &egui::Context) {
        if self.busy || self.preview_mode.is_some() {
            return;
        }
        let Some(entry) = self.selected_drive() else {
            return;
        };
        let block_name = entry.drive.block_name.clone();

        self.op_gen = self.op_gen.wrapping_add(1);
        let gen = self.op_gen;
        self.busy = true;
        self.busy_label = format!("Rescanning /dev/{block_name} via UDisks2...");
        self.post_unlock_polls.clear();
        self.status_banner = None;

        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let result = udisks::rescan_after_unlock(&block_name);
            let _ = tx.send(WorkerMsg::RescanFinished { gen, result });
            ctx_clone.request_repaint();
        });
    }

    fn start_open_files(&mut self, ctx: &egui::Context, part_name: String) {
        if self.busy || self.preview_mode.is_some() {
            return;
        }

        self.op_gen = self.op_gen.wrapping_add(1);
        let gen = self.op_gen;
        self.busy = true;
        self.busy_label = "Opening drive in Files...".to_string();
        self.status_banner = None;

        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        std::thread::spawn(move || {
            let result = udisks::mount_and_get_path(&part_name).and_then(|path| {
                udisks::open_in_files(&path)?;
                Ok(path)
            });
            let _ = tx.send(WorkerMsg::OpenFilesFinished { gen, result });
            ctx_clone.request_repaint();
        });
    }

    fn process_messages(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMsg::Activate => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    if !self.busy && self.active_panel == ActivePanel::Main {
                        self.start_refresh(ctx, false);
                    }
                }
                WorkerMsg::DrivesChanged { fingerprint } => {
                    self.hotplug_pending = Some(fingerprint);
                }
                WorkerMsg::SystemThemeChanged(dark) => {
                    self.system_dark_mode = dark;
                    if self.theme_override.is_none() {
                        ctx.set_theme(if dark {
                            egui::Theme::Dark
                        } else {
                            egui::Theme::Light
                        });
                    }
                }
                WorkerMsg::Refreshed {
                    gen,
                    drives,
                    clear_banner,
                    fingerprint,
                } => {
                    let was_retry = self.running_retry == Some(gen);
                    if was_retry {
                        self.running_retry = None;
                    }
                    if gen != self.op_gen {
                        continue;
                    }
                    if was_retry && self.form_in_use() {
                        // The user started typing during the scan: leave the form alone.
                        continue;
                    }
                    // A retry leaves the focus alone if the password field was already there.
                    let focus_password =
                        !was_retry || !self.selected_drive().is_some_and(DriveEntry::is_locked);
                    self.plan_retries(was_retry, &drives, &fingerprint);
                    self.scanned_fingerprint = Some(fingerprint);
                    self.busy = false;
                    self.busy_label.clear();

                    let prev_drive = self.selected_drive().map(|d| d.drive.clone());
                    self.drives = drives;

                    if let Some(ref prev) = prev_drive {
                        if let Some(pos) = self
                            .drives
                            .iter()
                            .position(|d| d.drive.block_device == prev.block_device)
                        {
                            self.selected_idx = pos;
                        } else {
                            self.selected_idx = 0;
                        }
                    } else {
                        self.selected_idx = 0;
                    }

                    if clear_banner {
                        self.status_banner = None;
                    }

                    let sel_state = self.selected_drive().map(|sel| {
                        (
                            sel.is_unlocked(),
                            sel.is_blocked(),
                            sel.is_locked(),
                            sel.volume.is_some(),
                        )
                    });
                    match sel_state {
                        Some((true, _, _, has_ready_vol)) => {
                            self.clear_password();
                            if has_ready_vol {
                                self.post_unlock_polls.clear();
                            }
                            self.hide_form_until_unlocked = false;
                        }
                        Some((_, true, _, _)) => {
                            self.clear_password();
                            self.hide_form_until_unlocked = false;
                        }
                        Some((_, _, true, _)) => {
                            if !self.hide_form_until_unlocked && focus_password {
                                self.focus_password_next_frame = true;
                            }
                        }
                        Some(_) => {
                            self.clear_password();
                        }
                        None => {
                            self.clear_password();
                            self.post_unlock_polls.clear();
                            self.hide_form_until_unlocked = false;
                        }
                    }

                    let target_changed = match (&prev_drive, self.selected_drive()) {
                        (Some(prev), Some(now)) => !prev.is_same_attachment(&now.drive),
                        (None, None) => false,
                        _ => true,
                    };
                    if target_changed {
                        self.clear_password();
                        self.close_panel(ctx);
                    }

                    let panel_valid = match self.active_panel {
                        ActivePanel::Main => true,
                        ActivePanel::SetPassword => {
                            self.selected_drive().is_some_and(DriveEntry::is_no_lock)
                        }
                        ActivePanel::ChangePassword | ActivePanel::DisablePassword => self
                            .selected_drive()
                            .is_some_and(DriveEntry::is_password_unlocked),
                    };
                    if !panel_valid {
                        self.close_panel(ctx);
                    }

                    if self.post_unlock_polls.is_empty() && self.hide_form_until_unlocked {
                        self.hide_form_until_unlocked = false;
                    }
                }
                WorkerMsg::UnlockFinished {
                    gen,
                    result,
                    rescan_warning,
                } => {
                    if gen != self.op_gen {
                        continue;
                    }
                    self.busy = false;
                    self.busy_label.clear();

                    match result {
                        Ok(UnlockOutcome::Unlocked) => {
                            self.clear_password();
                            self.hide_form_until_unlocked = true;
                            if let Some(warn) = rescan_warning {
                                self.status_banner = Some((
                                    StatusTone::Info,
                                    format!("Unlocked, but partition rescan failed: {warn}"),
                                ));
                            } else {
                                self.status_banner = Some((
                                    StatusTone::Success,
                                    "Drive unlocked successfully.".to_string(),
                                ));
                            }
                            let now = Instant::now();
                            self.post_unlock_polls = vec![
                                now + Duration::from_millis(1200),
                                now + Duration::from_millis(3000),
                            ];
                            self.start_refresh(ctx, false);
                        }
                        Ok(UnlockOutcome::AlreadyUnlocked) => {
                            self.clear_password();
                            self.status_banner = Some((
                                StatusTone::Success,
                                "Drive is already unlocked.".to_string(),
                            ));
                            self.start_refresh(ctx, false);
                        }
                        Err(err) => {
                            let (msg, should_refresh) = match err.kind {
                                ErrorKind::WrongPassword => {
                                    self.focus_password_next_frame = true;
                                    ("Incorrect password. Please try again.".to_string(), false)
                                }
                                ErrorKind::UnlockBlocked => {
                                    self.clear_password();
                                    (
                                        "Too many failed attempts. Unplug and reconnect the drive."
                                            .to_string(),
                                        true,
                                    )
                                }
                                ErrorKind::DeviceNotFound => {
                                    self.clear_password();
                                    (err.message, true)
                                }
                                ErrorKind::PermissionDeniedOpen => (
                                    "Permission denied on /dev/sg*. Run ./install.sh once."
                                        .to_string(),
                                    false,
                                ),
                                ErrorKind::PermissionDeniedRawIo => (
                                    "Helper missing CAP_SYS_RAWIO. Run ./install.sh once."
                                        .to_string(),
                                    false,
                                ),
                                ErrorKind::HelperNotFound => (
                                    "wd-unlocker-helper not found. Run ./install.sh once."
                                        .to_string(),
                                    false,
                                ),
                                _ => (err.message, false),
                            };
                            self.status_banner = Some((StatusTone::Error, msg));
                            if should_refresh {
                                self.start_refresh(ctx, false);
                            }
                        }
                    }
                }
                WorkerMsg::SetPasswordFinished { gen, result } => {
                    if gen != self.op_gen {
                        continue;
                    }
                    self.busy = false;
                    self.busy_label.clear();

                    match result {
                        Ok(SetPasswordOutcome::PasswordSet) => {
                            self.close_panel(ctx);
                            self.status_banner = Some((
                                StatusTone::Success,
                                "Password lock enabled. Drive will lock on next reconnect."
                                    .to_string(),
                            ));
                            self.start_refresh(ctx, false);
                        }
                        Err(err) => {
                            let (msg, should_refresh) = match err.kind {
                                ErrorKind::PermissionDeniedOpen => (
                                    "Permission denied on /dev/sg*. Run ./install.sh once."
                                        .to_string(),
                                    false,
                                ),
                                ErrorKind::PermissionDeniedRawIo => (
                                    "Helper missing CAP_SYS_RAWIO. Run ./install.sh once."
                                        .to_string(),
                                    false,
                                ),
                                ErrorKind::HelperNotFound => (
                                    "wd-unlocker-helper not found. Run ./install.sh once."
                                        .to_string(),
                                    false,
                                ),
                                ErrorKind::PasswordAlreadySet
                                | ErrorKind::DriveMustBeUnlocked
                                | ErrorKind::UnlockBlocked
                                | ErrorKind::DeviceNotFound => (err.message, true),
                                _ => (err.message, false),
                            };
                            self.status_banner = Some((StatusTone::Error, msg));
                            if should_refresh {
                                self.close_panel(ctx);
                                self.start_refresh(ctx, false);
                            }
                        }
                    }
                }
                WorkerMsg::ChangePasswordFinished { gen, result } => {
                    if gen != self.op_gen {
                        continue;
                    }
                    self.busy = false;
                    self.busy_label.clear();

                    match result {
                        Ok(ChangePasswordOutcome { hint_warning }) => {
                            self.close_panel(ctx);
                            if let Some(warn) = hint_warning {
                                self.status_banner = Some((StatusTone::Info, warn));
                            } else {
                                self.status_banner = Some((
                                    StatusTone::Success,
                                    "Hardware password changed successfully.".to_string(),
                                ));
                            }
                            self.start_refresh(ctx, false);
                        }
                        Err(err) => {
                            let (msg, should_refresh) = match err.kind {
                                ErrorKind::WrongPassword => {
                                    self.current_password.zeroize();
                                    self.focus_panel_input_next_frame = true;
                                    (
                                        "Incorrect current password. Please try again.".to_string(),
                                        false,
                                    )
                                }
                                ErrorKind::UnlockBlocked => (
                                    "Too many failed attempts. Unplug and reconnect the drive."
                                        .to_string(),
                                    true,
                                ),
                                ErrorKind::PermissionDeniedOpen => (
                                    "Permission denied on /dev/sg*. Run ./install.sh once."
                                        .to_string(),
                                    false,
                                ),
                                ErrorKind::PermissionDeniedRawIo => (
                                    "Helper missing CAP_SYS_RAWIO. Run ./install.sh once."
                                        .to_string(),
                                    false,
                                ),
                                ErrorKind::HelperNotFound => (
                                    "wd-unlocker-helper not found. Run ./install.sh once."
                                        .to_string(),
                                    false,
                                ),
                                ErrorKind::NoPasswordSet
                                | ErrorKind::DriveMustBeUnlocked
                                | ErrorKind::DeviceNotFound => (err.message, true),
                                _ => (err.message, false),
                            };
                            self.status_banner = Some((StatusTone::Error, msg));
                            if should_refresh {
                                self.close_panel(ctx);
                                self.start_refresh(ctx, false);
                            }
                        }
                    }
                }
                WorkerMsg::DisablePasswordFinished { gen, result } => {
                    if gen != self.op_gen {
                        continue;
                    }
                    self.busy = false;
                    self.busy_label.clear();

                    match result {
                        Ok(DisablePasswordOutcome::Disabled { hint_warning }) => {
                            self.close_panel(ctx);
                            if let Some(warn) = hint_warning {
                                self.status_banner = Some((StatusTone::Info, warn));
                            } else {
                                self.status_banner = Some((
                                    StatusTone::Success,
                                    "Hardware password lock removed.".to_string(),
                                ));
                            }
                            self.start_refresh(ctx, false);
                        }
                        Ok(DisablePasswordOutcome::AlreadyDisabled) => {
                            self.close_panel(ctx);
                            self.status_banner = Some((
                                StatusTone::Info,
                                "Drive already has no password lock.".to_string(),
                            ));
                            self.start_refresh(ctx, false);
                        }
                        Err(err) => {
                            let (msg, should_refresh) = match err.kind {
                                ErrorKind::WrongPassword => {
                                    self.current_password.zeroize();
                                    self.focus_panel_input_next_frame = true;
                                    (
                                        "Incorrect current password. Please try again.".to_string(),
                                        false,
                                    )
                                }
                                ErrorKind::UnlockBlocked => (
                                    "Too many failed attempts. Unplug and reconnect the drive."
                                        .to_string(),
                                    true,
                                ),
                                ErrorKind::PermissionDeniedOpen => (
                                    "Permission denied on /dev/sg*. Run ./install.sh once."
                                        .to_string(),
                                    false,
                                ),
                                ErrorKind::PermissionDeniedRawIo => (
                                    "Helper missing CAP_SYS_RAWIO. Run ./install.sh once."
                                        .to_string(),
                                    false,
                                ),
                                ErrorKind::HelperNotFound => (
                                    "wd-unlocker-helper not found. Run ./install.sh once."
                                        .to_string(),
                                    false,
                                ),
                                ErrorKind::NoPasswordSet
                                | ErrorKind::DriveMustBeUnlocked
                                | ErrorKind::DeviceNotFound => (err.message, true),
                                _ => (err.message, false),
                            };
                            self.status_banner = Some((StatusTone::Error, msg));
                            if should_refresh {
                                self.close_panel(ctx);
                                self.start_refresh(ctx, false);
                            }
                        }
                    }
                }
                WorkerMsg::RescanFinished { gen, result } => {
                    if gen != self.op_gen {
                        continue;
                    }
                    self.busy = false;
                    self.busy_label.clear();

                    match result {
                        Ok(true) => {
                            self.status_banner = Some((
                                StatusTone::Success,
                                "Volume detected and ready in Files.".to_string(),
                            ));
                            self.start_refresh(ctx, false);
                        }
                        Ok(false) => {
                            self.status_banner = Some((
                                StatusTone::Info,
                                "Rescan completed via UDisks2.".to_string(),
                            ));
                            self.start_refresh(ctx, false);
                        }
                        Err(err) => {
                            self.status_banner =
                                Some((StatusTone::Error, format!("Rescan failed: {err}")));
                        }
                    }
                }
                WorkerMsg::OpenFilesFinished { gen, result } => {
                    if gen != self.op_gen {
                        continue;
                    }
                    self.busy = false;
                    self.busy_label.clear();

                    match result {
                        Ok(_) => {
                            self.status_banner =
                                Some((StatusTone::Success, "Opened volume in Files.".to_string()));
                            self.start_refresh(ctx, false);
                        }
                        Err(err) => {
                            self.status_banner = Some((StatusTone::Error, err));
                        }
                    }
                }
            }
        }

        if !self.busy
            && self.active_panel == ActivePanel::Main
            && !self.post_unlock_polls.is_empty()
        {
            let now = Instant::now();
            if now >= self.post_unlock_polls[0] {
                self.post_unlock_polls.remove(0);
                self.start_refresh(ctx, false);
            } else {
                let wait = self.post_unlock_polls[0].saturating_duration_since(now);
                ctx.request_repaint_after(wait);
            }
        }
    }

    fn handle_screenshot_lifecycle(&mut self, ctx: &egui::Context) {
        let Some(ref target) = self.screenshot_target else {
            return;
        };

        let captured = ctx.input(|i| {
            i.events.iter().find_map(|ev| match ev {
                egui::Event::Screenshot { image, .. } => Some(Arc::clone(image)),
                _ => None,
            })
        });

        if let Some(image) = captured {
            if let Err(err) = save_screenshot_png(target, &image) {
                eprintln!("Failed to save screenshot: {err}");
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        if !self.busy {
            self.settled_frames = self.settled_frames.saturating_add(1);
            if self.settled_frames >= 3 && !self.screenshot_requested {
                self.screenshot_requested = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
            }
            ctx.request_repaint();
        }
    }
}

fn paint_status_icon(ui: &mut egui::Ui, icon: StatusIcon, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(15.0), Sense::hover());
    paint_icon_in_rect(ui.painter(), rect, icon, color);
}

fn paint_icon_in_rect(painter: &egui::Painter, rect: Rect, icon: StatusIcon, color: Color32) {
    let c = rect.center();
    let w = rect.width();
    let stroke = Stroke::new((w * 0.145).clamp(1.6_f32, 2.4_f32), color);

    match icon {
        StatusIcon::Check => {
            let p1 = Pos2::new(rect.left() + w * 0.18, c.y + w * 0.03);
            let p2 = Pos2::new(c.x - w * 0.08, rect.bottom() - w * 0.22);
            let p3 = Pos2::new(rect.right() - w * 0.16, rect.top() + w * 0.22);
            painter.line_segment([p1, p2], stroke);
            painter.line_segment([p2, p3], stroke);
        }
        StatusIcon::Cross => {
            let pad = w * 0.23;
            painter.line_segment(
                [
                    Pos2::new(rect.left() + pad, rect.top() + pad),
                    Pos2::new(rect.right() - pad, rect.bottom() - pad),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(rect.right() - pad, rect.top() + pad),
                    Pos2::new(rect.left() + pad, rect.bottom() - pad),
                ],
                stroke,
            );
        }
        StatusIcon::Lock => {
            let body = Rect::from_min_max(
                Pos2::new(rect.left() + w * 0.18, c.y - w * 0.03),
                Pos2::new(rect.right() - w * 0.18, rect.bottom() - w * 0.12),
            );
            painter.rect_filled(body, CornerRadius::same(2), color);
            let shackle_stroke = Stroke::new((w * 0.12).max(1.5_f32), color);
            let pts = [
                Pos2::new(c.x - w * 0.21, c.y - w * 0.03),
                Pos2::new(c.x - w * 0.21, rect.top() + w * 0.25),
                Pos2::new(c.x - w * 0.10, rect.top() + w * 0.13),
                Pos2::new(c.x + w * 0.10, rect.top() + w * 0.13),
                Pos2::new(c.x + w * 0.21, rect.top() + w * 0.25),
                Pos2::new(c.x + w * 0.21, c.y - w * 0.03),
            ];
            for seg in pts.windows(2) {
                painter.line_segment([seg[0], seg[1]], shackle_stroke);
            }
        }
        StatusIcon::Info => {
            painter.circle_stroke(c, w * 0.40, Stroke::new(1.5_f32, color));
            painter.circle_filled(Pos2::new(c.x, c.y - w * 0.18), 1.1_f32, color);
            painter.line_segment(
                [
                    Pos2::new(c.x, c.y - w * 0.03),
                    Pos2::new(c.x, c.y + w * 0.23),
                ],
                Stroke::new(1.5_f32, color),
            );
        }
    }
}

fn paint_refresh_arrow(painter: &egui::Painter, center: Pos2, radius: f32, color: Color32) {
    let stroke = Stroke::new(1.6_f32, color);
    let start_angle = -0.55_f32;
    let sweep = std::f32::consts::TAU * 0.76;
    let steps = 16;
    let mut pts = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let a = start_angle + (i as f32 / steps as f32) * sweep;
        pts.push(Pos2::new(
            center.x + radius * a.cos(),
            center.y + radius * a.sin(),
        ));
    }
    painter.add(egui::Shape::line(pts, stroke));

    // Crisp filled triangular arrowhead tangent at the end of the arc
    let tip_angle = start_angle + sweep;
    let tip = Pos2::new(
        center.x + radius * tip_angle.cos(),
        center.y + radius * tip_angle.sin(),
    );
    // Tangent direction pointing clockwise along the arc
    let tx = -tip_angle.sin();
    let ty = tip_angle.cos();
    // Outward radial unit vector
    let rx = tip_angle.cos();
    let ry = tip_angle.sin();

    let head = Pos2::new(tip.x + tx * 2.2, tip.y + ty * 2.2);
    let wing_out = Pos2::new(tip.x - tx * 2.8 + rx * 2.7, tip.y - ty * 2.8 + ry * 2.7);
    let wing_in = Pos2::new(tip.x - tx * 2.8 - rx * 2.3, tip.y - ty * 2.8 - ry * 2.3);
    painter.add(egui::Shape::convex_polygon(
        vec![head, wing_out, wing_in],
        color,
        Stroke::NONE,
    ));
}

fn paint_button_icon(painter: &egui::Painter, center: Pos2, icon: ButtonIcon, color: Color32) {
    match icon {
        ButtonIcon::Unlock => {
            // Open padlock silhouette (body + raised open shackle on left)
            let body = Rect::from_min_max(
                Pos2::new(center.x - 5.2, center.y - 0.8),
                Pos2::new(center.x + 5.2, center.y + 6.4),
            );
            painter.rect_filled(body, CornerRadius::same(2), color);
            let shackle_stroke = Stroke::new(1.6_f32, color);
            let pts = [
                Pos2::new(center.x - 3.2, center.y - 0.8),
                Pos2::new(center.x - 3.2, center.y - 4.4),
                Pos2::new(center.x - 1.5, center.y - 6.0),
                Pos2::new(center.x + 1.5, center.y - 6.0),
                Pos2::new(center.x + 3.2, center.y - 4.4),
                Pos2::new(center.x + 3.2, center.y - 3.0),
            ];
            for seg in pts.windows(2) {
                painter.line_segment([seg[0], seg[1]], shackle_stroke);
            }
        }
        ButtonIcon::Lock => {
            // Closed padlock silhouette
            let body = Rect::from_min_max(
                Pos2::new(center.x - 5.2, center.y - 0.6),
                Pos2::new(center.x + 5.2, center.y + 6.4),
            );
            painter.rect_filled(body, CornerRadius::same(2), color);
            let shackle_stroke = Stroke::new(1.6_f32, color);
            let pts = [
                Pos2::new(center.x - 3.2, center.y - 0.6),
                Pos2::new(center.x - 3.2, center.y - 4.2),
                Pos2::new(center.x - 1.5, center.y - 5.8),
                Pos2::new(center.x + 1.5, center.y - 5.8),
                Pos2::new(center.x + 3.2, center.y - 4.2),
                Pos2::new(center.x + 3.2, center.y - 0.6),
            ];
            for seg in pts.windows(2) {
                painter.line_segment([seg[0], seg[1]], shackle_stroke);
            }
        }
        ButtonIcon::Folder => {
            let stroke = Stroke::new(1.5_f32, color);
            let tab = [
                Pos2::new(center.x - 6.5, center.y - 4.5),
                Pos2::new(center.x - 1.5, center.y - 4.5),
                Pos2::new(center.x, center.y - 2.6),
                Pos2::new(center.x + 6.5, center.y - 2.6),
                Pos2::new(center.x + 6.5, center.y + 5.2),
                Pos2::new(center.x - 6.5, center.y + 5.2),
                Pos2::new(center.x - 6.5, center.y - 4.5),
            ];
            painter.add(egui::Shape::line(tab.to_vec(), stroke));
        }
        ButtonIcon::Scan => {
            paint_refresh_arrow(painter, center, 5.4, color);
        }
    }
}

/// Draw a sleek vector eye / eye-slash icon for the password visibility toggle.
fn paint_eye_button(ui: &mut egui::Ui, visible: bool, palette: &WdPalette) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(24.0), Sense::click());
    if resp.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(6), palette.secondary_hover);
    }
    paint_focus_ring(ui, &resp, 6, palette.focus_ring);
    let painter = ui.painter();
    let c = rect.center();
    let color = palette.text_secondary;
    let stroke = Stroke::new(1.5_f32, color);

    let rx = 7.2_f32;
    let ry = 4.4_f32;
    let steps = 10;
    let mut upper = Vec::with_capacity(steps + 1);
    let mut lower = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let t = i as f32 / steps as f32;
        let x = c.x - rx + t * 2.0 * rx;
        let dy = (std::f32::consts::PI * t).sin() * ry;
        upper.push(Pos2::new(x, c.y - dy));
        lower.push(Pos2::new(x, c.y + dy));
    }
    painter.add(egui::Shape::line(upper, stroke));
    painter.add(egui::Shape::line(lower, stroke));
    painter.circle_filled(c, 2.1_f32, color);

    if visible {
        painter.line_segment(
            [
                Pos2::new(c.x - 6.5, c.y + 5.5),
                Pos2::new(c.x + 6.5, c.y - 5.5),
            ],
            Stroke::new(1.7_f32, color),
        );
    }
    resp
}

#[derive(Clone, Copy)]
enum HeaderAction {
    About,
    Refresh,
    Minimize,
    Close,
}

fn paint_header_button(
    ui: &mut egui::Ui,
    action: HeaderAction,
    enabled: bool,
    palette: &WdPalette,
) -> egui::Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(28.0), sense);
    let painter = ui.painter();
    let c = rect.center();

    if enabled && resp.hovered() {
        let hover_fill = match action {
            HeaderAction::Close => Color32::from_rgb(214, 58, 52),
            _ => palette.header_btn_hover,
        };
        painter.rect_filled(rect, CornerRadius::same(7), hover_fill);
    }
    paint_focus_ring(ui, &resp, 7, palette.header_fg);

    let fg = if !enabled {
        Color32::from_rgba_unmultiplied(
            palette.header_fg.r(),
            palette.header_fg.g(),
            palette.header_fg.b(),
            90,
        )
    } else if resp.hovered() && matches!(action, HeaderAction::Close) {
        Color32::WHITE
    } else {
        palette.header_fg
    };

    let stroke = Stroke::new(1.6_f32, fg);
    match action {
        HeaderAction::About => {
            painter.circle_stroke(c, 6.6, Stroke::new(1.4_f32, fg));
            painter.circle_filled(Pos2::new(c.x, c.y - 2.9), 1.05, fg);
            painter.line_segment(
                [Pos2::new(c.x, c.y - 0.8), Pos2::new(c.x, c.y + 3.4)],
                Stroke::new(1.5_f32, fg),
            );
        }
        HeaderAction::Refresh => {
            paint_refresh_arrow(painter, c, 5.4, fg);
        }
        HeaderAction::Minimize => {
            painter.line_segment(
                [
                    Pos2::new(c.x - 5.0, c.y + 1.5),
                    Pos2::new(c.x + 5.0, c.y + 1.5),
                ],
                stroke,
            );
        }
        HeaderAction::Close => {
            let d = 4.4_f32;
            painter.line_segment(
                [Pos2::new(c.x - d, c.y - d), Pos2::new(c.x + d, c.y + d)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x + d, c.y - d), Pos2::new(c.x - d, c.y + d)],
                stroke,
            );
        }
    }

    resp
}

/// Hardware-grade vector illustration of a Western Digital My Passport external drive:
/// soft ambient halo, 1px specular bevel rim, two-tone matte + 3D molded ribbed lower half,
/// USB port notch, embossed WD logo, 3-layer glowing LED, and status badge.
fn paint_wd_drive_illustration(ui: &mut egui::Ui, state: DriveVisualState, palette: &WdPalette) {
    let (alloc_rect, _) = ui.allocate_exact_size(Vec2::new(92.0, 110.0), Sense::hover());
    let painter = ui.painter();

    let drive_rect = Rect::from_min_size(
        Pos2::new(alloc_rect.left() + 10.0, alloc_rect.top() + 5.0),
        Vec2::new(66.0, 96.0),
    );

    let led_color = match state {
        DriveVisualState::Locked => palette.warn,
        DriveVisualState::Unlocked => palette.success,
        DriveVisualState::Blocked => palette.error,
        DriveVisualState::Empty => Color32::from_rgb(92, 106, 126),
    };

    let (top_fill, bot_fill, shell_stroke, ridge_dark, ridge_light, mark_color) =
        match (palette.dark, state) {
            (true, DriveVisualState::Empty) => (
                Color32::from_rgb(28, 37, 50),
                Color32::from_rgb(21, 28, 39),
                Color32::from_rgb(56, 70, 92),
                Color32::from_rgb(16, 22, 31),
                Color32::from_rgb(38, 49, 66),
                Color32::from_rgb(84, 99, 122),
            ),
            (true, _) => (
                Color32::from_rgb(42, 54, 72),
                Color32::from_rgb(25, 34, 48),
                Color32::from_rgb(78, 99, 128),
                Color32::from_rgb(16, 23, 34),
                Color32::from_rgb(50, 64, 86),
                Color32::from_rgb(198, 214, 236),
            ),
            (false, DriveVisualState::Empty) => (
                Color32::from_rgb(228, 235, 244),
                Color32::from_rgb(212, 221, 234),
                Color32::from_rgb(176, 190, 210),
                Color32::from_rgb(194, 204, 220),
                Color32::from_rgb(238, 243, 250),
                Color32::from_rgb(142, 156, 178),
            ),
            (false, _) => (
                Color32::from_rgb(52, 66, 88),
                Color32::from_rgb(32, 43, 60),
                Color32::from_rgb(84, 104, 134),
                Color32::from_rgb(20, 28, 41),
                Color32::from_rgb(58, 74, 98),
                Color32::from_rgb(226, 236, 248),
            ),
        };

    // Soft grounded drop shadow
    painter.rect_filled(
        drive_rect.translate(Vec2::new(0.0, 4.0)),
        CornerRadius::same(9),
        Color32::from_rgba_unmultiplied(0, 0, 0, if palette.dark { 85 } else { 38 }),
    );

    // Base enclosure
    painter.rect_filled(drive_rect, CornerRadius::same(8), bot_fill);

    // Iconic WD My Passport upper smooth matte shell (44%)
    let split_y = drive_rect.top() + drive_rect.height() * 0.44;
    let upper_rect = Rect::from_min_max(drive_rect.min, Pos2::new(drive_rect.right(), split_y));
    painter.rect_filled(
        upper_rect,
        CornerRadius {
            nw: 8,
            ne: 8,
            sw: 0,
            se: 0,
        },
        top_fill,
    );

    // Subtle 1px top specular metallic highlight
    painter.line_segment(
        [
            Pos2::new(drive_rect.left() + 7.0, drive_rect.top() + 1.5),
            Pos2::new(drive_rect.right() - 7.0, drive_rect.top() + 1.5),
        ],
        Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 36)),
    );

    // Center bevel seam between upper smooth and lower ribbed sections
    painter.line_segment(
        [
            Pos2::new(drive_rect.left() + 1.5, split_y),
            Pos2::new(drive_rect.right() - 1.5, split_y),
        ],
        Stroke::new(1.0_f32, ridge_dark),
    );
    painter.line_segment(
        [
            Pos2::new(drive_rect.left() + 1.5, split_y + 1.0),
            Pos2::new(drive_rect.right() - 1.5, split_y + 1.0),
        ],
        Stroke::new(1.0_f32, ridge_light),
    );

    // Molded 3D ribbed texture on lower half (alternating shadow + highlight)
    let mut y = split_y + 7.5;
    while y < drive_rect.bottom() - 9.0 {
        painter.line_segment(
            [
                Pos2::new(drive_rect.left() + 6.0, y),
                Pos2::new(drive_rect.right() - 6.0, y),
            ],
            Stroke::new(1.0_f32, ridge_dark),
        );
        painter.line_segment(
            [
                Pos2::new(drive_rect.left() + 6.0, y + 1.1),
                Pos2::new(drive_rect.right() - 6.0, y + 1.1),
            ],
            Stroke::new(0.9_f32, ridge_light),
        );
        y += 6.5;
    }

    // Subtle bottom USB port notch
    let port_rect = Rect::from_center_size(
        Pos2::new(drive_rect.center().x, drive_rect.bottom() - 2.0),
        Vec2::new(14.0, 2.5),
    );
    painter.rect_filled(port_rect, CornerRadius::same(1), ridge_dark);

    // Embossed WD micro-mark (subtle shadow + crisp foreground)
    let logo_pos = Pos2::new(drive_rect.center().x, drive_rect.top() + 22.0);
    painter.text(
        logo_pos + Vec2::new(0.0, 0.8),
        egui::Align2::CENTER_CENTER,
        "WD",
        bold_font(12.5),
        Color32::from_rgba_unmultiplied(0, 0, 0, 90),
    );
    painter.text(
        logo_pos,
        egui::Align2::CENTER_CENTER,
        "WD",
        bold_font(12.5),
        mark_color,
    );

    // 3-layer blooming live status LED
    let led_pos = Pos2::new(drive_rect.right() - 10.0, drive_rect.top() + 10.0);
    if state != DriveVisualState::Empty {
        painter.circle_filled(
            led_pos,
            8.5_f32,
            Color32::from_rgba_unmultiplied(led_color.r(), led_color.g(), led_color.b(), 22),
        );
        painter.circle_filled(
            led_pos,
            5.0_f32,
            Color32::from_rgba_unmultiplied(led_color.r(), led_color.g(), led_color.b(), 65),
        );
        painter.circle_filled(led_pos, 2.4_f32, led_color);
        painter.circle_filled(
            led_pos,
            1.0_f32,
            Color32::from_rgba_unmultiplied(255, 255, 255, 195),
        );
    } else {
        painter.circle_filled(led_pos, 2.2_f32, led_color);
    }

    // Crisp outer rim stroke
    painter.rect_stroke(
        drive_rect,
        CornerRadius::same(8),
        Stroke::new(1.2_f32, shell_stroke),
        StrokeKind::Inside,
    );

    // Overlapping circular semantic status badge on bottom-right corner
    if state != DriveVisualState::Empty {
        let badge_center = Pos2::new(drive_rect.right() - 1.0, drive_rect.bottom() - 5.0);
        let badge_r = 12.5_f32;
        painter.circle_filled(badge_center, badge_r + 2.6, palette.card_bg);
        painter.circle_filled(badge_center, badge_r, led_color);

        let icon_rect = Rect::from_center_size(badge_center, Vec2::splat(14.0));
        let icon = match state {
            DriveVisualState::Locked => StatusIcon::Lock,
            DriveVisualState::Unlocked => StatusIcon::Check,
            DriveVisualState::Blocked => StatusIcon::Cross,
            DriveVisualState::Empty => StatusIcon::Info,
        };
        let badge_fg = if state == DriveVisualState::Locked && palette.dark {
            Color32::from_rgb(18, 22, 28)
        } else {
            Color32::WHITE
        };
        paint_icon_in_rect(painter, icon_rect, icon, badge_fg);
    }
}

fn draw_status_pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) {
    egui::Frame::NONE
        .fill(bg)
        .corner_radius(CornerRadius::same(5))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).font(bold_font(10.5)).color(fg));
        });
}

/// Horizontal padding inside [`draw_mono_chip`], also used to measure chips before drawing.
const MONO_CHIP_PAD_X: i8 = 6;

fn mono_chip_font() -> FontId {
    mono_font(10.8)
}

fn draw_mono_chip(ui: &mut egui::Ui, text: &str, palette: &WdPalette) {
    egui::Frame::NONE
        .fill(palette.chip_bg)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(MONO_CHIP_PAD_X, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .font(mono_chip_font())
                    .color(palette.text_secondary),
            );
        });
}

/// Font of the `Mounted` / `Ready in Files` status in the Unlocked card's volume summary row.
fn volume_status_font() -> FontId {
    regular_font(11.5)
}

/// Widest the volume name in the Unlocked card's summary row may be so the FS chip (if any)
/// and `state_txt` that follow it, each `gap` apart, stay inside `available_width`. Negative if
/// there is no room for a name.
fn volume_summary_name_width(
    ctx: &egui::Context,
    available_width: f32,
    gap: f32,
    fs_chip: Option<&str>,
    state_txt: &str,
) -> f32 {
    let mut trailing_w = gap + text_width(ctx, state_txt, volume_status_font());
    if let Some(fs) = fs_chip {
        trailing_w +=
            gap + text_width(ctx, fs, mono_chip_font()) + 2.0 * f32::from(MONO_CHIP_PAD_X);
    }
    // 1px of slack for rounding in the laid-out widgets.
    available_width - trailing_w - 1.0
}

/// Volume `name`, FS chip and `state_txt` of the Unlocked card's summary row. A long name is
/// elided, with a full-text tooltip, instead of pushing the rest past the card edge, and left
/// out if there is no room for any of it. Returns the response of the last widget.
fn volume_summary_row(
    ui: &mut egui::Ui,
    name: &str,
    name_font: FontId,
    fs_chip: Option<&str>,
    state_txt: &str,
    palette: &WdPalette,
) -> egui::Response {
    let name_max_w = volume_summary_name_width(
        ui.ctx(),
        ui.available_width(),
        ui.spacing().item_spacing.x,
        fs_chip,
        state_txt,
    );
    let (shown_name, name_elided) =
        elide_text_to_width(ui.ctx(), name, name_font.clone(), name_max_w);
    // An empty label would still take up a gap.
    if !shown_name.is_empty() {
        let name_resp = ui.label(
            RichText::new(shown_name)
                .font(name_font)
                .color(palette.text_primary),
        );
        if name_elided {
            name_resp.on_hover_text(name);
        }
    }
    if let Some(fs) = fs_chip {
        draw_mono_chip(ui, fs, palette);
    }
    ui.label(
        RichText::new(state_txt)
            .font(volume_status_font())
            .color(palette.text_muted),
    )
}

/// Sleek surface card with a crisp 3px vertical semantic accent bar on the left edge.
fn paint_accent_card(
    ui: &mut egui::Ui,
    accent: Color32,
    palette: &WdPalette,
    add_contents: impl FnOnce(&mut egui::Ui),
) {
    let resp = egui::Frame::NONE
        .fill(palette.card_bg)
        .stroke(Stroke::new(1.0_f32, palette.card_border))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(egui::Margin {
            left: 16,
            right: 14,
            top: 12,
            bottom: 12,
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });

    let r = resp.response.rect;
    let bar = Rect::from_min_max(
        Pos2::new(r.left() + 1.0, r.top() + 8.0),
        Pos2::new(r.left() + 4.0, r.bottom() - 8.0),
    );
    ui.painter().rect_filled(bar, CornerRadius::same(2), accent);
}

#[allow(clippy::too_many_arguments)]
fn filled_action_button(
    ui: &mut egui::Ui,
    label: &str,
    icon: Option<ButtonIcon>,
    enabled: bool,
    width: f32,
    base_fill: Color32,
    hover_fill: Color32,
    pressed_fill: Color32,
    palette: &WdPalette,
) -> egui::Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 40.0), sense);
    let fill = if !enabled {
        palette.wd_blue_disabled
    } else if resp.is_pointer_button_down_on() {
        pressed_fill
    } else if resp.hovered() {
        hover_fill
    } else {
        base_fill
    };

    ui.painter().rect_filled(rect, CornerRadius::same(8), fill);
    paint_focus_ring(ui, &resp, 8, palette.focus_ring);

    if enabled {
        // Subtle 1px top highlight inside active filled button
        ui.painter().line_segment(
            [
                Pos2::new(rect.left() + 8.0, rect.top() + 1.0),
                Pos2::new(rect.right() - 8.0, rect.top() + 1.0),
            ],
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(255, 255, 255, 42)),
        );
    } else {
        ui.painter().rect_stroke(
            rect,
            CornerRadius::same(8),
            Stroke::new(1.0_f32, palette.wd_blue_disabled_border),
            StrokeKind::Inside,
        );
    }

    let text_color = if enabled {
        Color32::WHITE
    } else if palette.dark {
        Color32::from_rgb(108, 128, 154)
    } else {
        Color32::from_rgb(112, 132, 156)
    };

    // Never paint past the button: elide labels that do not fit and show them in full on hover.
    let (shown_label, label_elided) = elide_text_to_width(
        ui.ctx(),
        label,
        action_button_font(),
        action_button_text_width(width, icon.is_some()),
    );
    let galley = ui
        .painter()
        .layout_no_wrap(shown_label, action_button_font(), text_color);
    let text_size = galley.size();

    if let Some(btn_icon) = icon {
        let icon_w = BUTTON_ICON_W;
        let gap = BUTTON_ICON_GAP;
        let group_w = icon_w + gap + text_size.x;
        let start_x = rect.center().x - group_w * 0.5;
        paint_button_icon(
            ui.painter(),
            Pos2::new(start_x + icon_w * 0.5, rect.center().y),
            btn_icon,
            text_color,
        );
        ui.painter().galley(
            Pos2::new(start_x + icon_w + gap, rect.center().y - text_size.y * 0.5),
            galley,
            text_color,
        );
    } else {
        ui.painter().galley(
            Pos2::new(
                rect.center().x - text_size.x * 0.5,
                rect.center().y - text_size.y * 0.5,
            ),
            galley,
            text_color,
        );
    }

    if label_elided {
        resp.on_hover_text(label)
    } else {
        resp
    }
}

const BUTTON_ICON_W: f32 = 15.0;
const BUTTON_ICON_GAP: f32 = 8.0;
const BUTTON_TEXT_INSET: f32 = 14.0;

/// Label font of [`filled_action_button`].
fn action_button_font() -> FontId {
    bold_font(13.5)
}

/// Widest label a filled action button of `button_width` shows without eliding it.
fn action_button_text_width(button_width: f32, has_icon: bool) -> f32 {
    let icon_w = if has_icon {
        BUTTON_ICON_W + BUTTON_ICON_GAP
    } else {
        0.0
    };
    (button_width - 2.0 * BUTTON_TEXT_INSET - icon_w).max(0.0)
}

fn text_width(ctx: &egui::Context, text: &str, font: FontId) -> f32 {
    ctx.fonts(|f| {
        f.layout_no_wrap(text.to_owned(), font, Color32::WHITE)
            .size()
            .x
    })
}

/// Shorten `text` with a trailing `…` so it fits within `max_width` when laid out in `font`.
/// Returns the text to display and whether it was shortened. The text to display is empty if
/// not even a single character fits.
fn elide_text_to_width(
    ctx: &egui::Context,
    text: &str,
    font: FontId,
    max_width: f32,
) -> (String, bool) {
    let max_width = max_width.max(0.0);
    let mut job =
        egui::text::LayoutJob::simple_singleline(text.to_owned(), font.clone(), Color32::WHITE);
    job.wrap = egui::text::TextWrapping::truncate_at_width(max_width);
    let galley = ctx.fonts(|f| f.layout_job(job));
    let shown = if galley.elided {
        let shown: String = galley
            .rows
            .iter()
            .flat_map(|row| row.glyphs.iter().map(|glyph| glyph.chr))
            .collect();
        // A cut right after whitespace reads as "Foo …"; drop the gap before the ellipsis.
        match shown.strip_suffix('\u{2026}') {
            Some(kept) => format!("{}\u{2026}", kept.trim_end()),
            None => shown,
        }
    } else {
        text.to_owned()
    };
    // egui always lays out at least one character, even if it is wider than `max_width`.
    if shown.chars().count() == 1 && text_width(ctx, &shown, font) > max_width {
        return (String::new(), true);
    }
    (shown, galley.elided)
}

/// Label for the Unlocked card's `Open … in Files` button of `button_width`, laid out in `font`
/// (the button's [`action_button_font`]). Elides just the volume label so the surrounding words
/// stay readable, or leaves it out if there is no room for any of it, and returns the full label
/// for a hover tooltip when it did.
///
/// The returned label always fits the button, so [`filled_action_button`] never elides it again
/// and adds a second tooltip. If even `Open in Files` does not fit, the full label is returned
/// without a tooltip and the button elides it (with its own tooltip) instead.
fn open_in_files_label(
    ctx: &egui::Context,
    volume_label: Option<&str>,
    button_width: f32,
    font: FontId,
) -> (String, Option<String>) {
    let unnamed = "Open in Files".to_string();
    let Some(label) = volume_label else {
        return (unnamed, None);
    };
    let full = format!("Open {label} in Files");
    let text_w = action_button_text_width(button_width, true);
    let fits = |text: &str| !elide_text_to_width(ctx, text, font.clone(), text_w).1;
    if fits(&full) {
        return (full, None);
    }
    let mut label_max_w = text_w - text_width(ctx, "Open  in Files", font.clone()) - 2.0;
    while label_max_w > 0.0 {
        let (shown, _) = elide_text_to_width(ctx, label, font.clone(), label_max_w);
        if shown.is_empty() {
            break;
        }
        let composed = format!("Open {shown} in Files");
        // Kerning can make the composed label wider than its measured parts.
        if fits(&composed) {
            return (composed, Some(full));
        }
        label_max_w -= 1.0;
    }
    if fits(&unnamed) {
        (unnamed, Some(full))
    } else {
        (full, None)
    }
}

fn primary_wd_button(
    ui: &mut egui::Ui,
    label: &str,
    icon: Option<ButtonIcon>,
    enabled: bool,
    width: f32,
    palette: &WdPalette,
) -> egui::Response {
    filled_action_button(
        ui,
        label,
        icon,
        enabled,
        width,
        palette.wd_blue,
        palette.wd_blue_hover,
        Color32::from_rgb(0, 81, 149),
        palette,
    )
}

fn danger_wd_button(
    ui: &mut egui::Ui,
    label: &str,
    icon: Option<ButtonIcon>,
    enabled: bool,
    width: f32,
    palette: &WdPalette,
) -> egui::Response {
    filled_action_button(
        ui,
        label,
        icon,
        enabled,
        width,
        Color32::from_rgb(198, 52, 46),
        Color32::from_rgb(212, 58, 52),
        Color32::from_rgb(168, 40, 36),
        palette,
    )
}

fn secondary_button(
    ui: &mut egui::Ui,
    label: &str,
    enabled: bool,
    width: f32,
    palette: &WdPalette,
) -> egui::Response {
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 40.0), sense);
    let fill = if enabled && resp.hovered() {
        palette.secondary_hover
    } else {
        palette.secondary_bg
    };
    ui.painter().rect_filled(rect, CornerRadius::same(8), fill);
    ui.painter().rect_stroke(
        rect,
        CornerRadius::same(8),
        Stroke::new(1.0_f32, palette.card_border),
        StrokeKind::Inside,
    );
    paint_focus_ring(ui, &resp, 8, palette.focus_ring);
    let fg = if enabled {
        palette.text_primary
    } else {
        palette.text_muted
    };
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        bold_font(13.0),
        fg,
    );
    resp
}

impl eframe::App for WdUnlockerApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        egui::Rgba::TRANSPARENT.to_array()
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.password.zeroize();
        self.current_password.zeroize();
        self.new_password.zeroize();
        self.confirm_password.zeroize();
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.process_messages(ctx);
        self.apply_pending_hotplug(ctx);
        self.run_due_retry(ctx);

        let dark_mode = match self.theme_override {
            Some(ThemeOverride::Dark) => true,
            Some(ThemeOverride::Light) => false,
            None => self.system_dark_mode,
        };
        let palette = WdPalette::for_mode(dark_mode);

        let mut visuals = if dark_mode {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        visuals.panel_fill = Color32::TRANSPARENT;
        visuals.window_fill = palette.card_bg;
        visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(
            palette.wd_blue.r(),
            palette.wd_blue.g(),
            palette.wd_blue.b(),
            120,
        );
        visuals.override_text_color = Some(palette.text_primary);
        ctx.set_visuals(visuals);

        let mut submit_unlock = false;
        let mut submit_set_password = false;
        let mut submit_change_password = false;
        let mut submit_disable_password = false;
        let mut cancel_panel = false;
        let mut open_set_password = false;
        let mut open_change_password = false;
        let mut open_disable_password = false;
        let mut submit_rescan = false;
        let mut submit_open_part: Option<String> = None;
        let mut trigger_refresh = false;
        about::close_about_on_escape(ctx, &mut self.show_about);

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ctx, |ui| {
                let window_rect = ui.max_rect();
                let outer_radius = CornerRadius::same(14);

                ui.painter()
                    .rect_filled(window_rect, outer_radius, palette.bg);

                // === 1. Header Bar: app logo and name (56px tall, draggable) ===
                let header_rect = Rect::from_min_size(
                    window_rect.min,
                    Vec2::new(window_rect.width(), 56.0),
                );
                ui.painter().rect_filled(
                    header_rect,
                    CornerRadius {
                        nw: 14,
                        ne: 14,
                        sw: 0,
                        se: 0,
                    },
                    palette.header_bg,
                );
                // Subtle top specular hairline inside header
                ui.painter().line_segment(
                    [
                        Pos2::new(header_rect.left() + 14.0, header_rect.top() + 1.5),
                        Pos2::new(header_rect.right() - 14.0, header_rect.top() + 1.5),
                    ],
                    Stroke::new(
                        1.0_f32,
                        Color32::from_rgba_unmultiplied(255, 255, 255, if palette.dark { 18 } else { 32 }),
                    ),
                );
                // Signature WD blue accent bar along bottom of header
                let accent_color = if palette.dark {
                    palette.wd_blue
                } else {
                    Color32::from_rgb(0, 56, 108)
                };
                ui.painter().line_segment(
                    [
                        Pos2::new(header_rect.left() + 1.0, header_rect.bottom()),
                        Pos2::new(header_rect.right() - 1.0, header_rect.bottom()),
                    ],
                    Stroke::new(2.0_f32, accent_color),
                );

                // Drag region left of header controls
                let drag_rect = Rect::from_min_max(
                    header_rect.min,
                    Pos2::new(header_rect.right() - 148.0, header_rect.bottom()),
                );
                let drag_resp = ui.interact(drag_rect, ui.id().with("titlebar_drag"), Sense::drag());
                if drag_resp.drag_started_by(egui::PointerButton::Primary) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }

                let mut header_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(header_rect.shrink2(Vec2::new(16.0, 0.0)))
                        .layout(egui::Layout::left_to_right(egui::Align::Center)),
                );

                // App logo (the project's own open-padlock icon)
                let (logo_rect, _) =
                    header_ui.allocate_exact_size(Vec2::splat(32.0), Sense::hover());
                header_ui.painter().image(
                    self.app_logo.id(),
                    logo_rect,
                    Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                    Color32::WHITE,
                );

                header_ui.add_space(6.0);
                // Two-line name lockup: "Disk Unlocker" / "FOR WESTERN DIGITAL"
                let (brand_rect, _) =
                    header_ui.allocate_exact_size(Vec2::new(175.0, 34.0), Sense::hover());
                header_ui.painter().text(
                    Pos2::new(brand_rect.left(), brand_rect.top() + 8.5),
                    egui::Align2::LEFT_CENTER,
                    "Disk Unlocker",
                    bold_font(14.0),
                    palette.header_fg,
                );
                header_ui.painter().text(
                    Pos2::new(brand_rect.left(), brand_rect.bottom() - 6.5),
                    egui::Align2::LEFT_CENTER,
                    "FOR WESTERN DIGITAL",
                    bold_font(8.8),
                    palette.header_sub,
                );

                header_ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    if paint_header_button(ui, HeaderAction::Close, true, &palette).clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    if paint_header_button(ui, HeaderAction::Minimize, true, &palette).clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                    }
                    if paint_header_button(ui, HeaderAction::Refresh, !self.busy, &palette)
                        .on_hover_text("Refresh drives")
                        .clicked()
                    {
                        trigger_refresh = true;
                    }
                    if paint_header_button(ui, HeaderAction::About, true, &palette)
                        .on_hover_text("About")
                        .clicked()
                    {
                        self.show_about = true;
                    }
                });

                // === 2. Main Content Body ===
                let footer_h = 34.0;
                let body_rect = Rect::from_min_max(
                    Pos2::new(window_rect.left() + 20.0, header_rect.bottom() + 14.0),
                    Pos2::new(window_rect.right() - 20.0, window_rect.bottom() - footer_h - 6.0),
                );
                let mut body_outer_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(body_rect)
                        .layout(egui::Layout::top_down(egui::Align::Min)),
                );

                egui::ScrollArea::vertical()
                    .id_salt("wd_main_body_scroll")
                    .max_height(body_rect.height())
                    .auto_shrink([false, false])
                    .scroll_bar_visibility(
                        egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded,
                    )
                    .show(&mut body_outer_ui, |body_ui| {

                let in_sub_panel = match self.active_panel {
                    ActivePanel::Main => false,
                    ActivePanel::SetPassword => {
                        self.selected_drive().is_some_and(DriveEntry::is_no_lock)
                    }
                    ActivePanel::ChangePassword | ActivePanel::DisablePassword => self
                        .selected_drive()
                        .is_some_and(DriveEntry::is_password_unlocked),
                };

                // Multi-drive selector (only when >1 WD drive connected and on Main view)
                if self.drives.len() > 1 && !in_sub_panel {
                    let mut drive_changed = false;
                    let row_w = body_ui.available_width();
                    body_ui.allocate_ui_with_layout(
                        Vec2::new(row_w, 28.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.label(
                                RichText::new("Drive:")
                                    .font(bold_font(12.0))
                                    .color(palette.text_secondary),
                            );
                            let current_label = self
                                .selected_drive()
                                .map(|d| format!("{} ({})", d.drive.model, d.drive.block_device))
                                .unwrap_or_default();
                            ui.add_enabled_ui(!self.busy, |ui| {
                                egui::ComboBox::from_id_salt("drive_selector")
                                    .selected_text(current_label)
                                    .width(ui.available_width())
                                    .show_ui(ui, |ui| {
                                        for (idx, entry) in self.drives.iter().enumerate() {
                                            let size = format_size(entry.drive.size_sectors);
                                            let label = if size.is_empty() {
                                                format!(
                                                    "{} ({})",
                                                    entry.drive.model, entry.drive.block_device
                                                )
                                            } else {
                                                format!(
                                                    "{} — {} ({})",
                                                    entry.drive.model, size, entry.drive.block_device
                                                )
                                            };
                                            if ui
                                                .selectable_value(&mut self.selected_idx, idx, label)
                                                .changed()
                                            {
                                                drive_changed = true;
                                            }
                                        }
                                    });
                            });
                        },
                    );
                    if drive_changed {
                        self.clear_password();
                        self.close_panel(ctx);
                        self.post_unlock_polls.clear();
                        self.status_banner = None;
                        self.hide_form_until_unlocked = false;
                        self.focus_password_next_frame = true;
                    }
                    body_ui.add_space(10.0);
                }

                if in_sub_panel {
                    // Compact Target Drive Strip (frees vertical space for password management forms)
                    if let Some(entry) = self.selected_drive() {
                        egui::Frame::NONE
                            .fill(palette.card_bg)
                            .stroke(Stroke::new(1.0_f32, palette.card_border))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(egui::Margin::symmetric(14, 9))
                            .show(body_ui, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 22.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        ui.label(
                                            RichText::new(&entry.drive.model)
                                                .font(bold_font(13.5))
                                                .color(palette.text_primary),
                                        );
                                        let (pill_text, pill_fg, pill_bg) = if entry.is_no_lock() {
                                            ("UNENCRYPTED", palette.success, palette.success_bg)
                                        } else {
                                            ("UNLOCKED", palette.success, palette.success_bg)
                                        };
                                        draw_status_pill(ui, pill_text, pill_fg, pill_bg);
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                draw_mono_chip(
                                                    ui,
                                                    &entry.drive.block_device,
                                                    &palette,
                                                );
                                            },
                                        );
                                    },
                                );
                            });
                    }
                    body_ui.add_space(8.0);
                } else {
                // === Hero Hardware Card ===
                let drive_visual = match self.selected_drive() {
                    Some(e) if e.is_blocked() => DriveVisualState::Blocked,
                    Some(e) if e.is_unlocked() => DriveVisualState::Unlocked,
                    Some(_) => DriveVisualState::Locked,
                    None => DriveVisualState::Empty,
                };

                egui::Frame::NONE
                    .fill(palette.card_bg)
                    .stroke(Stroke::new(1.0_f32, palette.card_border))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(egui::Margin::symmetric(16, 14))
                    .show(body_ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 14.0;
                            paint_wd_drive_illustration(ui, drive_visual, &palette);

                            ui.vertical(|ui| {
                                ui.add_space(4.0);
                                ui.spacing_mut().item_spacing.y = 7.0;

                                if let Some(entry) = self.selected_drive() {
                                    // Row 1: Model + Capacity Pill (strictly vertically centered)
                                    let row_w = ui.available_width();
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(row_w, 24.0),
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            ui.spacing_mut().item_spacing.x = 8.0;
                                            ui.label(
                                                RichText::new(&entry.drive.model)
                                                    .font(bold_font(16.5))
                                                    .color(palette.text_primary),
                                            );
                                            let size = format_size(entry.drive.size_sectors);
                                            if !size.is_empty() {
                                                draw_status_pill(
                                                    ui,
                                                    &size,
                                                    palette.info,
                                                    palette.info_bg,
                                                );
                                            }
                                        },
                                    );

                                    // Row 2: Status Pill + Cipher (strictly vertically centered)
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(row_w, 22.0),
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            ui.spacing_mut().item_spacing.x = 8.0;
                                            let (pill_text, pill_fg, pill_bg) = match &entry.probe {
                                                DriveProbeState::Hardware(p) => match p.status {
                                                    SecurityStatus::Locked => {
                                                        ("LOCKED", palette.warn, palette.warn_bg)
                                                    }
                                                    SecurityStatus::Unlocked => (
                                                        "UNLOCKED",
                                                        palette.success,
                                                        palette.success_bg,
                                                    ),
                                                    SecurityStatus::NoLock => (
                                                        "UNENCRYPTED",
                                                        palette.success,
                                                        palette.success_bg,
                                                    ),
                                                    SecurityStatus::LockedUnlockBlocked => (
                                                        "LOCKOUT",
                                                        palette.error,
                                                        palette.error_bg,
                                                    ),
                                                    _ => ("UNKNOWN", palette.info, palette.info_bg),
                                                },
                                                DriveProbeState::SysfsFallback {
                                                    likely_unlocked,
                                                    ..
                                                } => {
                                                    if *likely_unlocked {
                                                        (
                                                            "UNLOCKED",
                                                            palette.success,
                                                            palette.success_bg,
                                                        )
                                                    } else {
                                                        ("LOCKED", palette.warn, palette.warn_bg)
                                                    }
                                                }
                                                DriveProbeState::NoSgDevice => {
                                                    ("NO SG NODE", palette.error, palette.error_bg)
                                                }
                                            };
                                            draw_status_pill(ui, pill_text, pill_fg, pill_bg);

                                            if let Some(cipher) = entry.cipher_label() {
                                                ui.label(
                                                    RichText::new(cipher)
                                                        .font(regular_font(12.0))
                                                        .color(palette.text_secondary),
                                                );
                                            }
                                        },
                                    );

                                    // Row 3: Compact device node chips (/dev/sda  /dev/sg0)
                                    ui.allocate_ui_with_layout(
                                        Vec2::new(row_w, 20.0),
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            ui.spacing_mut().item_spacing.x = 6.0;
                                            draw_mono_chip(ui, &entry.drive.block_device, &palette);
                                            if let Some(ref sg) = entry.drive.sg_device {
                                                draw_mono_chip(ui, sg, &palette);
                                            }
                                        },
                                    );

                                    // Row 4: Scannable Volume summary when unlocked
                                    if entry.is_unlocked() {
                                        if let Some(ref vol) = entry.volume {
                                            ui.allocate_ui_with_layout(
                                                Vec2::new(row_w, 20.0),
                                                egui::Layout::left_to_right(egui::Align::Center),
                                                |ui| {
                                                    ui.spacing_mut().item_spacing.x = 6.0;
                                                    let vol_name = vol
                                                        .label
                                                        .as_deref()
                                                        .unwrap_or(vol.part_name.as_str());
                                                    let fs_chip = vol
                                                        .fs_type
                                                        .as_deref()
                                                        .map(str::to_ascii_uppercase);
                                                    let state_txt = if vol.mount_point.is_some() {
                                                        "Mounted"
                                                    } else {
                                                        "Ready in Files"
                                                    };
                                                    volume_summary_row(
                                                        ui,
                                                        vol_name,
                                                        bold_font(12.0),
                                                        fs_chip.as_deref(),
                                                        state_txt,
                                                        &palette,
                                                    );
                                                },
                                            );
                                        } else if entry.drive.has_partitions {
                                            ui.label(
                                                RichText::new("Partitions ready in Files")
                                                    .font(regular_font(12.0))
                                                    .color(palette.text_secondary),
                                            );
                                        }
                                    }

                                    if let Some(issue) = entry.setup_issue() {
                                        let note = match issue {
                                            SetupIssue::HelperNotFound => {
                                                "Run ./install.sh once for non-root unlock"
                                            }
                                            SetupIssue::OpenDenied => {
                                                "Run ./install.sh once (or replug drive)"
                                            }
                                            SetupIssue::RawIoDenied => {
                                                "Run ./install.sh once to set CAP_SYS_RAWIO"
                                            }
                                        };
                                        ui.label(
                                            RichText::new(note)
                                                .font(regular_font(11.5))
                                                .color(palette.info),
                                        );
                                    }
                                } else if self.busy {
                                    ui.add_space(18.0);
                                    ui.label(
                                        RichText::new("Scanning USB Devices...")
                                            .font(bold_font(15.5))
                                            .color(palette.text_primary),
                                    );
                                    ui.label(
                                        RichText::new("Looking for connected WD drives")
                                            .font(regular_font(12.5))
                                            .color(palette.text_secondary),
                                    );
                                } else {
                                    ui.add_space(12.0);
                                    ui.label(
                                        RichText::new("No WD Drive Detected")
                                            .font(bold_font(16.0))
                                            .color(palette.text_primary),
                                    );
                                    ui.label(
                                        RichText::new(
                                            "Waiting for a drive. It appears here automatically as soon as it is connected.",
                                        )
                                        .font(regular_font(12.5))
                                        .color(palette.text_secondary),
                                    );
                                }
                            });
                        });
                    });

                body_ui.add_space(12.0);
                }

                // === State-Specific Action Area ===
                let selected_snapshot = self.selected_drive().cloned();
                match selected_snapshot {
                    Some(entry)
                        if self.active_panel == ActivePanel::SetPassword && entry.is_no_lock() =>
                    {
                        if !self.busy && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                            cancel_panel = true;
                        }

                        body_ui.label(
                            RichText::new("Set Hardware Password")
                                .font(bold_font(15.0))
                                .color(palette.text_primary),
                        );
                        body_ui.add_space(2.0);
                        body_ui.add(egui::Label::new(set_password_intro(&palette)).wrap());
                        body_ui.add_space(12.0);

                        let hint_has_unsafe = hint_has_unsafe_chars(&self.hint_input);
                        let hint_utf16_len = self.hint_input.trim().encode_utf16().count();
                        let hint_too_long = hint_utf16_len > MAX_HINT_UTF16_UNITS;
                        let hint_invalid = hint_has_unsafe || hint_too_long;
                        let passwords_mismatch = !self.confirm_password.is_empty()
                            && *self.new_password != *self.confirm_password;
                        let can_submit = !self.busy
                            && !self.new_password.is_empty()
                            && *self.new_password == *self.confirm_password
                            && !hint_invalid;

                        // New Password
                        body_ui.label(
                            RichText::new("New Password")
                                .font(bold_font(12.0))
                                .color(palette.text_secondary),
                        );
                        body_ui.add_space(4.0);
                        let new_pw_id = egui::Id::new(NEW_PW_INPUT_ID_KEY);
                        let new_pw_focus = ctx.memory(|m| m.has_focus(new_pw_id));
                        egui::Frame::NONE
                            .fill(palette.input_bg)
                            .stroke(Stroke::new(
                                if new_pw_focus { 1.6_f32 } else { 1.0_f32 },
                                if new_pw_focus {
                                    palette.input_focus
                                } else {
                                    palette.input_border
                                },
                            ))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 6))
                            .show(body_ui, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 24.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let edit_w = (ui.available_width() - 34.0).max(120.0);
                                        let resp = ui.add(
                                            self.new_password.field(new_pw_id)
                                                .reveal(self.show_new_password)
                                                .font(regular_font(13.5))
                                                .hint_text(
                                                    RichText::new("Enter new disk password")
                                                        .color(palette.text_muted),
                                                )
                                                .desired_width(edit_w)
                                                .interactive(!self.busy),
                                        );
                                        if self.focus_panel_input_next_frame && !self.busy {
                                            resp.request_focus();
                                            self.focus_panel_input_next_frame = false;
                                        }
                                        if resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                        {
                                            if can_submit {
                                                submit_set_password = true;
                                            } else {
                                                ctx.memory_mut(|m| {
                                                    m.request_focus(egui::Id::new(
                                                        CONFIRM_PW_INPUT_ID_KEY,
                                                    ));
                                                });
                                            }
                                        }
                                        let eye_resp = paint_eye_button(
                                            ui,
                                            self.show_new_password,
                                            &palette,
                                        )
                                        .on_hover_text(if self.show_new_password {
                                            "Hide passwords"
                                        } else {
                                            "Show passwords"
                                        });
                                        if !self.busy && eye_resp.clicked() {
                                            self.show_new_password = !self.show_new_password;
                                        }
                                    },
                                );
                            });

                        body_ui.add_space(9.0);

                        // Confirm New Password
                        body_ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Confirm New Password")
                                    .font(bold_font(12.0))
                                    .color(palette.text_secondary),
                            );
                            if passwords_mismatch {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new("Passwords do not match")
                                                .font(bold_font(11.0))
                                                .color(palette.error),
                                        );
                                    },
                                );
                            }
                        });
                        body_ui.add_space(4.0);
                        let confirm_id = egui::Id::new(CONFIRM_PW_INPUT_ID_KEY);
                        let confirm_focus = ctx.memory(|m| m.has_focus(confirm_id));
                        let confirm_border = if passwords_mismatch {
                            palette.error
                        } else if confirm_focus {
                            palette.input_focus
                        } else {
                            palette.input_border
                        };
                        egui::Frame::NONE
                            .fill(palette.input_bg)
                            .stroke(Stroke::new(
                                if confirm_focus || passwords_mismatch {
                                    1.6_f32
                                } else {
                                    1.0_f32
                                },
                                confirm_border,
                            ))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 6))
                            .show(body_ui, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 24.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let edit_w = (ui.available_width() - 4.0).max(120.0);
                                        let resp = ui.add(
                                            self.confirm_password.field(confirm_id)
                                                .reveal(self.show_new_password)
                                                .font(regular_font(13.5))
                                                .hint_text(
                                                    RichText::new("Re-enter new disk password")
                                                        .color(palette.text_muted),
                                                )
                                                .desired_width(edit_w)
                                                .interactive(!self.busy),
                                        );
                                        if resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                            && can_submit
                                        {
                                            submit_set_password = true;
                                        }
                                    },
                                );
                            });

                        body_ui.add_space(9.0);

                        // Optional Password Hint
                        body_ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Password Hint (Optional)")
                                    .font(bold_font(12.0))
                                    .color(palette.text_secondary),
                            );
                            if hint_has_unsafe {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(UNSAFE_HINT_MESSAGE)
                                                .font(bold_font(11.0))
                                                .color(palette.error),
                                        );
                                    },
                                );
                            } else if hint_too_long {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{hint_utf16_len}/{MAX_HINT_UTF16_UNITS} max"
                                            ))
                                            .font(bold_font(11.0))
                                            .color(palette.error),
                                        );
                                    },
                                );
                            }
                        });
                        body_ui.add_space(4.0);
                        let hint_id = egui::Id::new(HINT_INPUT_ID_KEY);
                        let hint_focus = ctx.memory(|m| m.has_focus(hint_id));
                        let hint_border = if hint_invalid {
                            palette.error
                        } else if hint_focus {
                            palette.input_focus
                        } else {
                            palette.input_border
                        };
                        egui::Frame::NONE
                            .fill(palette.input_bg)
                            .stroke(Stroke::new(
                                if hint_focus || hint_invalid {
                                    1.6_f32
                                } else {
                                    1.0_f32
                                },
                                hint_border,
                            ))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 6))
                            .show(body_ui, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 24.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let edit_w = (ui.available_width() - 4.0).max(120.0);
                                        let resp = ui.add(
                                            egui::TextEdit::singleline(&mut self.hint_input)
                                                .id(hint_id)
                                                .frame(false)
                                                .font(regular_font(13.5))
                                                .hint_text(
                                                    RichText::new(
                                                        "Optional reminder shown when locked",
                                                    )
                                                    .color(palette.text_muted),
                                                )
                                                .desired_width(edit_w)
                                                .interactive(!self.busy),
                                        );
                                        if resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                            && can_submit
                                        {
                                            submit_set_password = true;
                                        }
                                    },
                                );
                            });

                        body_ui.add_space(14.0);
                        let full_w = body_ui.available_width();
                        body_ui.allocate_ui_with_layout(
                            Vec2::new(full_w, 40.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = 10.0;
                                let cancel_w = 110.0;
                                let submit_w = (full_w - cancel_w - 10.0).max(160.0);
                                if secondary_button(ui, "Cancel", !self.busy, cancel_w, &palette)
                                    .clicked()
                                {
                                    cancel_panel = true;
                                }
                                if primary_wd_button(
                                    ui,
                                    "Set Password",
                                    Some(ButtonIcon::Lock),
                                    can_submit,
                                    submit_w,
                                    &palette,
                                )
                                .clicked()
                                {
                                    submit_set_password = true;
                                }
                            },
                        );
                    }
                    Some(entry)
                        if self.active_panel == ActivePanel::ChangePassword
                            && entry.is_password_unlocked() =>
                    {
                        if !self.busy && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                            cancel_panel = true;
                        }

                        body_ui.label(
                            RichText::new("Change Hardware Password")
                                .font(bold_font(14.5))
                                .color(palette.text_primary),
                        );
                        body_ui.add_space(2.0);
                        body_ui.add(egui::Label::new(password_loss_warning_job(&palette)).wrap());
                        body_ui.add_space(5.0);

                        let hint_has_unsafe = hint_has_unsafe_chars(&self.hint_input);
                        let hint_utf16_len = self.hint_input.trim().encode_utf16().count();
                        let hint_too_long = hint_utf16_len > MAX_HINT_UTF16_UNITS;
                        let hint_invalid = hint_has_unsafe || hint_too_long;
                        let passwords_mismatch = !self.confirm_password.is_empty()
                            && *self.new_password != *self.confirm_password;
                        let can_submit = !self.busy
                            && !self.current_password.is_empty()
                            && !self.new_password.is_empty()
                            && *self.new_password == *self.confirm_password
                            && !hint_invalid;

                        // Current Password
                        body_ui.label(
                            RichText::new("Current Password")
                                .font(bold_font(11.5))
                                .color(palette.text_secondary),
                        );
                        body_ui.add_space(2.0);
                        let cur_pw_id = egui::Id::new(CURRENT_PW_INPUT_ID_KEY);
                        let cur_pw_focus = ctx.memory(|m| m.has_focus(cur_pw_id));
                        egui::Frame::NONE
                            .fill(palette.input_bg)
                            .stroke(Stroke::new(
                                if cur_pw_focus { 1.6_f32 } else { 1.0_f32 },
                                if cur_pw_focus {
                                    palette.input_focus
                                } else {
                                    palette.input_border
                                },
                            ))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 4))
                            .show(body_ui, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 24.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let edit_w = (ui.available_width() - 32.0).max(120.0);
                                        let resp = ui.add(
                                            self.current_password.field(cur_pw_id)
                                                .reveal(self.show_new_password)
                                                .font(regular_font(13.0))
                                                .hint_text(
                                                    RichText::new("Enter current disk password")
                                                        .color(palette.text_muted),
                                                )
                                                .desired_width(edit_w)
                                                .interactive(!self.busy),
                                        );
                                        if self.focus_panel_input_next_frame && !self.busy {
                                            resp.request_focus();
                                            self.focus_panel_input_next_frame = false;
                                        }
                                        if resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                        {
                                            if can_submit {
                                                submit_change_password = true;
                                            } else {
                                                ctx.memory_mut(|m| {
                                                    m.request_focus(egui::Id::new(
                                                        NEW_PW_INPUT_ID_KEY,
                                                    ));
                                                });
                                            }
                                        }
                                        let eye_resp = paint_eye_button(
                                            ui,
                                            self.show_new_password,
                                            &palette,
                                        )
                                        .on_hover_text(if self.show_new_password {
                                            "Hide passwords"
                                        } else {
                                            "Show passwords"
                                        });
                                        if !self.busy && eye_resp.clicked() {
                                            self.show_new_password = !self.show_new_password;
                                        }
                                    },
                                );
                            });

                        body_ui.add_space(5.0);

                        // New Password
                        body_ui.label(
                            RichText::new("New Password")
                                .font(bold_font(11.5))
                                .color(palette.text_secondary),
                        );
                        body_ui.add_space(2.0);
                        let new_pw_id = egui::Id::new(NEW_PW_INPUT_ID_KEY);
                        let new_pw_focus = ctx.memory(|m| m.has_focus(new_pw_id));
                        egui::Frame::NONE
                            .fill(palette.input_bg)
                            .stroke(Stroke::new(
                                if new_pw_focus { 1.6_f32 } else { 1.0_f32 },
                                if new_pw_focus {
                                    palette.input_focus
                                } else {
                                    palette.input_border
                                },
                            ))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 4))
                            .show(body_ui, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 24.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let edit_w = (ui.available_width() - 4.0).max(120.0);
                                        let resp = ui.add(
                                            self.new_password.field(new_pw_id)
                                                .reveal(self.show_new_password)
                                                .font(regular_font(13.0))
                                                .hint_text(
                                                    RichText::new("Enter new disk password")
                                                        .color(palette.text_muted),
                                                )
                                                .desired_width(edit_w)
                                                .interactive(!self.busy),
                                        );
                                        if resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                        {
                                            if can_submit {
                                                submit_change_password = true;
                                            } else {
                                                ctx.memory_mut(|m| {
                                                    m.request_focus(egui::Id::new(
                                                        CONFIRM_PW_INPUT_ID_KEY,
                                                    ));
                                                });
                                            }
                                        }
                                    },
                                );
                            });

                        body_ui.add_space(5.0);

                        // Confirm New Password
                        body_ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Confirm New Password")
                                    .font(bold_font(11.5))
                                    .color(palette.text_secondary),
                            );
                            if passwords_mismatch {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new("Passwords do not match")
                                                .font(bold_font(11.0))
                                                .color(palette.error),
                                        );
                                    },
                                );
                            }
                        });
                        body_ui.add_space(2.0);
                        let confirm_id = egui::Id::new(CONFIRM_PW_INPUT_ID_KEY);
                        let confirm_focus = ctx.memory(|m| m.has_focus(confirm_id));
                        let confirm_border = if passwords_mismatch {
                            palette.error
                        } else if confirm_focus {
                            palette.input_focus
                        } else {
                            palette.input_border
                        };
                        egui::Frame::NONE
                            .fill(palette.input_bg)
                            .stroke(Stroke::new(
                                if confirm_focus || passwords_mismatch {
                                    1.6_f32
                                } else {
                                    1.0_f32
                                },
                                confirm_border,
                            ))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 4))
                            .show(body_ui, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 24.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let edit_w = (ui.available_width() - 4.0).max(120.0);
                                        let resp = ui.add(
                                            self.confirm_password.field(confirm_id)
                                                .reveal(self.show_new_password)
                                                .font(regular_font(13.0))
                                                .hint_text(
                                                    RichText::new("Re-enter new disk password")
                                                        .color(palette.text_muted),
                                                )
                                                .desired_width(edit_w)
                                                .interactive(!self.busy),
                                        );
                                        if resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                        {
                                            if can_submit {
                                                submit_change_password = true;
                                            } else if !passwords_mismatch {
                                                ctx.memory_mut(|m| {
                                                    m.request_focus(egui::Id::new(
                                                        HINT_INPUT_ID_KEY,
                                                    ));
                                                });
                                            }
                                        }
                                    },
                                );
                            });

                        body_ui.add_space(5.0);

                        // Password Hint (Optional — clear to remove)
                        body_ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Password Hint (Optional — clear to remove)")
                                    .font(bold_font(11.5))
                                    .color(palette.text_secondary),
                            );
                            if hint_has_unsafe {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(UNSAFE_HINT_MESSAGE)
                                                .font(bold_font(11.0))
                                                .color(palette.error),
                                        );
                                    },
                                );
                            } else if hint_too_long {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{hint_utf16_len}/{MAX_HINT_UTF16_UNITS} max"
                                            ))
                                            .font(bold_font(11.0))
                                            .color(palette.error),
                                        );
                                    },
                                );
                            }
                        });
                        body_ui.add_space(2.0);
                        let hint_id = egui::Id::new(HINT_INPUT_ID_KEY);
                        let hint_focus = ctx.memory(|m| m.has_focus(hint_id));
                        let hint_border = if hint_invalid {
                            palette.error
                        } else if hint_focus {
                            palette.input_focus
                        } else {
                            palette.input_border
                        };
                        egui::Frame::NONE
                            .fill(palette.input_bg)
                            .stroke(Stroke::new(
                                if hint_focus || hint_invalid {
                                    1.6_f32
                                } else {
                                    1.0_f32
                                },
                                hint_border,
                            ))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 4))
                            .show(body_ui, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 24.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let edit_w = (ui.available_width() - 4.0).max(120.0);
                                        let resp = ui.add(
                                            egui::TextEdit::singleline(&mut self.hint_input)
                                                .id(hint_id)
                                                .frame(false)
                                                .font(regular_font(13.0))
                                                .hint_text(
                                                    RichText::new(
                                                        "Optional reminder shown when locked",
                                                    )
                                                    .color(palette.text_muted),
                                                )
                                                .desired_width(edit_w)
                                                .interactive(!self.busy),
                                        );
                                        if resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                            && can_submit
                                        {
                                            submit_change_password = true;
                                        }
                                    },
                                );
                            });

                        body_ui.add_space(9.0);
                        let full_w = body_ui.available_width();
                        body_ui.allocate_ui_with_layout(
                            Vec2::new(full_w, 40.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = 10.0;
                                let cancel_w = 110.0;
                                let submit_w = (full_w - cancel_w - 10.0).max(160.0);
                                if secondary_button(ui, "Cancel", !self.busy, cancel_w, &palette)
                                    .clicked()
                                {
                                    cancel_panel = true;
                                }
                                if primary_wd_button(
                                    ui,
                                    "Change Password",
                                    Some(ButtonIcon::Lock),
                                    can_submit,
                                    submit_w,
                                    &palette,
                                )
                                .clicked()
                                {
                                    submit_change_password = true;
                                }
                            },
                        );
                    }
                    Some(entry)
                        if self.active_panel == ActivePanel::DisablePassword
                            && entry.is_password_unlocked() =>
                    {
                        if !self.busy && ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                            cancel_panel = true;
                        }

                        body_ui.label(
                            RichText::new("Remove Hardware Password")
                                .font(bold_font(15.0))
                                .color(palette.text_primary),
                        );
                        body_ui.add_space(10.0);

                        paint_accent_card(body_ui, palette.warn, &palette, |ui| {
                            let row_w = ui.available_width();
                            ui.allocate_ui_with_layout(
                                Vec2::new(row_w, 20.0),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 7.0;
                                    paint_status_icon(ui, StatusIcon::Info, palette.warn);
                                    ui.label(
                                        RichText::new("Disable Password Protection")
                                            .font(bold_font(13.0))
                                            .color(palette.text_primary),
                                    );
                                },
                            );
                            ui.add_space(5.0);
                            ui.label(
                                RichText::new(
                                    "Your files will remain intact, but this drive will no longer require a password when connected to any computer. Any stored password hint will also be cleared.",
                                )
                                .font(regular_font(12.2))
                                .color(palette.text_secondary),
                            );
                        });

                        body_ui.add_space(14.0);
                        let can_submit = !self.busy && !self.current_password.is_empty();

                        body_ui.label(
                            RichText::new("Current Password")
                                .font(bold_font(12.0))
                                .color(palette.text_secondary),
                        );
                        body_ui.add_space(4.0);
                        let cur_pw_id = egui::Id::new(CURRENT_PW_INPUT_ID_KEY);
                        let cur_pw_focus = ctx.memory(|m| m.has_focus(cur_pw_id));
                        egui::Frame::NONE
                            .fill(palette.input_bg)
                            .stroke(Stroke::new(
                                if cur_pw_focus { 1.6_f32 } else { 1.0_f32 },
                                if cur_pw_focus {
                                    palette.input_focus
                                } else {
                                    palette.input_border
                                },
                            ))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 6))
                            .show(body_ui, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 24.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let edit_w = (ui.available_width() - 32.0).max(120.0);
                                        let resp = ui.add(
                                            self.current_password.field(cur_pw_id)
                                                .reveal(self.show_new_password)
                                                .font(regular_font(13.5))
                                                .hint_text(
                                                    RichText::new(
                                                        "Enter current password to confirm",
                                                    )
                                                    .color(palette.text_muted),
                                                )
                                                .desired_width(edit_w)
                                                .interactive(!self.busy),
                                        );
                                        if self.focus_panel_input_next_frame && !self.busy {
                                            resp.request_focus();
                                            self.focus_panel_input_next_frame = false;
                                        }
                                        if resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                            && can_submit
                                        {
                                            submit_disable_password = true;
                                        }
                                        let eye_resp = paint_eye_button(
                                            ui,
                                            self.show_new_password,
                                            &palette,
                                        )
                                        .on_hover_text(if self.show_new_password {
                                            "Hide password"
                                        } else {
                                            "Show password"
                                        });
                                        if !self.busy && eye_resp.clicked() {
                                            self.show_new_password = !self.show_new_password;
                                        }
                                    },
                                );
                            });

                        body_ui.add_space(16.0);
                        let full_w = body_ui.available_width();
                        body_ui.allocate_ui_with_layout(
                            Vec2::new(full_w, 40.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = 10.0;
                                let cancel_w = 110.0;
                                let submit_w = (full_w - cancel_w - 10.0).max(160.0);
                                if secondary_button(ui, "Cancel", !self.busy, cancel_w, &palette)
                                    .clicked()
                                {
                                    cancel_panel = true;
                                }
                                if danger_wd_button(
                                    ui,
                                    "Remove Password",
                                    Some(ButtonIcon::Unlock),
                                    can_submit,
                                    submit_w,
                                    &palette,
                                )
                                .clicked()
                                {
                                    submit_disable_password = true;
                                }
                            },
                        );
                    }
                    Some(entry) if entry.is_locked() && !self.hide_form_until_unlocked => {
                        if let Some(hint) = entry.hint() {
                            egui::Frame::NONE
                                .fill(palette.recessed_bg)
                                .stroke(Stroke::new(1.0_f32, palette.divider))
                                .corner_radius(CornerRadius::same(8))
                                .inner_margin(egui::Margin::symmetric(12, 8))
                                .show(body_ui, |ui| {
                                    let row_w = ui.available_width();
                                    ui.set_min_width(row_w);
                                    // Hints may be up to MAX_HINT_UTF16_UNITS long: wrap them
                                    // under the label instead of overflowing the card.
                                    let icon_gap = 7.0;
                                    let icon_size = 15.0;
                                    let mut hint_job = egui::text::LayoutJob::default();
                                    hint_job.append(
                                        "Password hint: ",
                                        0.0,
                                        egui::TextFormat::simple(
                                            bold_font(12.0),
                                            palette.text_secondary,
                                        ),
                                    );
                                    hint_job.append(
                                        hint,
                                        0.0,
                                        egui::TextFormat::simple(
                                            regular_font(12.0),
                                            palette.text_primary,
                                        ),
                                    );
                                    ui.horizontal_top(|ui| {
                                        ui.spacing_mut().item_spacing.x = icon_gap;
                                        ui.vertical(|ui| {
                                            ui.add_space(1.0);
                                            paint_status_icon(ui, StatusIcon::Info, palette.info);
                                        });
                                        ui.vertical(|ui| {
                                            ui.set_max_width(
                                                (row_w - icon_size - icon_gap).max(120.0),
                                            );
                                            ui.add(egui::Label::new(hint_job).wrap());
                                        });
                                    });
                                });
                            body_ui.add_space(11.0);
                        }

                        body_ui.label(
                            RichText::new("Drive Password")
                                .font(bold_font(12.0))
                                .color(palette.text_secondary),
                        );
                        body_ui.add_space(6.0);

                        let input_id = egui::Id::new(PW_INPUT_ID_KEY);
                        let has_focus = ctx.memory(|m| m.has_focus(input_id));
                        let border_color = if has_focus {
                            palette.input_focus
                        } else {
                            palette.input_border
                        };

                        egui::Frame::NONE
                            .fill(palette.input_bg)
                            .stroke(Stroke::new(
                                if has_focus { 1.6_f32 } else { 1.0_f32 },
                                border_color,
                            ))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 7))
                            .show(body_ui, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 26.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        let edit_w = (ui.available_width() - 34.0).max(120.0);
                                        let edit = self.password.field(input_id)
                                            .reveal(self.show_password)
                                            .font(regular_font(14.0))
                                            .hint_text(
                                                RichText::new("Enter your WD disk password")
                                                    .color(palette.text_muted),
                                            )
                                            .desired_width(edit_w)
                                            .interactive(!self.busy);
                                        let resp = ui.add(edit);
                                        if self.focus_password_next_frame && !self.busy {
                                            resp.request_focus();
                                            self.focus_password_next_frame = false;
                                        }
                                        if resp.lost_focus()
                                            && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                            && !self.busy
                                            && !self.password.is_empty()
                                        {
                                            submit_unlock = true;
                                        }

                                        let eye_resp = paint_eye_button(
                                            ui,
                                            self.show_password,
                                            &palette,
                                        )
                                        .on_hover_text(if self.show_password {
                                            "Hide password"
                                        } else {
                                            "Show password"
                                        });
                                        if !self.busy && eye_resp.clicked() {
                                            self.show_password = !self.show_password;
                                        }
                                    },
                                );
                            });

                        body_ui.add_space(13.0);
                        let full_w = body_ui.available_width();
                        let can_unlock = !self.busy && !self.password.is_empty();
                        if primary_wd_button(
                            body_ui,
                            "Unlock Drive",
                            Some(ButtonIcon::Unlock),
                            can_unlock,
                            full_w,
                            &palette,
                        )
                        .clicked()
                        {
                            submit_unlock = true;
                        }
                    }
                    Some(entry) if entry.is_unlocked() => {
                        if entry.drive.has_partitions || entry.volume.is_some() {
                            let is_no_lock = entry.is_no_lock();
                            let (card_title, vol_desc) = if is_no_lock {
                                let desc = match entry.volume.as_ref().and_then(|v| v.label.as_deref()) {
                                    Some(lbl) => format!(
                                        "Volume \"{lbl}\" is unprotected and ready to browse. You can enable a hardware password lock below."
                                    ),
                                    None => "This drive has no hardware password set. You can browse your files or enable a hardware password lock below.".to_string(),
                                };
                                ("Drive Ready — No Password Lock", desc)
                            } else {
                                let desc = match entry.volume.as_ref().and_then(|v| v.label.as_deref()) {
                                    Some(lbl) => format!(
                                        "Volume \"{lbl}\" is ready to browse. Hardware encryption re-locks automatically when ejected or disconnected."
                                    ),
                                    None => "Your drive is ready to browse. Hardware encryption re-locks automatically when ejected or disconnected.".to_string(),
                                };
                                ("Drive Unlocked & Ready", desc)
                            };

                            paint_accent_card(body_ui, palette.success, &palette, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 20.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 7.0;
                                        paint_status_icon(ui, StatusIcon::Check, palette.success);
                                        ui.label(
                                            RichText::new(card_title)
                                                .font(bold_font(13.5))
                                                .color(palette.text_primary),
                                        );
                                    },
                                );
                                ui.add_space(5.0);
                                ui.label(
                                    RichText::new(vol_desc)
                                        .font(regular_font(12.2))
                                        .color(palette.text_secondary),
                                );
                            });

                            body_ui.add_space(12.0);
                            let full_w = body_ui.available_width();
                            if let Some(ref vol) = entry.volume {
                                let close_w = 108.0;
                                let open_w = (full_w - close_w - 10.0).max(160.0);
                                let (open_label, open_label_full) = open_in_files_label(
                                    ctx,
                                    vol.label.as_deref(),
                                    open_w,
                                    action_button_font(),
                                );
                                body_ui.allocate_ui_with_layout(
                                    Vec2::new(full_w, 40.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 10.0;
                                        let open_resp = primary_wd_button(
                                            ui,
                                            &open_label,
                                            Some(ButtonIcon::Folder),
                                            !self.busy,
                                            open_w,
                                            &palette,
                                        );
                                        let open_resp = match open_label_full {
                                            Some(ref full) => open_resp.on_hover_text(full),
                                            None => open_resp,
                                        };
                                        if open_resp.clicked() {
                                            submit_open_part = Some(vol.part_name.clone());
                                        }
                                        if secondary_button(ui, "Done", true, close_w, &palette)
                                            .clicked()
                                        {
                                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                        }
                                    },
                                );
                            } else if secondary_button(body_ui, "Done", true, full_w, &palette)
                                .clicked()
                            {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }

                            if is_no_lock {
                                body_ui.add_space(10.0);
                                if secondary_button(
                                    body_ui,
                                    "Set Password Lock",
                                    !self.busy,
                                    full_w,
                                    &palette,
                                )
                                .clicked()
                                {
                                    open_set_password = true;
                                }
                            } else if entry.is_password_unlocked() {
                                body_ui.add_space(10.0);
                                body_ui.allocate_ui_with_layout(
                                    Vec2::new(full_w, 40.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 10.0;
                                        let half_w = ((full_w - 10.0) * 0.5).max(120.0);
                                        if secondary_button(
                                            ui,
                                            "Change Password",
                                            !self.busy,
                                            half_w,
                                            &palette,
                                        )
                                        .clicked()
                                        {
                                            open_change_password = true;
                                        }
                                        if secondary_button(
                                            ui,
                                            "Remove Password",
                                            !self.busy,
                                            half_w,
                                            &palette,
                                        )
                                        .clicked()
                                        {
                                            open_disable_password = true;
                                        }
                                    },
                                );
                            }
                        } else {
                            let is_no_lock = entry.is_no_lock();
                            paint_accent_card(body_ui, palette.info, &palette, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 20.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 7.0;
                                        paint_status_icon(ui, StatusIcon::Info, palette.info);
                                        ui.label(
                                            RichText::new("Partitions Not Scanned Yet")
                                                .font(bold_font(13.5))
                                                .color(palette.text_primary),
                                        );
                                    },
                                );
                                ui.add_space(5.0);
                                ui.label(
                                    RichText::new(
                                        "Hardware encryption is unlocked, but Linux has not exposed the volume yet. Click Rescan Partitions below.",
                                    )
                                    .font(regular_font(12.2))
                                    .color(palette.text_secondary),
                                );
                            });

                            body_ui.add_space(12.0);
                            let full_w = body_ui.available_width();
                            if primary_wd_button(
                                body_ui,
                                "Rescan Partitions",
                                Some(ButtonIcon::Scan),
                                !self.busy,
                                full_w,
                                &palette,
                            )
                            .clicked()
                            {
                                submit_rescan = true;
                            }
                            if is_no_lock {
                                body_ui.add_space(10.0);
                                if secondary_button(
                                    body_ui,
                                    "Set Password Lock",
                                    !self.busy,
                                    full_w,
                                    &palette,
                                )
                                .clicked()
                                {
                                    open_set_password = true;
                                }
                            } else if entry.is_password_unlocked() {
                                body_ui.add_space(10.0);
                                body_ui.allocate_ui_with_layout(
                                    Vec2::new(full_w, 40.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 10.0;
                                        let half_w = ((full_w - 10.0) * 0.5).max(120.0);
                                        if secondary_button(
                                            ui,
                                            "Change Password",
                                            !self.busy,
                                            half_w,
                                            &palette,
                                        )
                                        .clicked()
                                        {
                                            open_change_password = true;
                                        }
                                        if secondary_button(
                                            ui,
                                            "Remove Password",
                                            !self.busy,
                                            half_w,
                                            &palette,
                                        )
                                        .clicked()
                                        {
                                            open_disable_password = true;
                                        }
                                    },
                                );
                            }
                        }
                    }
                    Some(entry) if entry.is_blocked() => {
                        paint_accent_card(body_ui, palette.error, &palette, |ui| {
                            let row_w = ui.available_width();
                            ui.allocate_ui_with_layout(
                                Vec2::new(row_w, 20.0),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.spacing_mut().item_spacing.x = 7.0;
                                    paint_status_icon(ui, StatusIcon::Cross, palette.error);
                                    ui.label(
                                        RichText::new("Too Many Failed Attempts")
                                            .font(bold_font(13.5))
                                            .color(palette.error),
                                    );
                                },
                            );
                            ui.add_space(5.0);
                            ui.label(
                                RichText::new(
                                    "Western Digital drive firmware blocks further unlock attempts after 5 consecutive wrong passwords. Physically unplug the USB cable and reconnect the drive to reset.",
                                )
                                .font(regular_font(12.2))
                                .color(palette.text_secondary),
                            );
                        });

                        body_ui.add_space(14.0);
                        let full_w = body_ui.available_width();
                        if secondary_button(body_ui, "Check Again", !self.busy, full_w, &palette)
                            .clicked()
                        {
                            trigger_refresh = true;
                        }
                    }
                    Some(entry) => {
                        if !self.hide_form_until_unlocked {
                            let (title, detail) = match &entry.probe {
                                DriveProbeState::NoSgDevice => (
                                    "SCSI Generic Driver Unavailable",
                                    "No /dev/sg* node was found for this drive. Ensure the Linux 'sg' kernel driver is loaded (sudo modprobe sg) and click Refresh.",
                                ),
                                _ => (
                                    "Unsupported Drive Security State",
                                    "This drive reported an unexpected hardware security state. Reconnect the drive and click Refresh.",
                                ),
                            };
                            paint_accent_card(body_ui, palette.info, &palette, |ui| {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 20.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 7.0;
                                        paint_status_icon(ui, StatusIcon::Info, palette.info);
                                        ui.label(
                                            RichText::new(title)
                                                .font(bold_font(13.5))
                                                .color(palette.text_primary),
                                        );
                                    },
                                );
                                ui.add_space(5.0);
                                ui.label(
                                    RichText::new(detail)
                                        .font(regular_font(12.2))
                                        .color(palette.text_secondary),
                                );
                            });
                            body_ui.add_space(14.0);
                            let full_w = body_ui.available_width();
                            if secondary_button(body_ui, "Refresh", !self.busy, full_w, &palette)
                                .clicked()
                            {
                                trigger_refresh = true;
                            }
                        }
                    }
                    None => {
                        paint_accent_card(body_ui, palette.wd_blue, &palette, |ui| {
                            ui.label(
                                RichText::new("Quick Start")
                                    .font(bold_font(12.5))
                                    .color(palette.text_primary),
                            );
                            ui.add_space(6.0);
                            for (num, text) in [
                                ("1", "Connect your WD My Passport or My Book via USB"),
                                ("2", "Enter your hardware password — no sudo required"),
                                ("3", "Volume rescans and mounts directly in Files"),
                            ] {
                                let row_w = ui.available_width();
                                ui.allocate_ui_with_layout(
                                    Vec2::new(row_w, 20.0),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 8.0;
                                        let (num_rect, _) =
                                            ui.allocate_exact_size(Vec2::splat(16.0), Sense::hover());
                                        ui.painter().circle_filled(
                                            num_rect.center(),
                                            8.0_f32,
                                            palette.info_bg,
                                        );
                                        ui.painter().text(
                                            num_rect.center(),
                                            egui::Align2::CENTER_CENTER,
                                            num,
                                            bold_font(10.0),
                                            palette.info,
                                        );
                                        ui.label(
                                            RichText::new(text)
                                                .font(regular_font(12.0))
                                                .color(palette.text_secondary),
                                        );
                                    },
                                );
                                ui.add_space(2.0);
                            }
                        });

                        body_ui.add_space(14.0);
                        let full_w = body_ui.available_width();
                        if primary_wd_button(
                            body_ui,
                            "Scan for WD Drives",
                            Some(ButtonIcon::Scan),
                            !self.busy,
                            full_w,
                            &palette,
                        )
                        .clicked()
                        {
                            trigger_refresh = true;
                        }
                    }
                }

                // === Transient Status / Busy Indicator ===
                body_ui.add_space(10.0);
                if self.busy {
                    let row_w = body_ui.available_width();
                    let spinner_gap = 8.0;
                    let spinner_size = body_ui.spacing().interact_size.y;
                    body_ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = spinner_gap;
                        ui.spinner();
                        ui.vertical(|ui| {
                            ui.set_max_width((row_w - spinner_size - spinner_gap).max(120.0));
                            ui.add(
                                egui::Label::new(
                                    RichText::new(&self.busy_label)
                                        .font(regular_font(12.2))
                                        .color(palette.info),
                                )
                                .wrap(),
                            );
                        });
                    });
                } else if let Some((tone, ref text)) = self.status_banner {
                    let (icon, color) = match tone {
                        StatusTone::Success => (StatusIcon::Check, palette.success),
                        StatusTone::Error => (StatusIcon::Cross, palette.error),
                        StatusTone::Info => (StatusIcon::Info, palette.info),
                    };
                    let row_w = body_ui.available_width();
                    let icon_gap = 6.0;
                    let icon_size = 15.0;
                    body_ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = icon_gap;
                        ui.vertical(|ui| {
                            ui.add_space(1.0);
                            paint_status_icon(ui, icon, color);
                        });
                        ui.vertical(|ui| {
                            ui.set_max_width((row_w - icon_size - icon_gap).max(120.0));
                            ui.add(
                                egui::Label::new(
                                    RichText::new(text).font(bold_font(12.2)).color(color),
                                )
                                .wrap(),
                            );
                        });
                    });
                }
                });

                // === 3. Subtle Footer Bar ===
                let footer_rect = Rect::from_min_max(
                    Pos2::new(window_rect.left(), window_rect.bottom() - footer_h),
                    window_rect.max,
                );
                ui.painter().line_segment(
                    [
                        Pos2::new(footer_rect.left() + 18.0, footer_rect.top()),
                        Pos2::new(footer_rect.right() - 18.0, footer_rect.top()),
                    ],
                    Stroke::new(1.0_f32, palette.divider),
                );
                let mut footer_ui = ui.new_child(
                    egui::UiBuilder::new()
                        .max_rect(footer_rect.shrink2(Vec2::new(18.0, 0.0)))
                        .layout(egui::Layout::left_to_right(egui::Align::Center)),
                );
                footer_ui.label(
                    RichText::new("Non-root hardware unlock  •  SG_IO + UDisks2")
                        .font(regular_font(10.5))
                        .color(palette.text_muted),
                );
                footer_ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("v{VERSION}"))
                            .font(mono_font(10.5))
                            .color(palette.text_muted),
                    );
                });

                // Outer hairline perimeter stroke
                ui.painter().rect_stroke(
                    window_rect,
                    outer_radius,
                    Stroke::new(1.0_f32, palette.window_border),
                    StrokeKind::Inside,
                );
            });

        if self.show_about && about::show_about_dialog(ctx, &palette, &self.app_logo) {
            self.show_about = false;
        }

        if trigger_refresh {
            self.start_refresh(ctx, true);
        } else if cancel_panel {
            self.close_panel(ctx);
            self.status_banner = None;
        } else if open_set_password {
            self.clear_panel_secrets(ctx);
            self.active_panel = ActivePanel::SetPassword;
            self.focus_panel_input_next_frame = true;
            self.status_banner = None;
        } else if open_change_password {
            let existing_hint = self
                .selected_drive()
                .and_then(|e| e.hint())
                .map(str::to_owned);
            self.clear_panel_secrets(ctx);
            self.hint_input = existing_hint.clone().unwrap_or_default();
            self.initial_hint = existing_hint;
            self.active_panel = ActivePanel::ChangePassword;
            self.focus_panel_input_next_frame = true;
            self.status_banner = None;
        } else if open_disable_password {
            self.clear_panel_secrets(ctx);
            self.active_panel = ActivePanel::DisablePassword;
            self.focus_panel_input_next_frame = true;
            self.status_banner = None;
        } else if submit_unlock {
            self.start_unlock(ctx);
        } else if submit_set_password {
            self.start_set_password(ctx);
        } else if submit_change_password {
            self.start_change_password(ctx);
        } else if submit_disable_password {
            self.start_disable_password(ctx);
        } else if submit_rescan {
            self.start_rescan(ctx);
        } else if let Some(part_name) = submit_open_part {
            self.start_open_files(ctx, part_name);
        }

        // Password fields refuse edits past MAX_PASSWORD_BYTES and pastes with line breaks;
        // tell the user why the paste or keystroke had no effect. Check every field so all
        // flags are reset.
        let rejected = [
            &mut self.password,
            &mut self.current_password,
            &mut self.new_password,
            &mut self.confirm_password,
        ]
        .map(SecretInput::take_rejected_edit);
        if let Some(reason) = rejected.into_iter().flatten().next() {
            use crate::secret_input::RejectedEdit;
            let message = match reason {
                RejectedEdit::TooLong => {
                    format!("Password is too long (maximum {MAX_PASSWORD_BYTES} bytes).")
                }
                RejectedEdit::LineBreak => {
                    "Pasted text has more than one line. Paste only the password.".to_string()
                }
            };
            self.status_banner = Some((StatusTone::Error, message));
        }

        self.handle_screenshot_lifecycle(ctx);
    }
}

#[cfg(test)]
mod app_tests;

const APP_ICON_PNG: &[u8] =
    include_bytes!("../../../assets/icons/hicolor/128x128/apps/wd-unlocker.png");

/// Decode the embedded 128x128 RGBA application icon PNG.
fn build_app_icon() -> egui::IconData {
    let mut decoder = png::Decoder::new(std::io::Cursor::new(APP_ICON_PNG));
    decoder.set_transformations(
        png::Transformations::EXPAND | png::Transformations::STRIP_16 | png::Transformations::ALPHA,
    );
    let mut reader = decoder
        .read_info()
        .expect("embedded wd-unlocker icon PNG header should be valid");
    let buf_len = reader
        .output_buffer_size()
        .expect("embedded wd-unlocker icon PNG buffer size should be known");
    let mut rgba = vec![0u8; buf_len];
    let info = reader
        .next_frame(&mut rgba)
        .expect("embedded wd-unlocker icon PNG frame should decode");
    rgba.truncate(info.buffer_size());
    assert_eq!(info.color_type, png::ColorType::Rgba);
    assert_eq!(info.bit_depth, png::BitDepth::Eight);
    assert_eq!(
        rgba.len(),
        (info.width as usize) * (info.height as usize) * 4
    );
    egui::IconData {
        rgba,
        width: info.width,
        height: info.height,
    }
}

pub fn run_gui(opts: GuiOptions) -> Result<(), eframe::Error> {
    let guard = if opts.screenshot_path.is_none() && opts.preview.is_none() {
        match single_instance::acquire() {
            InstanceAcquire::Primary(g) => Some(g),
            InstanceAcquire::AlreadyRunning => {
                return Ok(());
            }
        }
    } else {
        None
    };

    eframe::run_native(
        about::APP_NAME,
        native_options(),
        Box::new(move |cc| Ok(Box::new(WdUnlockerApp::new(cc, opts, guard)))),
    )
}

fn native_options() -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(about::APP_NAME)
            .with_app_id("wd-unlocker")
            .with_inner_size([520.0, 580.0])
            .with_resizable(false)
            .with_decorations(false)
            .with_transparent(true)
            .with_icon(Arc::new(build_app_icon())),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WCAG 2.1 contrast ratio between two opaque colors.
    pub(super) fn contrast_ratio(a: Color32, b: Color32) -> f32 {
        fn luminance(c: Color32) -> f32 {
            let channel = |v: u8| {
                let v = f32::from(v) / 255.0;
                if v <= 0.039_28 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * channel(c.r()) + 0.7152 * channel(c.g()) + 0.0722 * channel(c.b())
        }
        let (hi, lo) = {
            let (la, lb) = (luminance(a), luminance(b));
            if la > lb {
                (la, lb)
            } else {
                (lb, la)
            }
        };
        (hi + 0.05) / (lo + 0.05)
    }

    /// Composite a translucent color over an opaque base the way egui renders it: `Color32`
    /// stores channels premultiplied (in linear space, by `from_rgba_unmultiplied`), and the
    /// glow renderer blends them in gamma space, giving `stored + base * (1 - alpha)`.
    pub(super) fn composite_over(top: Color32, base: Color32) -> Color32 {
        let alpha = f32::from(top.a()) / 255.0;
        let mix = |t: u8, u: u8| {
            (f32::from(t) + f32::from(u) * (1.0 - alpha))
                .round()
                .min(255.0) as u8
        };
        Color32::from_rgb(
            mix(top.r(), base.r()),
            mix(top.g(), base.g()),
            mix(top.b(), base.b()),
        )
    }

    #[test]
    fn status_colors_meet_wcag_aa_on_pills_and_backgrounds() {
        for dark in [false, true] {
            let p = WdPalette::for_mode(dark);
            for (name, fg, tint) in [
                ("success", p.success, p.success_bg),
                ("warn", p.warn, p.warn_bg),
                ("error", p.error, p.error_bg),
                ("info", p.info, p.info_bg),
            ] {
                // Status pills draw the color on its tint over a card; banners draw it on the
                // window background.
                for (surface_name, surface) in [
                    ("pill", composite_over(tint, p.card_bg)),
                    ("card_bg", p.card_bg),
                    ("bg", p.bg),
                ] {
                    let ratio = contrast_ratio(fg, surface);
                    assert!(
                        ratio >= 4.5,
                        "{name} on {surface_name} (dark={dark}) is {ratio:.2}:1, below 4.5:1"
                    );
                }
            }
        }
    }

    #[test]
    fn palette_text_meets_wcag_aa_contrast_on_every_surface() {
        for dark in [false, true] {
            let p = WdPalette::for_mode(dark);
            let surfaces = [
                ("bg", p.bg),
                ("card_bg", p.card_bg),
                ("chip_bg", p.chip_bg),
                ("recessed_bg", p.recessed_bg),
                ("input_bg", p.input_bg),
                // Disabled secondary buttons draw text_muted on this surface.
                ("secondary_bg", p.secondary_bg),
            ];
            for (text_name, text) in [
                ("text_primary", p.text_primary),
                ("text_secondary", p.text_secondary),
                ("text_muted", p.text_muted),
            ] {
                for (surface_name, surface) in surfaces {
                    let ratio = contrast_ratio(text, surface);
                    assert!(
                        ratio >= 4.5,
                        "{text_name} on {surface_name} (dark={dark}) is {ratio:.2}:1, below 4.5:1"
                    );
                }
            }
        }
    }

    #[test]
    fn app_icon_decodes_clean_rgba() {
        let icon = build_app_icon();
        assert_eq!(icon.width, 128);
        assert_eq!(icon.height, 128);
        assert_eq!(icon.rgba.len(), 128 * 128 * 4);
        // Outer corner outside the squircle should be transparent
        assert_eq!(icon.rgba[3], 0);
        // Center pixel inside the icon should be opaque
        let center_idx = (64 * 128 + 64) * 4;
        assert_eq!(icon.rgba[center_idx + 3], 255);
    }

    #[test]
    fn set_password_intro_warns_that_a_forgotten_password_loses_data() {
        for dark in [false, true] {
            let job = set_password_intro(&WdPalette::for_mode(dark));
            assert!(
                job.text.contains(crate::PASSWORD_LOSS_WARNING),
                "{}",
                job.text
            );
            // The warning is its own bold section, on its own line.
            assert_eq!(job.sections.len(), 2);
            assert_eq!(job.sections[1].format.font_id, bold_font(12.0));
            assert!(job
                .text
                .contains(&format!("\n{}", crate::PASSWORD_LOSS_WARNING)));
        }
    }

    #[test]
    fn password_loss_warning_job_is_the_bold_warning() {
        for dark in [false, true] {
            let job = password_loss_warning_job(&WdPalette::for_mode(dark));
            assert_eq!(job.text, crate::PASSWORD_LOSS_WARNING);
            assert!(job
                .sections
                .iter()
                .all(|section| section.format.font_id == bold_font(12.0)));
        }
    }

    fn in_frame<R>(f: impl FnOnce(&egui::Context) -> R) -> R {
        let ctx = egui::Context::default();
        let mut f = Some(f);
        let mut out = None;
        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            if let Some(f) = f.take() {
                out = Some(f(ctx));
            }
        });
        out.expect("frame ran")
    }

    #[test]
    fn elide_text_to_width_keeps_text_that_fits() {
        in_frame(|ctx| {
            let font = FontId::proportional(12.0);
            let (shown, elided) = elide_text_to_width(ctx, "My Passport", font, 200.0);
            assert_eq!(shown, "My Passport");
            assert!(!elided);
        });
    }

    #[test]
    fn elide_text_to_width_shortens_long_text_with_ellipsis_within_width() {
        in_frame(|ctx| {
            let font = FontId::proportional(12.0);
            let label = "FAMILY_PHOTOS_AND_VIDEOS_ARCHIVE";
            let max_width = text_width(ctx, label, font.clone()) / 2.0;

            let (shown, elided) = elide_text_to_width(ctx, label, font.clone(), max_width);
            assert!(elided);
            let kept = shown
                .strip_suffix('\u{2026}')
                .expect("ends with an ellipsis");
            assert!(!kept.is_empty() && label.starts_with(kept), "{shown}");
            assert!(text_width(ctx, &shown, font) <= max_width + 0.5, "{shown}");
        });
    }

    #[test]
    fn elide_text_to_width_handles_non_positive_width() {
        in_frame(|ctx| {
            let font = FontId::proportional(12.0);
            for max_width in [0.0, -1.0, -250.0, f32::NEG_INFINITY, f32::NAN] {
                let (shown, elided) =
                    elide_text_to_width(ctx, "My Passport", font.clone(), max_width);
                assert!(elided, "{max_width}: {shown:?}");
                assert!(shown.is_empty(), "{max_width}: {shown:?}");
            }
        });
    }

    #[test]
    fn elide_text_to_width_never_exceeds_a_tiny_width() {
        in_frame(|ctx| {
            let font = FontId::proportional(12.0);
            for text in ["W", "WW", "My Passport"] {
                let full_width = text_width(ctx, text, font.clone());
                let mut max_width = 0.0;
                while max_width < full_width {
                    let (shown, _) = elide_text_to_width(ctx, text, font.clone(), max_width);
                    let shown_width = text_width(ctx, &shown, font.clone());
                    // egui itself lets text that just about fits exceed the width by a pixel.
                    assert!(
                        shown_width <= max_width + 1.0,
                        "{text:?} at {max_width}: {shown:?} is {shown_width} wide"
                    );
                    max_width += 0.5;
                }
                assert_eq!(
                    elide_text_to_width(ctx, text, font.clone(), full_width),
                    (text.to_string(), false)
                );
            }
        });
    }

    #[test]
    fn elide_text_to_width_keeps_empty_text() {
        in_frame(|ctx| {
            let font = FontId::proportional(12.0);
            for max_width in [200.0, 0.0, -1.0] {
                assert_eq!(
                    elide_text_to_width(ctx, "", font.clone(), max_width),
                    (String::new(), false),
                    "{max_width}"
                );
            }
        });
    }

    #[test]
    fn elide_text_to_width_trims_whitespace_before_ellipsis() {
        in_frame(|ctx| {
            let font = FontId::proportional(12.0);
            let label = "Foo   Bar Baz";

            // Exactly wide enough for "Foo   …": the cut lands right after the spaces.
            let max_width = text_width(ctx, "Foo   \u{2026}", font.clone());
            assert_eq!(
                elide_text_to_width(ctx, label, font.clone(), max_width),
                ("Foo\u{2026}".to_string(), true)
            );

            let full_width = text_width(ctx, label, font.clone());
            let mut max_width = 0.0;
            while max_width < full_width {
                let (shown, elided) = elide_text_to_width(ctx, label, font.clone(), max_width);
                // Empty if not even the ellipsis fits.
                if elided && !shown.is_empty() {
                    let kept = shown
                        .strip_suffix('\u{2026}')
                        .expect("ends with an ellipsis");
                    assert!(
                        !kept.ends_with(char::is_whitespace),
                        "{max_width}: {shown:?}"
                    );
                }
                max_width += 0.5;
            }
        });
    }

    /// Stand-in for [`action_button_font`]: the `bold` family is only registered by `setup_fonts`.
    fn test_button_font() -> FontId {
        FontId::proportional(13.5)
    }

    fn long_volume_labels() -> [String; 2] {
        [
            "W".repeat(32),
            // 47 characters with spaces.
            "Backup Drive for Projects and Documents 2020-24".to_string(),
        ]
    }

    #[test]
    fn open_in_files_label_elides_long_volume_labels_to_fit_the_button() {
        in_frame(|ctx| {
            let font = test_button_font();
            for label in &long_volume_labels() {
                for open_w in [160.0, 220.0, 280.0, 340.0] {
                    let text_w = action_button_text_width(open_w, true);
                    let (shown, full) = open_in_files_label(ctx, Some(label), open_w, font.clone());
                    assert_eq!(full, Some(format!("Open {label} in Files")), "{open_w}");
                    assert!(
                        shown.starts_with("Open ") && shown.ends_with("\u{2026} in Files"),
                        "{open_w}: {shown:?}"
                    );
                    assert!(
                        text_width(ctx, &shown, font.clone()) <= text_w,
                        "{open_w}: {shown:?}"
                    );
                }
            }
        });
    }

    #[test]
    fn open_in_files_label_keeps_short_labels_whole() {
        in_frame(|ctx| {
            let font = test_button_font();
            assert_eq!(
                open_in_files_label(ctx, Some("My Passport"), 320.0, font.clone()),
                ("Open My Passport in Files".to_string(), None)
            );
            assert_eq!(
                open_in_files_label(ctx, None, 320.0, font),
                ("Open in Files".to_string(), None)
            );
        });
    }

    #[test]
    fn open_in_files_label_omits_the_volume_label_when_there_is_no_room_for_it() {
        in_frame(|ctx| {
            let font = test_button_font();
            let padding_w = 100.0 - action_button_text_width(100.0, true);
            let unnamed_w = padding_w + text_width(ctx, "Open in Files", font.clone());
            for label in ["W", "My Passport"] {
                let full = format!("Open {label} in Files");
                // Room for `Open in Files` and nothing else.
                assert_eq!(
                    open_in_files_label(ctx, Some(label), unnamed_w + 1.0, font.clone()),
                    ("Open in Files".to_string(), Some(full.clone()))
                );
                // From there on, the label never leaves a gap where the name would be.
                let mut open_w = unnamed_w + 1.0;
                while open_w <= padding_w + text_width(ctx, &full, font.clone()) + 1.0 {
                    let (shown, _) = open_in_files_label(ctx, Some(label), open_w, font.clone());
                    assert!(!shown.contains("  "), "{label:?} at {open_w}: {shown:?}");
                    open_w += 0.5;
                }
            }
        });
    }

    /// `filled_action_button` elides labels wider than its text area and adds its own tooltip,
    /// so a composed label that already carries the full-text tooltip must never need that.
    #[test]
    fn open_in_files_label_never_needs_a_second_elision() {
        in_frame(|ctx| {
            let font = test_button_font();
            let [long, spaced] = long_volume_labels();
            for label in ["My Passport", "Foo   Bar", &long, &spaced] {
                let mut open_w = 40.0;
                while open_w <= 480.0 {
                    let text_w = action_button_text_width(open_w, true);
                    let (shown, full) = open_in_files_label(ctx, Some(label), open_w, font.clone());
                    let (_, button_elides) = elide_text_to_width(ctx, &shown, font.clone(), text_w);
                    assert!(
                        !(full.is_some() && button_elides),
                        "{open_w}: {shown:?} gets two tooltips"
                    );
                    if full.is_none() {
                        assert_eq!(shown, format!("Open {label} in Files"), "{open_w}");
                    }
                    open_w += 0.5;
                }
            }
        });
    }

    /// Lays out the Unlocked card's volume summary row (name, FS chip, status) at `row_w` and
    /// returns the row's right edge and the status label's right edge.
    fn layout_volume_summary_row(
        ctx: &egui::Context,
        id: egui::Id,
        row_w: f32,
        name: &str,
        fs_chip: Option<&str>,
        state_txt: &str,
    ) -> (f32, f32) {
        let palette = WdPalette::for_mode(true);
        let name_font = FontId::proportional(12.0);
        let row = Rect::from_min_size(Pos2::ZERO, Vec2::new(row_w, 20.0));
        let mut ui = egui::Ui::new(
            ctx.clone(),
            id,
            egui::UiBuilder::new()
                .max_rect(row)
                .layout(egui::Layout::left_to_right(egui::Align::Center)),
        );
        ui.spacing_mut().item_spacing.x = 6.0;
        let status = volume_summary_row(&mut ui, name, name_font, fs_chip, state_txt, &palette);
        (row.right(), status.rect.right())
    }

    #[test]
    fn volume_summary_name_width_leaves_room_for_fs_chip_and_status() {
        in_frame(|ctx| {
            let mut case = 0;
            for name in &long_volume_labels() {
                for row_w in [200.0, 260.0, 320.0, 380.0] {
                    for fs_chip in [Some("EXFAT"), Some("NTFS"), None] {
                        for state_txt in ["Mounted", "Ready in Files"] {
                            case += 1;
                            let id = egui::Id::new(("volume_summary_row", case));
                            let (row_right, status_right) =
                                layout_volume_summary_row(ctx, id, row_w, name, fs_chip, state_txt);
                            assert!(
                                status_right <= row_right,
                                "{row_w} {fs_chip:?} {state_txt}: {status_right} > {row_right}"
                            );
                        }
                    }
                }
            }
        });
    }

    #[test]
    fn volume_summary_row_omits_the_name_before_it_overflows() {
        in_frame(|ctx| {
            let mut case = 0;
            for fs_chip in [Some("NTFS"), None] {
                // Just the chip and the status, without a name in front of them.
                let gap = 6.0;
                let fixed_w = -volume_summary_name_width(ctx, 0.0, gap, fs_chip, "Mounted") - gap;
                for name in ["W", "My Passport"] {
                    let mut extra = 0.0;
                    while extra < 40.0 {
                        case += 1;
                        let id = egui::Id::new(("narrow_volume_summary_row", case));
                        let row_w = fixed_w + extra;
                        let (row_right, status_right) =
                            layout_volume_summary_row(ctx, id, row_w, name, fs_chip, "Mounted");
                        assert!(
                            status_right <= row_right,
                            "{name:?} {fs_chip:?} +{extra}: {status_right} > {row_right}"
                        );
                        extra += 1.0;
                    }
                }
            }
        });
    }
}
