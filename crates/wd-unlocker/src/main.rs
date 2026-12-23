mod cli;
mod gui;
mod hotplug;
mod secret_input;
mod single_instance;
mod theme;
mod udisks;

#[cfg(test)]
mod residue_tests;

use std::path::PathBuf;
use std::process::ExitCode;

use gui::{GuiOptions, PreviewMode, ThemeOverride};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Shown wherever a hardware password is set or changed: Western Digital hardware encryption
/// offers no way to recover the data (a factory/PSID reset erases it), so a forgotten
/// password means the drive's data is lost.
pub const PASSWORD_LOSS_WARNING: &str =
    "If you forget this password, the data on this drive cannot be recovered. Store it somewhere safe.";

pub fn print_usage() {
    println!(
        "\
wd-unlocker {VERSION} — Unlock Western Digital hardware-encrypted drives on Linux

USAGE:
    wd-unlocker [GUI OPTIONS]                Launch the GUI application
    wd-unlocker list [--json]                List detected WD drives and their lock state
    wd-unlocker status [OPTIONS]             Query hardware encryption status and hint
    wd-unlocker unlock [OPTIONS]             Unlock a locked WD drive and rescan partitions
    wd-unlocker set-password [OPTIONS]       Set a hardware password lock on an unprotected WD drive
    wd-unlocker change-password [OPTIONS]    Change the hardware password on an unlocked WD drive
    wd-unlocker disable-password [OPTIONS]   Remove the hardware password lock on an unlocked WD drive
    wd-unlocker rescan [OPTIONS]             Rescan partition table of an unlocked WD drive

CLI OPTIONS:
    -d, --device <PATH>     Target drive (/dev/sdX or /dev/sgN)
        --hint <TEXT>       Optional password hint (set-password/change-password; max 101 UTF-16 units)
        --clear-hint        Remove the stored password hint (for change-password)
        --password-stdin    Read password from stdin (for unlock/set-password/disable-password)
        --passwords-stdin   Read current and new passwords as two lines from stdin (change-password)
        --json              Emit machine-readable JSON output (for list/status)

GUI OPTIONS:
        --theme <dark|light>                 Override system light/dark theme
        --screenshot <FILE.png>              Capture a PNG screenshot of the window and exit
        --preview <{}>
                                             Render a preview state (useful with --screenshot)

    -h, --help              Print this help message
    -V, --version           Print version information",
        preview_state_names("|")
    );
}

/// Every `--preview` state, in the order the usage text and error messages list them.
const PREVIEW_STATES: [(&str, PreviewMode); 12] = [
    ("locked", PreviewMode::Locked),
    ("locked-filled", PreviewMode::LockedFilled),
    ("locked-error", PreviewMode::LockedError),
    ("unlocked", PreviewMode::Unlocked),
    ("unlocked-warning", PreviewMode::UnlockedWarning),
    ("nolock", PreviewMode::NoLock),
    ("set-password", PreviewMode::SetPassword),
    ("change-password", PreviewMode::ChangePassword),
    ("disable-password", PreviewMode::DisablePassword),
    ("blocked", PreviewMode::Blocked),
    ("empty", PreviewMode::Empty),
    ("about", PreviewMode::About),
];

fn preview_state_names(separator: &str) -> String {
    PREVIEW_STATES.map(|(name, _)| name).join(separator)
}

fn parse_gui_options(args: &[String]) -> Result<GuiOptions, String> {
    let mut opts = GuiOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--screenshot" => {
                i += 1;
                if i >= args.len() {
                    return Err("--screenshot requires an output PNG file path".to_string());
                }
                opts.screenshot_path = Some(PathBuf::from(&args[i]));
            }
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "--preview" => {
                i += 1;
                let Some(state) = args.get(i) else {
                    return Err(format!(
                        "--preview requires a state: {}",
                        preview_state_names(", ")
                    ));
                };
                let mode = PREVIEW_STATES
                    .iter()
                    .find(|(name, _)| name == state)
                    .map(|(_, mode)| *mode)
                    .ok_or_else(|| {
                        format!(
                            "unknown --preview state '{state}' (expected one of: {})",
                            preview_state_names(", ")
                        )
                    })?;
                opts.preview = Some(mode);
            }
            "--theme" => {
                i += 1;
                if i >= args.len() {
                    return Err("--theme requires 'dark' or 'light'".to_string());
                }
                opts.theme = Some(match args[i].as_str() {
                    "dark" => ThemeOverride::Dark,
                    "light" => ThemeOverride::Light,
                    other => {
                        return Err(format!(
                            "unknown --theme '{other}' (expected dark or light)"
                        ));
                    }
                });
            }
            other => return Err(format!("unknown command or option: {other}")),
        }
        i += 1;
    }
    Ok(opts)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return match gui::run_gui(GuiOptions::default()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("Error launching GUI: {e}");
                ExitCode::FAILURE
            }
        };
    }

    match args[0].as_str() {
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        "-V" | "--version" => {
            println!("wd-unlocker {VERSION}");
            ExitCode::SUCCESS
        }
        "list" | "status" | "unlock" | "set-password" | "change-password" | "disable-password"
        | "rescan" => cli::run_cli(&args),
        _ => match parse_gui_options(&args) {
            Ok(opts) => match gui::run_gui(opts) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("Error launching GUI: {e}");
                    ExitCode::FAILURE
                }
            },
            Err(msg) => {
                eprintln!("Error: {msg}\n");
                print_usage();
                ExitCode::from(2)
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<GuiOptions, String> {
        parse_gui_options(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn preview_accepts_every_listed_state() {
        for (name, mode) in PREVIEW_STATES {
            assert_eq!(parse(&["--preview", name]).unwrap().preview, Some(mode));
        }
    }

    #[test]
    fn preview_errors_name_every_state() {
        for args in [&["--preview"][..], &["--preview", "nope"][..]] {
            let error = parse(args).expect_err("should be rejected");
            let (_, listed) = error.split_once(": ").unwrap();
            let listed: Vec<&str> = listed.trim_end_matches(')').split(", ").collect();
            assert_eq!(listed, PREVIEW_STATES.map(|(name, _)| name), "{error}");
        }
    }
}
