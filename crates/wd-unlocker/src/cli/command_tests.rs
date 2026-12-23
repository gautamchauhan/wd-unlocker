//! Runs the CLI's password commands from their arguments to the request for the helper.
//!
//! Test builds of the CLI use what [`fake`] has in place of the real thing: the check which drive
//! is attached, stdin, and the four password operations. Everything else is real, including the
//! search for drives, `probe_drive`, udisks, and the terminal prompt. So a command must be run on
//! [`DEVICE`], which does not exist, and read its passwords from stdin.

use std::process::ExitCode;

use super::{run_cli, ErrorKind, TargetDevice};
use fake::{ATTACH_IDS, SENT};

const DEVICE: &str = "/dev/sg4000000";

pub(super) mod fake {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::io::{self, Read};

    use wd_core::ipc::HelperError;
    use wd_core::protocol::{
        ChangePasswordOutcome, DisablePasswordOutcome, HintUpdate, SetPasswordOutcome,
        UnlockOutcome,
    };
    use zeroize::Zeroizing;

    thread_local! {
        /// Which drive is behind the device each time the CLI looks.
        pub static ATTACH_IDS: RefCell<VecDeque<Option<&'static str>>> = RefCell::default();
        /// The requests the helper got.
        pub static SENT: RefCell<Vec<String>> = RefCell::default();
    }

    pub fn sg_attach_id(sg_device: &str) -> Option<String> {
        assert_eq!(sg_device, super::DEVICE);
        ATTACH_IDS
            .with_borrow_mut(VecDeque::pop_front)
            .expect("the CLI looked more often than expected")
            .map(str::to_string)
    }

    pub struct UnbufferedStdin(&'static [u8]);

    impl UnbufferedStdin {
        pub fn open() -> Self {
            let looks_left = ATTACH_IDS.with_borrow(VecDeque::len);
            assert_eq!(looks_left, 1, "the drive was not chosen before the prompt");
            Self(b"first\nsecond")
        }
    }

    impl Read for UnbufferedStdin {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.0.read(buf)
        }
    }

    fn sent(request: String) {
        SENT.with_borrow_mut(|sent| sent.push(request));
    }

    pub fn unlock_drive(
        sg_device: &str,
        password: Zeroizing<String>,
    ) -> Result<UnlockOutcome, HelperError> {
        sent(format!("unlock {sg_device} {:?}", *password));
        Ok(UnlockOutcome::Unlocked)
    }

    pub fn set_drive_password(
        sg_device: &str,
        new_password: Zeroizing<String>,
        hint: Option<String>,
    ) -> Result<SetPasswordOutcome, HelperError> {
        sent(format!("set {sg_device} {:?} {hint:?}", *new_password));
        Ok(SetPasswordOutcome::PasswordSet)
    }

    pub fn change_drive_password(
        sg_device: &str,
        current_password: Zeroizing<String>,
        new_password: Zeroizing<String>,
        hint_update: HintUpdate,
    ) -> Result<ChangePasswordOutcome, HelperError> {
        sent(format!(
            "change {sg_device} {:?} {:?} {hint_update:?}",
            *current_password, *new_password
        ));
        Ok(ChangePasswordOutcome { hint_warning: None })
    }

    pub fn disable_drive_password(
        sg_device: &str,
        current_password: Zeroizing<String>,
    ) -> Result<DisablePasswordOutcome, HelperError> {
        sent(format!("disable {sg_device} {:?}", *current_password));
        Ok(DisablePasswordOutcome::Disabled { hint_warning: None })
    }
}

/// Runs a command while the device belongs to the drives in `attach_ids`: first when the command
/// chooses its drive, then after it has read the password. Returns its exit code and the requests
/// to the helper.
fn run(command: &[&str], attach_ids: [Option<&'static str>; 2]) -> (ExitCode, Vec<String>) {
    ATTACH_IDS.set(attach_ids.into());
    SENT.take();
    let mut args = vec![command[0], "--device", DEVICE];
    args.extend(&command[1..]);
    let exit_code = run_cli(&args.into_iter().map(str::to_string).collect::<Vec<_>>());
    (exit_code, SENT.take())
}

const SAME_DRIVE: [Option<&str>; 2] = [Some("7"), Some("7")];

/// The cases in which no password may be sent, and what the user is told.
const REFUSED: [([Option<&str>; 2], &str); 4] = [
    ([Some("7"), Some("8")], "changed while"),
    ([Some("7"), None], "changed while"),
    ([None, Some("7")], "not a connected USB drive"),
    ([None, None], "not a connected USB drive"),
];

#[test]
fn password_commands_send_the_password_only_to_the_drive_they_chose() {
    for (command, request) in [
        (
            &["unlock", "--password-stdin"][..],
            r#"unlock /dev/sg4000000 "first\nsecond""#,
        ),
        (
            &["set-password", "--password-stdin", "--hint", "a hint"],
            r#"set /dev/sg4000000 "first\nsecond" Some("a hint")"#,
        ),
        (
            &["change-password", "--passwords-stdin"],
            r#"change /dev/sg4000000 "first" "second" Keep"#,
        ),
        (
            &["disable-password", "--password-stdin"],
            r#"disable /dev/sg4000000 "first\nsecond""#,
        ),
    ] {
        let (exit_code, sent) = run(command, SAME_DRIVE);
        assert_eq!(sent, [request]);
        assert_eq!(exit_code, ExitCode::SUCCESS, "{command:?}");

        for (attach_ids, _) in REFUSED {
            let (exit_code, sent) = run(command, attach_ids);
            assert!(sent.is_empty(), "{command:?} {attach_ids:?}: {sent:?}");
            assert_eq!(exit_code, ExitCode::FAILURE, "{command:?} {attach_ids:?}");
        }
    }
}

#[test]
fn a_refusal_says_why_the_password_was_not_sent() {
    for (attach_ids, reason) in REFUSED {
        ATTACH_IDS.set(attach_ids.into());
        let target = TargetDevice::new(DEVICE.to_string(), None);
        let err = target.send_password(|_| Ok(())).unwrap_err();
        // Another kind could add a hint to run install.sh, which would not help here.
        assert_eq!(err.kind, ErrorKind::DeviceNotFound);
        assert!(err.message.contains(reason), "{attach_ids:?}: {err:?}");
        assert!(err.message.contains("password was not sent"), "{err:?}");
    }
}
