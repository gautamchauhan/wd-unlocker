//! Runs whole CLI commands. Test builds of the CLI use the functions in [`fake`] in place of
//! those that read sysfs or stdin or run the helper.

use super::run_cli;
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
/// chooses its drive, then after it has read the password. Returns the requests to the helper.
fn run(command: &[&str], attach_ids: [Option<&'static str>; 2]) -> Vec<String> {
    ATTACH_IDS.set(attach_ids.into());
    SENT.take();
    let mut args = vec![command[0], "--device", DEVICE];
    args.extend(&command[1..]);
    run_cli(&args.into_iter().map(str::to_string).collect::<Vec<_>>());
    SENT.take()
}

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
        let same_drive = [Some("7"), Some("7")];
        assert_eq!(run(command, same_drive), [request]);

        for (what, attach_ids) in [
            ("another drive", [Some("7"), Some("8")]),
            ("no drive any more", [Some("7"), None]),
            ("no drive at first", [None, Some("7")]),
            ("no drive at all", [None, None]),
        ] {
            let sent = run(command, attach_ids);
            assert!(sent.is_empty(), "{command:?} with {what}: {sent:?}");
        }
    }
}
