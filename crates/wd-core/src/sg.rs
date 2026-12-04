use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use libc::{c_int, c_uchar, c_uint, c_ushort};

use crate::protocol::{ProtocolError, ScsiSense, ScsiTransport};

pub const SG_IO: libc::Ioctl = 0x2285;
pub const SG_DXFER_TO_DEV: c_int = -2;
pub const SG_DXFER_FROM_DEV: c_int = -3;
pub const SG_INFO_OK_MASK: c_uint = 0x1;
pub const SG_INFO_OK: c_uint = 0x0;
pub const SCSI_CHECK_CONDITION: u8 = 0x02;
pub const DRIVER_SENSE: u16 = 0x08;
pub const SG_MAJOR: u32 = 21;
pub const DEFAULT_TIMEOUT_MS: c_uint = 10_000;

/// Matches `struct sg_io_hdr` in `/usr/include/scsi/sg.h`.
#[repr(C)]
pub struct SgIoHdr {
    pub interface_id: c_int,
    pub dxfer_direction: c_int,
    pub cmd_len: c_uchar,
    pub mx_sb_len: c_uchar,
    pub iovec_count: c_ushort,
    pub dxfer_len: c_uint,
    pub dxferp: *mut c_void,
    pub cmdp: *const c_uchar,
    pub sbp: *mut c_uchar,
    pub timeout: c_uint,
    pub flags: c_uint,
    pub pack_id: c_int,
    pub usr_ptr: *mut c_void,
    pub status: c_uchar,
    pub masked_status: c_uchar,
    pub msg_status: c_uchar,
    pub sb_len_wr: c_uchar,
    pub host_status: c_ushort,
    pub driver_status: c_ushort,
    pub resid: c_int,
    pub duration: c_uint,
    pub info: c_uint,
}

/// Validate that a device path strictly matches `/dev/sg<digits>` and return the `sgN` name.
pub fn validate_sg_path(path: &str) -> Result<String, ProtocolError> {
    let Some(suffix) = path.strip_prefix("/dev/sg") else {
        return Err(ProtocolError::InvalidDevice(format!(
            "expected /dev/sg<N>, got '{path}'"
        )));
    };
    if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProtocolError::InvalidDevice(format!(
            "expected /dev/sg<N>, got '{path}'"
        )));
    }
    Ok(format!("sg{suffix}"))
}

/// Validate via sysfs that `sg_name` belongs to a Western Digital SCSI direct-access disk.
pub fn validate_wd_sg_sysfs(sys_root: &Path, sg_name: &str) -> Result<(), ProtocolError> {
    let device_dir = sys_root
        .join("class")
        .join("scsi_generic")
        .join(sg_name)
        .join("device");

    if !device_dir.exists() {
        return Err(ProtocolError::DeviceNotFound(format!("/dev/{sg_name}")));
    }

    let scsi_type = fs::read_to_string(device_dir.join("type"))
        .map_err(|_| ProtocolError::InvalidDevice(format!("/dev/{sg_name}: missing SCSI type")))?;
    if scsi_type.trim() != "0" {
        return Err(ProtocolError::InvalidDevice(format!(
            "/dev/{sg_name}: not a SCSI disk (type={})",
            scsi_type.trim()
        )));
    }

    let vendor = fs::read_to_string(device_dir.join("vendor"))
        .map_err(|_| ProtocolError::InvalidDevice(format!("/dev/{sg_name}: missing SCSI vendor")))?;
    if vendor.trim() != "WD" {
        return Err(ProtocolError::InvalidDevice(format!(
            "/dev/{sg_name}: vendor '{}' is not WD",
            vendor.trim()
        )));
    }

    // If the device is USB-attached, also confirm USB vendor ID 1058 (Western Digital).
    if let Ok(canon) = fs::canonicalize(&device_dir) {
        let mut cur = canon.as_path();
        while let Some(parent) = cur.parent() {
            let vid_path = parent.join("idVendor");
            if vid_path.exists() {
                let vid = fs::read_to_string(&vid_path).unwrap_or_default();
                if !vid.trim().eq_ignore_ascii_case("1058") {
                    return Err(ProtocolError::InvalidDevice(format!(
                        "/dev/{sg_name}: USB vendor '{}' is not Western Digital (1058)",
                        vid.trim()
                    )));
                }
                break;
            }
            cur = parent;
        }
    }

    Ok(())
}

pub fn parse_sense(buf: &[u8]) -> Option<ScsiSense> {
    if buf.is_empty() {
        return None;
    }
    let resp_code = buf[0] & 0x7F;
    match resp_code {
        // Fixed format sense data
        0x70 | 0x71 if buf.len() >= 14 => Some(ScsiSense {
            sense_key: buf[2] & 0x0F,
            asc: buf[12],
            ascq: buf[13],
        }),
        // Descriptor format sense data
        0x72 | 0x73 if buf.len() >= 4 => Some(ScsiSense {
            sense_key: buf[1] & 0x0F,
            asc: buf[2],
            ascq: buf[3],
        }),
        _ => None,
    }
}

pub struct SgDevice {
    file: File,
    path: String,
}

impl SgDevice {
    pub fn open_wd_sg(path: &str) -> Result<Self, ProtocolError> {
        let sg_name = validate_sg_path(path)?;
        validate_wd_sg_sysfs(Path::new("/sys"), &sg_name)?;

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|e| match e.kind() {
                ErrorKind::PermissionDenied => ProtocolError::PermissionDeniedOpen(path.to_string()),
                ErrorKind::NotFound => ProtocolError::DeviceNotFound(path.to_string()),
                _ => ProtocolError::Io(e),
            })?;

        // Verify the opened fd is a character device with Linux SCSI generic major number 21.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstat(file.as_raw_fd(), &mut st) };
        if rc != 0 {
            return Err(ProtocolError::Io(io::Error::last_os_error()));
        }
        let is_chr = (st.st_mode & libc::S_IFMT) == libc::S_IFCHR;
        let major = libc::major(st.st_rdev);
        if !is_chr || major != SG_MAJOR {
            return Err(ProtocolError::InvalidDevice(format!(
                "{path}: not a SCSI generic char device (major={major})"
            )));
        }

        Ok(Self {
            file,
            path: path.to_string(),
        })
    }

    fn execute_once(
        &self,
        direction: c_int,
        cdb: &[u8],
        data_ptr: *mut c_void,
        data_len: usize,
    ) -> Result<usize, ProtocolError> {
        let mut sense_buf = [0u8; 32];
        let mut hdr = SgIoHdr {
            interface_id: b'S' as c_int,
            dxfer_direction: direction,
            cmd_len: cdb.len() as c_uchar,
            mx_sb_len: sense_buf.len() as c_uchar,
            iovec_count: 0,
            dxfer_len: data_len as c_uint,
            dxferp: data_ptr,
            cmdp: cdb.as_ptr(),
            sbp: sense_buf.as_mut_ptr(),
            timeout: DEFAULT_TIMEOUT_MS,
            flags: 0,
            pack_id: 0,
            usr_ptr: std::ptr::null_mut(),
            status: 0,
            masked_status: 0,
            msg_status: 0,
            sb_len_wr: 0,
            host_status: 0,
            driver_status: 0,
            resid: 0,
            duration: 0,
            info: 0,
        };

        let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), SG_IO, &mut hdr) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return Err(match err.raw_os_error() {
                Some(libc::EPERM) => ProtocolError::PermissionDeniedRawIo(self.path.clone()),
                Some(libc::EACCES) => ProtocolError::PermissionDeniedOpen(self.path.clone()),
                Some(libc::ENODEV | libc::ENOENT) => {
                    ProtocolError::DeviceNotFound(self.path.clone())
                }
                _ => ProtocolError::Io(err),
            });
        }

        let ok = (hdr.info & SG_INFO_OK_MASK) == SG_INFO_OK
            && hdr.status == 0
            && hdr.host_status == 0
            && hdr.driver_status == 0;

        if !ok {
            if hdr.status == SCSI_CHECK_CONDITION || (hdr.driver_status & DRIVER_SENSE) != 0 {
                let written = (hdr.sb_len_wr as usize).min(sense_buf.len());
                let sense = parse_sense(&sense_buf[..written]);
                return Err(ProtocolError::ScsiCheckCondition {
                    status: hdr.status,
                    sense,
                });
            }
            return Err(ProtocolError::ScsiTransportError {
                status: hdr.status,
                host_status: hdr.host_status,
                driver_status: hdr.driver_status,
            });
        }

        let resid = hdr.resid.max(0) as usize;
        Ok(data_len.saturating_sub(resid))
    }

    fn execute_with_ua_retry(
        &self,
        direction: c_int,
        cdb: &[u8],
        data_ptr: *mut c_void,
        data_len: usize,
    ) -> Result<usize, ProtocolError> {
        match self.execute_once(direction, cdb, data_ptr, data_len) {
            Err(ProtocolError::ScsiCheckCondition {
                sense: Some(ScsiSense { sense_key: 0x06, .. }),
                ..
            }) => {
                // Unit Attention (0x06) means the command was not executed; retry once.
                self.execute_once(direction, cdb, data_ptr, data_len)
            }
            other => other,
        }
    }
}

impl ScsiTransport for SgDevice {
    fn scsi_read(&mut self, cdb: &[u8], buf: &mut [u8]) -> Result<usize, ProtocolError> {
        self.execute_with_ua_retry(
            SG_DXFER_FROM_DEV,
            cdb,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len(),
        )
    }

    fn scsi_write(&mut self, cdb: &[u8], data: &[u8]) -> Result<(), ProtocolError> {
        self.execute_with_ua_retry(
            SG_DXFER_TO_DEV,
            cdb,
            data.as_ptr() as *mut c_void,
            data.len(),
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn sg_io_hdr_size_matches_linux_64bit_abi() {
        assert_eq!(std::mem::size_of::<SgIoHdr>(), 88);
    }

    #[test]
    fn validate_sg_path_accepts_and_rejects() {
        assert_eq!(validate_sg_path("/dev/sg0").unwrap(), "sg0");
        assert_eq!(validate_sg_path("/dev/sg12").unwrap(), "sg12");

        for bad in [
            "",
            "/dev/sda",
            "/dev/sg",
            "/dev/sg0/../sda",
            "/tmp/sg0",
            "/dev/sgabc",
            "/dev/sg0 ",
            "sg0",
        ] {
            assert!(
                matches!(validate_sg_path(bad), Err(ProtocolError::InvalidDevice(_))),
                "expected InvalidDevice for '{bad}'"
            );
        }
    }

    #[test]
    fn parse_sense_fixed_and_descriptor_formats() {
        let mut fixed = [0u8; 18];
        fixed[0] = 0x70;
        fixed[2] = 0x05;
        fixed[12] = 0x26;
        fixed[13] = 0x02;
        assert_eq!(
            parse_sense(&fixed),
            Some(ScsiSense {
                sense_key: 0x05,
                asc: 0x26,
                ascq: 0x02,
            })
        );

        let desc = [0x72, 0x06, 0x28, 0x00];
        assert_eq!(
            parse_sense(&desc),
            Some(ScsiSense {
                sense_key: 0x06,
                asc: 0x28,
                ascq: 0x00,
            })
        );

        assert_eq!(parse_sense(&[]), None);
        assert_eq!(parse_sense(&[0x70, 0x00]), None);
    }
}
