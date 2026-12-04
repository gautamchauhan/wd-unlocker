use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub enum InstanceAcquire {
    Primary(SingleInstanceGuard),
    AlreadyRunning,
}

pub struct SingleInstanceGuard {
    _lock_file: Option<File>,
    sock_path: Option<PathBuf>,
    listener: Option<UnixListener>,
}

impl SingleInstanceGuard {
    /// Spawn a background daemon thread that invokes `on_activate` whenever a
    /// secondary launch signals this running instance.
    pub fn spawn_listener(&mut self, on_activate: impl Fn() + Send + 'static) {
        let Some(listener) = self.listener.take() else {
            return;
        };
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf) {
                    if let Ok(msg) = std::str::from_utf8(&buf[..n]) {
                        if msg.trim() == "ACTIVATE" {
                            on_activate();
                        }
                    }
                }
            }
        });
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if let Some(ref sock_path) = self.sock_path {
            let _ = fs::remove_file(sock_path);
        }
    }
}

fn verify_private_dir(dir: &Path, uid: u32) -> bool {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    meta.file_type().is_dir() && meta.uid() == uid && (meta.mode() & 0o077) == 0
}

fn ensure_private_runtime_dir(uid: u32) -> Option<PathBuf> {
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(dir.trim());
        if !p.as_os_str().is_empty() && verify_private_dir(&p, uid) {
            return Some(p);
        }
    }

    // Fallback to a private 0o700 per-user directory inside /tmp (verified not a symlink,
    // owned by uid, and not group/world accessible).
    let fallback = PathBuf::from(format!("/tmp/wd-unlocker-{uid}"));
    if !fallback.exists() {
        let _ = fs::DirBuilder::new()
            .mode(0o700)
            .create(&fallback);
    }
    if verify_private_dir(&fallback, uid) {
        Some(fallback)
    } else {
        None
    }
}

fn no_lock_guard() -> InstanceAcquire {
    InstanceAcquire::Primary(SingleInstanceGuard {
        _lock_file: None,
        sock_path: None,
        listener: None,
    })
}

pub fn acquire() -> InstanceAcquire {
    let uid = unsafe { libc::geteuid() };
    let Some(dir) = ensure_private_runtime_dir(uid) else {
        return no_lock_guard();
    };
    acquire_in(&dir, uid)
}

pub fn acquire_in(dir: &Path, uid: u32) -> InstanceAcquire {
    let lock_path = dir.join(format!("wd-unlocker-{uid}.lock"));
    let sock_path = dir.join(format!("wd-unlocker-{uid}.sock"));

    let Ok(lock_file) = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)
    else {
        return no_lock_guard();
    };

    // Confirm the lock file is a regular file owned by this user.
    let Ok(meta) = lock_file.metadata() else {
        return no_lock_guard();
    };
    if !meta.file_type().is_file() || meta.uid() != uid {
        return no_lock_guard();
    }

    loop {
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EWOULDBLOCK) => {
                if let Ok(mut stream) = UnixStream::connect(&sock_path) {
                    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                    let _ = stream.write_all(b"ACTIVATE\n");
                    let _ = stream.flush();
                }
                return InstanceAcquire::AlreadyRunning;
            }
            _ => {
                // Unexpected flock error: do not unlink or overwrite another instance's socket.
                return no_lock_guard();
            }
        }
    }

    let _ = fs::remove_file(&sock_path);
    match UnixListener::bind(&sock_path) {
        Ok(listener) => {
            let _ = fs::set_permissions(&sock_path, Permissions::from_mode(0o600));
            InstanceAcquire::Primary(SingleInstanceGuard {
                _lock_file: Some(lock_file),
                sock_path: Some(sock_path),
                listener: Some(listener),
            })
        }
        Err(_) => InstanceAcquire::Primary(SingleInstanceGuard {
            _lock_file: Some(lock_file),
            sock_path: None,
            listener: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn single_instance_blocks_second_acquire_and_notifies_primary() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wd_unlocker_si_{}_{nanos}",
            std::process::id()
        ));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let uid = unsafe { libc::geteuid() };

        let mut primary = match acquire_in(&dir, uid) {
            InstanceAcquire::Primary(g) => g,
            InstanceAcquire::AlreadyRunning => panic!("first acquire should be primary"),
        };

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        primary.spawn_listener(move || {
            hits_clone.fetch_add(1, Ordering::SeqCst);
        });

        // Second acquire must report AlreadyRunning and notify the primary.
        assert!(matches!(
            acquire_in(&dir, uid),
            InstanceAcquire::AlreadyRunning
        ));

        for _ in 0..20 {
            if hits.load(Ordering::SeqCst) > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Dropping the primary releases the lock for a future instance.
        drop(primary);
        assert!(matches!(
            acquire_in(&dir, uid),
            InstanceAcquire::Primary(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
