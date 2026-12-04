use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub enum InstanceAcquire {
    Primary(SingleInstanceGuard),
    AlreadyRunning,
}

pub struct SingleInstanceGuard {
    _lock_file: File,
    sock_path: PathBuf,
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
        let _ = fs::remove_file(&self.sock_path);
    }
}

fn runtime_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(dir.trim());
        if !p.as_os_str().is_empty() && p.is_dir() {
            return p;
        }
    }
    PathBuf::from("/tmp")
}

pub fn acquire() -> InstanceAcquire {
    let dir = runtime_dir();
    let uid = unsafe { libc::geteuid() };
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
        .open(&lock_path)
    else {
        // If we cannot open the lock file at all, still let the app run.
        let dummy = OpenOptions::new()
            .read(true)
            .open("/dev/null")
            .expect("open /dev/null");
        return InstanceAcquire::Primary(SingleInstanceGuard {
            _lock_file: dummy,
            sock_path,
            listener: None,
        });
    };

    let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            if let Ok(mut stream) = UnixStream::connect(&sock_path) {
                let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                let _ = stream.write_all(b"ACTIVATE\n");
                let _ = stream.flush();
            }
            return InstanceAcquire::AlreadyRunning;
        }
    }

    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).ok();
    if listener.is_some() {
        let _ = fs::set_permissions(&sock_path, Permissions::from_mode(0o600));
    }

    InstanceAcquire::Primary(SingleInstanceGuard {
        _lock_file: lock_file,
        sock_path,
        listener,
    })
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
        fs::create_dir_all(&dir).unwrap();

        let mut primary = match acquire_in(&dir, 1000) {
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
            acquire_in(&dir, 1000),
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
            acquire_in(&dir, 1000),
            InstanceAcquire::Primary(_)
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
