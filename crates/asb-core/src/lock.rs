use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

use crate::error::{AsbError, Result};

/// Directory lock for vault read-modify-write.
///
/// A lock is never stolen by age or PID: a crashed owner needs manual removal,
/// which is better than two writers overwriting each other. The `Drop` removes
/// the directory on every path, including a panic.
pub struct DirLock {
    path: PathBuf,
}

impl DirLock {
    pub fn acquire(path: impl AsRef<Path>, timeout: Duration) -> Result<DirLock> {
        let path = path.as_ref().to_path_buf();
        let started = Instant::now();
        loop {
            match fs::create_dir(&path) {
                Ok(()) => {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
                    return Ok(DirLock { path });
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if started.elapsed() >= timeout {
                        return Err(AsbError::Invalid("vault busy; retry later".into()));
                    }
                    sleep(Duration::from_millis(20));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.path);
    }
}
