use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Everything lives under one owner-only root, so tests can redirect it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home {
    root: PathBuf,
}

impl Home {
    /// `ASB_HOME`, else `$XDG_CONFIG_HOME/asb`, else `~/.config/asb`.
    pub fn resolve() -> Home {
        if let Some(explicit) = env::var_os("ASB_HOME") {
            return Home {
                root: PathBuf::from(explicit),
            };
        }
        let base = match env::var_os("XDG_CONFIG_HOME") {
            Some(xdg) if Path::new(&xdg).is_absolute() => PathBuf::from(xdg),
            _ => PathBuf::from(env::var_os("HOME").unwrap_or_default()).join(".config"),
        };
        Home {
            root: base.join("asb"),
        }
    }

    pub fn at(root: impl Into<PathBuf>) -> Home {
        Home { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn vault(&self) -> PathBuf {
        self.root.join("vault.asb")
    }

    pub fn policy(&self) -> PathBuf {
        self.root.join("policy.json")
    }

    pub fn callers(&self) -> PathBuf {
        self.root.join("callers")
    }

    pub fn audit(&self) -> PathBuf {
        self.root.join("audit.log")
    }

    pub fn passphrase_file(&self) -> PathBuf {
        self.root.join("passphrase")
    }

    /// `ASB_SOCKET` overrides the default socket location.
    pub fn socket(&self) -> PathBuf {
        match env::var_os("ASB_SOCKET") {
            Some(explicit) => PathBuf::from(explicit),
            None => self.root.join("daemon.sock"),
        }
    }

    /// Create the root at `0700` if it is missing. Idempotent.
    pub fn ensure(&self) -> std::io::Result<()> {
        fs::create_dir_all(&self.root)?;
        fs::set_permissions(&self.root, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
}
