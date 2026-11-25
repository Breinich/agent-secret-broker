use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::config::Home;
use crate::error::{AsbError, Result};

pub const KEYRING_SERVICE: &str = "agent-secret-broker";
pub const KEYRING_ACCOUNT: &str = "vault";

/// Where the passphrase came from. Logged by `asb init`/`asb status`, never the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Stdin,
    EnvFile,
    Keyring,
    PassphraseFile,
}

impl Source {
    pub fn label(self) -> &'static str {
        match self {
            Source::Stdin => "--passphrase-stdin",
            Source::EnvFile => "ASB_PASSPHRASE_FILE",
            Source::Keyring => "desktop keyring",
            Source::PassphraseFile => "passphrase file",
        }
    }
}

#[derive(Debug)]
pub struct Passphrase {
    pub value: Zeroizing<String>,
    pub source: Source,
}

fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>> {
    let metadata = fs::metadata(path).map_err(|_| {
        AsbError::PassphraseUnavailable(format!("passphrase file not found: {}", path.display()))
    })?;
    let mode = metadata.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(AsbError::PassphraseUnavailable(format!(
            "passphrase file {} is mode {mode:o}; it must not be readable by group or others (chmod 600)",
            path.display()
        )));
    }
    let text = fs::read_to_string(path)?;
    let value = text.lines().next().unwrap_or("").trim().to_string();
    if value.is_empty() {
        return Err(AsbError::PassphraseUnavailable(format!(
            "passphrase file is empty: {}",
            path.display()
        )));
    }
    Ok(Zeroizing::new(value))
}

/// `secret-tool lookup`, if a keyring is reachable. Any failure means "no keyring".
pub fn keyring_lookup() -> Option<Zeroizing<String>> {
    let output = Command::new("secret-tool")
        .args([
            "lookup",
            "service",
            KEYRING_SERVICE,
            "account",
            KEYRING_ACCOUNT,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?.trim().to_string();
    (!value.is_empty()).then(|| Zeroizing::new(value))
}

/// Precedence, first match wins:
///   1. `--passphrase-stdin`
///   2. `ASB_PASSPHRASE_FILE`
///   3. the desktop keyring via `secret-tool`
///   4. `<ASB_HOME>/passphrase`
pub fn load(home: &Home, stdin_value: Option<String>) -> Result<Passphrase> {
    if let Some(value) = stdin_value {
        let value = Zeroizing::new(value.lines().next().unwrap_or("").trim().to_string());
        if value.is_empty() {
            return Err(AsbError::PassphraseUnavailable(
                "the passphrase on stdin is empty".into(),
            ));
        }
        return Ok(Passphrase {
            value,
            source: Source::Stdin,
        });
    }
    if let Some(path) = std::env::var_os("ASB_PASSPHRASE_FILE") {
        let value = read_passphrase_file(Path::new(&path))?;
        return Ok(Passphrase {
            value,
            source: Source::EnvFile,
        });
    }
    if let Some(value) = keyring_lookup() {
        return Ok(Passphrase {
            value,
            source: Source::Keyring,
        });
    }
    let fallback = home.passphrase_file();
    if fallback.exists() {
        let value = read_passphrase_file(&fallback)?;
        return Ok(Passphrase {
            value,
            source: Source::PassphraseFile,
        });
    }
    Err(AsbError::PassphraseUnavailable(
        "no passphrase available: use --passphrase-stdin, set ASB_PASSPHRASE_FILE, unlock the desktop keyring, or run 'asb init'"
            .into(),
    ))
}

pub fn generate() -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(crate::crypto::random_hex(64)?))
}

/// Read a passphrase file directly (used by `asb init --passphrase-file`).
pub fn from_file(path: &Path) -> Result<Zeroizing<String>> {
    read_passphrase_file(path)
}

/// Store a fresh passphrase: keyring first, `<ASB_HOME>/passphrase` second.
pub fn store(home: &Home, value: &str, explicit_file: Option<&Path>) -> Result<Source> {
    let stored = Command::new("secret-tool")
        .args([
            "store",
            "--label",
            "agent-secret-broker vault",
            "service",
            KEYRING_SERVICE,
            "account",
            KEYRING_ACCOUNT,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .and_then(|mut child| {
            child
                .stdin
                .as_mut()
                .expect("stdin was piped")
                .write_all(format!("{value}\n").as_bytes())?;
            child.wait()
        });
    if matches!(stored, Ok(status) if status.success()) {
        return Ok(Source::Keyring);
    }
    let path = explicit_file
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.passphrase_file());
    home.ensure()?;
    fs::write(&path, format!("{value}\n"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    Ok(Source::PassphraseFile)
}
