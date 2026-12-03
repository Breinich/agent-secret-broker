use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::Home;
use crate::crypto;
use crate::error::{AsbError, Result};
use crate::lock::DirLock;
use crate::protocol::{EntryKind, NameMeta, RefusalCode};

pub const DEFAULT_TTL_MS: i64 = 24 * 60 * 60 * 1000;

/// The largest value the vault stores: room for a private key or a
/// `key=…\nsecret=…` pair. Bigger input is a mistaken `set`, not a credential.
pub const MAX_VALUE_BYTES: usize = 256 * 1024;

/// How many offending offsets a control-character refusal names before it stops.
const MAX_REPORTED_CONTROL_BYTES: usize = 8;

/// An entry is either permanent (registered) or carries a TTL (detected).
/// Detected entries exist because an automatically captured value is a guess,
/// and a guess must not become a permanent vault entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Entry {
    Registered {
        value: String,
        created_at: i64,
        updated_at: i64,
    },
    Detected {
        value: String,
        rule: String,
        created_at: i64,
        last_access_at: i64,
        expires_at: i64,
        ttl_ms: i64,
    },
}

impl Entry {
    pub fn value(&self) -> &str {
        match self {
            Entry::Registered { value, .. } | Entry::Detected { value, .. } => value,
        }
    }

    pub fn kind(&self) -> EntryKind {
        match self {
            Entry::Registered { .. } => EntryKind::Registered,
            Entry::Detected { .. } => EntryKind::Detected,
        }
    }

    pub fn expires_at(&self) -> Option<i64> {
        match self {
            Entry::Registered { .. } => None,
            Entry::Detected { expires_at, .. } => Some(*expires_at),
        }
    }

    pub fn is_expired(&self, now: i64) -> bool {
        self.expires_at()
            .is_some_and(|expires_at| expires_at <= now)
    }

    /// Structural validation, so a hand-edited vault cannot smuggle nonsense in.
    pub fn is_valid(&self) -> bool {
        match self {
            Entry::Registered {
                value,
                created_at,
                updated_at,
            } => !value.is_empty() && *created_at >= 0 && *updated_at >= *created_at,
            Entry::Detected {
                value,
                rule,
                created_at,
                last_access_at,
                expires_at,
                ttl_ms,
            } => {
                !value.is_empty()
                    && !rule.is_empty()
                    && *created_at >= 0
                    && *last_access_at >= *created_at
                    && *ttl_ms > 0
                    && *expires_at == last_access_at + ttl_ms
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Vault {
    entries: BTreeMap<String, Entry>,
}

impl Vault {
    pub fn parse(bytes: &[u8]) -> Result<Vault> {
        let entries: BTreeMap<String, Entry> = serde_json::from_slice(bytes).map_err(|_| {
            AsbError::VaultUnavailable("vault content is not a valid entry map".into())
        })?;
        let mut vault = Vault { entries };
        for (name, entry) in &vault.entries {
            if !valid_name(name) {
                return Err(AsbError::VaultUnavailable(
                    "vault contains an invalid entry name".into(),
                ));
            }
            if !entry.is_valid() {
                return Err(AsbError::VaultUnavailable(
                    "vault contains an invalid entry".into(),
                ));
            }
        }
        vault.entries.retain(|_, entry| entry.is_valid());
        Ok(vault)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec_pretty(&self.entries)?)
    }

    pub fn get(&self, name: &str) -> Option<&Entry> {
        self.entries.get(name)
    }

    pub fn insert(&mut self, name: &str, entry: Entry) -> Result<()> {
        if !valid_name(name) {
            return Err(AsbError::Invalid(format!(
                "invalid name '{name}': letters, digits, '_', '.', '-' (max 128)"
            )));
        }
        if !entry.is_valid() {
            return Err(AsbError::Invalid(
                "refusing to store an invalid entry".into(),
            ));
        }
        self.entries.insert(name.to_string(), entry);
        Ok(())
    }

    pub fn remove(&mut self, name: &str) -> bool {
        self.entries.remove(name).is_some()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `Err` is a typed refusal: the value was not available, and never empty.
    pub fn resolve(&self, name: &str, now: i64) -> std::result::Result<&str, RefusalCode> {
        match self.entries.get(name) {
            None => Err(RefusalCode::Unknown),
            Some(entry) if entry.is_expired(now) => Err(RefusalCode::Expired),
            // A value stored before validation existed is still unanswerable.
            Some(entry) if validate_value(entry.value()).is_err() => Err(RefusalCode::BadRequest),
            Some(entry) => Ok(entry.value()),
        }
    }

    pub fn meta(&self) -> Vec<NameMeta> {
        self.entries
            .iter()
            .map(|(name, entry)| NameMeta {
                name: name.clone(),
                kind: entry.kind(),
                expires_at: entry.expires_at(),
            })
            .collect()
    }
}

pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

/// `500ms`, `90s`, `30m`, `24h`, `7d`.
pub fn parse_duration(text: &str) -> Result<i64> {
    let text = text.trim();
    let split = text
        .find(|character: char| !character.is_ascii_digit())
        .ok_or_else(|| AsbError::Invalid(format!("invalid duration '{text}': use e.g. 24h")))?;
    let (digits, unit) = text.split_at(split);
    let value: i64 = digits
        .parse()
        .map_err(|_| AsbError::Invalid(format!("invalid duration '{text}': use e.g. 24h")))?;
    let multiplier = match unit {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        "d" => 86_400_000,
        _ => {
            return Err(AsbError::Invalid(format!(
                "invalid duration '{text}': use ms, s, m, h or d"
            )))
        }
    };
    let milliseconds = value.saturating_mul(multiplier);
    if milliseconds <= 0 {
        return Err(AsbError::Invalid(format!("invalid duration '{text}'")));
    }
    Ok(milliseconds)
}

/// What may be stored and answered. Newlines are allowed because
/// `key=…\nsecret=…` is a real credential shape; every other ASCII control
/// character can only corrupt a value copied into a shell, a config file or a
/// terminal, so it is refused with the byte offsets that carry it.
pub fn validate_value(value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(AsbError::Invalid("refused: the value is empty".into()));
    }
    if value.len() > MAX_VALUE_BYTES {
        return Err(AsbError::Invalid(format!(
            "refused: the value is larger than the {MAX_VALUE_BYTES}-byte limit"
        )));
    }
    let positions: Vec<String> = value
        .bytes()
        .enumerate()
        .filter(|(_, byte)| (*byte < 0x20 && *byte != b'\n') || *byte == 0x7f)
        .take(MAX_REPORTED_CONTROL_BYTES)
        .map(|(offset, byte)| format!("{offset} (0x{byte:02x})"))
        .collect();
    if positions.is_empty() {
        return Ok(());
    }
    Err(AsbError::Invalid(format!(
        "refused: the value contains a control character at byte {}; newlines are the only control character a value may contain",
        positions.join(", ")
    )))
}

pub fn make_entry(value: &str, ttl_ms: Option<i64>, rule: Option<&str>, now: i64) -> Result<Entry> {
    validate_value(value)?;
    Ok(match ttl_ms {
        None => Entry::Registered {
            value: value.to_string(),
            created_at: now,
            updated_at: now,
        },
        Some(ttl_ms) => Entry::Detected {
            value: value.to_string(),
            rule: rule.unwrap_or("manual").to_string(),
            created_at: now,
            last_access_at: now,
            expires_at: now + ttl_ms,
            ttl_ms,
        },
    })
}

/// Read the vault. A missing vault is empty; an unreadable one is an error.
pub fn load(home: &Home, passphrase: &str) -> Result<Vault> {
    let path = home.vault();
    if !path.exists() {
        return Ok(Vault::default());
    }
    let envelope = fs::read(&path)?;
    let plaintext = crypto::decrypt(passphrase, &envelope)?;
    Vault::parse(&plaintext)
}

fn write_atomic(home: &Home, plaintext: &[u8], passphrase: &str) -> Result<()> {
    home.ensure()?;
    let path = home.vault();
    let temporary: PathBuf = home
        .root()
        .join(format!(".vault-{}.tmp", std::process::id()));
    let envelope = crypto::encrypt(passphrase, plaintext)?;
    fs::write(&temporary, &envelope)?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
    fs::rename(&temporary, &path)?;
    Ok(())
}

/// Read-modify-write under the vault lock.
pub fn mutate<T>(
    home: &Home,
    passphrase: &str,
    change: impl FnOnce(&mut Vault) -> Result<T>,
) -> Result<T> {
    home.ensure()?;
    let _lock = DirLock::acquire(home.root().join("vault.lock"), Duration::from_secs(2))?;
    let mut vault = load(home, passphrase)?;
    let result = change(&mut vault)?;
    write_atomic(home, &vault.to_bytes()?, passphrase)?;
    Ok(result)
}

/// Create an empty vault if none exists. Idempotent by checking first.
pub fn create(home: &Home, passphrase: &str) -> Result<bool> {
    if home.vault().exists() {
        return Ok(false);
    }
    home.ensure()?;
    write_atomic(home, &Vault::default().to_bytes()?, passphrase)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registered(value: &str) -> Entry {
        Entry::Registered {
            value: value.into(),
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn a_registered_entry_never_expires() {
        let mut vault = Vault::default();
        vault.insert("app-token", registered("value-a")).unwrap();
        assert_eq!(vault.resolve("app-token", i64::MAX / 2), Ok("value-a"));
    }

    #[test]
    fn a_detected_entry_expires() {
        let mut vault = Vault::default();
        vault
            .insert(
                "captured",
                make_entry("value-b", Some(1000), Some("rule"), 10).unwrap(),
            )
            .unwrap();
        assert_eq!(vault.resolve("captured", 1009), Ok("value-b"));
        assert_eq!(vault.resolve("captured", 1010), Err(RefusalCode::Expired));
    }

    #[test]
    fn a_missing_name_is_unknown_not_empty() {
        let vault = Vault::default();
        assert_eq!(vault.resolve("absent", 0), Err(RefusalCode::Unknown));
    }

    #[test]
    fn invalid_names_are_rejected() {
        for name in ["", "../etc/passwd", "-leading", "with space", "a/b"] {
            assert!(!valid_name(name), "{name} should be invalid");
        }
        assert!(valid_name("app-token.v2_1"));
    }

    #[test]
    fn durations_parse_and_reject() {
        assert_eq!(parse_duration("24h").unwrap(), 86_400_000);
        assert_eq!(parse_duration("500ms").unwrap(), 500);
        assert!(parse_duration("24").is_err());
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("1w").is_err());
    }

    #[test]
    fn a_hand_edited_entry_is_rejected() {
        let bad = r#"{"app-token":{"kind":"detected","value":"v","rule":"r","created_at":1,"last_access_at":2,"expires_at":99,"ttl_ms":10}}"#;
        assert!(
            Vault::parse(bad.as_bytes()).is_err(),
            "expires_at must equal last_access_at + ttl_ms"
        );
    }

    #[test]
    fn a_vault_round_trips_through_bytes() {
        let mut vault = Vault::default();
        vault.insert("a", registered("1")).unwrap();
        vault
            .insert("b", make_entry("2", Some(5000), Some("rule"), 100).unwrap())
            .unwrap();
        assert_eq!(Vault::parse(&vault.to_bytes().unwrap()).unwrap(), vault);
    }

    #[test]
    fn a_multiline_value_is_a_valid_value() {
        assert!(validate_value("key=abc\nsecret=def").is_ok());
        let entry = make_entry("key=abc\nsecret=def", None, None, 1).unwrap();
        assert_eq!(entry.value(), "key=abc\nsecret=def");
    }

    #[test]
    fn an_empty_value_is_refused_with_the_stated_reason() {
        assert_eq!(
            validate_value("").unwrap_err().to_string(),
            "refused: the value is empty"
        );
        assert!(make_entry("", None, None, 1).is_err());
    }

    #[test]
    fn a_control_character_is_refused_by_position() {
        for (value, position) in [("ab\0cd", 2), ("abc\x1bdef", 3), ("a\r\nb", 1)] {
            let message = validate_value(value).unwrap_err().to_string();
            assert!(
                message.contains(&format!("at byte {position} (")),
                "{value:?} should name byte {position}: {message}"
            );
        }
        // A single trailing newline is stripped before validation; an interior
        // newline is the one control character that is content.
        assert!(validate_value("line1\nline2").is_ok());
    }

    #[test]
    fn an_oversized_value_is_refused_by_limit_not_truncated() {
        let big = "a".repeat(MAX_VALUE_BYTES);
        assert!(validate_value(&big).is_ok());
        let message = validate_value(&format!("{big}a")).unwrap_err().to_string();
        assert!(message.contains(&MAX_VALUE_BYTES.to_string()), "{message}");
    }

    #[test]
    fn a_legacy_control_value_resolves_as_bad_request() {
        let mut vault = Vault::default();
        // Bypasses make_entry on purpose: this is what an older writer stored.
        vault.insert("legacy", registered("value\x1b")).unwrap();
        assert_eq!(
            vault.resolve("legacy", 0),
            Err(RefusalCode::BadRequest),
            "an unstorable value must not be answered"
        );
    }
}
