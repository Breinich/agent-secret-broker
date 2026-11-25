use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::Home;
use crate::error::{AsbError, Result};

pub const POLICY_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caller {
    /// Hex SHA-256 of the caller's token. The token itself is only in its own file.
    pub token_sha256: String,
    /// Name globs: `*` is any run of characters, `?` is one character.
    pub allow: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub version: u32,
    pub callers: BTreeMap<String, Caller>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            version: POLICY_VERSION,
            callers: BTreeMap::new(),
        }
    }
}

/// A missing, unreadable or empty policy means nobody is configured, which denies
/// everyone. There is no default allow and no fallback.
pub fn load(home: &Home) -> Policy {
    let path = home.policy();
    let Ok(bytes) = fs::read(path) else {
        return Policy::default();
    };
    let Ok(parsed) = serde_json::from_slice::<Policy>(&bytes) else {
        return Policy::default();
    };
    if parsed.version != POLICY_VERSION {
        return Policy::default();
    }
    let mut policy = Policy::default();
    for (id, caller) in parsed.callers {
        if !valid_caller_id(&id) || !valid_hash(&caller.token_sha256) || caller.allow.is_empty() {
            continue;
        }
        policy.callers.insert(id, caller);
    }
    policy
}

pub fn save(home: &Home, policy: &Policy) -> Result<()> {
    home.ensure()?;
    let path = home.policy();
    let temporary = home
        .root()
        .join(format!(".policy-{}.tmp", std::process::id()));
    fs::write(
        &temporary,
        format!("{}\n", serde_json::to_string_pretty(policy)?),
    )?;
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
    fs::rename(&temporary, path)?;
    Ok(())
}

pub fn valid_caller_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

fn valid_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
}

pub fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

impl Policy {
    /// Constant-time comparison against every configured caller, so a presented
    /// token cannot be steered towards a match by timing.
    pub fn identify(&self, token: Option<&str>) -> Option<(&str, &Caller)> {
        let token = token?;
        if token.is_empty() {
            return None;
        }
        let presented = Sha256::digest(token.as_bytes());
        let mut found = None;
        for (id, caller) in &self.callers {
            let Ok(expected) = hex::decode(&caller.token_sha256) else {
                continue;
            };
            if expected.len() == presented.len() && bool::from(expected.ct_eq(presented.as_slice()))
            {
                found = Some((id.as_str(), caller));
            }
        }
        found
    }
}

/// Bounded glob: `*` any run, `?` one character. No classes, no negation,
/// no recursion — a matcher you can predict beats one that surprises you.
pub fn glob_match(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let (mut p, mut n) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == '?' || (pattern[p] != '*' && pattern[p] == name[n]))
        {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            p += 1;
            mark = n;
        } else if let Some(star_index) = star {
            p = star_index + 1;
            mark += 1;
            n = mark;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

pub fn allowed(caller: &Caller, name: &str) -> bool {
    caller.allow.iter().any(|glob| glob_match(glob, name))
}

pub fn caller_token_path(home: &Home, id: &str) -> PathBuf {
    home.callers().join(format!("{id}.token"))
}

pub fn write_token(home: &Home, id: &str, token: &str) -> Result<PathBuf> {
    home.ensure()?;
    fs::create_dir_all(home.callers())?;
    fs::set_permissions(home.callers(), fs::Permissions::from_mode(0o700))?;
    let path = caller_token_path(home, id);
    fs::write(&path, format!("{token}\n"))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    Ok(path)
}

pub fn generate_token() -> Result<String> {
    let mut buffer = vec![0u8; 32];
    getrandom::getrandom(&mut buffer)
        .map_err(|error| AsbError::Invalid(format!("no system randomness: {error}")))?;
    Ok(hex::encode(buffer))
}

/// `ASB_TOKEN_FILE`, else `<ASB_HOME>/callers/<ASB_CALLER_ID>.token`.
pub fn token_from_env(home: &Home) -> Option<String> {
    if let Some(path) = std::env::var_os("ASB_TOKEN_FILE") {
        return read_token(Path::new(&path));
    }
    let id = std::env::var("ASB_CALLER_ID").ok()?;
    read_token(&caller_token_path(home, &id))
}

fn read_token(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let token = text.lines().next()?.trim().to_string();
    (!token.is_empty()).then_some(token)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs_are_bounded() {
        assert!(glob_match("app-*", "app-token"));
        assert!(glob_match("*", "anything"));
        assert!(glob_match("api-k??", "api-key"));
        assert!(!glob_match("api-k?", "api-key"));
        assert!(glob_match("*-token", "app-token"));
        assert!(!glob_match("app-token", "app-tokens"));
        assert!(!glob_match("app.*", "app-token"));
    }

    #[test]
    fn caller_ids_are_validated() {
        assert!(valid_caller_id("ci"));
        assert!(valid_caller_id("claude-code_2"));
        assert!(!valid_caller_id("Upper"));
        assert!(!valid_caller_id("../etc"));
        assert!(!valid_caller_id(""));
    }

    #[test]
    fn a_token_identifies_exactly_one_caller() {
        let token = "token-for-ci";
        let mut policy = Policy::default();
        policy.callers.insert(
            "ci".into(),
            Caller {
                token_sha256: hash_token(token),
                allow: vec!["app-*".into()],
            },
        );
        assert_eq!(policy.identify(Some(token)).map(|(id, _)| id), Some("ci"));
        assert!(policy.identify(Some("other")).is_none());
        assert!(policy.identify(None).is_none());
        assert!(policy.identify(Some("")).is_none());
    }

    #[test]
    fn an_empty_policy_identifies_nobody() {
        let policy = Policy::default();
        assert!(policy.identify(Some("anything-at-all")).is_none());
        assert!(!policy.callers.contains_key("ci"));
    }
}
