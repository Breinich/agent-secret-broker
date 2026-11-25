use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;

use serde::Serialize;

use crate::config::Home;
use crate::time::{now_ms, rfc3339_ms};

/// One line per resolve attempt: who, what, what happened, when. Never a value
/// and never a free-text reason.
#[derive(Debug, Serialize)]
pub struct AuditRecord<'a> {
    pub ts: String,
    pub caller: &'a str,
    pub op: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<&'a str>,
    pub outcome: &'a str,
}

impl<'a> AuditRecord<'a> {
    pub fn new(
        caller: &'a str,
        op: &'a str,
        name: Option<&'a str>,
        outcome: &'a str,
    ) -> AuditRecord<'a> {
        AuditRecord {
            ts: rfc3339_ms(now_ms()),
            caller,
            op,
            name,
            outcome,
        }
    }
}

/// Append a line. The daemon writes this **before** it answers: a resolution that
/// cannot be recorded is refused, not granted silently.
pub fn write(home: &Home, record: &AuditRecord<'_>) -> std::io::Result<()> {
    home.ensure()?;
    let mut line = serde_json::to_string(record).map_err(std::io::Error::other)?;
    line.push('\n');
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(home.audit())?;
    file.write_all(line.as_bytes())
}
