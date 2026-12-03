use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::config::Home;
use crate::policy::token_from_env;
use crate::protocol::{
    EntryKind, NameMeta, Outcome, RefusalCode, RequestPayload, WireRequest, WireResponse,
    MAX_RESPONSE_BYTES,
};

/// Ask the daemon. Every transport or protocol problem becomes a refusal: the
/// caller must never see an empty success it could mistake for a value.
pub fn request(
    home: &Home,
    payload: &RequestPayload,
    token: Option<&str>,
    socket: Option<&Path>,
    timeout: Duration,
) -> Outcome {
    let socket = socket
        .map(Path::to_path_buf)
        .unwrap_or_else(|| home.socket());
    let Ok(mut stream) = UnixStream::connect(&socket) else {
        return Outcome::Refused(RefusalCode::Unavailable);
    };
    if stream.set_read_timeout(Some(timeout)).is_err()
        || stream.set_write_timeout(Some(timeout)).is_err()
    {
        return Outcome::Refused(RefusalCode::Unavailable);
    }
    let message = WireRequest::new(payload.clone(), token.map(str::to_string));
    let Ok(mut encoded) = serde_json::to_string(&message) else {
        return Outcome::Refused(RefusalCode::Unavailable);
    };
    encoded.push('\n');
    if stream.write_all(encoded.as_bytes()).is_err() {
        return Outcome::Refused(RefusalCode::Unavailable);
    }
    let mut line = String::new();
    let mut reader = BufReader::new(&stream).take(MAX_RESPONSE_BYTES as u64);
    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        return Outcome::Refused(RefusalCode::Unavailable);
    }
    parse_response(line.trim())
}

fn parse_response(line: &str) -> Outcome {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
        return Outcome::Refused(RefusalCode::Unavailable);
    };
    let ok = value
        .get("ok")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if !ok {
        let code = value
            .get("code")
            .and_then(serde_json::Value::as_str)
            .and_then(RefusalCode::parse)
            .unwrap_or(RefusalCode::Unavailable);
        return Outcome::Refused(code);
    }
    if let Some(names) = value.get("names") {
        return match serde_json::from_value::<Vec<NameMeta>>(names.clone()) {
            Ok(names) => Outcome::Names(names),
            Err(_) => Outcome::Refused(RefusalCode::Unavailable),
        };
    }
    if value.get("pong").and_then(serde_json::Value::as_bool) == Some(true) {
        return Outcome::Pong;
    }
    if let Some(text) = value.get("value").and_then(serde_json::Value::as_str) {
        let kind = match value.get("kind").and_then(serde_json::Value::as_str) {
            Some("detected") => EntryKind::Detected,
            _ => EntryKind::Registered,
        };
        return Outcome::Value {
            value: text.to_string(),
            kind,
        };
    }
    Outcome::Refused(RefusalCode::Unavailable)
}

pub fn resolve(home: &Home, name: &str, socket: Option<&Path>) -> Outcome {
    let token = token_from_env(home);
    request(
        home,
        &RequestPayload::Resolve {
            name: name.to_string(),
        },
        token.as_deref(),
        socket,
        Duration::from_secs(5),
    )
}

pub fn list(home: &Home, socket: Option<&Path>) -> Outcome {
    let token = token_from_env(home);
    request(
        home,
        &RequestPayload::List,
        token.as_deref(),
        socket,
        Duration::from_secs(5),
    )
}

pub fn ping(home: &Home, socket: Option<&Path>) -> bool {
    request(
        home,
        &RequestPayload::Ping,
        None,
        socket,
        Duration::from_secs(5),
    ) == Outcome::Pong
}

/// Serialise a response for the wire (daemon side and tests).
pub fn encode(response: &WireResponse) -> String {
    serde_json::to_string(response).unwrap_or_else(|_| {
        serde_json::to_string(&WireResponse::refusal(RefusalCode::Unavailable)).unwrap_or_default()
    })
}
