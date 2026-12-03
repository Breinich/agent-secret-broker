use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub const PROTOCOL_VERSION: u32 = 1;
/// Requests larger than this are refused; the protocol carries names, not payloads.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// Responses do carry one value, so they get room for the largest value plus
/// JSON escaping. A smaller reader would silently cut a legitimate value.
pub const MAX_RESPONSE_BYTES: usize = 2 * crate::vault::MAX_VALUE_BYTES + 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Registered,
    Detected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NameMeta {
    pub name: String,
    pub kind: EntryKind,
    /// `None` for a registered entry; a detected entry's expiry in epoch ms.
    pub expires_at: Option<i64>,
}

/// Every refusal is one of these. There is no free-text reason, because a reason
/// is one more place a value could leak, and no empty-success case at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCode {
    Denied,
    Expired,
    Unknown,
    Unavailable,
    BadRequest,
}

impl RefusalCode {
    pub fn as_str(self) -> &'static str {
        match self {
            RefusalCode::Denied => "denied",
            RefusalCode::Expired => "expired",
            RefusalCode::Unknown => "unknown",
            RefusalCode::Unavailable => "unavailable",
            RefusalCode::BadRequest => "bad-request",
        }
    }

    pub fn parse(text: &str) -> Option<RefusalCode> {
        match text {
            "denied" => Some(RefusalCode::Denied),
            "expired" => Some(RefusalCode::Expired),
            "unknown" => Some(RefusalCode::Unknown),
            "unavailable" => Some(RefusalCode::Unavailable),
            "bad-request" => Some(RefusalCode::BadRequest),
            _ => None,
        }
    }
}

impl Serialize for RefusalCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for RefusalCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<RefusalCode, D::Error> {
        let text = String::deserialize(deserializer)?;
        RefusalCode::parse(&text).ok_or_else(|| D::Error::custom("unknown refusal code"))
    }
}

/// One request per connection. `token` is present on every op except `ping`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RequestPayload {
    Resolve { name: String },
    List,
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireRequest {
    pub v: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(flatten)]
    pub payload: RequestPayload,
}

impl WireRequest {
    pub fn new(payload: RequestPayload, token: Option<String>) -> WireRequest {
        WireRequest {
            v: PROTOCOL_VERSION,
            token,
            payload,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
pub enum WireResponse {
    Value {
        ok: bool,
        value: String,
        kind: EntryKind,
    },
    Names {
        ok: bool,
        names: Vec<NameMeta>,
    },
    Pong {
        ok: bool,
        pong: bool,
    },
    Refusal {
        ok: bool,
        code: RefusalCode,
    },
}

impl WireResponse {
    pub fn value(value: String, kind: EntryKind) -> WireResponse {
        WireResponse::Value {
            ok: true,
            value,
            kind,
        }
    }

    pub fn names(names: Vec<NameMeta>) -> WireResponse {
        WireResponse::Names { ok: true, names }
    }

    pub fn pong() -> WireResponse {
        WireResponse::Pong {
            ok: true,
            pong: true,
        }
    }

    pub fn refusal(code: RefusalCode) -> WireResponse {
        WireResponse::Refusal { ok: false, code }
    }
}

/// What the client side sees: a value, names, a liveness answer, or a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Value { value: String, kind: EntryKind },
    Names(Vec<NameMeta>),
    Pong,
    Refused(RefusalCode),
}

impl Outcome {
    pub fn refusal_code(&self) -> Option<RefusalCode> {
        match self {
            Outcome::Refused(code) => Some(*code),
            _ => None,
        }
    }
}
