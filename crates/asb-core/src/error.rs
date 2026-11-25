use std::fmt;
use std::io;

pub type Result<T> = std::result::Result<T, AsbError>;

#[derive(Debug)]
pub enum AsbError {
    /// File system or process failure.
    Io(io::Error),
    /// A JSON document that should have parsed did not.
    Json(serde_json::Error),
    /// No passphrase could be found; carries a message that is safe to show.
    PassphraseUnavailable(String),
    /// The vault could not be read, decrypted or validated.
    VaultUnavailable(String),
    /// Bad input: a name, a duration, a glob.
    Invalid(String),
}

impl fmt::Display for AsbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AsbError::Io(error) => write!(f, "{error}"),
            AsbError::Json(error) => write!(f, "invalid JSON: {error}"),
            AsbError::PassphraseUnavailable(message) => write!(f, "{message}"),
            AsbError::VaultUnavailable(message) => write!(f, "{message}"),
            AsbError::Invalid(message) => write!(f, "{message}"),
        }
    }
}

impl std::error::Error for AsbError {}

impl From<io::Error> for AsbError {
    fn from(error: io::Error) -> Self {
        AsbError::Io(error)
    }
}

impl From<serde_json::Error> for AsbError {
    fn from(error: serde_json::Error) -> Self {
        AsbError::Json(error)
    }
}
