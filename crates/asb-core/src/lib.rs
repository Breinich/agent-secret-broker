//! Vault, policy, audit and wire protocol shared by `asb`, `asbd` and `asb-mcp`.
//!
//! Nothing here is harness-specific. Adapters (MCP, the Pi shim, `asb exec`)
//! call into the CLI, the daemon or these types; none of them own a vault.

pub mod audit;
pub mod client;
pub mod config;
pub mod crypto;
pub mod error;
pub mod lock;
pub mod passphrase;
pub mod policy;
pub mod protocol;
pub mod time;
pub mod vault;

pub use config::Home;
pub use error::{AsbError, Result};
pub use protocol::{EntryKind, NameMeta, RefusalCode};
pub use vault::{Entry, Vault};
