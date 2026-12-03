//! `asb`: the owner-side CLI. It is the only component that writes the vault.
//!
//! Two kinds of command live here and the difference matters:
//! - **owner commands** (`init`, `set`, `list`, `rm`, `rotate`, `exec`, `audit`)
//!   open the vault as its owner and bypass caller policy on purpose;
//! - **caller commands** (`names`, `resolve`, `scan`) go through the daemon with a
//!   caller token, exactly like an adapter.

mod scan;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;

use serde_json::json;

use asb_core::client;
use asb_core::config::Home;
use asb_core::crypto;
use asb_core::error::AsbError;
use asb_core::passphrase;
use asb_core::policy::{self, Caller};
use asb_core::protocol::{EntryKind, Outcome, RefusalCode, RequestPayload};
use asb_core::time::{now_ms, rfc3339_ms};
use asb_core::vault::{self, Vault};

const VERSION: &str = env!("CARGO_PKG_VERSION");

const USAGE: &str = "\
asb - encrypted secret vault, owner side

Vault (owner commands; they open the vault directly):
  asb init [--passphrase-file PATH]   create the vault and its passphrase
  asb set NAME [--ttl 24h] [--rule R] [--file PATH]
                                      store a value, prompted or from the whole of
                                      stdin (never argv); --file PATH reads the
                                      value from a file, which is how multi-line
                                      material (keys, key=...\\nsecret=...) is passed;
                                      --ttl stores it as a 'detected' entry
  asb list [--json]                   names, kinds and expiries; never values
  asb rm NAME                         remove an entry
  asb rotate NAME [--length 32]       replace with a new random value and print it once
  asb exec --env [VAR=]NAME ... -- CMD
                                      run CMD with those entries; VAR=NAME maps an
                                      entry onto a shell-safe variable name
  asb audit [--tail N] [--json]       recent audit lines

Callers (these go through the daemon, subject to caller policy):
  asb names [--json]                  names this caller may resolve
  asb resolve --name NAME             value for this caller, or a refusal
  asb status [--json]                 daemon liveness, vault readability, callers
  asb scan --path DIR [--path DIR ...] [--json] [--quiet]
                                      find this caller's known values on disk; exit 1
                                      on a hit, 0 clean, 2 on usage or daemon error
  asb caller add ID --allow GLOB...   register a caller; prints its token file path
  asb caller list                     callers and their allowlists (no tokens)
  asb caller rm ID                    revoke a caller and delete its token file

Environment: ASB_HOME (default ~/.config/asb), ASB_SOCKET, ASB_PASSPHRASE_FILE,
             ASB_TOKEN_FILE or ASB_CALLER_ID for the caller commands.
Passphrase precedence: --passphrase-stdin > ASB_PASSPHRASE_FILE > desktop keyring > <ASB_HOME>/passphrase.";

enum Failure {
    /// Bad arguments: exit 2.
    Usage(String),
    /// The operation failed: exit 1.
    Failed(String),
    /// The daemon could not answer: exit 2, like a usage error.
    Unavailable,
}

type FResult<T> = std::result::Result<T, Failure>;

impl From<AsbError> for Failure {
    fn from(error: AsbError) -> Failure {
        Failure::Failed(error.to_string())
    }
}

impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Failure {
        Failure::Failed(error.to_string())
    }
}

impl From<serde_json::Error> for Failure {
    fn from(error: serde_json::Error) -> Failure {
        Failure::Failed(format!("invalid JSON: {error}"))
    }
}

fn usage<T>(message: impl Into<String>) -> FResult<T> {
    Err(Failure::Usage(message.into()))
}

fn failed<T>(message: impl Into<String>) -> FResult<T> {
    Err(Failure::Failed(message.into()))
}

#[derive(Debug, Default)]
struct Parsed {
    positionals: Vec<String>,
    values: BTreeMap<String, Vec<String>>,
    flags: BTreeSet<String>,
    rest: Vec<String>,
}

const VALUE_FLAGS: [&str; 11] = [
    "--ttl",
    "--rule",
    "--length",
    "--passphrase-file",
    "--allow",
    "--socket",
    "--tail",
    "--env",
    "--name",
    "--path",
    "--file",
];

impl Parsed {
    fn parse(argv: &[String]) -> FResult<Parsed> {
        let mut parsed = Parsed::default();
        let mut index = 0;
        while index < argv.len() {
            let token = argv[index].clone();
            if token == "--" {
                parsed.rest = argv[index + 1..].to_vec();
                break;
            }
            if let Some(flag) = token.strip_prefix("--") {
                let flag = format!("--{flag}");
                if VALUE_FLAGS.contains(&flag.as_str()) {
                    let Some(value) = argv.get(index + 1) else {
                        return usage(format!("{flag} needs a value"));
                    };
                    if value.starts_with("--") {
                        return usage(format!("{flag} needs a value"));
                    }
                    index += 1;
                    parsed.values.entry(flag).or_default().push(value.clone());
                } else {
                    parsed.flags.insert(flag);
                }
            } else {
                parsed.positionals.push(token);
            }
            index += 1;
        }
        Ok(parsed)
    }

    fn one(&self, flag: &str) -> Option<&str> {
        self.values
            .get(flag)
            .and_then(|values| values.first())
            .map(String::as_str)
    }

    fn many(&self, flag: &str) -> Vec<&str> {
        self.values
            .get(flag)
            .map(|values| values.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }

    fn has(&self, flag: &str) -> bool {
        self.flags.contains(flag)
    }

    fn socket(&self) -> Option<PathBuf> {
        self.one("--socket").map(PathBuf::from)
    }
}

fn require_name(name: Option<&String>) -> FResult<String> {
    let Some(name) = name else {
        return usage("a secret name is required");
    };
    if !vault::valid_name(name) {
        return usage(format!(
            "invalid name '{name}': letters, digits, '_', '.', '-' (max 128)"
        ));
    }
    Ok(name.clone())
}

fn read_stdin_all() -> FResult<String> {
    let mut buffer = String::new();
    std::io::stdin().lock().read_to_string(&mut buffer)?;
    Ok(buffer)
}

/// Prompt with echo disabled. The value never reaches argv, the environment or a
/// shell history, which is the whole point of `asb set`.
fn read_hidden(prompt: &str) -> FResult<String> {
    use std::io::Stdin;

    fn termios(stdin: &Stdin) -> Option<(i32, libc::termios)> {
        use std::os::fd::AsRawFd;

        let fd = stdin.as_raw_fd();
        let mut settings: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut settings) } != 0 {
            return None;
        }
        Some((fd, settings))
    }

    eprint!("{prompt} (input hidden): ");
    let _ = std::io::stderr().flush();
    let stdin = std::io::stdin();
    let original = termios(&stdin);
    if let Some((fd, mut settings)) = original {
        settings.c_lflag &= !libc::ECHO;
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &settings) };
    }
    let mut line = String::new();
    let read = stdin.lock().read_line(&mut line);
    if let Some((fd, settings)) = original {
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, &settings) };
        eprintln!();
    }
    read?;
    Ok(line)
}

/// Strip at most one trailing newline (`\n` or `\r\n`) and keep everything
/// else verbatim: `key=…\nsecret=…` is one value, not two lines.
fn strip_one_trailing_newline(mut text: String) -> String {
    let strip = if text.ends_with("\r\n") {
        2
    } else if text.ends_with('\n') {
        1
    } else {
        0
    };
    text.truncate(text.len() - strip);
    text
}

/// Read a whole value, capped so an oversized stream is refused instead of
/// buffered whole. The cap keeps room for the trailing newline that is stripped.
fn read_value(mut reader: impl Read, source: &str) -> FResult<String> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take((vault::MAX_VALUE_BYTES + 2) as u64)
        .read_to_end(&mut bytes)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| Failure::Failed(format!("refused: {source} is not valid UTF-8")))?;
    let value = strip_one_trailing_newline(text);
    vault::validate_value(&value)?;
    Ok(value)
}

fn read_secret_value(label: &str, file: Option<&Path>) -> FResult<String> {
    if let Some(path) = file {
        let handle = std::fs::File::open(path)
            .map_err(|error| Failure::Failed(format!("cannot read {}: {error}", path.display())))?;
        return read_value(handle, &path.display().to_string());
    }
    if !std::io::stdin().is_terminal() {
        return read_value(std::io::stdin().lock(), "stdin");
    }
    let value = strip_one_trailing_newline(read_hidden(label)?);
    vault::validate_value(&value)?;
    Ok(value)
}

fn load_passphrase(parsed: &Parsed) -> FResult<passphrase::Passphrase> {
    let stdin_value = if parsed.has("--passphrase-stdin") {
        Some(read_stdin_all()?)
    } else {
        None
    };
    Ok(passphrase::load(&Home::resolve(), stdin_value)?)
}

fn print_meta(vault: &Vault) {
    let meta = vault.meta();
    if meta.is_empty() {
        println!("no entries");
        return;
    }
    for item in meta {
        match item.expires_at {
            None => println!("{}\tregistered\tpermanent", item.name),
            Some(expires_at) => println!(
                "{}\tdetected\texpires {}",
                item.name,
                rfc3339_ms(expires_at)
            ),
        }
    }
}

fn cmd_init(parsed: &Parsed) -> FResult<()> {
    let home = Home::resolve();
    if home.vault().exists() {
        return failed(format!("vault already exists: {}", home.vault().display()));
    }
    let explicit = parsed.one("--passphrase-file").map(PathBuf::from);

    let (passphrase, source) = match explicit.as_deref().filter(|path| path.exists()) {
        Some(path) => (
            passphrase::from_file(path)?.to_string(),
            "existing passphrase file".to_string(),
        ),
        None => match load_passphrase(parsed) {
            Ok(resolved) => (
                resolved.value.to_string(),
                resolved.source.label().to_string(),
            ),
            Err(Failure::Failed(_)) => {
                let generated = passphrase::generate()?;
                let store = passphrase::store(&home, &generated, explicit.as_deref())?;
                (generated.to_string(), store.label().to_string())
            }
            Err(other) => return Err(other),
        },
    };

    vault::create(&home, &passphrase)?;
    println!("vault created: {}", home.vault().display());
    println!("passphrase source: {source}");
    println!("next: asb set NAME, then asb caller add <id> --allow '*'");
    Ok(())
}

fn cmd_set(parsed: &Parsed) -> FResult<()> {
    let name = require_name(parsed.positionals.get(1))?;
    let file = parsed.one("--file").map(PathBuf::from);
    if parsed.has("--passphrase-stdin") && file.is_none() {
        return usage(
            "asb set reads its value from stdin; --passphrase-stdin cannot be combined with it",
        );
    }
    let ttl = parsed.one("--ttl").map(vault::parse_duration).transpose()?;
    let passphrase = load_passphrase(parsed)?;
    let value = read_secret_value(&format!("Set '{name}'"), file.as_deref())?;
    let entry = vault::make_entry(&value, ttl, parsed.one("--rule"), now_ms())?;
    let detail = match entry.expires_at() {
        None => "registered, permanent".to_string(),
        Some(expires_at) => format!("detected, expires {}", rfc3339_ms(expires_at)),
    };
    vault::mutate(&Home::resolve(), passphrase.value.as_str(), |vault| {
        vault.insert(&name, entry)
    })?;
    println!("stored '{name}' ({detail}, {} bytes)", value.len());
    Ok(())
}

fn cmd_list(parsed: &Parsed) -> FResult<()> {
    let passphrase = load_passphrase(parsed)?;
    let vault = vault::load(&Home::resolve(), passphrase.value.as_str())?;
    if parsed.has("--json") {
        println!("{}", serde_json::to_string_pretty(&vault.meta())?);
    } else {
        print_meta(&vault);
    }
    Ok(())
}

fn cmd_rm(parsed: &Parsed) -> FResult<()> {
    let name = require_name(parsed.positionals.get(1))?;
    let passphrase = load_passphrase(parsed)?;
    let removed = vault::mutate(&Home::resolve(), passphrase.value.as_str(), |vault| {
        Ok(vault.remove(&name))
    })?;
    if !removed {
        return failed(format!("no entry named '{name}'"));
    }
    println!("removed '{name}'");
    Ok(())
}

fn cmd_rotate(parsed: &Parsed) -> FResult<()> {
    let name = require_name(parsed.positionals.get(1))?;
    let length: usize = parsed
        .one("--length")
        .unwrap_or("32")
        .parse()
        .map_err(|_| Failure::Usage("--length must be an integer".into()))?;
    if !(16..=256).contains(&length) {
        return usage("--length must be between 16 and 256");
    }
    let passphrase = load_passphrase(parsed)?;
    let value = crypto::random_hex(length)?;
    let kind = vault::mutate(
        &Home::resolve(),
        passphrase.value.as_str(),
        |vault| -> asb_core::Result<_> {
            let Some(existing) = vault.get(&name).cloned() else {
                return Err(AsbError::Invalid(format!("no entry named '{name}'")));
            };
            let entry = match existing {
                vault::Entry::Detected { ttl_ms, rule, .. } => {
                    vault::make_entry(&value, Some(ttl_ms), Some(&rule), now_ms())?
                }
                vault::Entry::Registered { .. } => vault::make_entry(&value, None, None, now_ms())?,
            };
            let kind = entry.kind();
            vault.insert(&name, entry)?;
            Ok(kind)
        },
    )?;
    let label = match kind {
        EntryKind::Registered => "registered",
        EntryKind::Detected => "detected",
    };
    eprintln!("rotated '{name}' ({label}); the new value below is shown once");
    println!("{value}");
    Ok(())
}

fn valid_variable_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

fn cmd_exec(parsed: &Parsed) -> FResult<()> {
    let assignments = parsed.many("--env");
    if assignments.is_empty() {
        return usage("asb exec needs at least one --env [VAR=]NAME");
    }
    if parsed.rest.is_empty() {
        return usage("asb exec needs '-- command ...'");
    }
    let passphrase = load_passphrase(parsed)?;
    let vault = vault::load(&Home::resolve(), passphrase.value.as_str())?;

    let mut values: Vec<(String, String)> = Vec::new();
    for assignment in assignments {
        // `VAR=NAME` lets a shell-safe variable carry an entry whose name is not a
        // shell identifier (names allow '-', environment variables do not).
        let (variable, name) = match assignment.split_once('=') {
            Some((variable, name)) => {
                if !valid_variable_name(variable) {
                    return usage(format!("invalid environment variable '{variable}'"));
                }
                (variable, name)
            }
            // Bare form: the entry name is the variable name verbatim.
            None => (assignment, assignment),
        };
        if !vault::valid_name(name) {
            return usage(format!("invalid name '{name}'"));
        }
        if values.iter().any(|(existing, _)| existing == variable) {
            return usage(format!("--env {variable} was given more than once"));
        }
        match vault.resolve(name, now_ms()) {
            Ok(value) => values.push((variable.to_string(), value.to_string())),
            Err(code) => return failed(format!("cannot resolve '{name}': {}", code.as_str())),
        }
    }

    let mut command = Command::new(&parsed.rest[0]);
    command.args(&parsed.rest[1..]);
    for (variable, value) in values {
        command.env(variable, value);
    }
    let status = command
        .status()
        .map_err(|error| Failure::Failed(format!("could not run '{}': {error}", parsed.rest[0])))?;
    let _ = std::io::stdout().flush();
    std::process::exit(status.code().unwrap_or(1));
}

fn cmd_names(parsed: &Parsed) -> FResult<()> {
    let home = Home::resolve();
    match client::request(
        &home,
        &RequestPayload::List,
        caller_token(&home).as_deref(),
        parsed.socket().as_deref(),
        Duration::from_secs(5),
    ) {
        Outcome::Names(names) => {
            if parsed.has("--json") {
                println!("{}", serde_json::to_string_pretty(&names)?);
            } else if names.is_empty() {
                println!("no names available to this caller");
            } else {
                for item in names {
                    match item.expires_at {
                        None => println!("{}\tregistered\tpermanent", item.name),
                        Some(expires_at) => println!(
                            "{}\tdetected\texpires {}",
                            item.name,
                            rfc3339_ms(expires_at)
                        ),
                    }
                }
            }
            Ok(())
        }
        Outcome::Refused(code) => failed(format!("refused: {}", code.as_str())),
        _ => failed("refused: unavailable"),
    }
}

fn caller_token(home: &Home) -> Option<String> {
    policy::token_from_env(home)
}

fn cmd_resolve(parsed: &Parsed) -> FResult<()> {
    let name = parsed
        .one("--name")
        .map(str::to_string)
        .or_else(|| parsed.positionals.get(1).cloned());
    let name = require_name(name.as_ref())?;
    let home = Home::resolve();
    let payload = RequestPayload::Resolve { name };
    match client::request(
        &home,
        &payload,
        caller_token(&home).as_deref(),
        parsed.socket().as_deref(),
        Duration::from_secs(5),
    ) {
        Outcome::Value { value, .. } => {
            if let Err(error) = vault::validate_value(&value) {
                return failed(error.to_string());
            }
            println!("{value}");
            Ok(())
        }
        Outcome::Refused(code) => failed(format!("refused: {}", code.as_str())),
        _ => failed("refused: unavailable"),
    }
}

fn cmd_status(parsed: &Parsed) -> FResult<()> {
    let home = Home::resolve();
    let daemon_up = client::ping(&home, parsed.socket().as_deref());
    let vault_state = load_passphrase(parsed)
        .and_then(|passphrase| Ok(vault::load(&home, passphrase.value.as_str())?));
    let (readable, entries, vault_error) = match &vault_state {
        Ok(vault) => (true, Some(vault.len()), None),
        Err(Failure::Failed(message)) | Err(Failure::Usage(message)) => {
            (false, None, Some(message.clone()))
        }
        Err(Failure::Unavailable) => (false, None, Some("refused: unavailable".to_string())),
    };
    let rules = policy::load(&home);
    let callers: Vec<&String> = rules.callers.keys().collect();
    let socket = parsed.socket().unwrap_or_else(|| home.socket());

    if parsed.has("--json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "home": home.root().display().to_string(),
                "vault": home.vault().display().to_string(),
                "vault_readable": readable,
                "vault_error": vault_error,
                "entries": entries,
                "daemon_up": daemon_up,
                "socket": socket.display().to_string(),
                "callers": callers,
                "audit": home.audit().display().to_string(),
            }))?
        );
    } else {
        println!("home:    {}", home.root().display());
        match vault_error {
            None => println!(
                "vault:   {} ({} entries)",
                home.vault().display(),
                entries.unwrap_or(0)
            ),
            Some(error) => println!("vault:   {} UNREADABLE: {error}", home.vault().display()),
        }
        println!(
            "daemon:  {} at {}",
            if daemon_up { "up" } else { "down" },
            socket.display()
        );
        if callers.is_empty() {
            println!("callers: none configured (all denied)");
        } else {
            println!(
                "callers: {}",
                callers
                    .iter()
                    .map(|id| id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        println!("audit:   {}", home.audit().display());
    }
    if !readable {
        return failed("");
    }
    Ok(())
}

/// Every name this caller may resolve, with its value. An expired or vanished
/// entry is skipped rather than fatal: the scan is a sweep, not a transaction.
fn caller_values(home: &Home, socket: Option<&std::path::Path>) -> FResult<Vec<(String, String)>> {
    let token = caller_token(home);
    let names = match client::request(
        home,
        &RequestPayload::List,
        token.as_deref(),
        socket,
        Duration::from_secs(5),
    ) {
        Outcome::Names(names) => names,
        // A caller that may read nothing has nothing to search for; that is not a failure.
        Outcome::Refused(RefusalCode::Denied) => return Ok(Vec::new()),
        _ => return Err(Failure::Unavailable),
    };
    let mut values = Vec::new();
    for item in names {
        let payload = RequestPayload::Resolve {
            name: item.name.clone(),
        };
        if let Outcome::Value { value, .. } = client::request(
            home,
            &payload,
            token.as_deref(),
            socket,
            Duration::from_secs(5),
        ) {
            if !value.is_empty() {
                values.push((item.name, value));
            }
        }
    }
    Ok(values)
}

fn cmd_scan(parsed: &Parsed) -> FResult<()> {
    let paths: Vec<PathBuf> = parsed
        .many("--path")
        .into_iter()
        .map(PathBuf::from)
        .collect();
    if paths.is_empty() {
        return usage("asb scan needs at least one --path DIR");
    }
    let quiet = parsed.has("--quiet");
    let home = Home::resolve();
    let values = caller_values(&home, parsed.socket().as_deref())?;
    if values.is_empty() && !quiet {
        eprintln!("asb scan: this caller may resolve no names, nothing can be matched");
    }
    // The vault, its passphrase and the caller tokens live in ASB_HOME; a scanner
    // that read them would report its own key material. Never entered.
    let summary = scan::scan(&paths, &values, &[home.root().to_path_buf()]);

    if parsed.has("--json") {
        let records: Vec<serde_json::Value> = summary
            .hits
            .iter()
            .map(|hit| {
                json!({
                    "name": hit.name,
                    "path": hit.path.display().to_string(),
                    "line": hit.line,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&records)?);
    } else {
        for hit in &summary.hits {
            println!("{}\t{}:{}", hit.name, hit.path.display(), hit.line);
        }
    }
    if !quiet {
        // JSON on stdout stays parseable; the human summary goes next to it.
        let line = format!(
            "scanned {} files, {} values, {} hits",
            summary.scanned,
            values.len(),
            summary.hits.len()
        );
        if parsed.has("--json") {
            eprintln!("{line}");
        } else {
            println!("{line}");
        }
        if summary.skipped > 0 {
            eprintln!("asb scan: skipped {} files", summary.skipped);
        }
    }
    if summary.hits.is_empty() {
        Ok(())
    } else {
        // Exit 1 with no error line: the hits above are the report.
        failed("")
    }
}

fn cmd_caller(parsed: &Parsed) -> FResult<()> {
    let home = Home::resolve();
    let mut rules = policy::load(&home);
    match parsed.positionals.get(1).map(String::as_str) {
        Some("list") => {
            if rules.callers.is_empty() {
                println!("no callers configured (every caller is denied)");
                return Ok(());
            }
            for (id, caller) in &rules.callers {
                let token = policy::caller_token_path(&home, id);
                let state = if token.exists() {
                    "token file present"
                } else {
                    "token file MISSING"
                };
                println!("{id}\tallow: {}\t{state}", caller.allow.join(", "));
            }
            Ok(())
        }
        Some("add") => {
            let Some(id) = parsed.positionals.get(2) else {
                return usage("asb caller add needs a caller id");
            };
            if !policy::valid_caller_id(id) {
                return usage("caller id must be lowercase letters, digits, '_' or '-' (max 32)");
            }
            let allow = parsed.many("--allow");
            if allow.is_empty() {
                return usage("asb caller add needs at least one --allow GLOB");
            }
            let allow: Vec<String> = allow.iter().map(|glob| glob.to_string()).collect();
            let token = policy::generate_token()?;
            rules.callers.insert(
                id.clone(),
                Caller {
                    token_sha256: policy::hash_token(&token),
                    allow: allow.clone(),
                },
            );
            policy::save(&home, &rules)?;
            let path = policy::write_token(&home, id, &token)?;
            println!("caller '{id}' registered: allow {}", allow.join(", "));
            println!(
                "token file: {} (mode 600) - give the adapter ASB_TOKEN_FILE={}",
                path.display(),
                path.display()
            );
            Ok(())
        }
        Some("rm") => {
            let Some(id) = parsed.positionals.get(2) else {
                return usage("asb caller rm needs a caller id");
            };
            if rules.callers.remove(id).is_none() {
                return failed(format!("no caller named '{id}'"));
            }
            policy::save(&home, &rules)?;
            let _ = std::fs::remove_file(policy::caller_token_path(&home, id));
            println!("caller '{id}' revoked");
            Ok(())
        }
        _ => usage("usage: asb caller add|list|rm"),
    }
}

fn cmd_audit(parsed: &Parsed) -> FResult<()> {
    let home = Home::resolve();
    let Ok(file) = std::fs::File::open(home.audit()) else {
        println!("no audit log");
        return Ok(());
    };
    let tail: usize = parsed
        .one("--tail")
        .unwrap_or("50")
        .parse()
        .map_err(|_| Failure::Usage("--tail must be an integer".into()))?;
    if tail == 0 {
        return usage("--tail must be at least 1");
    }
    let lines: Vec<String> = std::io::BufReader::new(file)
        .lines()
        .map_while(std::result::Result::ok)
        .collect();
    let start = lines.len().saturating_sub(tail);
    if parsed.has("--json") {
        for line in &lines[start..] {
            println!("{line}");
        }
        return Ok(());
    }
    for line in &lines[start..] {
        match serde_json::from_str::<serde_json::Value>(line) {
            Ok(record) => println!(
                "{} {} {} {}{}",
                record
                    .get("ts")
                    .and_then(|value| value.as_str())
                    .unwrap_or("-"),
                record
                    .get("outcome")
                    .and_then(|value| value.as_str())
                    .unwrap_or("-"),
                record
                    .get("caller")
                    .and_then(|value| value.as_str())
                    .unwrap_or("-"),
                record
                    .get("op")
                    .and_then(|value| value.as_str())
                    .unwrap_or("-"),
                record
                    .get("name")
                    .and_then(|value| value.as_str())
                    .map(|name| format!(" {name}"))
                    .unwrap_or_default(),
            ),
            Err(_) => println!("unparsable audit line"),
        }
    }
    Ok(())
}

fn run() -> FResult<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.is_empty() || matches!(argv[0].as_str(), "--help" | "-h" | "help") {
        println!("{USAGE}");
        return Ok(());
    }
    if argv[0] == "--version" {
        println!("asb {VERSION}");
        return Ok(());
    }
    let parsed = Parsed::parse(&argv)?;
    match parsed.positionals.first().map(String::as_str) {
        Some("init") => cmd_init(&parsed),
        Some("set") => cmd_set(&parsed),
        Some("list") => cmd_list(&parsed),
        Some("rm") => cmd_rm(&parsed),
        Some("rotate") => cmd_rotate(&parsed),
        Some("exec") => cmd_exec(&parsed),
        Some("names") => cmd_names(&parsed),
        Some("resolve") => cmd_resolve(&parsed),
        Some("status") => cmd_status(&parsed),
        Some("scan") => cmd_scan(&parsed),
        Some("caller") => cmd_caller(&parsed),
        Some("audit") => cmd_audit(&parsed),
        Some(other) => usage(format!("unknown command '{other}' (try asb --help)")),
        None => usage("no command given (try asb --help)"),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Usage(message)) => {
            if !message.is_empty() {
                eprintln!("asb: {message}");
            }
            ExitCode::from(2)
        }
        Err(Failure::Failed(message)) => {
            if !message.is_empty() {
                eprintln!("asb: {message}");
            }
            ExitCode::FAILURE
        }
        Err(Failure::Unavailable) => {
            eprintln!("asb: refused: unavailable");
            ExitCode::from(2)
        }
    }
}
