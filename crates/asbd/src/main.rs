//! `asbd`: the resolver daemon.
//!
//! Read-only: it decrypts, answers, forgets. It never writes the vault, never
//! extends a lifetime and keeps no plaintext between requests, so "who can
//! resolve what" cannot depend on request order.

use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;

use asb_core::audit::{self, AuditRecord};
use asb_core::client::encode;
use asb_core::config::Home;
use asb_core::passphrase;
use asb_core::policy::{self, allowed};
use asb_core::protocol::{
    RefusalCode, RequestPayload, WireRequest, WireResponse, MAX_REQUEST_BYTES, PROTOCOL_VERSION,
};
use asb_core::time::now_ms;
use asb_core::vault::{self, Vault};

static SOCKET_PATH: OnceLock<CString> = OnceLock::new();

/// Remove the socket on SIGINT/SIGTERM. Only async-signal-safe calls here.
extern "C" fn remove_socket_and_exit(signal: libc::c_int) -> ! {
    if let Some(path) = SOCKET_PATH.get() {
        unsafe { libc::unlink(path.as_ptr()) };
    }
    unsafe { libc::_exit(128 + signal) }
}

fn install_signal_handlers(socket: &Path) {
    if let Ok(path) = CString::new(socket.as_os_str().as_encoded_bytes()) {
        let _ = SOCKET_PATH.set(path);
    }
    unsafe {
        let handler = remove_socket_and_exit as *const () as libc::sighandler_t;
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
    }
}

/// Kernel-verified peer uid. Defence in depth next to the socket's own mode: the
/// connection must come from the account that owns the daemon.
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::fd::AsRawFd;

    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::addr_of_mut!(credentials).cast(),
            &mut length,
        )
    };
    (result == 0).then_some(credentials.uid)
}

/// Audit first, then answer. If the record cannot be written, the caller gets a
/// refusal instead of an unlogged resolution.
fn audited(
    home: &Home,
    caller: &str,
    op: &str,
    name: Option<&str>,
    outcome: &str,
    response: WireResponse,
) -> WireResponse {
    match audit::write(home, &AuditRecord::new(caller, op, name, outcome)) {
        Ok(()) => response,
        Err(_) => WireResponse::refusal(RefusalCode::Unavailable),
    }
}

fn read_vault(home: &Home) -> Option<Vault> {
    let passphrase = passphrase::load(home, None).ok()?;
    vault::load(home, &passphrase.value).ok()
}

fn respond(home: &Home, line: &str, peer: Option<u32>) -> WireResponse {
    let Ok(request) = serde_json::from_str::<WireRequest>(line) else {
        return audited(
            home,
            "unconfigured",
            "request",
            None,
            "bad-request",
            WireResponse::refusal(RefusalCode::BadRequest),
        );
    };
    if request.v != PROTOCOL_VERSION {
        return audited(
            home,
            "unconfigured",
            "request",
            None,
            "bad-request",
            WireResponse::refusal(RefusalCode::BadRequest),
        );
    }

    match request.payload {
        RequestPayload::Ping => {
            return audited(home, "anonymous", "ping", None, "ok", WireResponse::pong());
        }
        RequestPayload::Resolve { .. } | RequestPayload::List => {}
    }

    let own_uid = unsafe { libc::geteuid() };
    if peer != Some(own_uid) {
        return audited(
            home,
            "unconfigured",
            "request",
            None,
            "denied",
            WireResponse::refusal(RefusalCode::Denied),
        );
    }

    // Re-read the policy per request: `asb caller rm` takes effect immediately.
    let rules = policy::load(home);
    let Some((caller, permissions)) = rules.identify(request.token.as_deref()) else {
        let op = match &request.payload {
            RequestPayload::List => "list",
            _ => "resolve",
        };
        return audited(
            home,
            "unconfigured",
            op,
            None,
            "denied",
            WireResponse::refusal(RefusalCode::Denied),
        );
    };
    let caller = caller.to_string();

    match request.payload {
        RequestPayload::List => match read_vault(home) {
            None => audited(
                home,
                &caller,
                "list",
                None,
                "unavailable",
                WireResponse::refusal(RefusalCode::Unavailable),
            ),
            Some(vault) => {
                let names = vault
                    .meta()
                    .into_iter()
                    .filter(|meta| allowed(permissions, &meta.name))
                    .collect();
                audited(
                    home,
                    &caller,
                    "list",
                    None,
                    "ok",
                    WireResponse::names(names),
                )
            }
        },
        RequestPayload::Resolve { name } => {
            // Policy is checked before the vault is opened, so an unlisted name
            // reveals nothing about what the vault contains.
            if !vault::valid_name(&name) || !allowed(permissions, &name) {
                return audited(
                    home,
                    &caller,
                    "resolve",
                    Some(&name),
                    "denied",
                    WireResponse::refusal(RefusalCode::Denied),
                );
            }
            let Some(vault) = read_vault(home) else {
                return audited(
                    home,
                    &caller,
                    "resolve",
                    Some(&name),
                    "unavailable",
                    WireResponse::refusal(RefusalCode::Unavailable),
                );
            };
            match vault.get(&name) {
                None => audited(
                    home,
                    &caller,
                    "resolve",
                    Some(&name),
                    "unknown",
                    WireResponse::refusal(RefusalCode::Unknown),
                ),
                Some(entry) if entry.is_expired(now_ms()) => audited(
                    home,
                    &caller,
                    "resolve",
                    Some(&name),
                    "expired",
                    WireResponse::refusal(RefusalCode::Expired),
                ),
                // Refuse a legacy value that could never be a credential rather
                // than print control characters into a caller's session.
                Some(entry) if vault::validate_value(entry.value()).is_err() => audited(
                    home,
                    &caller,
                    "resolve",
                    Some(&name),
                    "invalid",
                    WireResponse::refusal(RefusalCode::BadRequest),
                ),
                Some(entry) => audited(
                    home,
                    &caller,
                    "resolve",
                    Some(&name),
                    "ok",
                    WireResponse::value(entry.value().to_string(), entry.kind()),
                ),
            }
        }
        RequestPayload::Ping => WireResponse::pong(),
    }
}

fn handle(home: &Home, mut stream: UnixStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let peer = peer_uid(&stream);

    let mut line = String::new();
    let mut reader = BufReader::new(&stream).take(MAX_REQUEST_BYTES as u64);
    let response = match reader.read_line(&mut line) {
        Ok(0) | Err(_) => WireResponse::refusal(RefusalCode::BadRequest),
        Ok(_) if line.trim().is_empty() => WireResponse::refusal(RefusalCode::BadRequest),
        Ok(_) => respond(home, line.trim(), peer),
    };
    let _ = stream.write_all(format!("{}\n", encode(&response)).as_bytes());
    let _ = stream.flush();
}

fn serve(home: Home, socket: PathBuf) -> std::io::Result<()> {
    home.ensure()?;
    // A stale socket from a killed daemon would make bind() fail.
    if socket.exists() {
        let _ = fs::remove_file(&socket);
    }
    let listener = UnixListener::bind(&socket)?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    install_signal_handlers(&socket);
    eprintln!("asbd listening on {}", socket.display());

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let home = home.clone();
                thread::spawn(move || handle(&home, stream));
            }
            Err(error) => eprintln!("asbd: accept failed: {error}"),
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    let mut socket: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => match args.next() {
                Some(path) => socket = Some(PathBuf::from(path)),
                None => {
                    eprintln!("asbd: --socket needs a path");
                    return ExitCode::from(2);
                }
            },
            "--help" | "-h" => {
                println!("asbd {} - resolver daemon\n\nusage: asbd [--socket PATH]\n\nThe socket defaults to <ASB_HOME>/daemon.sock (override with ASB_SOCKET).", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--version" => {
                println!("asbd {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("asbd: unknown argument '{other}' (try asbd --help)");
                return ExitCode::from(2);
            }
        }
    }

    let home = Home::resolve();
    let socket = socket.unwrap_or_else(|| home.socket());
    match serve(home, socket) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("asbd: {error}");
            ExitCode::FAILURE
        }
    }
}
