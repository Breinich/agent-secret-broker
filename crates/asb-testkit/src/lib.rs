//! Helpers for the cross-binary integration tests. Not published.
//!
//! Every test gets its own `ASB_HOME`, its own passphrase file and its own
//! synthetic values inside a temporary directory. Nothing here reads or writes a
//! real vault, and no real credential appears in the fixtures.

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

pub const PASSPHRASE: &str = "synthetic-passphrase-do-not-reuse";

/// Deliberately low-entropy phrases, so secret scanners do not flag the fixtures.
pub const FIXTURES: [(&str, &str); 3] = [
    ("app-token", "synthetic-value-for-the-app-token"),
    ("db-password", "synthetic-value-for-the-db-password"),
    ("api-key", "synthetic-value-for-the-api-key"),
];

pub fn fixture(name: &str) -> &'static str {
    FIXTURES
        .iter()
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, value)| *value)
        .unwrap_or_else(|| panic!("no fixture named {name}"))
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn unique_dir() -> PathBuf {
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("asb-it-{}-{unique}", std::process::id()))
}

/// Locate a workspace binary next to the test executable (`target/<profile>/`).
pub fn binary(name: &str) -> PathBuf {
    let override_name = format!("{}_BIN", name.to_uppercase().replace('-', "_"));
    if let Some(path) = std::env::var_os(&override_name) {
        return PathBuf::from(path);
    }
    let exe = std::env::current_exe().expect("test executable path");
    let mut directory = exe
        .parent()
        .expect("test executable directory")
        .to_path_buf();
    // Test binaries live in target/<profile>/deps, but cargo's build-dir layout
    // can nest them deeper, so walk up until the binaries appear.
    for _ in 0..6 {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return candidate;
        }
        match directory.parent() {
            Some(parent) => directory = parent.to_path_buf(),
            None => break,
        }
    }
    panic!(
        "binary '{name}' not found next to {}; run `cargo test --workspace`",
        exe.display()
    );
}

pub struct TestHome {
    dir: PathBuf,
    home: PathBuf,
    passphrase_file: PathBuf,
}

impl Default for TestHome {
    fn default() -> TestHome {
        TestHome::new()
    }
}

impl TestHome {
    pub fn new() -> TestHome {
        TestHome::with_passphrase(PASSPHRASE)
    }

    pub fn with_passphrase(passphrase: &str) -> TestHome {
        let dir = unique_dir();
        fs::create_dir_all(&dir).expect("temporary directory");
        let passphrase_file = dir.join("passphrase.key");
        fs::write(&passphrase_file, format!("{passphrase}\n")).expect("passphrase fixture");
        fs::set_permissions(&passphrase_file, fs::Permissions::from_mode(0o600))
            .expect("passphrase mode");
        let home = dir.join("home");
        TestHome {
            dir,
            home,
            passphrase_file,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn passphrase_file(&self) -> &Path {
        &self.passphrase_file
    }

    pub fn socket(&self) -> PathBuf {
        self.home.join("daemon.sock")
    }

    pub fn audit_path(&self) -> PathBuf {
        self.home.join("audit.log")
    }

    pub fn token_path(&self, id: &str) -> PathBuf {
        self.home.join("callers").join(format!("{id}.token"))
    }

    /// A command with an isolated environment: no ambient ASB_* leaks in.
    pub fn command(&self, name: &str) -> Command {
        let mut command = Command::new(binary(name));
        command
            .env("ASB_HOME", &self.home)
            .env("ASB_PASSPHRASE_FILE", &self.passphrase_file)
            .env_remove("ASB_SOCKET")
            .env_remove("ASB_TOKEN_FILE")
            .env_remove("ASB_CALLER_ID");
        command
    }

    pub fn asb(&self, args: &[&str]) -> Output {
        self.command("asb")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .expect("run asb")
    }

    pub fn asb_stdin(&self, args: &[&str], input: &str) -> Output {
        let mut child = self
            .command("asb")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn asb");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(input.as_bytes())
            .expect("write stdin");
        drop(child.stdin.take());
        child.wait_with_output().expect("asb output")
    }

    /// Run `asb` and assert it succeeded, returning stdout.
    pub fn must(&self, args: &[&str]) -> String {
        let output = self.asb(args);
        assert!(
            output.status.success(),
            "asb {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("utf8 output")
    }

    pub fn init(&self) {
        self.must(&["init"]);
    }

    /// Store a value read from stdin, using the passphrase from the environment.
    pub fn set(&self, name: &str, value: &str) {
        let output = self.asb_stdin(&["set", name], &format!("{value}\n"));
        assert!(
            output.status.success(),
            "set {name} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    pub fn set_ttl(&self, name: &str, value: &str, ttl: &str) {
        let output = self.asb_stdin(&["set", name, "--ttl", ttl], &format!("{value}\n"));
        assert!(
            output.status.success(),
            "set {name} --ttl failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    pub fn init_and_seed(&self) {
        self.init();
        for (name, value) in FIXTURES {
            self.set(name, value);
        }
    }

    /// Register a caller and return its token.
    pub fn caller(&self, id: &str, globs: &[&str]) -> String {
        let mut args = vec!["caller", "add", id];
        for glob in globs {
            args.push("--allow");
            args.push(glob);
        }
        self.must(&args);
        fs::read_to_string(self.token_path(id))
            .expect("token file")
            .trim()
            .to_string()
    }

    pub fn start_daemon(&self) -> Daemon {
        self.start_daemon_with(&[])
    }

    // The child is always waited on by `Daemon`'s `Drop`, which the lint cannot see.
    #[allow(clippy::zombie_processes)]
    pub fn start_daemon_with(&self, extra_env: &[(&str, &str)]) -> Daemon {
        let mut command = self.command("asbd");
        for (key, value) in extra_env {
            command.env(key, value);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn asbd");
        let socket = self.socket();
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
                return Daemon { child };
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!(
            "daemon socket never became connectable at {}",
            socket.display()
        );
    }

    /// `asb` as a caller (token file, if any).
    pub fn asb_as(&self, caller_token: Option<&Path>, args: &[&str]) -> Output {
        let mut command = self.command("asb");
        command.args(args);
        if let Some(path) = caller_token {
            command.env("ASB_TOKEN_FILE", path);
        }
        command
            .stdin(Stdio::null())
            .output()
            .expect("run asb as caller")
    }

    pub fn must_as(&self, caller_token: Option<&Path>, args: &[&str]) -> String {
        let output = self.asb_as(caller_token, args);
        assert!(
            output.status.success(),
            "asb {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("utf8 output")
    }

    /// `asb resolve` as a caller, through the daemon.
    pub fn resolve_as(&self, caller_token: Option<&Path>, name: &str) -> Output {
        self.asb_as(caller_token, &["resolve", "--name", name])
    }

    /// One MCP session: writes the requests, closes stdin, returns the responses.
    pub fn mcp_session(
        &self,
        requests: &[String],
        caller_token: Option<&Path>,
    ) -> Vec<serde_json::Value> {
        let mut command = self.command("asb-mcp");
        if let Some(path) = caller_token {
            command.env("ASB_TOKEN_FILE", path);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn asb-mcp");
        {
            let stdin = child.stdin.as_mut().expect("mcp stdin");
            for request in requests {
                writeln!(stdin, "{request}").expect("write mcp request");
            }
        }
        drop(child.stdin.take());
        let output = child.wait_with_output().expect("mcp output");
        String::from_utf8(output.stdout)
            .expect("utf8 mcp output")
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str(line).expect("mcp response is JSON"))
            .collect()
    }

    pub fn audit_text(&self) -> String {
        fs::read_to_string(self.audit_path()).unwrap_or_default()
    }
}

impl Drop for TestHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub struct Daemon {
    child: Child,
}

impl Daemon {
    pub fn stop(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
