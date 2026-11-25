//! Cross-binary integration tests: `asb`, `asbd` and `asb-mcp` together.
//!
//! Run with `cargo test --workspace`. Every test uses a temporary `ASB_HOME` and
//! synthetic values only.

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::thread::sleep;
use std::time::{Duration, Instant};

use asb_testkit::{fixture, TestHome, FIXTURES};
use serde_json::{json, Value};

fn text_of(response: &Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn initialize() -> String {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "it", "version": "0" } }
    })
    .to_string()
}

fn tools_list() -> String {
    json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }).to_string()
}

fn tool_call(id: u32, tool: &str, arguments: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": { "name": tool, "arguments": arguments } }).to_string()
}

fn refused_with(response: &Value, code: &str) {
    assert_eq!(
        response["result"]["isError"],
        json!(true),
        "expected an error result: {response}"
    );
    assert_eq!(text_of(response), format!("refused: {code}"));
}

#[test]
fn list_never_reveals_a_value() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller("ci", &["*"]);

    let plain = home.must(&["list"]);
    let json = home.must(&["list", "--json"]);
    assert!(plain.contains("app-token"));
    assert!(json.contains("registered"));

    let _daemon = home.start_daemon();
    let names = home.must_as(Some(&home.token_path("ci")), &["names"]);
    let names_json = home.must_as(Some(&home.token_path("ci")), &["names", "--json"]);

    let responses = home.mcp_session(
        &[
            initialize(),
            tools_list(),
            tool_call(3, "secret_list", json!({})),
        ],
        Some(&home.token_path("ci")),
    );
    let mcp_listing = responses[2]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();

    // Resolve something first so the audit log has a successful line to inspect.
    let resolved = home.resolve_as(Some(&home.token_path("ci")), "app-token");
    assert_eq!(
        String::from_utf8_lossy(&resolved.stdout).trim(),
        fixture("app-token")
    );

    let audit = home.audit_text();
    assert!(audit.contains("app-token"), "the attempt should be audited");

    for (_, value) in FIXTURES {
        for (label, output) in [
            ("asb list", &plain),
            ("asb list --json", &json),
            ("asb names", &names),
            ("asb names --json", &names_json),
            ("mcp secret_list", &mcp_listing),
            ("audit log", &audit),
        ] {
            assert!(!output.contains(value), "{label} leaked a value");
        }
    }

    assert!(mcp_listing.contains("app-token"));
}

#[test]
fn an_unconfigured_caller_resolves_nothing() {
    let home = TestHome::new();
    home.init_and_seed();
    let _daemon = home.start_daemon();

    let stranger = home.dir().join("stranger.token");
    std::fs::write(&stranger, "a-token-that-was-never-issued\n").unwrap();

    for token in [None, Some(stranger.as_path())] {
        let output = home.resolve_as(token, "app-token");
        assert!(!output.status.success(), "an unconfigured caller must fail");
        assert!(output.stdout.is_empty(), "no value may be printed");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("refused: denied"),
            "expected a denied refusal, got: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    // Same through MCP: no token, then a bogus token.
    let responses = home.mcp_session(
        &[
            initialize(),
            tool_call(3, "secret_resolve", json!({ "name": "app-token" })),
        ],
        None,
    );
    refused_with(&responses[1], "denied");
    let responses = home.mcp_session(
        &[
            initialize(),
            tool_call(3, "secret_resolve", json!({ "name": "app-token" })),
        ],
        Some(&stranger),
    );
    refused_with(&responses[1], "denied");

    let audit = home.audit_text();
    assert!(audit.contains("\"outcome\":\"denied\""));
    for (_, value) in FIXTURES {
        assert!(!audit.contains(value));
    }
}

#[test]
fn an_expired_entry_is_refused_everywhere() {
    let home = TestHome::new();
    home.init();
    home.set("app-token", fixture("app-token"));
    home.caller("ci", &["*"]);
    let _daemon = home.start_daemon();
    let token = home.token_path("ci");

    // Created after the daemon is up, so the TTL is measured from here.
    home.set_ttl("ephemeral", fixture("api-key"), "2000ms");
    let early = home.resolve_as(Some(&token), "ephemeral");
    assert!(
        early.status.success(),
        "a fresh detected entry must resolve: {}",
        String::from_utf8_lossy(&early.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&early.stdout).trim(),
        fixture("api-key")
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last = String::new();
    while Instant::now() < deadline {
        let output = home.resolve_as(Some(&token), "ephemeral");
        last = String::from_utf8_lossy(&output.stderr).to_string();
        if !output.status.success() {
            assert_eq!(last.trim(), "asb: refused: expired");
            break;
        }
        sleep(Duration::from_millis(100));
    }
    assert!(last.contains("expired"), "the entry never expired: {last}");

    // A registered entry is unaffected.
    assert!(home.resolve_as(Some(&token), "app-token").status.success());

    // `asb exec` refuses and does not run the command.
    let marker = home.dir().join("exec-ran");
    let output = std::process::Command::new(asb_testkit::binary("asb"))
        .args(["exec", "--env", "ephemeral", "--", "/bin/sh", "-c"])
        .arg(format!("touch {}", marker.display()))
        .env("ASB_HOME", home.home())
        .env("ASB_PASSPHRASE_FILE", home.passphrase_file())
        .output()
        .expect("run asb exec");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("expired"));
    assert!(
        !marker.exists(),
        "the child must not run when a value is unavailable"
    );

    // MCP sees the same refusal.
    let responses = home.mcp_session(
        &[
            initialize(),
            tool_call(3, "secret_resolve", json!({ "name": "ephemeral" })),
        ],
        Some(&token),
    );
    refused_with(&responses[1], "expired");

    // The name is still listed (metadata only), never its value.
    let names = home.must_as(Some(&token), &["names", "--json"]);
    assert!(names.contains("ephemeral"));
    assert!(!names.contains(fixture("api-key")));
}

#[test]
fn a_wrong_passphrase_fails_closed() {
    let home = TestHome::new();
    home.init_and_seed();

    // CLI with a passphrase that does not match the vault.
    let wrong = home.dir().join("wrong.key");
    std::fs::write(&wrong, "not-the-passphrase\n").unwrap();
    std::fs::set_permissions(&wrong, Permissions::from_mode(0o600)).unwrap();
    let output = std::process::Command::new(asb_testkit::binary("asb"))
        .args(["list", "--json"])
        .env("ASB_HOME", home.home())
        .env("ASB_PASSPHRASE_FILE", &wrong)
        .output()
        .expect("run asb list");
    assert_eq!(output.status.code(), Some(1));
    assert!(
        output.stdout.is_empty(),
        "nothing may be printed when the vault cannot be read"
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("could not be decrypted"));

    // The daemon refuses to resolve instead of answering with nothing.
    let daemon = home.start_daemon_with(&[("ASB_PASSPHRASE_FILE", wrong.to_str().unwrap())]);
    home.caller("ci", &["*"]);
    let output = home.resolve_as(Some(&home.token_path("ci")), "app-token");
    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).trim(),
        "asb: refused: unavailable"
    );
    assert!(home.audit_text().contains("\"outcome\":\"unavailable\""));
    daemon.stop();
}

#[test]
fn a_passphrase_file_readable_by_others_is_refused() {
    let home = TestHome::new();
    home.init();
    std::fs::set_permissions(home.passphrase_file(), Permissions::from_mode(0o644)).unwrap();
    let output = home.asb(&["list"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("must not be readable by group or others")
    );
}

#[test]
fn policy_globs_and_the_audit_log() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller("narrow", &["app-*"]);
    home.caller("wide", &["*"]);
    let _daemon = home.start_daemon();
    let narrow = home.token_path("narrow");
    let wide = home.token_path("wide");

    assert!(home.resolve_as(Some(&narrow), "app-token").status.success());

    let denied = home.resolve_as(Some(&narrow), "db-password");
    assert!(!denied.status.success());
    assert_eq!(
        String::from_utf8_lossy(&denied.stderr).trim(),
        "asb: refused: denied"
    );

    // `names` is filtered by the same policy.
    let listed: Value =
        serde_json::from_str(&home.must_as(Some(&narrow), &["names", "--json"])).unwrap();
    let names: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|meta| meta["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["app-token"]);

    let all: Value =
        serde_json::from_str(&home.must_as(Some(&wide), &["names", "--json"])).unwrap();
    assert_eq!(all.as_array().unwrap().len(), FIXTURES.len());

    // A glob is not a prefix match by accident.
    home.caller("bounded", &["api-k??"]);
    let bounded = home.token_path("bounded");
    assert!(home.resolve_as(Some(&bounded), "api-key").status.success());
    assert!(!home
        .resolve_as(Some(&bounded), "app-token")
        .status
        .success());

    let audit = home.audit_text();
    let records: Vec<Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(records
        .iter()
        .any(|record| record["caller"] == json!("narrow")
            && record["name"] == json!("db-password")
            && record["outcome"] == json!("denied")));
    assert!(records
        .iter()
        .any(|record| record["caller"] == json!("wide") && record["outcome"] == json!("ok")));
    assert!(records
        .iter()
        .all(|record| record["ts"].as_str().unwrap().ends_with('Z')));
    for (_, value) in FIXTURES {
        assert!(!audit.contains(value), "the audit log leaked a value");
    }
}

#[test]
fn the_mcp_adapter_lists_and_resolves_through_the_daemon_only() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller("mcp", &["app-*"]);
    let token = home.token_path("mcp");

    // Vault and passphrase are readable here; only the daemon is missing.
    let responses = home.mcp_session(
        &[
            initialize(),
            tool_call(3, "secret_list", json!({})),
            tool_call(4, "secret_resolve", json!({ "name": "app-token" })),
        ],
        Some(&token),
    );
    refused_with(&responses[1], "unavailable");
    refused_with(&responses[2], "unavailable");

    let _daemon = home.start_daemon();
    let responses = home.mcp_session(
        &[
            initialize(),
            tools_list(),
            tool_call(3, "secret_list", json!({})),
            tool_call(4, "secret_resolve", json!({ "name": "app-token" })),
            tool_call(5, "secret_resolve", json!({ "name": "db-password" })),
            tool_call(6, "secret_resolve", json!({})),
            tool_call(7, "secret_delete", json!({ "name": "app-token" })),
        ],
        Some(&token),
    );

    assert_eq!(
        responses[0]["result"]["serverInfo"]["name"],
        json!("agent-secret-broker")
    );
    assert_eq!(
        responses[0]["result"]["protocolVersion"],
        json!("2025-06-18")
    );
    let tools: Vec<&str> = responses[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(tools, vec!["secret_list", "secret_resolve"]);

    let listing: Value = serde_json::from_str(
        responses[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let names: Vec<&str> = listing
        .as_array()
        .unwrap()
        .iter()
        .map(|meta| meta["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["app-token"]);
    assert!(!responses[2]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains(fixture("app-token")));

    assert_eq!(
        responses[3]["result"]["content"][0]["text"],
        json!(fixture("app-token"))
    );
    refused_with(&responses[4], "denied");
    refused_with(&responses[5], "bad-request");
    assert_eq!(responses[6]["result"]["isError"], json!(true));
    assert!(responses[6]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("unknown tool"));
}

#[test]
fn exec_injects_entries_and_refuses_to_half_run() {
    let home = TestHome::new();
    home.init_and_seed();

    let output = std::process::Command::new(asb_testkit::binary("asb"))
        .args([
            "exec",
            "--env",
            "APP_TOKEN=app-token",
            "--env",
            "DB_PASSWORD=db-password",
            "--",
            "/bin/sh",
            "-c",
            "printf '%s|%s' \"$APP_TOKEN\" \"$DB_PASSWORD\"",
        ])
        .env("ASB_HOME", home.home())
        .env("ASB_PASSPHRASE_FILE", home.passphrase_file())
        .output()
        .expect("run asb exec");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        format!("{}|{}", fixture("app-token"), fixture("db-password"))
    );

    let marker = home.dir().join("should-not-exist");
    let output = std::process::Command::new(asb_testkit::binary("asb"))
        .args([
            "exec",
            "--env",
            "app-token",
            "--env",
            "absent",
            "--",
            "/bin/sh",
            "-c",
        ])
        .arg(format!("touch {}", marker.display()))
        .env("ASB_HOME", home.home())
        .env("ASB_PASSPHRASE_FILE", home.passphrase_file())
        .output()
        .expect("run asb exec");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot resolve 'absent': unknown"));
    assert!(
        !Path::new(&marker).exists(),
        "the command must not run with a missing variable"
    );
}

#[test]
fn rotation_and_removal_change_what_resolves() {
    let home = TestHome::new();
    home.init();
    home.set("app-token", fixture("app-token"));
    home.caller("ci", &["*"]);
    let _daemon = home.start_daemon();
    let token = home.token_path("ci");

    let rotated = home.must(&["rotate", "app-token", "--length", "48"]);
    let rotated = rotated.trim().to_string();
    assert_eq!(rotated.len(), 48);
    assert_ne!(rotated, fixture("app-token"));
    let resolved = home.resolve_as(Some(&token), "app-token");
    assert_eq!(String::from_utf8_lossy(&resolved.stdout).trim(), rotated);
    assert!(!home.must(&["list", "--json"]).contains(&rotated));

    home.must(&["rm", "app-token"]);
    let gone = home.resolve_as(Some(&token), "app-token");
    assert!(!gone.status.success());
    assert_eq!(
        String::from_utf8_lossy(&gone.stderr).trim(),
        "asb: refused: unknown"
    );
}
