//! `asb set` value fidelity: whole-stdin reads, `--file`, one stripped newline,
//! control-character refusals and the size limit. Synthetic values only, each
//! test in its own temporary `ASB_HOME`, nothing touches a real vault.

use std::fs;
use std::process::Output;

use asb_testkit::{Daemon, TestHome};

const LIMIT: usize = 256 * 1024;

fn home_with_daemon() -> (TestHome, Daemon) {
    let home = TestHome::new();
    home.init();
    home.caller("ci", &["*"]);
    let daemon = home.start_daemon();
    (home, daemon)
}

/// Resolve through the daemon as the permitted caller and return the raw value.
fn resolved(home: &TestHome, name: &str) -> String {
    let output = home.resolve_as(Some(&home.token_path("ci")), name);
    assert!(
        output.status.success(),
        "resolve {name} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut text = String::from_utf8(output.stdout).expect("utf8 value");
    assert!(text.ends_with('\n'), "resolve must end with a newline");
    text.pop();
    text
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

#[test]
fn multiline_stdin_round_trips_byte_for_byte() {
    let (home, _daemon) = home_with_daemon();
    let value = "-----BEGIN SYNTHETIC KEY-----\nline-two\nline-three\n-----END SYNTHETIC KEY-----";

    let output = home.asb_stdin(&["set", "multiline.stdin"], &format!("{value}\n"));
    assert!(
        output.status.success(),
        "set failed: {}",
        stderr_of(&output)
    );

    assert_eq!(resolved(&home, "multiline.stdin"), value);
    // The guarantees that did not change: listing and auditing never carry values.
    assert!(!home.must(&["list", "--json"]).contains("line-two"));
    assert!(!home.audit_text().contains("line-three"));
}

#[test]
fn multiline_file_round_trips_byte_for_byte() {
    let (home, _daemon) = home_with_daemon();
    let value = "key=synthetic-id\nsecret=synthetic-secret";
    let path = home.dir().join("synthetic-material.txt");
    fs::write(&path, format!("{value}\n")).unwrap();

    let output = home.must(&[
        "set",
        "multiline.file",
        "--file",
        &path.display().to_string(),
    ]);
    assert!(
        output.contains("bytes"),
        "set should report the size: {output}"
    );

    assert_eq!(resolved(&home, "multiline.file"), value);
}

#[test]
fn exactly_one_trailing_newline_is_stripped() {
    let (home, _daemon) = home_with_daemon();

    for (name, input, expected) in [
        ("nosuffix", "value-one", "value-one"),
        ("onelf", "value-two\n", "value-two"),
        // Two newlines: one is stripped, the other is content.
        ("twolf", "value-three\n\n", "value-three\n"),
        ("crlf", "value-four\r\n", "value-four"),
    ] {
        let output = home.asb_stdin(&["set", name], input);
        assert!(
            output.status.success(),
            "set {name}: {}",
            stderr_of(&output)
        );
        assert_eq!(resolved(&home, name), expected, "{name}");
    }

    // A single-line value reads and resolves exactly as before.
    assert_eq!(resolved(&home, "onelf"), "value-two");
}

#[test]
fn key_and_secret_pairs_survive_intact() {
    let (home, _daemon) = home_with_daemon();

    let opnsense = "key=synthetic-opnsense-key\nsecret=synthetic-opnsense-secret";
    let output = home.asb_stdin(&["set", "opnsense_api_key"], &format!("{opnsense}\n"));
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(resolved(&home, "opnsense_api_key"), opnsense);

    let pbs = "ID=synthetic-pbs-id\nSecret=synthetic-pbs-secret";
    let path = home.dir().join("pbs-token.txt");
    fs::write(&path, format!("{pbs}\n")).unwrap();
    home.must(&[
        "set",
        "pbs_api_token",
        "--file",
        &path.display().to_string(),
    ]);
    assert_eq!(resolved(&home, "pbs_api_token"), pbs);
}

#[test]
fn empty_and_control_character_values_are_refused() {
    let home = TestHome::new();
    home.init();

    for (input, expected) in [
        ("", "refused: the value is empty"),
        ("\n", "refused: the value is empty"),
        ("a\0b\n", "at byte 1 (0x00)"),
        ("abc\x1bdef\n", "at byte 3 (0x1b)"),
    ] {
        let output = home.asb_stdin(&["set", "bad.probe"], input);
        assert!(!output.status.success(), "{input:?} must be refused");
        let message = stderr_of(&output);
        assert!(
            message.contains(expected),
            "{input:?} should report {expected:?}: {message}"
        );
    }

    // A refusal stores nothing: the name is not in the vault at all.
    assert!(!home.must(&["list", "--json"]).contains("bad.probe"));
}

#[test]
fn size_limit_round_trips_64k_and_refuses_larger() {
    let (home, _daemon) = home_with_daemon();

    let sixty_four_k = "a".repeat(64 * 1024);
    let output = home.asb_stdin(&["set", "big.value"], &format!("{sixty_four_k}\n"));
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(resolved(&home, "big.value"), sixty_four_k);

    let larger = "a".repeat(LIMIT + 64 * 1024);
    let output = home.asb_stdin(&["set", "too-big.value"], &format!("{larger}\n"));
    assert!(
        !output.status.success(),
        "an oversized value must be refused"
    );
    let message = stderr_of(&output);
    assert!(
        message.contains(&LIMIT.to_string()) && message.contains("limit"),
        "the refusal must state the limit: {message}"
    );

    assert!(!home.must(&["list", "--json"]).contains("too-big.value"));
}
