//! `asb scan` — value-aware scanning. Every assertion here is also a leak
//! assertion: the value must never appear in stdout or stderr.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use asb_testkit::{fixture, TestHome};

const SCANNER: &str = "secret-scanner";

fn tree(home: &TestHome, name: &str) -> PathBuf {
    let dir = home.dir().join(name);
    fs::create_dir_all(&dir).expect("scan tree");
    dir
}

fn write(path: &Path, contents: impl AsRef<[u8]>) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("parent dir");
    }
    fs::write(path, contents).expect("write file");
}

fn scan(home: &TestHome, caller: &str, paths: &[&Path], extra: &[&str]) -> Output {
    let mut args = vec!["scan".to_string()];
    for path in paths {
        args.push("--path".to_string());
        args.push(path.to_string_lossy().to_string());
    }
    args.extend(extra.iter().map(|flag| flag.to_string()));
    let borrowed: Vec<&str> = args.iter().map(String::as_str).collect();
    home.asb_as(Some(&home.token_path(caller)), &borrowed)
}

fn streams(output: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

/// Every scan test ends here: whatever the values were, none of them may be printed.
fn assert_no_value(label: &str, output: &Output, values: &[&str]) {
    let (stdout, stderr) = streams(output);
    for value in values {
        assert!(!stdout.contains(value), "{label}: stdout leaked a value");
        assert!(!stderr.contains(value), "{label}: stderr leaked a value");
    }
}

#[test]
fn a_planted_value_is_reported_by_file_and_line_and_never_printed() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller(SCANNER, &["*"]);
    let _daemon = home.start_daemon();

    let root = tree(&home, "sessions");
    let file = root.join("transcript.jsonl");
    write(
        &file,
        format!(
            "{{\"role\":\"user\"}}\n{{\"role\":\"assistant\"}}\ntoken: {}\n",
            fixture("app-token")
        ),
    );

    let output = scan(&home, SCANNER, &[&root], &[]);
    let (stdout, stderr) = streams(&output);
    assert_eq!(output.status.code(), Some(1), "a hit must exit 1");
    assert!(
        stdout.contains(&format!("app-token\t{}:3", file.display())),
        "expected name and file:line, got: {stdout}"
    );
    assert!(
        stdout.contains("scanned 1 files, 3 values, 1 hits"),
        "expected the summary line, got: {stdout}"
    );
    assert!(stderr.is_empty(), "unexpected stderr: {stderr}");
    assert_no_value("planted value", &output, &[fixture("app-token")]);
}

#[test]
fn a_clean_tree_exits_zero_with_no_hits() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller(SCANNER, &["*"]);
    let _daemon = home.start_daemon();

    let root = tree(&home, "clean");
    write(&root.join("notes.txt"), "nothing to see here\n");

    let output = scan(&home, SCANNER, &[&root], &[]);
    let (stdout, _) = streams(&output);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout.contains("scanned 1 files, 3 values, 0 hits"));
    assert_no_value("clean tree", &output, &[fixture("app-token")]);
}

#[test]
fn two_values_on_one_line_are_each_reported_once_per_file() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller(SCANNER, &["*"]);
    let _daemon = home.start_daemon();

    let root = tree(&home, "two");
    let file = root.join("env.log");
    write(
        &file,
        format!(
            "APP={}\nBOTH={} {}\n",
            fixture("api-key"),
            fixture("app-token"),
            fixture("db-password")
        ),
    );

    let output = scan(&home, SCANNER, &[&root], &[]);
    let (stdout, _) = streams(&output);
    assert_eq!(output.status.code(), Some(1));
    assert!(stdout.contains(&format!("app-token\t{}:2", file.display())));
    assert!(stdout.contains(&format!("db-password\t{}:2", file.display())));
    assert!(stdout.contains(&format!("api-key\t{}:1", file.display())));
    // One hit per name per file, even though the line holds two values.
    assert!(stdout.contains("scanned 1 files, 3 values, 3 hits"));
    assert_no_value(
        "two values",
        &output,
        &[fixture("app-token"), fixture("db-password")],
    );
}

#[test]
fn a_value_the_caller_may_not_resolve_is_not_searched() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller("limited", &["app-*"]);
    let _daemon = home.start_daemon();

    let root = tree(&home, "restricted");
    write(
        &root.join("leak.log"),
        format!("{}\n", fixture("db-password")),
    );

    let output = scan(&home, "limited", &[&root], &[]);
    let (stdout, _) = streams(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "an unallowed value is invisible"
    );
    assert!(stdout.contains("scanned 1 files, 1 values, 0 hits"));
    assert_no_value("restricted caller", &output, &[fixture("db-password")]);
}

#[test]
fn a_caller_that_may_read_nothing_is_not_an_error() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller("nobody", &["does-not-*"]);
    let _daemon = home.start_daemon();

    let root = tree(&home, "empty-caller");
    write(
        &root.join("leak.log"),
        format!("{}\n", fixture("app-token")),
    );

    let output = scan(&home, "nobody", &[&root], &[]);
    let (stdout, stderr) = streams(&output);
    assert_eq!(output.status.code(), Some(0));
    assert!(
        stderr.contains("may resolve no names"),
        "expected a note: {stderr}"
    );
    assert!(stdout.contains("scanned 1 files, 0 values, 0 hits"));
    assert_no_value("empty caller", &output, &[fixture("app-token")]);
}

#[test]
fn binaries_oversized_files_and_symlinks_are_skipped_and_missing_dirs_reported() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller(SCANNER, &["*"]);
    let _daemon = home.start_daemon();

    let root = tree(&home, "mixed");
    let outside = home.dir().join("outside.txt");
    write(&outside, format!("{}\n", fixture("app-token")));
    write(
        &root.join("blob.bin"),
        format!("\0{}", fixture("app-token")),
    );
    let mut big = vec![b'a'; 9 * 1024 * 1024];
    big.extend_from_slice(fixture("api-key").as_bytes());
    fs::write(root.join("big.log"), &big).expect("big file");
    std::os::unix::fs::symlink(&outside, root.join("link.txt")).expect("symlink");

    let missing = home.dir().join("does-not-exist");
    let output = scan(&home, SCANNER, &[&root, &missing], &[]);
    let (stdout, stderr) = streams(&output);
    assert_eq!(output.status.code(), Some(0), "skipped files are not hits");
    assert!(
        stdout.contains("scanned 0 files, 3 values, 0 hits"),
        "got: {stdout}"
    );
    assert!(stderr.contains("skipped 3 files"), "got: {stderr}");
    assert!(
        stderr.contains(&format!("no such path: {}", missing.display())),
        "the missing directory must be reported: {stderr}"
    );
    assert_no_value(
        "mixed tree",
        &output,
        &[fixture("app-token"), fixture("api-key")],
    );
}

#[test]
fn json_output_has_a_stable_value_free_shape() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller(SCANNER, &["*"]);
    let _daemon = home.start_daemon();

    let root = tree(&home, "json");
    let file = root.join("s.json");
    write(&file, format!("{{\"v\":\"{}\"}}\n", fixture("db-password")));

    let output = scan(&home, SCANNER, &[&root], &["--json"]);
    let (stdout, _) = streams(&output);
    assert_eq!(output.status.code(), Some(1));
    let parsed: serde_json::Value = serde_json::from_str(stdout.trim()).expect("json output");
    let hits = parsed.as_array().expect("an array of hits");
    assert_eq!(hits.len(), 1);
    let hit = hits[0].as_object().expect("an object per hit");
    let mut keys: Vec<&String> = hit.keys().collect();
    keys.sort();
    assert_eq!(keys, ["line", "name", "path"]);
    assert_eq!(hit["name"], serde_json::json!("db-password"));
    assert_eq!(hit["path"], serde_json::json!(file.display().to_string()));
    assert_eq!(hit["line"], serde_json::json!(1));
    assert_no_value("json output", &output, &[fixture("db-password")]);
}

#[test]
fn quiet_prints_only_the_hits() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller(SCANNER, &["*"]);
    let _daemon = home.start_daemon();

    let root = tree(&home, "quiet");
    let file = root.join("q.log");
    write(&file, format!("{}\n", fixture("api-key")));

    let output = scan(&home, SCANNER, &[&root], &["--quiet"]);
    let (stdout, _) = streams(&output);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(stdout, format!("api-key\t{}:1\n", file.display()));
    assert_no_value("quiet", &output, &[fixture("api-key")]);
}

#[test]
fn a_down_daemon_is_exit_two_with_refused_unavailable() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller(SCANNER, &["*"]);

    let root = tree(&home, "down");
    write(&root.join("x.log"), "nothing here\n");

    let output = scan(&home, SCANNER, &[&root], &[]);
    let (stdout, stderr) = streams(&output);
    assert_eq!(output.status.code(), Some(2), "daemon down is exit 2");
    assert!(stdout.is_empty(), "no output on stdout: {stdout}");
    assert!(
        stderr.contains("refused: unavailable"),
        "expected refused: unavailable, got: {stderr}"
    );
}

#[test]
fn a_scan_without_a_path_is_a_usage_error() {
    let home = TestHome::new();
    home.init_and_seed();
    home.caller(SCANNER, &["*"]);

    let output = home.asb_as(Some(&home.token_path(SCANNER)), &["scan"]);
    let (_, stderr) = streams(&output);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr.contains("--path"), "expected a usage hint: {stderr}");
}
