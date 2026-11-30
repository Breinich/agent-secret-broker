//! `asb scan`: look for **known values** on disk.
//!
//! Shape scanners cannot catch a bare 40-character Forgejo token: it has no
//! prefix, so no rule describes it. This one does not guess — it matches the
//! values the calling caller may resolve, literally, and reports them by name,
//! path and line. It never prints a value.

use std::fs;
use std::path::{Path, PathBuf};

/// A transcript or log larger than this is not worth reading in full.
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// A NUL byte in the head means binary, and binary is not a log.
const SNIFF_BYTES: usize = 4096;

pub struct Hit {
    pub name: String,
    pub path: PathBuf,
    pub line: usize,
}

#[derive(Default)]
pub struct Summary {
    pub scanned: usize,
    pub skipped: usize,
    pub hits: Vec<Hit>,
}

/// Walk every path, searching for each `(name, value)` pair. `skip` holds
/// directories that are never entered (the vault and the daemon's state).
pub fn scan(paths: &[PathBuf], values: &[(String, String)], skip: &[PathBuf]) -> Summary {
    let skip: Vec<PathBuf> = skip
        .iter()
        .filter_map(|path| fs::canonicalize(path).ok())
        .collect();
    let mut summary = Summary::default();
    for path in paths {
        walk(path, values, &skip, &mut summary);
    }
    summary
}

fn walk(path: &Path, values: &[(String, String)], skip: &[PathBuf], summary: &mut Summary) {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        eprintln!("asb scan: no such path: {}", path.display());
        return;
    };
    if metadata.file_type().is_symlink() {
        return;
    }
    if metadata.is_file() {
        scan_file(path, values, summary);
        return;
    }
    if !metadata.is_dir() {
        return;
    }
    if is_skipped(path, skip) {
        return;
    }
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) => {
            eprintln!("asb scan: cannot read {}: {error}", path.display());
            return;
        }
    };
    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(kind) = entry.file_type() else {
            summary.skipped += 1;
            continue;
        };
        // Symlinks are never followed: a scan must not escape the tree it was given.
        if kind.is_symlink() {
            summary.skipped += 1;
        } else if kind.is_dir() {
            walk(&child, values, skip, summary);
        } else if kind.is_file() {
            scan_file(&child, values, summary);
        }
    }
}

fn is_skipped(path: &Path, skip: &[PathBuf]) -> bool {
    let Ok(canonical) = fs::canonicalize(path) else {
        return false;
    };
    skip.iter().any(|root| canonical.starts_with(root))
}

fn scan_file(path: &Path, values: &[(String, String)], summary: &mut Summary) {
    let Ok(metadata) = fs::metadata(path) else {
        summary.skipped += 1;
        return;
    };
    if metadata.len() > MAX_FILE_BYTES {
        summary.skipped += 1;
        return;
    }
    let Ok(bytes) = fs::read(path) else {
        summary.skipped += 1;
        return;
    };
    if bytes[..bytes.len().min(SNIFF_BYTES)].contains(&0) {
        summary.skipped += 1;
        return;
    }
    // Lossy is safe here: a value is UTF-8, so a replacement character cannot
    // spell one, and matching on `str` keeps the line count cheap.
    let text = String::from_utf8_lossy(&bytes);
    summary.scanned += 1;
    for (name, value) in values {
        if let Some(index) = text.find(value.as_str()) {
            // First match per file per name is enough; the point is the file.
            let line = text[..index].bytes().filter(|byte| *byte == b'\n').count() + 1;
            summary.hits.push(Hit {
                name: name.clone(),
                path: path.to_path_buf(),
                line,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("asb-scan-unit-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn a_value_is_found_at_its_line() {
        let dir = scratch("line");
        fs::write(dir.join("log.txt"), "first\nsecond\nsynthetic-value-here\n").unwrap();
        let values = vec![("app-token".to_string(), "synthetic-value-here".to_string())];
        let summary = scan(std::slice::from_ref(&dir), &values, &[]);
        assert_eq!(summary.scanned, 1);
        assert_eq!(summary.hits.len(), 1);
        assert_eq!(summary.hits[0].name, "app-token");
        assert_eq!(summary.hits[0].line, 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn binaries_symlinks_and_oversized_files_are_skipped() {
        let dir = scratch("skip");
        let outside = dir.join("outside.txt");
        fs::write(&outside, "synthetic-value-here\n").unwrap();
        let tree = dir.join("tree");
        fs::create_dir_all(&tree).unwrap();
        fs::write(tree.join("blob.bin"), b"\0synthetic-value-here").unwrap();
        let big = tree.join("big.log");
        fs::write(&big, "a".repeat(MAX_FILE_BYTES as usize + 1)).unwrap();
        std::os::unix::fs::symlink(&outside, tree.join("link.txt")).unwrap();

        let values = vec![("app-token".to_string(), "synthetic-value-here".to_string())];
        let summary = scan(std::slice::from_ref(&tree), &values, &[]);
        assert!(
            summary.hits.is_empty(),
            "skipped files must not be searched"
        );
        assert_eq!(summary.scanned, 0);
        assert_eq!(summary.skipped, 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_skipped_root_is_not_entered() {
        let dir = scratch("exclude");
        let state = dir.join("state");
        fs::create_dir_all(&state).unwrap();
        fs::write(state.join("vault.asb"), "synthetic-value-here").unwrap();
        let values = vec![("app-token".to_string(), "synthetic-value-here".to_string())];
        let summary = scan(std::slice::from_ref(&dir), &values, &[state]);
        assert!(summary.hits.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
