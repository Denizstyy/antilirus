//! Klasör gezinmesi. Sembolik bağları izlemez, aynı klasöre iki kez girmez.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Dosya barındırmayan, çekirdeğin ürettiği klasörler.
const VIRTUAL: [&str; 2] = ["/proc", "/sys"];

pub fn walk(roots: &[PathBuf], exclude: &[PathBuf], mut on_file: impl FnMut(PathBuf), mut on_error: impl FnMut(&Path, io::Error)) {
    let mut seen: HashSet<(u64, u64)> = HashSet::new();
    let mut stack: Vec<PathBuf> = roots.iter().rev().cloned().collect();
    while let Some(path) = stack.pop() {
        if exclude.iter().any(|e| path.starts_with(e)) || VIRTUAL.iter().any(|v| path.starts_with(v)) {
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                on_error(&path, e);
                continue;
            }
        };
        if meta.is_dir() {
            if !seen.insert((meta.dev(), meta.ino())) {
                continue;
            }
            match fs::read_dir(&path) {
                Ok(entries) => {
                    for entry in entries {
                        match entry {
                            Ok(e) => stack.push(e.path()),
                            Err(e) => on_error(&path, e),
                        }
                    }
                }
                Err(e) => on_error(&path, e),
            }
        } else if meta.is_file() {
            // Sabit bağlar da verilir: karantinada dosyanın her adı kaldırılmalı.
            on_file(path);
        }
    }
}
