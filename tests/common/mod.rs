#![allow(dead_code)]

use std::{
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use factlog::{Fact, Journal};

/// 2026-12-01T00:00:00.000Z plus `secs`.
pub fn at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_796_083_200 + secs)
}

pub fn writer(dir: &Path, secs: u64) -> Journal {
    Journal::options()
        .create(true)
        .clock(move || at(secs))
        .open(dir)
        .unwrap()
}

pub fn file(dir: &Path) -> PathBuf {
    dir.join("journal.jsonl")
}

pub fn bytes(dir: &Path) -> Vec<u8> {
    std::fs::read(file(dir)).unwrap()
}

/// The journal's lines, each with its `\n`.
pub fn lines(dir: &Path) -> Vec<Vec<u8>> {
    bytes(dir)
        .split_inclusive(|&b| b == b'\n')
        .map(<[u8]>::to_vec)
        .collect()
}

/// A journal of `n` records with distinct bodies.
pub fn filled(dir: &Path, n: usize) -> Journal {
    let mut journal = writer(dir, 0);
    journal
        .append_all((0..n).map(|i| Fact::new("test.fact", format!("fact {i}"))))
        .unwrap();
    journal
}
