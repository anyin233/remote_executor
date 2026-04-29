//! Glob-based artifact collection with size + count caps.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};
use globset::{Glob, GlobSetBuilder};
use sha2::{Digest, Sha256};
use thiserror::Error;
use walkdir::WalkDir;

use dragoon_proto::models::TaskLimits;

#[derive(Debug, Error)]
pub enum QuotaExceeded {
    #[error("max_files exceeded ({actual} > {limit})")]
    MaxFiles { actual: u64, limit: u64 },
    #[error("max_total_size_bytes exceeded ({actual} > {limit})")]
    MaxBytes { actual: u64, limit: u64 },
}

#[derive(Debug, Clone)]
pub struct Collected {
    pub rel_path: String,
    pub abs_path: PathBuf,
    pub size: u64,
    pub sha256: String,
}

pub fn collect(root: &Path, patterns: &[String], limits: &TaskLimits) -> Result<Vec<Collected>> {
    if patterns.is_empty() {
        return Ok(Vec::new());
    }
    let mut builder = GlobSetBuilder::new();
    for p in patterns {
        builder.add(Glob::new(p)?);
    }
    let set = builder.build()?;
    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());

    let mut out: Vec<Collected> = Vec::new();
    let mut total: u64 = 0;
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    let mut entries: Vec<_> = WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .collect();
    entries.sort_by(|a, b| a.path().cmp(b.path()));

    for entry in entries {
        let abs = entry.path();
        let rel = match abs.strip_prefix(&canonical_root) {
            Ok(r) => r.to_path_buf(),
            Err(_) => match abs.strip_prefix(root) {
                Ok(r) => r.to_path_buf(),
                Err(_) => continue,
            },
        };
        if !set.is_match(&rel) {
            continue;
        }
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if !seen.insert(rel_str.clone()) {
            continue;
        }
        let data = std::fs::read(abs)?;
        let size = data.len() as u64;
        let sha = hex::encode(Sha256::digest(&data));
        total += size;
        if (seen.len() as u64) > limits.max_files {
            return Err(anyhow!(QuotaExceeded::MaxFiles {
                actual: seen.len() as u64,
                limit: limits.max_files,
            }));
        }
        if total > limits.max_total_size_bytes {
            return Err(anyhow!(QuotaExceeded::MaxBytes {
                actual: total,
                limit: limits.max_total_size_bytes,
            }));
        }
        out.push(Collected {
            rel_path: rel_str,
            abs_path: abs.to_path_buf(),
            size,
            sha256: sha,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tree(dir: &Path) {
        std::fs::create_dir_all(dir.join("outputs/sub")).unwrap();
        std::fs::write(dir.join("outputs/a.log"), "aaa").unwrap();
        std::fs::write(dir.join("outputs/sub/b.log"), "bb").unwrap();
        std::fs::write(dir.join("outputs/ignore.txt"), "noo").unwrap();
    }

    #[test]
    fn glob_recursive() {
        let dir = tempfile::tempdir().unwrap();
        make_tree(dir.path());
        let out = collect(
            dir.path(),
            &["outputs/**/*.log".into()],
            &TaskLimits::default(),
        )
        .unwrap();
        let paths: std::collections::HashSet<_> = out.iter().map(|c| c.rel_path.clone()).collect();
        assert!(paths.contains("outputs/a.log"));
        assert!(paths.contains("outputs/sub/b.log"));
        assert!(!paths.contains("outputs/ignore.txt"));
    }

    #[test]
    fn empty_patterns_yield_empty() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("x.log"), "x").unwrap();
        let out = collect(dir.path(), &[], &TaskLimits::default()).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn size_quota_enforced() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.log"), "a".repeat(200)).unwrap();
        std::fs::write(dir.path().join("b.log"), "b".repeat(200)).unwrap();
        let limits = TaskLimits {
            max_total_size_bytes: 300,
            max_files: 10,
            timeout_sec: None,
        };
        let r = collect(dir.path(), &["*.log".into()], &limits);
        assert!(r.is_err());
    }

    #[test]
    fn file_count_quota_enforced() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..5 {
            std::fs::write(dir.path().join(format!("a{i}.log")), "x").unwrap();
        }
        let limits = TaskLimits {
            max_total_size_bytes: 10_000,
            max_files: 2,
            timeout_sec: None,
        };
        assert!(collect(dir.path(), &["*.log".into()], &limits).is_err());
    }
}
