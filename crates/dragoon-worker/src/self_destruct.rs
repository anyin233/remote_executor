//! Worker-side self-destruct: delete workdir / state file / current
//! binary as requested by a [`TaskKind::SelfDestruct`] task, then exit
//! the process.
//!
//! The dangerous bits live in [`perform`] — it is called only after the
//! runner has verified the server signature and reported `finish` to
//! the server, so a forged task can never reach this code path.
//!
//! Linux & macOS only. On both, `unlink(2)` on a running ELF/Mach-O
//! binary succeeds; the kernel keeps the inode alive for the running
//! process. Windows is not supported (the OS holds an exclusive lock
//! on a running .exe).

use std::path::{Path, PathBuf};

use dragoon_proto::models::SelfDestructPayload;

/// Per-target outcome of a self-destruct attempt. Each `Option<String>`
/// is `None` on skip-because-not-requested, `Some("ok")` on success,
/// `Some("error: ...")` on failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestructReport {
    pub workdir: Option<String>,
    pub state_file: Option<String>,
    pub binary: Option<String>,
}

impl DestructReport {
    pub fn any_failed(&self) -> bool {
        let failed = |o: &Option<String>| {
            o.as_deref()
                .is_some_and(|s| s.starts_with("error:"))
        };
        failed(&self.workdir) || failed(&self.state_file) || failed(&self.binary)
    }

    pub fn summary(&self) -> String {
        let parts: Vec<String> = [
            ("workdir", &self.workdir),
            ("state_file", &self.state_file),
            ("binary", &self.binary),
        ]
        .iter()
        .filter_map(|(k, v)| v.as_ref().map(|s| format!("{k}={s}")))
        .collect();
        parts.join("; ")
    }
}

/// Inputs the runner hands to [`perform`]. Kept as a plain struct so it
/// can be constructed in tests against synthetic paths.
pub struct DestructPlan {
    pub flags: SelfDestructPayload,
    pub workdir: PathBuf,
    pub state_file: PathBuf,
    pub binary: Option<PathBuf>,
}

/// Best-effort filesystem deletion in the order:
/// 1. workdir (recursive),
/// 2. state file,
/// 3. current binary.
///
/// Each step runs even if a previous one failed — partial cleanup is
/// strictly better than no cleanup, and the caller has already told the
/// server the task is done.
pub fn perform(plan: &DestructPlan) -> DestructReport {
    DestructReport {
        workdir: if plan.flags.delete_workdir {
            Some(remove_dir_result(&plan.workdir))
        } else {
            None
        },
        state_file: if plan.flags.delete_state {
            Some(remove_file_result(&plan.state_file))
        } else {
            None
        },
        binary: if plan.flags.delete_binary {
            match &plan.binary {
                Some(path) => Some(remove_file_result(path)),
                None => Some("error: current_exe path not available".into()),
            }
        } else {
            None
        },
    }
}

fn remove_dir_result(p: &Path) -> String {
    if !p.exists() {
        return "ok (already absent)".into();
    }
    match std::fs::remove_dir_all(p) {
        Ok(()) => "ok".into(),
        Err(e) => format!("error: {e}"),
    }
}

fn remove_file_result(p: &Path) -> String {
    if !p.exists() {
        return "ok (already absent)".into();
    }
    match std::fs::remove_file(p) {
        Ok(()) => "ok".into(),
        Err(e) => format!("error: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn mk_plan(td: &TempDir, flags: SelfDestructPayload) -> (DestructPlan, PathBuf, PathBuf, PathBuf) {
        let workdir = td.path().join("wd");
        fs::create_dir_all(workdir.join("inner")).unwrap();
        fs::write(workdir.join("inner/a.txt"), b"data").unwrap();

        let state = td.path().join("state.json");
        fs::write(&state, br#"{"x":1}"#).unwrap();

        let bin = td.path().join("dragoon-worker.bin");
        fs::write(&bin, b"#!/bin/false\n").unwrap();

        let plan = DestructPlan {
            flags,
            workdir: workdir.clone(),
            state_file: state.clone(),
            binary: Some(bin.clone()),
        };
        (plan, workdir, state, bin)
    }

    #[test]
    fn deletes_all_three_when_all_flags_true() {
        let td = TempDir::new().unwrap();
        let (plan, wd, st, bn) = mk_plan(&td, SelfDestructPayload::default());
        let report = perform(&plan);

        assert!(!wd.exists(), "workdir should be gone");
        assert!(!st.exists(), "state file should be gone");
        assert!(!bn.exists(), "binary should be gone");
        assert_eq!(report.workdir.as_deref(), Some("ok"));
        assert_eq!(report.state_file.as_deref(), Some("ok"));
        assert_eq!(report.binary.as_deref(), Some("ok"));
        assert!(!report.any_failed());
    }

    #[test]
    fn keep_workdir_flag_preserves_workdir() {
        let td = TempDir::new().unwrap();
        let (plan, wd, st, bn) = mk_plan(
            &td,
            SelfDestructPayload {
                delete_workdir: false,
                delete_state: true,
                delete_binary: true,
            },
        );
        let report = perform(&plan);

        assert!(wd.exists());
        assert!(!st.exists());
        assert!(!bn.exists());
        assert!(report.workdir.is_none());
        assert_eq!(report.state_file.as_deref(), Some("ok"));
        assert_eq!(report.binary.as_deref(), Some("ok"));
    }

    #[test]
    fn keep_state_flag_preserves_state_file() {
        let td = TempDir::new().unwrap();
        let (plan, wd, st, bn) = mk_plan(
            &td,
            SelfDestructPayload {
                delete_workdir: true,
                delete_state: false,
                delete_binary: true,
            },
        );
        let report = perform(&plan);

        assert!(!wd.exists());
        assert!(st.exists());
        assert!(!bn.exists());
        assert!(report.state_file.is_none());
    }

    #[test]
    fn keep_binary_flag_preserves_binary() {
        let td = TempDir::new().unwrap();
        let (plan, wd, st, bn) = mk_plan(
            &td,
            SelfDestructPayload {
                delete_workdir: true,
                delete_state: true,
                delete_binary: false,
            },
        );
        let report = perform(&plan);

        assert!(!wd.exists());
        assert!(!st.exists());
        assert!(bn.exists());
        assert!(report.binary.is_none());
    }

    #[test]
    fn missing_paths_count_as_already_absent() {
        let td = TempDir::new().unwrap();
        let plan = DestructPlan {
            flags: SelfDestructPayload::default(),
            workdir: td.path().join("never-existed-wd"),
            state_file: td.path().join("never-existed-state.json"),
            binary: Some(td.path().join("never-existed-bin")),
        };
        let report = perform(&plan);

        assert_eq!(report.workdir.as_deref(), Some("ok (already absent)"));
        assert_eq!(report.state_file.as_deref(), Some("ok (already absent)"));
        assert_eq!(report.binary.as_deref(), Some("ok (already absent)"));
        assert!(!report.any_failed());
    }

    #[test]
    fn binary_path_missing_is_an_error() {
        let td = TempDir::new().unwrap();
        let workdir = td.path().join("wd");
        std::fs::create_dir(&workdir).unwrap();
        let plan = DestructPlan {
            flags: SelfDestructPayload::default(),
            workdir,
            state_file: td.path().join("state"),
            binary: None,
        };
        let report = perform(&plan);
        assert!(report.binary.as_deref().unwrap().starts_with("error:"));
        assert!(report.any_failed());
    }

    #[test]
    fn summary_contains_only_attempted_steps() {
        let report = DestructReport {
            workdir: Some("ok".into()),
            state_file: None,
            binary: Some("error: nope".into()),
        };
        let s = report.summary();
        assert!(s.contains("workdir=ok"));
        assert!(!s.contains("state_file"));
        assert!(s.contains("binary=error: nope"));
    }
}
