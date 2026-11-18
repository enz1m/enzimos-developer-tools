// SPDX-License-Identifier: MIT
//! Bounded private records with atomic, synchronized replacements.
use crate::{Result, bundles::read_regular, refused};
use enzimos_platform::files;
use serde_json::Value;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

pub const MAX_RECORD: u64 = 1024 * 1024;

pub fn identifier(value: &str) -> bool {
    crate::planner::hex(value, 32)
}

fn safe(path: &Path, owner: u32) -> Result<()> {
    for parent in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match fs::symlink_metadata(parent) {
            Ok(m) if m.is_dir() && (m.uid() == 0 || m.uid() == owner) && m.mode() & 0o022 == 0 => {}
            Ok(_) => return Err(refused("state-directory-unsafe")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(refused("state-directory-unsafe")),
        }
    }
    Ok(())
}

/// A private directory owned by the writer, with protected ancestors.
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
pub fn ensure_directory(path: &Path, owner: u32) -> Result<PathBuf> {
    if unsafe { libc::geteuid() } != owner {
        return Err(refused("state-writer-owner"));
    }
    safe(path, owner)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|_| refused("state-directory-unsafe"))?;
    safe(path, owner)?;
    let m = fs::symlink_metadata(path)?;
    if m.uid() != owner || m.mode() & 0o077 != 0 {
        return Err(refused("state-directory-not-private"));
    }
    Ok(path.to_path_buf())
}

/// Exclusive, non-blocking: a second writer is told the transaction is busy.
pub fn locked(directory: &Path, owner: u32) -> Result<files::Lock> {
    let directory = ensure_directory(directory, owner)?;
    files::Lock::try_acquire(&directory.join(".lock"), owner)?
        .ok_or_else(|| refused("transaction-busy"))
}

/// Exclusive, waiting out brief record updates (progress, status settles) for
/// up to `wait`; a holder beyond that is still reported busy.
pub fn locked_wait(directory: &Path, owner: u32, wait: std::time::Duration) -> Result<files::Lock> {
    let deadline = std::time::Instant::now() + wait;
    loop {
        match locked(directory, owner) {
            Err(e) if e.0 == "transaction-busy" && std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(25))
            }
            other => return other,
        }
    }
}

fn name_ok(name: &str) -> bool {
    name.strip_suffix(".json").is_some_and(|s| {
        let b = s.as_bytes();
        !b.is_empty()
            && b.len() <= 96
            && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'.' || *c == b'-')
    })
}

pub fn atomic_json(directory: &Path, name: &str, value: &Value, owner: u32) -> Result<()> {
    let directory = ensure_directory(directory, owner)?;
    if !name_ok(name) {
        return Err(refused("state-filename"));
    }
    let mut data = serde_json::to_vec(value)?;
    data.push(b'\n');
    if data.len() as u64 > MAX_RECORD {
        return Err(refused("state-record-bound"));
    }
    files::atomic_bounded(
        &directory.join(name),
        &data,
        0o600,
        Some(owner),
        true,
        MAX_RECORD as usize,
    )
}

/// Missing records are `Ok(None)`; anything unsafe or malformed is refused.
pub fn read_json(directory: &Path, name: &str, owner: u32) -> Result<Option<Value>> {
    if !name_ok(name) {
        return Err(refused("state-filename"));
    }
    match read_regular(&directory.join(name), owner, MAX_RECORD) {
        Ok(data) => serde_json::from_slice(&data)
            .map(Some)
            .map_err(|_| refused("state-record-invalid")),
        Err(e) if e.0 == "bundle-file-missing" => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
    pub(crate) fn uid() -> u32 {
        unsafe { libc::geteuid() }
    }
    /// Not /tmp: its sticky world-writable mode fails the ancestor checks.
    pub(crate) fn private_dir() -> tempfile::TempDir {
        let base = std::env::var_os("ENZIMOS_TEST_TMPDIR")
            .or_else(|| std::env::var_os("CARGO_TARGET_DIR"))
            .map_or_else(
                || Path::new(env!("CARGO_MANIFEST_DIR")).join("target"),
                PathBuf::from,
            )
            .join("developer-tests");
        fs::create_dir_all(&base).unwrap();
        let dir = tempfile::Builder::new()
            .prefix("dev-")
            .tempdir_in(base)
            .unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn records_round_trip_privately() {
        let dir = private_dir();
        let jobs = dir.path().join("state/jobs");
        atomic_json(&jobs, "a1.json", &serde_json::json!({"x": 1}), uid()).unwrap();
        assert_eq!(read_json(&jobs, "a1.json", uid()).unwrap().unwrap()["x"], 1);
        assert!(read_json(&jobs, "missing.json", uid()).unwrap().is_none());
        assert_eq!(fs::metadata(&jobs).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            atomic_json(&jobs, "../x.json", &serde_json::json!(1), uid())
                .unwrap_err()
                .0,
            "state-filename"
        );
    }

    #[test]
    fn second_writer_is_busy() {
        let dir = private_dir();
        let _held = locked(dir.path(), uid()).unwrap();
        assert_eq!(
            locked(dir.path(), uid()).err().map(|e| e.0).as_deref(),
            Some("transaction-busy")
        );
        assert_eq!(
            locked_wait(dir.path(), uid(), std::time::Duration::from_millis(60))
                .err()
                .map(|e| e.0)
                .as_deref(),
            Some("transaction-busy")
        );
        drop(_held);
        let (path, (sent, acquired)) = (dir.path().to_path_buf(), std::sync::mpsc::channel());
        let brief = std::thread::spawn(move || {
            let _lock = locked(&path, uid()).unwrap();
            sent.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(150));
        });
        acquired.recv().unwrap();
        locked_wait(dir.path(), uid(), std::time::Duration::from_secs(5)).unwrap();
        brief.join().unwrap();
    }

    #[test]
    fn shared_parent_refused() {
        let dir = private_dir();
        let open = dir.path().join("open");
        fs::create_dir(&open).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            ensure_directory(&open.join("jobs"), uid()).unwrap_err().0,
            "state-directory-unsafe"
        );
    }
}
