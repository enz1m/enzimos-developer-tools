// SPDX-License-Identifier: MIT
//! Review-bound cache acquisition, separate from privileged installation.
use crate::{
    Caller, Result, bundles,
    developer::Developer,
    jobs,
    planner::{self, Packages, digest, strings},
    refused, storage,
    system::System,
    transport,
};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const FREE_FLOOR: u64 = 2 * 1024 * 1024 * 1024;
const BUDGET: Duration = Duration::from_secs(1100);

pub fn plan(profiles: &Value, installed: &Packages, manifest: &Value, uid: u32) -> Result<Value> {
    if manifest["schema"] != 2 {
        return Err(refused("extension-download-not-supported"));
    }
    let mut review = planner::extension_plan(profiles, installed, manifest, uid)?;
    let rows = bundles::rows(manifest);
    let names = strings(&review["plan"]["transaction_packages"]);
    let size = |n: &String, k: &str| rows[n][k].as_u64().unwrap_or(0);
    let total = names
        .iter()
        .map(|n| size(n, "bytes") + size(n, "signature_bytes"))
        .sum::<u64>();
    if total > 1024 * 1024 * 1024 || names.iter().any(|n| size(n, "bytes") > 512 * 1024 * 1024) {
        return Err(refused("download-selection-bound"));
    }
    let plan = review["plan"].as_object_mut().unwrap();
    plan.insert("operation".into(), json!("download"));
    plan.insert("download_bytes".into(), json!(total));
    plan.insert("installed_packages_changed".into(), json!(false));
    plan.insert("automatically_installs".into(), json!(false));
    Ok(planner::review(review["plan"].take()))
}

fn remove_partials(directory: &Path) {
    for entry in std::fs::read_dir(directory).into_iter().flatten().flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".download-")
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

pub fn cache_root(state: &Path) -> PathBuf {
    state.join("cache")
}

pub fn cache_path(state: &Path, manifest: &Value) -> PathBuf {
    cache_root(state).join(digest(manifest))
}

/// Remove every cache entry except the current manifest's and the lock;
/// symlinks are unlinked, never followed.
fn remove_stale(root: &Path, current: &Path) -> Result<()> {
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_name() == ".lock" || entry.path() == current {
            continue;
        }
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Bytes available to unprivileged writers (f_bavail * f_frsize) on `path`'s filesystem.
#[allow(unsafe_code, reason = "Linux syscall ABI (statvfs).")]
pub fn available_bytes(path: &Path) -> Option<u64> {
    let name = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(name.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    (stat.f_bavail as u64).checked_mul(stat.f_frsize as u64)
}

fn free_bytes(path: &Path) -> Result<u64> {
    available_bytes(path).ok_or_else(|| refused("download-free-space-floor"))
}

/// Fetch every reviewed package and signature; partial files are removed,
/// verified files stay for retries. Cancel or caller loss stops the download.
pub async fn execute<S: System>(
    record: &Value,
    developer: &Developer<S>,
    caller: &impl Caller,
) -> Result<Value> {
    let store = &developer.store;
    let id = record["id"].as_str().unwrap_or_default().to_owned();
    caller.live(record).await?;
    let uid = record["uid"].as_u64().unwrap_or(0) as u32;
    let review = developer.review(&record["review"]["plan"]["profiles"], uid, "download")?;
    if review != record["review"] {
        return Err(refused("review-stale"));
    }
    let manifest = developer
        .manifest()?
        .ok_or_else(|| refused("extension-not-installed"))?;
    // One downloader owns the whole cache: a second one is busy, and nothing
    // else writes it, so other manifests' caches and old partials are stale.
    let root = storage::ensure_directory(&cache_root(&developer.state), developer.owner)?;
    let _lock = storage::locked(&root, developer.owner)?;
    let directory = cache_path(&developer.state, &manifest);
    remove_stale(&root, &directory)?;
    let directory = storage::ensure_directory(&directory, developer.owner)?;
    remove_partials(&directory);
    let total = review["plan"]["download_bytes"].as_u64().unwrap_or(0);
    if free_bytes(&directory)? < FREE_FLOOR + total {
        return Err(refused("download-free-space-floor"));
    }
    store.transition(&id, &["validating"], "downloading", None, None)?;
    let started = Instant::now();
    let rows = bundles::rows(&manifest);
    let names = strings(&review["plan"]["transaction_packages"]);
    let mut completed = 0u64;
    for name in &names {
        let row = &rows[name];
        let file = row["filename"].as_str().unwrap_or_default();
        let url = row["url"].as_str().unwrap_or_default();
        for (suffix, bytes, sha) in [
            ("", "bytes", "sha256"),
            (".sig", "signature_bytes", "signature_sha256"),
        ] {
            let size = row[bytes].as_u64().unwrap_or(0);
            if started.elapsed() >= BUDGET {
                return Err(refused("download-deadline"));
            }
            if jobs::state(&store.load(&id, None)?) != "downloading" {
                return Err(refused("download-cancelled"));
            }
            caller.live(record).await?;
            let mut last_report = Instant::now() - Duration::from_secs(2);
            let mut tick = |count: u64| -> Result<()> {
                let now = Instant::now();
                if now - last_report >= Duration::from_secs(1) || count == size {
                    store.progress(&id, completed + count, total)?;
                    last_report = now;
                }
                Ok(())
            };
            let target = directory.join(format!("{file}{suffix}"));
            let fetch = transport::Fetch {
                url: &format!("{url}{suffix}"),
                target: &target,
                sha256: row[sha].as_str().unwrap_or_default(),
                bytes: size,
                owner: developer.owner,
                deadline: (started + BUDGET).min(Instant::now() + Duration::from_secs(600)),
            };
            // Check cancellation and caller liveness even when the transfer stalls.
            let watch = async {
                loop {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    match store.load(&id, None) {
                        Ok(job) if jobs::state(&job) == "downloading" => {}
                        Ok(_) => return refused("download-cancelled"),
                        Err(error) => return error,
                    }
                    if let Err(error) = caller.live(record).await {
                        return error;
                    }
                }
            };
            tokio::select! {
                result = transport::fetch(fetch, &mut tick) => { result?; }
                error = watch => {
                    remove_partials(&directory);
                    return Err(error);
                }
            }
            completed += size;
        }
    }
    if jobs::state(&store.load(&id, None)?) != "downloading" {
        return Err(refused("download-cancelled"));
    }
    bundles::verify_files(&manifest, &directory, developer.owner, Some(&names))?;
    let result = json!({"profiles": review["plan"]["profiles"], "verified_bytes": completed,
        "installed_packages_changed": false, "automatically_installs": false, "requires_fresh_install_review": true});
    store.transition(&id, &["downloading"], "completed", Some(result), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::tests::private_dir;
    use std::fs;

    #[test]
    fn stale_caches_are_removed_without_following_links() {
        let dir = private_dir();
        let (root, outside) = (dir.path().join("cache"), dir.path().join("outside"));
        let current = root.join("a".repeat(64));
        for d in [&current, &root.join("b".repeat(64)), &outside] {
            fs::create_dir_all(d).unwrap();
            fs::write(d.join("pkg"), b"x").unwrap();
        }
        fs::write(root.join(".lock"), b"").unwrap();
        fs::write(current.join(".download-0"), b"partial").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("c".repeat(64))).unwrap();
        remove_stale(&root, &current).unwrap();
        remove_partials(&current);
        let mut left = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        left.sort();
        assert_eq!(left, [".lock".to_owned(), "a".repeat(64)]);
        assert!(
            current.join("pkg").exists()
                && !current.join(".download-0").exists()
                && outside.join("pkg").exists()
        );
    }
}
