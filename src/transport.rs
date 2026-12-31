// SPDX-License-Identifier: MIT
//! Bounded downloads of descriptor-pinned public package bytes.
use crate::{Result, bundles, refused, storage};
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    time::{Duration, Instant},
};

/// Only frozen official Arch archive packages and signatures.
pub fn source(url: &str) -> Result<&str> {
    if url.is_empty() || url.len() > 2048 || url.chars().any(|c| c as u32 <= 32) {
        return Err(refused("download-source-invalid"));
    }
    let path = url
        .strip_prefix("https://archive.archlinux.org/repos/")
        .ok_or_else(|| refused("download-source-not-allowed"))?;
    let parts = path.split('/').collect::<Vec<_>>();
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|c| c.is_ascii_digit());
    let file = parts.last().copied().unwrap_or_default();
    let ok = parts.len() == 7
        && digits(parts[0], 4)
        && digits(parts[1], 2)
        && digits(parts[2], 2)
        && ["core", "extra"].contains(&parts[3])
        && parts[4] == "os"
        && parts[5] == "x86_64"
        && bundles::filename(file.strip_suffix(".sig").unwrap_or(file));
    if !ok {
        return Err(refused("download-source-not-allowed"));
    }
    Ok(url)
}

pub struct Fetch<'a> {
    pub url: &'a str,
    pub target: &'a Path,
    pub sha256: &'a str,
    pub bytes: u64,
    pub owner: u32,
    pub deadline: Instant,
}

/// Download to a temporary file, verify size and hash, then rename. An existing
/// verified target is kept. `tick` reports progress and may cancel.
pub async fn fetch(job: Fetch<'_>, tick: &mut dyn FnMut(u64) -> Result<()>) -> Result<u64> {
    source(job.url)?;
    if !crate::planner::hex(job.sha256, 64) || job.bytes == 0 || job.bytes > 512 * 1024 * 1024 {
        return Err(refused("download-bound"));
    }
    let name = job
        .target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if !bundles::filename(name.strip_suffix(".sig").unwrap_or(&name)) {
        return Err(refused("download-target-invalid"));
    }
    let parent = job
        .target
        .parent()
        .ok_or_else(|| refused("download-target-invalid"))?;
    storage::ensure_directory(parent, job.owner)?;
    if let Ok((size, digest)) = bundles::file_digest(job.target, job.owner, job.bytes)
        && size == job.bytes
        && digest == job.sha256
    {
        tick(size)?;
        return Ok(size);
    }
    let temporary = parent.join(format!(
        ".download-{}",
        enzimos_platform::files::random_hex(16)?
    ));
    let result = async {
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        // reqwest takes the process default; later calls find it already set.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(Duration::from_secs(30))
            .user_agent("enzimOS-developer/2")
            .build()
            .map_err(|_| refused("download-transport-unavailable"))?;
        let request = client.get(job.url).header("Accept-Encoding", "identity");
        let mut response = tokio::time::timeout_at(job.deadline.into(), request.send())
            .await
            .map_err(|_| refused("download-deadline"))?
            .map_err(|_| refused("download-unavailable"))?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(refused("download-status-refused"));
        }
        let encoding = response
            .headers()
            .get("content-encoding")
            .map(|v| v.to_str().unwrap_or("?").to_ascii_lowercase());
        if encoding.is_some_and(|e| e != "identity") {
            return Err(refused("download-encoding-refused"));
        }
        if response.content_length().is_some_and(|l| l != job.bytes) {
            return Err(refused("download-length-refused"));
        }
        let mut digest = Sha256::new();
        let mut count = 0u64;
        loop {
            let remaining = job.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(refused("download-deadline"));
            }
            let chunk = tokio::time::timeout(remaining, response.chunk())
                .await
                .map_err(|_| refused("download-deadline"))?
                .map_err(|_| refused("download-unavailable"))?;
            let Some(chunk) = chunk else { break };
            count += chunk.len() as u64;
            if count > job.bytes {
                return Err(refused("download-body-bound"));
            }
            output.write_all(&chunk)?;
            digest.update(&chunk);
            tick(count)?;
        }
        if count != job.bytes || format!("{:x}", digest.finalize()) != job.sha256 {
            return Err(refused("download-integrity-refused"));
        }
        output.sync_all()?;
        std::fs::rename(&temporary, job.target)?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(count)
    }
    .await;
    let _ = std::fs::remove_file(&temporary);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_frozen_official_archive_sources() {
        let ok = "https://archive.archlinux.org/repos/2026/09/09/extra/os/x86_64/git-2.51-1-x86_64.pkg.tar.zst";
        assert!(source(ok).is_ok() && source(&format!("{ok}.sig")).is_ok());
        for bad in [
            "http://archive.archlinux.org/repos/2026/09/09/extra/os/x86_64/git-2.51-1-x86_64.pkg.tar.zst",
            "https://archive.archlinux.org:8443/repos/2026/09/09/extra/os/x86_64/git-2.51-1-x86_64.pkg.tar.zst",
            "https://user@archive.archlinux.org/repos/2026/09/09/extra/os/x86_64/git-2.51-1-x86_64.pkg.tar.zst",
            "https://archive.archlinux.org/repos/2026/09/09/extra/os/x86_64/git-2.51-1-x86_64.pkg.tar.zst?x=1",
            "https://archive.archlinux.org/repos/2026/09/09/testing/os/x86_64/git-2.51-1-x86_64.pkg.tar.zst",
            "https://archive.archlinux.org/repos/2026/09/09/extra/os/x86_64/../git.pkg.tar.zst",
            "https://mirror.example/repos/2026/09/09/extra/os/x86_64/git-2.51-1-x86_64.pkg.tar.zst",
        ] {
            assert!(source(bad).is_err(), "{bad}");
        }
    }
}
