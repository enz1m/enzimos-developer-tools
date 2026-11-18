// SPDX-License-Identifier: MIT
//! The fixed host commands and databases a developer transaction touches.
use crate::{
    Result,
    planner::{Packages, package_state},
    refused, subids,
};
use enzimos_platform::process;
use serde_json::{Map, Value};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

pub const PACMAN_CONFIG: &str = "/usr/lib/enzimos-developer/pacman.conf";

/// Every side effect outside the private state directory goes through here.
pub trait System {
    fn installed(&self) -> Result<Packages>;
    /// Would removing exactly these packages leave every dependency satisfied?
    fn removable(&self, names: &[String]) -> Result<bool>;
    fn install(&self, paths: &[PathBuf]) -> Result<()>;
    fn remove(&self, names: &[String]) -> Result<()>;
    /// An ordinary login account's name.
    fn account(&self, uid: u32) -> Result<String>;
    /// (/etc/subuid, /etc/subgid, every account UID and group GID).
    fn subid_inputs(&self) -> Result<(String, String, Vec<u64>)>;
    fn add_subids(&self, account: &str, start: u64, count: u64) -> Result<()>;
    fn boot_id(&self) -> Result<String>;
    fn package_manager_busy(&self) -> bool;
    /// Hold the OS operation lock and confirm storage and transitions are idle.
    fn exclusive(&self) -> Result<Box<dyn std::any::Any>>;
}

#[derive(Default)]
pub struct Host;

fn pacman(args: &[&str], timeout: u64, limit: usize) -> Result<process::Output> {
    process::run(
        "/usr/bin/pacman",
        args,
        &[],
        Duration::from_secs(timeout),
        limit,
    )
}

/// Run a pacman transaction with its output going straight to the unit journal.
/// Output is never captured or bounded: cutting pacman off mid-commit would
/// leave a held database lock and a partial transaction. Only the deadline
/// stops it, with SIGTERM first so pacman can release its lock.
#[allow(unsafe_code, reason = "Linux syscall ABI (kill).")]
fn transaction(args: &[&str], timeout: Duration) -> std::io::Result<std::process::ExitStatus> {
    let mut child = std::process::Command::new("/usr/bin/pacman")
        .args(args)
        .stdin(std::process::Stdio::null())
        .spawn()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        if std::time::Instant::now() >= deadline {
            unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
            let grace = std::time::Instant::now() + Duration::from_secs(30);
            while std::time::Instant::now() < grace {
                if child.try_wait()?.is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

impl System for Host {
    fn installed(&self) -> Result<Packages> {
        let output = pacman(&["-Q"], 15, 2 * 1024 * 1024)
            .map_err(|_| refused("package-query-unavailable"))?;
        if !output.status.success() {
            return Err(refused("package-query-unavailable"));
        }
        let text =
            String::from_utf8(output.stdout).map_err(|_| refused("package-query-invalid"))?;
        let mut rows = Map::new();
        for line in text.lines() {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            if fields.len() != 2 || rows.contains_key(fields[0]) {
                return Err(refused("package-query-invalid"));
            }
            rows.insert(fields[0].into(), fields[1].into());
        }
        package_state(&Value::Object(rows))
    }

    fn removable(&self, names: &[String]) -> Result<bool> {
        let mut args = vec![
            "--config",
            PACMAN_CONFIG,
            "-R",
            "--print",
            "--print-format",
            "%n",
            "--",
        ];
        args.extend(names.iter().map(String::as_str));
        let output = pacman(&args, 15, 65536).map_err(|_| refused("removal-check-bound"))?;
        if !output.status.success() {
            return Ok(false);
        }
        let mut printed = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        printed.sort();
        let mut wanted = names.to_vec();
        wanted.sort();
        Ok(printed == wanted)
    }

    fn install(&self, paths: &[PathBuf]) -> Result<()> {
        let paths = paths
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        let mut args = vec![
            "--config",
            PACMAN_CONFIG,
            "-U",
            "--needed",
            "--noconfirm",
            "--",
        ];
        args.extend(paths.iter().map(String::as_str));
        let status = transaction(&args, Duration::from_secs(1200))
            .map_err(|_| refused("package-transaction-not-completed"))?;
        if !status.success() {
            return Err(refused("package-transaction-not-completed"));
        }
        Ok(())
    }

    fn remove(&self, names: &[String]) -> Result<()> {
        let mut args = vec!["--config", PACMAN_CONFIG, "-R", "--noconfirm", "--"];
        args.extend(names.iter().map(String::as_str));
        let status = transaction(&args, Duration::from_secs(1200))
            .map_err(|_| refused("package-removal-not-completed"))?;
        if !status.success() {
            return Err(refused("package-removal-not-completed"));
        }
        Ok(())
    }

    fn account(&self, uid: u32) -> Result<String> {
        let account = enzimos_platform::accounts::lookup_uid(uid)
            .map_err(|_| refused("ordinary-account-required"))?;
        if account.uid != uid
            || !subids::account_name(&account.name)
            || ["/usr/bin/nologin", "/bin/false", "/usr/bin/false"]
                .contains(&account.shell.as_str())
        {
            return Err(refused("ordinary-account-required"));
        }
        Ok(account.name)
    }

    #[allow(
        unsafe_code,
        reason = "Linux syscall ABI (endgrent, endpwent, getgrent, getpwent and others)."
    )]
    fn subid_inputs(&self) -> Result<(String, String, Vec<u64>)> {
        let read = |p: &str| match std::fs::read_to_string(p) {
            Ok(text) => Ok(text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
            Err(_) => Err(refused("subid-database-invalid")),
        };
        let mut reserved = Vec::new();
        // NSS enumeration, as the account tools themselves see it.
        unsafe {
            libc::setpwent();
            loop {
                let row = libc::getpwent();
                if row.is_null() || reserved.len() > 65536 {
                    break;
                }
                reserved.push(u64::from((*row).pw_uid));
            }
            libc::endpwent();
            libc::setgrent();
            loop {
                let row = libc::getgrent();
                if row.is_null() || reserved.len() > 65536 {
                    break;
                }
                reserved.push(u64::from((*row).gr_gid));
            }
            libc::endgrent();
        }
        Ok((read("/etc/subuid")?, read("/etc/subgid")?, reserved))
    }

    fn add_subids(&self, account: &str, start: u64, count: u64) -> Result<()> {
        let range = format!("{start}-{}", start + count - 1);
        let output = process::run(
            "/usr/bin/usermod",
            &[
                "--add-subuids",
                &range,
                "--add-subgids",
                &range,
                "--",
                account,
            ],
            &[],
            Duration::from_secs(20),
            65536,
        )
        .map_err(|_| refused("subordinate-ids-setup-incomplete"))?;
        if !output.status.success() {
            return Err(refused("subordinate-ids-setup-incomplete"));
        }
        Ok(())
    }

    fn boot_id(&self) -> Result<String> {
        enzimos_policy::operation::boot_id()
    }

    fn package_manager_busy(&self) -> bool {
        Path::new("/var/lib/pacman/db.lck").exists()
    }

    fn exclusive(&self) -> Result<Box<dyn std::any::Any>> {
        let lock = enzimos_policy::operation::lock().map_err(|_| refused("operation-busy"))?;
        enzimos_policy::storage::storage_guard().map_err(|_| refused("storage-guard-refused"))?;
        enzimos_policy::transition_idle::Snapshot::online()
            .map_err(|_| refused("transition-pending"))?;
        Ok(Box::new(lock))
    }
}
