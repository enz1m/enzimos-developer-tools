// SPDX-License-Identifier: MIT
//! One fixed, review-bound developer transaction in an isolated root process.
use crate::{
    Caller, Result, bundles,
    developer::Developer,
    downloads, jobs,
    planner::{digest, strings},
    profiles, refused, removal,
    system::System,
};
use serde_json::{Value, json};

pub fn before_deadline(record: &Value) -> Result<()> {
    if crate::monotonic_ms() >= record["commit_deadline_ms"].as_u64().unwrap_or(0) {
        return Err(refused("request-expired-before-commit"));
    }
    Ok(())
}

fn fresh<S: System>(record: &Value, developer: &Developer<S>) -> Result<()> {
    if jobs::state(record) != "queued"
        || record["boot_id"].as_str() != Some(developer.system.boot_id()?.as_str())
    {
        return Err(refused("job-not-fresh-queued"));
    }
    Ok(())
}

/// Run the job and always leave a settled record: failures before the commit
/// fail the job, failures after it leave an uncertain outcome that is never replayed.
pub async fn execute<S: System>(
    id: &str,
    developer: &Developer<S>,
    caller: &impl Caller,
) -> Result<Value> {
    let store = &developer.store;
    let record = store.load(id, None)?;
    if jobs::TERMINAL.contains(&jobs::state(&record)) {
        return Ok(record);
    }
    match run(&record, developer, caller).await {
        Ok(record) => Ok(record),
        Err(error) => store.settle(id, &crate::public_code(&error)),
    }
}

async fn run<S: System>(
    record: &Value,
    developer: &Developer<S>,
    caller: &impl Caller,
) -> Result<Value> {
    let store = &developer.store;
    let id = record["id"].as_str().unwrap_or_default();
    let uid = record["uid"].as_u64().unwrap_or(0) as u32;
    let profiles = &record["review"]["plan"]["profiles"];
    if jobs::operation(record) == "download" {
        fresh(record, developer)?;
        before_deadline(record)?;
        store.transition(id, &["queued"], "validating", None, None)?;
        return downloads::execute(record, developer, caller).await;
    }
    let _exclusive = developer.system.exclusive()?;
    fresh(record, developer)?;
    before_deadline(record)?;
    caller.live(record).await?;
    store.transition(id, &["queued"], "validating", None, None)?;
    if jobs::operation(record) == "remove" {
        return remove(record, developer, caller).await;
    }
    let review = developer.review(profiles, uid, "install")?;
    if review != record["review"] {
        return Err(refused("review-stale"));
    }
    let manifest = developer
        .manifest()?
        .ok_or_else(|| refused("extension-not-installed"))?;
    let names = strings(&review["plan"]["transaction_packages"]);
    let directory = developer.package_directory(&manifest, &names)?;
    before_deadline(record)?;
    caller.live(record).await?;
    if developer.review(profiles, uid, "install")? != review {
        return Err(refused("review-stale"));
    }
    if developer.system.package_manager_busy() {
        return Err(refused("package-manager-busy"));
    }
    // Re-verify the package bytes immediately before pacman reads them.
    let rechecked = developer.package_directory(&manifest, &names)?;
    if rechecked != directory {
        return Err(refused("review-stale"));
    }
    before_deadline(record)?;
    store.transition(id, &["validating"], "committing", None, None)?;
    if !names.is_empty() {
        let rows = bundles::rows(&manifest);
        let paths = names
            .iter()
            .map(|n| directory.join(rows[n]["filename"].as_str().unwrap_or_default()))
            .collect::<Vec<_>>();
        developer.system.install(&paths)?;
    }
    let current = developer.system.installed()?;
    let closure = strings(&review["plan"]["package_closure"]);
    if bundles::rows(&manifest).iter().any(|(n, r)| {
        closure.contains(n) && current.get(n).map(String::as_str) != r["version"].as_str()
    }) {
        return Err(refused("installed-package-result-mismatch"));
    }
    bundles::compatible(&manifest, &current)?;
    store.transition(id, &["committing"], "configuring", None, None)?;
    let result = configure(developer, record, &manifest)?;
    store.transition(id, &["configuring"], "completed", Some(result), None)
}

/// Record the enrollment, creating rootless subordinate IDs if containers were chosen.
pub fn configure<S: System>(
    developer: &Developer<S>,
    record: &Value,
    manifest: &Value,
) -> Result<Value> {
    let uid = record["uid"].as_u64().unwrap_or(0) as u32;
    let plan = &record["review"]["plan"];
    let selected = strings(&plan["profiles"]);
    let mut enrollment = developer.enrollment(uid)?;
    if plan["enrollment_sha256"] != digest(&enrollment).as_str() {
        return Err(refused("enrollment-changed"));
    }
    if selected.iter().any(|p| p == "containers") {
        let account = developer.system.account(uid)?;
        let allocation = developer.subordinate_allocation(uid)?;
        if allocation != plan["subordinate_ids"] {
            return Err(refused("subordinate-ids-changed"));
        }
        if allocation["existing"] == false {
            let start = allocation["subuid"][0][0].as_u64().unwrap_or(0);
            let count = allocation["subuid"][0][1].as_u64().unwrap_or(0);
            developer.system.add_subids(&account, start, count)?;
            let checked = developer.subordinate_allocation(uid)?;
            if checked["subuid"] != allocation["subuid"]
                || checked["subgid"] != allocation["subgid"]
            {
                return Err(refused("subordinate-ids-setup-incomplete"));
            }
            enrollment["subordinate_ids_created"] =
                json!({"account": account, "start": start, "count": count});
        }
    }
    let versions = bundles::rows(manifest)
        .into_iter()
        .map(|(n, r)| (n, r["version"].clone()))
        .collect::<std::collections::BTreeMap<_, _>>();
    let union = |a: &Value, b: &Value| {
        strings(a)
            .into_iter()
            .chain(strings(b))
            .collect::<std::collections::BTreeSet<_>>()
    };
    enrollment["profiles"] = json!(union(&enrollment["profiles"], &plan["profiles"]));
    enrollment["new_packages"] = json!(union(&enrollment["new_packages"], &plan["new_packages"]));
    for name in selected
        .iter()
        .filter_map(|p| profiles::profile(p))
        .flat_map(|p| p.packages.iter())
    {
        enrollment["versions"][*name] = versions.get(*name).cloned().unwrap_or(Value::Null);
    }
    developer.save_enrollment(uid, &enrollment)?;
    Ok(
        json!({"profiles": selected, "new_packages": plan["new_packages"],
        "installed_dependency_count": plan["new_dependency_packages"].as_array().map_or(0, Vec::len),
        "rootless_subordinate_ids_ready": selected.iter().any(|p| p == "containers"),
        "personal_data_removed": false, "privileged_groups_added": false, "network_services_started": false, "linger_enabled": false}),
    )
}

async fn remove<S: System>(
    record: &Value,
    developer: &Developer<S>,
    caller: &impl Caller,
) -> Result<Value> {
    let store = &developer.store;
    let id = record["id"].as_str().unwrap_or_default();
    let uid = record["uid"].as_u64().unwrap_or(0) as u32;
    let review = developer.review(&record["review"]["plan"]["profiles"], uid, "remove")?;
    if review != record["review"] {
        return Err(refused("review-stale"));
    }
    before_deadline(record)?;
    caller.live(record).await?;
    if developer.system.package_manager_busy() {
        return Err(refused("package-manager-busy"));
    }
    before_deadline(record)?;
    store.transition(id, &["validating"], "committing", None, None)?;
    let names = strings(&review["plan"]["transaction_packages"]);
    if !names.is_empty() {
        developer.system.remove(&names)?;
    }
    let current = developer.system.installed()?;
    store.transition(id, &["committing"], "configuring", None, None)?;
    let enrollment =
        removal::resulting_enrollment(&developer.enrollment(uid)?, &review["plan"], &current)?;
    developer.save_enrollment(uid, &enrollment)?;
    let plan = &review["plan"];
    let result = json!({"profiles": plan["profiles"], "removed_packages": plan["transaction_packages"],
        "retained_profiles": plan["retained_profiles"], "preserved_owned_packages": plan["preserved_owned_packages"],
        "personal_data_removed": false, "subordinate_ids_removed": false, "package_dependencies_removed": false, "running_work_stopped": false});
    store.transition(id, &["configuring"], "completed", Some(result), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bundles::tests::manifest,
        jobs::{NewJob, tests::BOOT},
        planner::Packages,
        storage::tests::{private_dir, uid},
    };
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    #[derive(Default)]
    struct Fake {
        installed: Mutex<Packages>,
        subuid: Mutex<String>,
        fail_install: bool,
        busy: bool,
        calls: Mutex<Vec<String>>,
    }
    impl System for Fake {
        fn installed(&self) -> Result<Packages> {
            Ok(self.installed.lock().unwrap().clone())
        }
        fn removable(&self, _: &[String]) -> Result<bool> {
            Ok(true)
        }
        fn install(&self, paths: &[PathBuf]) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("install {}", paths.len()));
            if self.fail_install {
                return Err(refused("package-transaction-not-completed"));
            }
            let mut installed = self.installed.lock().unwrap();
            for path in paths {
                let name = path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .split("-1-1-")
                    .next()
                    .unwrap()
                    .to_owned();
                installed.insert(name, "1-1".into());
            }
            Ok(())
        }
        fn remove(&self, names: &[String]) -> Result<()> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("remove {}", names.join(",")));
            let mut installed = self.installed.lock().unwrap();
            names.iter().for_each(|n| {
                installed.remove(n);
            });
            Ok(())
        }
        fn account(&self, _: u32) -> Result<String> {
            Ok("dev".into())
        }
        fn subid_inputs(&self) -> Result<(String, String, Vec<u64>)> {
            let s = self.subuid.lock().unwrap().clone();
            Ok((s.clone(), s, vec![1000]))
        }
        fn add_subids(&self, account: &str, start: u64, count: u64) -> Result<()> {
            self.subuid
                .lock()
                .unwrap()
                .push_str(&format!("{account}:{start}:{count}\n"));
            Ok(())
        }
        fn boot_id(&self) -> Result<String> {
            Ok(BOOT.into())
        }
        fn package_manager_busy(&self) -> bool {
            self.busy
        }
        fn exclusive(&self) -> Result<Box<dyn std::any::Any>> {
            Ok(Box::new(()))
        }
    }

    struct Present(AtomicBool);
    impl Caller for Present {
        async fn live(&self, _: &Value) -> Result<()> {
            if self.0.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(refused("sender-disconnected"))
            }
        }
    }

    fn setup(fake: Fake) -> (tempfile::TempDir, Developer<Fake>) {
        let dir = private_dir();
        let extension = dir.path().join("extension");
        let packages = extension.join("packages");
        fs::create_dir_all(&packages).unwrap();
        let mut m = manifest(1);
        for row in m["packages"].as_array_mut().unwrap() {
            let file = row["filename"].as_str().unwrap().to_owned();
            fs::write(packages.join(&file), b"pkg").unwrap();
            fs::write(packages.join(format!("{file}.sig")), b"sg").unwrap();
            row["sha256"] = json!(enzimos_platform::json::sha256(b"pkg"));
            row["signature_sha256"] = json!(enzimos_platform::json::sha256(b"sg"));
        }
        fs::write(extension.join("manifest.json"), m.to_string()).unwrap();
        for p in [&extension, &packages] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        *fake.installed.lock().unwrap() = [
            ("filesystem", "1"),
            ("glibc", "1"),
            ("pacman", "1"),
            ("systemd", "1"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        let developer = Developer::new(fake, &dir.path().join("state"), &extension, uid()).unwrap();
        (dir, developer)
    }

    fn queue(
        developer: &Developer<Fake>,
        operation: &str,
        profiles: Value,
        request: &str,
    ) -> String {
        let review = developer.review(&profiles, 1000, operation).unwrap();
        let (record, _) = developer
            .store
            .create(NewJob {
                request_id: request,
                uid: 1000,
                sender: ":1.9",
                boot_id: BOOT,
                review: &review,
                caller_session: "3",
                commit_deadline_ms: crate::monotonic_ms() + 60_000,
            })
            .unwrap();
        record["id"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn install_then_partial_remove_preserves_shared_tools() {
        let (_dir, developer) = setup(Fake::default());
        let present = Present(AtomicBool::new(true));
        let id = queue(
            &developer,
            "install",
            json!(["containers", "virtualization"]),
            &"1".repeat(32),
        );
        let done = execute(&id, &developer, &present).await.unwrap();
        assert_eq!(done["state"], "completed", "{done}");
        assert_eq!(done["result"]["rootless_subordinate_ids_ready"], true);
        let enrollment = developer.enrollment(1000).unwrap();
        assert_eq!(
            enrollment["profiles"],
            json!(["containers", "virtualization"])
        );
        assert_eq!(enrollment["subordinate_ids_created"]["count"], 65536);
        let id = queue(&developer, "remove", json!(["containers"]), &"2".repeat(32));
        let done = execute(&id, &developer, &present).await.unwrap();
        assert_eq!(done["state"], "completed", "{done}");
        let removed = strings(&done["result"]["removed_packages"]);
        assert!(removed.contains(&"podman".to_owned()) && !removed.contains(&"passt".to_owned()));
        assert!(developer.system.installed().unwrap().contains_key("passt"));
    }

    #[tokio::test]
    async fn disconnected_caller_never_commits() {
        let (_dir, developer) = setup(Fake::default());
        let id = queue(&developer, "install", json!(["build"]), &"3".repeat(32));
        let done = execute(&id, &developer, &Present(AtomicBool::new(false)))
            .await
            .unwrap();
        assert_eq!(
            (done["state"].as_str(), done["failure"].as_str()),
            (Some("failed"), Some("sender-disconnected"))
        );
        assert!(developer.system.calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn failed_package_transaction_is_uncertain_and_not_replayed() {
        let (_dir, developer) = setup(Fake {
            fail_install: true,
            ..Default::default()
        });
        let present = Present(AtomicBool::new(true));
        let id = queue(&developer, "install", json!(["build"]), &"4".repeat(32));
        let done = execute(&id, &developer, &present).await.unwrap();
        assert_eq!(
            (done["state"].as_str(), done["failure"].as_str()),
            (Some("uncertain"), Some("package-transaction-not-completed"))
        );
        execute(&id, &developer, &present).await.unwrap();
        assert_eq!(developer.system.calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn busy_package_manager_or_changed_state_refuses_before_commit() {
        let (_dir, developer) = setup(Fake {
            busy: true,
            ..Default::default()
        });
        let present = Present(AtomicBool::new(true));
        let id = queue(&developer, "install", json!(["build"]), &"5".repeat(32));
        assert_eq!(
            execute(&id, &developer, &present).await.unwrap()["failure"],
            "package-manager-busy"
        );
        let (_dir, developer) = setup(Fake::default());
        let id = queue(&developer, "install", json!(["build"]), &"6".repeat(32));
        developer
            .system
            .installed
            .lock()
            .unwrap()
            .insert("cmake".into(), "1-1".into());
        assert_eq!(
            execute(&id, &developer, &present).await.unwrap()["failure"],
            "review-stale"
        );
        assert!(developer.system.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn installed_bytes_come_only_from_a_complete_verified_cache_and_free_space_stays_outside_the_plan()
     {
        use crate::bundles::tests::{package_archive, pkginfo, place};
        let (_dir, developer) = setup(Fake::default());
        fs::remove_dir_all(developer.extension.join("packages")).unwrap();
        let review = developer
            .review(&json!(["build"]), 1000, "install")
            .unwrap();
        assert_eq!(
            (
                review["plan"]["installed_bytes"].clone(),
                review["plan"]["installed_bytes_known"].clone()
            ),
            (Value::Null, json!(false))
        );
        let names = strings(&review["plan"]["transaction_packages"]);
        assert!(names.len() > 1);
        let mut manifest = developer.manifest().unwrap().unwrap();
        // Rebind the manifest to real archives, then fill its cache directory.
        let staging = developer.state.join("staging");
        fs::create_dir_all(&staging).unwrap();
        for (i, name) in names.iter().enumerate() {
            place(
                &mut manifest,
                &staging,
                name,
                &package_archive(&pkginfo(name, 100 + i as u64)),
            );
        }
        fs::write(
            developer.extension.join("manifest.json"),
            manifest.to_string(),
        )
        .unwrap();
        let cache = crate::downloads::cache_path(&developer.state, &manifest);
        fs::create_dir_all(&cache).unwrap();
        for dir in [developer.state.join("cache"), cache.clone()] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
        for (i, name) in names.iter().enumerate() {
            let file = format!("{name}-1-1-x86_64.pkg.tar.zst");
            if i > 0 {
                fs::rename(staging.join(&file), cache.join(&file)).unwrap();
                fs::rename(
                    staging.join(format!("{file}.sig")),
                    cache.join(format!("{file}.sig")),
                )
                .unwrap();
            }
        }
        let partial = developer
            .review(&json!(["build"]), 1000, "install")
            .unwrap();
        assert_eq!(partial["plan"]["installed_bytes_known"], false);
        let file = format!("{}-1-1-x86_64.pkg.tar.zst", names[0]);
        fs::rename(staging.join(&file), cache.join(&file)).unwrap();
        fs::rename(
            staging.join(format!("{file}.sig")),
            cache.join(format!("{file}.sig")),
        )
        .unwrap();
        let complete = developer
            .review(&json!(["build"]), 1000, "install")
            .unwrap();
        let expected = (0..names.len() as u64).map(|i| 100 + i).sum::<u64>();
        assert_eq!(
            (
                complete["plan"]["installed_bytes"].as_u64(),
                complete["plan"]["installed_bytes_known"].as_bool()
            ),
            (Some(expected), Some(true))
        );
        assert_ne!(complete["plan_sha256"], partial["plan_sha256"]);
        assert_eq!(
            developer
                .review(&json!(["build"]), 1000, "install")
                .unwrap(),
            complete
        );
        assert!(complete.get("disk").is_none() && complete["plan"].get("free_bytes").is_none());
        let disk = developer.disk();
        assert!(
            disk["free_bytes"].is_u64() && disk["cache_free_bytes"].is_u64(),
            "{disk}"
        );
    }

    #[tokio::test]
    async fn expired_review_never_commits() {
        let (_dir, developer) = setup(Fake::default());
        let review = developer
            .review(&json!(["build"]), 1000, "install")
            .unwrap();
        let (record, _) = developer
            .store
            .create(NewJob {
                request_id: &"7".repeat(32),
                uid: 1000,
                sender: ":1.9",
                boot_id: BOOT,
                review: &review,
                caller_session: "3",
                commit_deadline_ms: 1,
            })
            .unwrap();
        let done = execute(
            record["id"].as_str().unwrap(),
            &developer,
            &Present(AtomicBool::new(true)),
        )
        .await
        .unwrap();
        assert_eq!(done["failure"], "request-expired-before-commit");
        struct ExpireAtFinal(std::sync::atomic::AtomicUsize);
        impl Caller for ExpireAtFinal {
            async fn live(&self, record: &Value) -> Result<()> {
                if self.0.fetch_add(1, Ordering::SeqCst) == 1 {
                    let left = record["commit_deadline_ms"]
                        .as_u64()
                        .unwrap()
                        .saturating_sub(crate::monotonic_ms());
                    tokio::time::sleep(std::time::Duration::from_millis(left + 1)).await;
                }
                Ok(())
            }
        }
        let review = developer
            .review(&json!(["build"]), 1000, "install")
            .unwrap();
        let (record, _) = developer
            .store
            .create(NewJob {
                request_id: &"8".repeat(32),
                uid: 1000,
                sender: ":1.9",
                boot_id: BOOT,
                review: &review,
                caller_session: "3",
                commit_deadline_ms: crate::monotonic_ms() + 1000,
            })
            .unwrap();
        let caller = ExpireAtFinal(std::sync::atomic::AtomicUsize::new(0));
        let done = execute(record["id"].as_str().unwrap(), &developer, &caller)
            .await
            .unwrap();
        assert_eq!(caller.0.load(Ordering::SeqCst), 2);
        assert_eq!(done["failure"], "request-expired-before-commit");
        assert!(
            !developer
                .system
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c.starts_with("install"))
        );
    }
}
