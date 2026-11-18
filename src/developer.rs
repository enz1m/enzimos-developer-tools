// SPDX-License-Identifier: MIT
//! Installed read-only observations: the extension, enrollments and plans.
use crate::{
    Result, bundles, downloads,
    jobs::JobStore,
    planner::{self, digest, package_state, strings},
    profiles::{self, PROFILES},
    refused, removal, storage, subids,
    system::System,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub const STATE: &str = "/var/lib/enzimos/developer";
pub const EXTENSION: &str = "/usr/share/enzimos/developer/extension";
/// The filesystem package files are installed into.
pub const INSTALL_ROOT: &str = "/usr";

pub struct Developer<S> {
    pub system: S,
    pub state: PathBuf,
    pub extension: PathBuf,
    pub owner: u32,
    pub store: JobStore,
}

impl<S: System> Developer<S> {
    pub fn new(system: S, state: &Path, extension: &Path, owner: u32) -> Result<Self> {
        Ok(Self {
            store: JobStore::new(&state.join("jobs"), owner)?,
            system,
            state: state.into(),
            extension: extension.into(),
            owner,
        })
    }

    pub fn installed() -> Result<Self>
    where
        S: Default,
    {
        Self::new(S::default(), Path::new(STATE), Path::new(EXTENSION), 0)
    }

    /// The extension manifest; `None` when no extension is installed.
    pub fn manifest(&self) -> Result<Option<Value>> {
        match bundles::read_regular(
            &self.extension.join("manifest.json"),
            self.owner,
            bundles::MAX_MANIFEST,
        ) {
            Ok(data) => bundles::decode_manifest(&data).map(Some),
            Err(e) if e.0 == "bundle-file-missing" => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn require_manifest(&self) -> Result<Value> {
        self.manifest()?
            .ok_or_else(|| refused("extension-not-installed"))
    }

    /// Shipped packages, or else the current manifest's download cache.
    fn package_source(&self, manifest: &Value) -> PathBuf {
        let directory = self.extension.join("packages");
        if directory.exists() {
            directory
        } else {
            downloads::cache_path(&self.state, manifest)
        }
    }

    /// Shipped packages, or the verified download cache.
    pub fn package_directory(&self, manifest: &Value, names: &[String]) -> Result<PathBuf> {
        let directory = self.package_source(manifest);
        bundles::verify_files(manifest, &directory, self.owner, Some(names))?;
        Ok(directory)
    }

    /// Exact installed size of the transaction from the verified archives the
    /// install would use; `None` when any is absent, unverified or unreadable.
    pub fn installed_bytes(&self, manifest: &Value, names: &[String]) -> Option<u64> {
        bundles::installed_size(manifest, &self.package_source(manifest), self.owner, names).ok()
    }

    /// Advisory free space, deliberately outside every reviewed plan: it changes
    /// constantly and must not make a Start stale.
    pub fn disk(&self) -> Value {
        let cache = downloads::cache_root(&self.state);
        let cache = cache
            .ancestors()
            .find(|p| p.exists())
            .unwrap_or(Path::new("/"));
        json!({"free_bytes": downloads::available_bytes(Path::new(INSTALL_ROOT)), "cache_free_bytes": downloads::available_bytes(cache)})
    }

    pub fn subordinate_allocation(&self, uid: u32) -> Result<Value> {
        let account = self.system.account(uid)?;
        let (subuid, subgid, reserved) = self.system.subid_inputs()?;
        subids::allocation(&account, uid, &subuid, &subgid, &reserved)
    }

    pub fn review(&self, profiles: &Value, uid: u32, operation: &str) -> Result<Value> {
        self.system.account(uid)?;
        let installed = self.system.installed()?;
        match operation {
            "remove" => removal::plan(
                profiles,
                &installed,
                &self.enrollment(uid)?,
                &self.other_enrollments(uid)?,
                uid,
                &|n| self.system.removable(n),
            ),
            "download" => downloads::plan(profiles, &installed, &self.require_manifest()?, uid),
            "install" => {
                let manifest = self.require_manifest()?;
                let mut result = planner::extension_plan(profiles, &installed, &manifest, uid)?;
                result["plan"]["enrollment_sha256"] = json!(digest(&self.enrollment(uid)?));
                let installed_bytes = self
                    .installed_bytes(&manifest, &strings(&result["plan"]["transaction_packages"]));
                result["plan"]["installed_bytes"] = json!(installed_bytes);
                result["plan"]["installed_bytes_known"] = json!(installed_bytes.is_some());
                if strings(&result["plan"]["profiles"])
                    .iter()
                    .any(|p| p == "containers")
                {
                    result["plan"]["subordinate_ids"] = self.subordinate_allocation(uid)?;
                }
                Ok(planner::review(result["plan"].take()))
            }
            _ => Err(refused("operation-unavailable")),
        }
    }

    pub fn query(&self, uid: u32) -> Result<Value> {
        self.system.account(uid)?;
        let installed = self.system.installed()?;
        let enrolled = strings(&self.enrollment(uid)?["profiles"]);
        let manifest = self.manifest()?;
        let (compatible, reason) = match &manifest {
            None => (false, Some("extension-not-installed".to_owned())),
            Some(m) => match bundles::compatible(m, &installed) {
                Ok(()) => (true, None),
                Err(e) => (false, Some(e.0)),
            },
        };
        let profile_rows = PROFILES.iter().map(|p| {
            let packages = p.packages.iter().map(|n| (n.to_string(), json!(installed.get(*n)))).collect::<serde_json::Map<_, _>>();
            (p.name.to_owned(), json!({"enrolled": enrolled.iter().any(|e| e == p.name), "installed": p.packages.iter().all(|n| installed.contains_key(*n)), "packages": packages}))
        }).collect::<serde_json::Map<_, _>>();
        Ok(
            json!({"schema": 1, "extension_available": manifest.is_some(), "extension_compatible": compatible,
            "extension_download_supported": manifest.as_ref().is_some_and(|m| m["schema"] == 2),
            "unavailable_reason": reason, "profiles": profile_rows}),
        )
    }

    fn users(&self) -> PathBuf {
        self.state.join("users")
    }

    pub fn enrollment(&self, uid: u32) -> Result<Value> {
        let invalid = || refused("enrollment-record-invalid");
        let Some(record) = storage::read_json(&self.users(), &format!("{uid}.json"), self.owner)?
        else {
            return Ok(
                json!({"schema": 1, "uid": uid, "profiles": [], "new_packages": [], "versions": {}, "subordinate_ids_created": null}),
            );
        };
        let fields = [
            "schema",
            "uid",
            "profiles",
            "new_packages",
            "versions",
            "subordinate_ids_created",
        ];
        let object = record
            .as_object()
            .filter(|o| o.len() == fields.len() && fields.iter().all(|f| o.contains_key(*f)))
            .ok_or_else(invalid)?;
        if object["schema"] != 1 || !object["schema"].is_u64() || object["uid"] != uid {
            return Err(invalid());
        }
        let enrolled = object["profiles"].as_array().ok_or_else(invalid)?;
        let names = strings(&object["profiles"]);
        if names.len() != enrolled.len()
            || names.len() > PROFILES.len()
            || names.iter().any(|n| profiles::profile(n).is_none())
            || names
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != names.len()
        {
            return Err(invalid());
        }
        let versions = package_state(&object["versions"])?;
        let permitted = profiles::all_packages();
        let new = object["new_packages"].as_array().ok_or_else(invalid)?;
        let new_names = strings(&object["new_packages"]);
        if new_names.len() != new.len()
            || new_names.len() > permitted.len()
            || new_names
                .iter()
                .any(|p| !permitted.contains(p.as_str()) || !versions.contains_key(p))
            || new_names
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != new_names.len()
        {
            return Err(invalid());
        }
        Ok(record)
    }

    pub fn other_enrollments(&self, uid: u32) -> Result<Vec<Value>> {
        let directory = self.users();
        if !directory.exists() {
            return Ok(vec![]);
        }
        storage::ensure_directory(&directory, self.owner)?;
        let mut uids = Vec::new();
        for entry in std::fs::read_dir(&directory)? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            let other = stem
                .parse::<u32>()
                .ok()
                .filter(|o| o.to_string() == stem && (1000..u32::MAX).contains(o))
                .ok_or_else(|| refused("enrollment-record-invalid"))?;
            uids.push(other);
            if uids.len() > 4096 {
                return Err(refused("enrollment-database-bound"));
            }
        }
        uids.sort_by_key(std::string::ToString::to_string);
        uids.into_iter()
            .filter(|o| *o != uid)
            .map(|o| self.enrollment(o))
            .collect()
    }

    pub fn save_enrollment(&self, uid: u32, record: &Value) -> Result<()> {
        if record["uid"] != uid {
            return Err(refused("enrollment-owner-mismatch"));
        }
        storage::atomic_json(&self.users(), &format!("{uid}.json"), record, self.owner)
    }
}
