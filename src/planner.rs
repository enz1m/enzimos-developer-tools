// SPDX-License-Identifier: MIT
//! Review-bound optional package selections, preserving pre-existing tools.
use crate::{
    Result, bundles,
    profiles::{self, PROFILES},
    refused,
};
use enzimos_platform::json::fingerprint;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub type Packages = BTreeMap<String, String>;

pub fn digest(value: &Value) -> String {
    fingerprint(value).unwrap_or_default()
}

pub fn review(plan: Value) -> Value {
    json!({"plan_sha256": digest(&plan), "plan": plan})
}

pub fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn selected_profiles(value: &Value) -> Result<Vec<String>> {
    let refuse = || refused("profile-selection");
    let list = value
        .as_array()
        .filter(|l| !l.is_empty() && l.len() <= PROFILES.len())
        .ok_or_else(refuse)?;
    let names = list
        .iter()
        .map(|v| {
            v.as_str()
                .filter(|n| profiles::profile(n).is_some())
                .map(str::to_owned)
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(refuse)?;
    let sorted = names.iter().cloned().collect::<BTreeSet<_>>();
    if sorted.len() != names.len() {
        return Err(refuse());
    }
    Ok(sorted.into_iter().collect())
}

fn package_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"@._+:-".contains(c))
}

pub fn package_state(value: &Value) -> Result<Packages> {
    let refuse = || refused("package-state");
    let object = value
        .as_object()
        .filter(|o| o.len() <= 65536)
        .ok_or_else(refuse)?;
    object
        .iter()
        .map(|(name, version)| {
            let version = version.as_str().filter(|v| {
                (1..=256).contains(&v.chars().count())
                    && !v.chars().any(|c| c.is_whitespace() || (c as u32) < 32)
            });
            match version {
                Some(v) if package_name(name) => Ok((name.clone(), v.to_owned())),
                _ => Err(refuse()),
            }
        })
        .collect()
}

pub fn ordinary(uid: u32) -> Result<()> {
    if !(1000..u32::MAX).contains(&uid) {
        return Err(refused("ordinary-account-required"));
    }
    Ok(())
}

pub fn install_plan(
    selection: &Value,
    current: &Packages,
    offered: &Packages,
    uid: u32,
) -> Result<Value> {
    let groups = selected_profiles(selection)?;
    ordinary(uid)?;
    let wanted = groups
        .iter()
        .flat_map(|g| profiles::profile(g).unwrap().packages.iter().copied())
        .collect::<BTreeSet<_>>();
    if wanted.iter().any(|p| !offered.contains_key(*p)) {
        return Err(refused("profile-package-unavailable"));
    }
    let packages = wanted
        .iter()
        .map(|p| json!({"name": p, "installed": current.get(*p), "target": offered[*p]}))
        .collect::<Vec<_>>();
    let setup = groups
        .iter()
        .flat_map(|g| profiles::profile(g).unwrap().user_setup.iter().copied())
        .collect::<BTreeSet<_>>();
    Ok(review(json!({
        "schema": 1, "operation": "install", "uid": uid, "profiles": groups, "packages": packages,
        "package_state_sha256": digest(&json!(current)), "available_state_sha256": digest(&json!(offered)),
        "new_packages": wanted.iter().filter(|p| !current.contains_key(**p)).collect::<Vec<_>>(),
        "user_setup": setup, "starts_network_services": false, "enables_linger": false,
        "adds_privileged_groups": false, "removes_user_data": false,
    })))
}

/// Owned packages that may go: installed by this account's enrollment, at the
/// enrolled version, and not needed by a retained profile. Upgraded packages
/// need a new review; dependencies and personal data are never inferred.
pub fn removal_candidates(
    new_packages: &[String],
    versions: &Packages,
    current: &Packages,
    retained: &[String],
) -> Vec<String> {
    let keep = retained
        .iter()
        .filter_map(|g| profiles::profile(g))
        .flat_map(|p| p.packages.iter().copied())
        .collect::<BTreeSet<_>>();
    let mut result = new_packages
        .iter()
        .filter(|p| !keep.contains(p.as_str()) && current.get(*p) == versions.get(*p))
        .cloned()
        .collect::<Vec<_>>();
    result.sort();
    result
}

pub fn extension_plan(
    selection: &Value,
    installed: &Packages,
    manifest: &Value,
    uid: u32,
) -> Result<Value> {
    bundles::compatible(manifest, installed)?;
    let rows = bundles::rows(manifest);
    let available = rows
        .iter()
        .map(|(n, r)| {
            (
                n.clone(),
                r["version"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    let mut result = install_plan(selection, installed, &available, uid)?;
    let plan = result["plan"].as_object_mut().unwrap();
    let selected = plan["profiles"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let closure = selected
        .iter()
        .flat_map(|g| {
            manifest["closures"][g]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect::<BTreeSet<_>>();
    let missing = closure
        .iter()
        .filter(|n| !installed.contains_key(*n))
        .cloned()
        .collect::<Vec<_>>();
    let new = plan["new_packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let extra: Map<String, Value> = [
        ("extension_id", manifest["id"].clone()),
        ("extension_manifest_sha256", json!(digest(manifest))),
        ("package_closure", json!(closure)),
        (
            "new_dependency_packages",
            json!(
                missing
                    .iter()
                    .filter(|n| !new.contains(*n))
                    .collect::<Vec<_>>()
            ),
        ),
        (
            "download_bytes",
            json!(
                missing
                    .iter()
                    .map(|n| rows[n]["bytes"].as_u64().unwrap_or(0))
                    .sum::<u64>()
            ),
        ),
        ("transaction_packages", json!(missing)),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect();
    plan.extend(extra);
    let plan = Value::Object(plan.clone());
    result = review(plan);
    Ok(result)
}

pub fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
