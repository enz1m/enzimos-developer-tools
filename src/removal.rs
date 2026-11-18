// SPDX-License-Identifier: MIT
//! Conservative developer-profile removal, preserving data and shared tools.
use crate::{
    Result,
    planner::{
        Packages, digest, ordinary, package_state, removal_candidates, review, selected_profiles,
        strings,
    },
    refused,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub fn plan(
    selection: &Value,
    current: &Packages,
    enrollment: &Value,
    others: &[Value],
    uid: u32,
    removable: &dyn Fn(&[String]) -> Result<bool>,
) -> Result<Value> {
    let groups = selected_profiles(selection)?;
    ordinary(uid)?;
    let enrolled = strings(&enrollment["profiles"]);
    if groups.iter().any(|g| !enrolled.contains(g)) {
        return Err(refused("profile-not-enrolled"));
    }
    let retained = enrolled
        .iter()
        .filter(|g| !groups.contains(g))
        .cloned()
        .collect::<BTreeSet<_>>();
    let other_groups = others
        .iter()
        .flat_map(|r| strings(&r["profiles"]))
        .collect::<BTreeSet<_>>();
    let keep = retained
        .iter()
        .chain(&other_groups)
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let owned = strings(&enrollment["new_packages"]);
    let candidates = removal_candidates(
        &owned,
        &package_state(&enrollment["versions"])?,
        current,
        &keep,
    );
    let accepted = candidates.is_empty() || removable(&candidates)?;
    let chosen = if accepted { candidates.clone() } else { vec![] };
    let preserved = owned
        .iter()
        .filter(|p| !chosen.contains(p))
        .cloned()
        .collect::<BTreeSet<_>>();
    Ok(review(json!({
        "schema": 1, "operation": "remove", "uid": uid, "profiles": groups,
        "retained_profiles": retained, "transaction_packages": chosen, "preserved_owned_packages": preserved,
        "package_state_sha256": digest(&json!(current)), "enrollment_sha256": digest(enrollment),
        "other_enrollments_sha256": digest(&json!(others)), "dependency_check_refused": !candidates.is_empty() && !accepted,
        "removes_user_data": false, "removes_subordinate_ids": false, "removes_package_dependencies": false, "stops_running_work": false,
    })))
}

pub fn resulting_enrollment(
    enrollment: &Value,
    reviewed: &Value,
    current: &Packages,
) -> Result<Value> {
    if digest(enrollment) != reviewed["enrollment_sha256"].as_str().unwrap_or_default() {
        return Err(refused("enrollment-changed"));
    }
    let removed = strings(&reviewed["transaction_packages"]);
    if removed.iter().any(|n| current.contains_key(n)) {
        return Err(refused("removed-package-result-mismatch"));
    }
    let mut result = enrollment.clone();
    result["profiles"] = reviewed["retained_profiles"].clone();
    result["new_packages"] = json!(
        strings(&enrollment["new_packages"])
            .into_iter()
            .filter(|n| !removed.contains(n))
            .collect::<Vec<_>>()
    );
    if let Some(versions) = result["versions"].as_object_mut() {
        versions.retain(|n, _| !removed.contains(n));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enrollment() -> Value {
        json!({"schema": 1, "uid": 1000, "profiles": ["containers", "virtualization"], "new_packages": ["podman", "passt", "qemu-base"],
               "versions": {"podman": "1", "passt": "1", "qemu-base": "1"}, "subordinate_ids_created": null})
    }
    fn current() -> Packages {
        [("podman", "1"), ("passt", "1"), ("qemu-base", "1")]
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn dependency_refusal_keeps_packages_and_says_why() {
        let r = plan(
            &json!(["containers"]),
            &current(),
            &enrollment(),
            &[],
            1000,
            &|_| Ok(false),
        )
        .unwrap();
        assert_eq!(r["plan"]["transaction_packages"], json!([]));
        assert_eq!(r["plan"]["dependency_check_refused"], true);
    }

    #[test]
    fn other_accounts_keep_their_profiles_and_unenrolled_removal_refused() {
        let other = json!({"profiles": ["containers"]});
        let r = plan(
            &json!(["containers", "virtualization"]),
            &current(),
            &enrollment(),
            &[other],
            1000,
            &|_| Ok(true),
        )
        .unwrap();
        assert_eq!(r["plan"]["transaction_packages"], json!(["qemu-base"]));
        assert_eq!(
            plan(
                &json!(["build"]),
                &current(),
                &enrollment(),
                &[],
                1000,
                &|_| Ok(true)
            )
            .unwrap_err()
            .0,
            "profile-not-enrolled"
        );
    }

    #[test]
    fn enrollment_after_removal_drops_only_removed_packages() {
        let e = enrollment();
        let r = plan(&json!(["containers"]), &current(), &e, &[], 1000, &|_| {
            Ok(true)
        })
        .unwrap();
        let mut after = current();
        after.remove("podman");
        let result = resulting_enrollment(&e, &r["plan"], &after).unwrap();
        assert_eq!(result["profiles"], json!(["virtualization"]));
        assert_eq!(result["new_packages"], json!(["passt", "qemu-base"]));
        assert_eq!(
            resulting_enrollment(&e, &r["plan"], &current())
                .unwrap_err()
                .0,
            "removed-package-result-mismatch"
        );
    }
}
