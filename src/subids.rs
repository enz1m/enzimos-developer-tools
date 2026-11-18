// SPDX-License-Identifier: MIT
//! Collision-free subordinate-ID planning across both account databases.
use crate::{Result, refused};
use serde_json::{Value, json};

pub const COUNT: u64 = 65536;
const FIRST: u64 = 100000;
const LIMIT: u64 = u32::MAX as u64;

pub fn account_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

pub fn parse(text: &str) -> Result<Vec<(String, u64, u64)>> {
    if text.len() > 4 * 1024 * 1024 {
        return Err(refused("subid-database-bound"));
    }
    let mut rows = Vec::new();
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let fields = line.split(':').collect::<Vec<_>>();
        let number = |s: &str| {
            (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
                .then(|| s.parse::<u64>().ok())
                .flatten()
        };
        match (
            fields.len(),
            fields.first(),
            fields.get(1).and_then(|s| number(s)),
            fields.get(2).and_then(|s| number(s)),
        ) {
            (3, Some(who), Some(start), Some(count))
                if !who.is_empty()
                    && count >= 1
                    && start >= 1
                    && start.checked_add(count).is_some_and(|end| end <= LIMIT) =>
            {
                rows.push((who.to_string(), start, count));
            }
            _ => return Err(refused("subid-database-invalid")),
        }
    }
    let mut intervals = rows.iter().map(|(_, s, c)| (*s, s + c)).collect::<Vec<_>>();
    intervals.sort();
    if intervals.windows(2).any(|w| w[0].1 > w[1].0) {
        return Err(refused("subid-database-overlap"));
    }
    Ok(rows)
}

pub fn allocation(
    account: &str,
    uid: u32,
    subuid: &str,
    subgid: &str,
    reserved: &[u64],
) -> Result<Value> {
    if !account_name(account) || !(1000..u32::MAX).contains(&uid) {
        return Err(refused("ordinary-account-required"));
    }
    if reserved.len() > 65536 || reserved.iter().any(|v| *v >= LIMIT) {
        return Err(refused("account-id-database-invalid"));
    }
    let (user, group) = (parse(subuid)?, parse(subgid)?);
    let owned = |rows: &[(String, u64, u64)]| {
        rows.iter()
            .filter(|(w, _, _)| w == account || *w == uid.to_string())
            .map(|(_, s, n)| (*s, *n))
            .collect::<Vec<_>>()
    };
    let (owned_u, owned_g) = (owned(&user), owned(&group));
    if !owned_u.is_empty() || !owned_g.is_empty() {
        let enough = |o: &[(u64, u64)]| o.iter().any(|(_, n)| *n >= COUNT);
        if !enough(&owned_u) || !enough(&owned_g) {
            return Err(refused("existing-subids-need-review"));
        }
        let list = |o: &[(u64, u64)]| o.iter().map(|(s, n)| json!([s, n])).collect::<Vec<_>>();
        return Ok(
            json!({"existing": true, "subuid": list(&owned_u), "subgid": list(&owned_g), "append": null}),
        );
    }
    let mut intervals = user
        .iter()
        .chain(&group)
        .map(|(_, s, n)| (*s, s + n))
        .collect::<Vec<_>>();
    intervals.extend(
        reserved
            .iter()
            .chain([&u64::from(uid)])
            .map(|v| (*v, v + 1)),
    );
    intervals.sort();
    let mut start = FIRST;
    for (low, high) in intervals {
        if start + COUNT <= low {
            break;
        }
        start = start.max(high);
    }
    if start + COUNT > LIMIT {
        return Err(refused("subid-capacity"));
    }
    Ok(
        json!({"existing": false, "subuid": [[start, COUNT]], "subgid": [[start, COUNT]], "append": format!("{account}:{start}:{COUNT}\n")}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocation_skips_existing_ranges_and_account_ids() {
        let value = allocation("dev", 1000, "other:100000:65536\n", "", &[165536]).unwrap();
        assert_eq!(value["subuid"], json!([[165537, 65536]]));
        assert_eq!(value["append"], "dev:165537:65536\n");
    }

    #[test]
    fn existing_complete_ranges_are_reused_and_partial_ones_need_review() {
        let value =
            allocation("dev", 1000, "dev:200000:65536\n", "dev:200000:65536\n", &[]).unwrap();
        assert_eq!(value["existing"], true);
        assert_eq!(
            allocation("dev", 1000, "dev:200000:10\n", "dev:200000:65536\n", &[])
                .unwrap_err()
                .0,
            "existing-subids-need-review"
        );
    }

    #[test]
    fn malformed_or_overlapping_databases_refused() {
        for invalid in ["a:1:x\n", "a:18446744073709551615:2\n"] {
            assert_eq!(parse(invalid).unwrap_err().0, "subid-database-invalid");
        }
        assert_eq!(
            parse("a:100:10\nb:105:10\n").unwrap_err().0,
            "subid-database-overlap"
        );
        assert_eq!(
            allocation("Root", 1000, "", "", &[]).unwrap_err().0,
            "ordinary-account-required"
        );
    }
}
