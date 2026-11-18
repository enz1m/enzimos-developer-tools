// SPDX-License-Identifier: MIT
//! Bounded request decoding for the developer bus API.
use crate::{Result, planner, refused, storage};
use enzimos_platform::json::{DecodeFailure, decode_classified};
use serde_json::{Map, Value};
use std::collections::BTreeSet;

const MAX_REQUEST: usize = 4096;

pub fn decode(body: &str, fields: &[&str]) -> Result<Map<String, Value>> {
    if body.len() > MAX_REQUEST {
        return Err(refused("request-bound"));
    }
    let value = decode_classified(body.as_bytes(), MAX_REQUEST).map_err(|e| match e {
        DecodeFailure::Duplicate => refused("duplicate-field"),
        DecodeFailure::Bound => refused("request-bound"),
        DecodeFailure::Malformed => refused("request-invalid"),
    })?;
    let Value::Object(object) = value else {
        return Err(refused("request-fields"));
    };
    let expected = fields
        .iter()
        .copied()
        .chain(["schema"])
        .collect::<BTreeSet<_>>();
    if !object
        .keys()
        .map(String::as_str)
        .eq(expected.iter().copied())
        || !object["schema"].is_u64()
        || object["schema"] != 1
    {
        return Err(refused("request-fields"));
    }
    Ok(object)
}

#[derive(Debug)]
pub struct Commit {
    pub profiles: Vec<String>,
    pub plan_sha256: String,
    pub request_id: String,
    pub allow_interaction: bool,
    pub valid_for_ms: u64,
}

pub fn commit(body: &str) -> Result<Commit> {
    let request = decode(
        body,
        &[
            "profiles",
            "plan_sha256",
            "request_id",
            "allow_interaction",
            "valid_for_ms",
        ],
    )?;
    let profiles = planner::selected_profiles(&request["profiles"])?;
    let plan = request["plan_sha256"]
        .as_str()
        .filter(|d| planner::hex(d, 64));
    let id = request["request_id"]
        .as_str()
        .filter(|r| storage::identifier(r));
    let (Some(plan), Some(id), Some(interaction)) =
        (plan, id, request["allow_interaction"].as_bool())
    else {
        return Err(refused("request-fields"));
    };
    let valid = request["valid_for_ms"]
        .as_u64()
        .filter(|v| request["valid_for_ms"].is_u64() && (1000..=150000).contains(v))
        .ok_or_else(|| refused("request-deadline"))?;
    Ok(Commit {
        profiles,
        plan_sha256: plan.into(),
        request_id: id.into(),
        allow_interaction: interaction,
        valid_for_ms: valid,
    })
}

pub fn job(body: &str) -> Result<String> {
    let request = decode(body, &["job"])?;
    request["job"]
        .as_str()
        .filter(|j| storage::identifier(j))
        .map(str::to_owned)
        .ok_or_else(|| refused("job-id"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(ms: &str) -> String {
        format!(
            r#"{{"schema":1,"profiles":["build"],"plan_sha256":"{}","request_id":"{}","allow_interaction":true,"valid_for_ms":{ms}}}"#,
            "a".repeat(64),
            "b".repeat(32)
        )
    }

    #[test]
    fn commits_need_review_digest_request_id_and_bounded_deadline() {
        assert_eq!(commit(&body("150000")).unwrap().profiles, ["build"]);
        for ms in ["999", "150001", "5000.5", "true"] {
            assert_eq!(commit(&body(ms)).unwrap_err().0, "request-deadline");
        }
        let bad = body("5000").replace(&"b".repeat(32), "B");
        assert_eq!(commit(&bad).unwrap_err().0, "request-fields");
    }

    #[test]
    fn duplicate_extra_and_oversized_requests_refused() {
        assert_eq!(
            decode(r#"{"schema":1,"schema":1,"job":"x"}"#, &["job"])
                .unwrap_err()
                .0,
            "duplicate-field"
        );
        assert_eq!(
            decode(r#"{"schema":1,"job":"x","uid":0}"#, &["job"])
                .unwrap_err()
                .0,
            "request-fields"
        );
        assert_eq!(
            decode(&"x".repeat(5000), &["job"]).unwrap_err().0,
            "request-bound"
        );
        assert_eq!(job(r#"{"schema":1,"job":"../x"}"#).unwrap_err().0, "job-id");
    }
}
