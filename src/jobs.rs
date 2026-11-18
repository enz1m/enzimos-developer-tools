// SPDX-License-Identifier: MIT
//! Caller-owned developer transactions; uncertain commits never replay.
use crate::{Result, planner::digest, refused, storage};
use enzimos_platform::files;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    ffi::CString,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
    time::Duration,
};

const CAPACITY: usize = 256;
/// Finished records kept so repeated request IDs still return their job.
const KEEP_FINISHED: usize = 64;
const LOCK_WAIT: Duration = Duration::from_secs(5);
pub const TERMINAL: [&str; 4] = ["completed", "cancelled", "failed", "uncertain"];
const STATES: [&str; 9] = [
    "queued",
    "validating",
    "downloading",
    "committing",
    "configuring",
    "completed",
    "cancelled",
    "failed",
    "uncertain",
];

fn allowed(from: &str, to: &str) -> bool {
    match from {
        "queued" => ["validating", "cancelled", "failed", "uncertain"].contains(&to),
        "validating" => [
            "downloading",
            "committing",
            "cancelled",
            "failed",
            "uncertain",
        ]
        .contains(&to),
        "downloading" => ["completed", "cancelled", "failed"].contains(&to),
        "committing" => ["configuring", "uncertain"].contains(&to),
        "configuring" => ["completed", "uncertain"].contains(&to),
        _ => false,
    }
}

pub fn sender(value: &str) -> bool {
    value
        .strip_prefix(':')
        .and_then(|r| r.split_once('.'))
        .is_some_and(|(a, b)| {
            [a, b]
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()))
        })
}

pub fn job_id(uid: u32, request_id: &str) -> String {
    format!("{:x}", Sha256::digest(format!("{uid}/{request_id}")))[..32].to_owned()
}

pub fn state(record: &Value) -> &str {
    record["state"].as_str().unwrap_or_default()
}

pub fn operation(record: &Value) -> &str {
    record["review"]["plan"]["operation"]
        .as_str()
        .unwrap_or("install")
}

pub fn validate(record: &Value) -> Result<&Value> {
    let invalid = || refused("job-record-invalid");
    let fields = [
        "schema",
        "id",
        "request_id",
        "uid",
        "sender",
        "boot_id",
        "caller_session",
        "commit_deadline_ms",
        "review",
        "state",
        "result",
        "failure",
    ];
    let object = record.as_object().ok_or_else(invalid)?;
    let extra = object
        .keys()
        .filter(|k| !fields.contains(&k.as_str()))
        .collect::<Vec<_>>();
    if !fields.iter().all(|f| object.contains_key(*f))
        || !(extra.is_empty() || extra == ["progress"])
        || !record["schema"].is_u64()
        || record["schema"] != 1
    {
        return Err(invalid());
    }
    if !["id", "request_id"]
        .iter()
        .all(|k| record[*k].as_str().is_some_and(storage::identifier))
    {
        return Err(invalid());
    }
    let uid = record["uid"]
        .as_u64()
        .filter(|u| record["uid"].is_u64() && (1000..u64::from(u32::MAX)).contains(u))
        .ok_or_else(invalid)?;
    if !record["sender"].as_str().is_some_and(sender) {
        return Err(invalid());
    }
    let boot = record["boot_id"].as_str().unwrap_or_default();
    if boot.len() != 36
        || !boot
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c) || c == b'-')
        || !STATES.contains(&state(record))
    {
        return Err(invalid());
    }
    let session = record["caller_session"].as_str().unwrap_or_default();
    if !(1..=64).contains(&session.len())
        || !session
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
    {
        return Err(invalid());
    }
    if !record["commit_deadline_ms"]
        .as_u64()
        .is_some_and(|d| d > 0 && d < i64::MAX as u64)
    {
        return Err(invalid());
    }
    let review = record["review"]
        .as_object()
        .filter(|r| r.len() == 2)
        .ok_or_else(invalid)?;
    let plan = review
        .get("plan")
        .filter(|p| p.is_object())
        .ok_or_else(invalid)?;
    if review.get("plan_sha256").and_then(Value::as_str) != Some(digest(plan).as_str())
        || plan["uid"].as_u64() != Some(uid)
    {
        return Err(invalid());
    }
    let failure = &record["failure"];
    if !failure.is_null()
        && !failure
            .as_str()
            .is_some_and(|f| crate::public_code(&refused(f)) == f)
    {
        return Err(invalid());
    }
    if state(record) == "completed" {
        if !record["result"].is_object() || !failure.is_null() {
            return Err(invalid());
        }
    } else if !record["result"].is_null() {
        return Err(invalid());
    }
    if let Some(progress) = record.get("progress") {
        let (bytes, total) = (progress["bytes"].as_u64(), progress["total_bytes"].as_u64());
        let ok = progress.as_object().is_some_and(|p| p.len() == 2)
            && matches!((bytes, total), (Some(b), Some(t)) if b <= t && t <= 1024 * 1024 * 1024);
        if !ok {
            return Err(refused("job-progress-invalid"));
        }
    }
    if state(record) == "downloading" && operation(record) != "download" {
        return Err(refused("job-download-operation-required"));
    }
    Ok(record)
}

pub fn public(record: &Value) -> Result<Value> {
    validate(record)?;
    let mut result = json!({});
    for key in ["schema", "id", "uid", "state", "result", "failure"] {
        result[key] = record[key].clone();
    }
    if let Some(progress) = record.get("progress") {
        result["progress"] = progress.clone();
    }
    Ok(result)
}

pub struct JobStore {
    pub directory: PathBuf,
    pub owner: u32,
}

pub struct NewJob<'a> {
    pub request_id: &'a str,
    pub uid: u32,
    pub sender: &'a str,
    pub boot_id: &'a str,
    pub review: &'a Value,
    pub caller_session: &'a str,
    pub commit_deadline_ms: u64,
}

impl JobStore {
    pub fn new(directory: &Path, owner: u32) -> Result<Self> {
        Ok(Self {
            directory: storage::ensure_directory(directory, owner)?,
            owner,
        })
    }

    pub fn find(&self, identifier: &str, uid: Option<u32>) -> Result<Option<Value>> {
        if !storage::identifier(identifier) {
            return Err(refused("job-id"));
        }
        let Some(record) =
            storage::read_json(&self.directory, &format!("{identifier}.json"), self.owner)?
        else {
            return Ok(None);
        };
        validate(&record)?;
        if record["id"] != identifier || uid.is_some_and(|u| record["uid"] != u) {
            return Err(refused("job-owner-mismatch"));
        }
        Ok(Some(record))
    }

    pub fn load(&self, identifier: &str, uid: Option<u32>) -> Result<Value> {
        self.find(identifier, uid)?
            .ok_or_else(|| refused("job-not-found"))
    }

    fn save(&self, record: &Value) -> Result<()> {
        validate(record)?;
        storage::atomic_json(
            &self.directory,
            &format!("{}.json", record["id"].as_str().unwrap_or_default()),
            record,
            self.owner,
        )
    }

    /// Returns the record and whether it was newly created; an identical
    /// request ID returns the existing job, conflicting intent is refused.
    pub fn create(&self, job: NewJob) -> Result<(Value, bool)> {
        if !storage::identifier(job.request_id) {
            return Err(refused("request-id"));
        }
        let identifier = job_id(job.uid, job.request_id);
        let _lock = self.lock()?;
        if let Some(existing) = self.find(&identifier, Some(job.uid))? {
            if existing["review"] != *job.review {
                return Err(refused("request-id-conflict"));
            }
            return Ok((existing, false));
        }
        self.retire(job.boot_id)?;
        let count = std::fs::read_dir(&self.directory)?
            .filter_map(std::result::Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
            .count();
        if count >= CAPACITY {
            return Err(refused("job-capacity"));
        }
        let record = json!({"schema": 1, "id": identifier, "request_id": job.request_id, "uid": job.uid, "sender": job.sender,
            "boot_id": job.boot_id, "caller_session": job.caller_session, "commit_deadline_ms": job.commit_deadline_ms,
            "review": job.review, "state": "queued", "result": null, "failure": null});
        self.save(&record)?;
        Ok((record, true))
    }

    pub fn transition(
        &self,
        identifier: &str,
        expected: &[&str],
        to: &str,
        result: Option<Value>,
        failure: Option<&str>,
    ) -> Result<Value> {
        let _lock = self.lock()?;
        self.transition_held(identifier, expected, to, result, failure)
    }

    fn transition_held(
        &self,
        identifier: &str,
        expected: &[&str],
        to: &str,
        result: Option<Value>,
        failure: Option<&str>,
    ) -> Result<Value> {
        let mut record = self.load(identifier, None)?;
        let from = state(&record).to_owned();
        if !expected.contains(&from.as_str())
            || TERMINAL.contains(&from.as_str())
            || !allowed(&from, to)
        {
            return Err(refused("job-transition-refused"));
        }
        record["state"] = json!(to);
        record["result"] = json!(result);
        record["failure"] = json!(failure);
        self.save(&record)?;
        Ok(record)
    }

    pub fn cancel(&self, identifier: &str, uid: u32) -> Result<Value> {
        let _lock = self.lock()?;
        let mut record = self.load(identifier, Some(uid))?;
        if !["queued", "validating", "downloading"].contains(&state(&record)) {
            return Err(refused("job-past-cancellation-boundary"));
        }
        record["state"] = json!("cancelled");
        self.save(&record)?;
        Ok(record)
    }

    /// Progress is advisory: a busy store skips this report rather than failing the download.
    pub fn progress(&self, identifier: &str, count: u64, total: u64) -> Result<()> {
        let _lock = match storage::locked(&self.directory, self.owner) {
            Err(e) if e.0 == "transaction-busy" => return Ok(()),
            lock => lock?,
        };
        let mut record = self.load(identifier, None)?;
        if state(&record) != "downloading" {
            return Err(refused("job-not-downloading"));
        }
        record["progress"] = json!({"bytes": count, "total_bytes": total});
        self.save(&record)
    }

    /// After a failure: before commit the job failed; after it, the outcome is uncertain.
    pub fn settle(&self, identifier: &str, failure: &str) -> Result<Value> {
        let _lock = self.lock()?;
        self.settle_held(identifier, failure)
    }

    fn settle_held(&self, identifier: &str, failure: &str) -> Result<Value> {
        let latest = self.load(identifier, None)?;
        if TERMINAL.contains(&state(&latest)) {
            return Ok(latest);
        }
        let to = if ["committing", "configuring"].contains(&state(&latest)) {
            "uncertain"
        } else {
            "failed"
        };
        self.transition_held(identifier, &[state(&latest)], to, None, Some(failure))
    }

    /// Waits out brief holders: a busy store after a pacman commit would
    /// otherwise turn a completed job uncertain.
    fn lock(&self) -> Result<files::Lock> {
        storage::locked_wait(&self.directory, self.owner, LOCK_WAIT)
    }

    /// With the store lock held: settle jobs whose boot ended (as Status
    /// would), then keep only the newest finished records. Unreadable or
    /// invalid records are left for inspection and still count.
    #[allow(unsafe_code, reason = "Linux syscall ABI (fstatat, unlinkat).")]
    fn retire(&self, boot_id: &str) -> Result<()> {
        let directory = files::directory(&self.directory, Some(self.owner))?;
        let observe = |name: &CString| -> Option<libc::stat> {
            let mut s: libc::stat = unsafe { std::mem::zeroed() };
            (unsafe {
                libc::fstatat(
                    directory.as_raw_fd(),
                    name.as_ptr(),
                    &mut s,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
                && s.st_mode & libc::S_IFMT == libc::S_IFREG)
                .then_some(s)
        };
        let shape = |s: &libc::stat| {
            (
                s.st_dev,
                s.st_ino,
                s.st_mtime,
                s.st_mtime_nsec,
                s.st_ctime,
                s.st_ctime_nsec,
                s.st_size,
            )
        };
        let mut finished = Vec::new();
        for name in files::directory_names(&directory, 4096)? {
            let Some(id) = name
                .to_str()
                .and_then(|n| n.strip_suffix(".json"))
                .filter(|i| storage::identifier(i))
                .map(str::to_owned)
            else {
                continue;
            };
            let leaf = CString::new(name.as_bytes()).map_err(|_| refused("job-record-invalid"))?;
            // Only the inode whose record was examined (or just settled here) may be unlinked.
            let (Some(mut examined), Ok(Some(record))) = (observe(&leaf), self.find(&id, None))
            else {
                continue;
            };
            if !TERMINAL.contains(&state(&record)) {
                if record["boot_id"] == boot_id
                    || self.settle_held(&id, "job-from-previous-boot").is_err()
                {
                    continue;
                }
                let Some(settled) = observe(&leaf) else {
                    continue;
                };
                examined = settled;
            } else if observe(&leaf).is_none_or(|s| shape(&s) != shape(&examined)) {
                continue;
            }
            finished.push((
                (examined.st_mtime, examined.st_mtime_nsec),
                leaf,
                shape(&examined),
            ));
        }
        finished.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (_, leaf, examined) in finished.into_iter().skip(KEEP_FINISHED) {
            if observe(&leaf).is_some_and(|s| shape(&s) == examined) {
                unsafe { libc::unlinkat(directory.as_raw_fd(), leaf.as_ptr(), 0) };
            }
        }
        directory.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::storage::tests::{private_dir, uid};

    pub(crate) const BOOT: &str = "0f0e0d0c-0b0a-0908-0706-050403020100";
    pub(crate) fn review(operation: &str) -> Value {
        crate::planner::review(
            json!({"schema": 1, "operation": operation, "uid": 1000, "profiles": ["build"]}),
        )
    }
    pub(crate) fn job<'a>(review: &'a Value, request: &'a str) -> NewJob<'a> {
        NewJob {
            request_id: request,
            uid: 1000,
            sender: ":1.5",
            boot_id: BOOT,
            review,
            caller_session: "2",
            commit_deadline_ms: 10,
        }
    }

    #[test]
    fn identical_request_returns_existing_and_conflicts_refused() {
        let dir = private_dir();
        let store = JobStore::new(&dir.path().join("jobs"), uid()).unwrap();
        let (r, request) = (review("install"), "a".repeat(32));
        let (first, created) = store.create(job(&r, &request)).unwrap();
        assert!(created);
        let (again, created) = store.create(job(&r, &request)).unwrap();
        assert!(!created && again == first);
        let other = review("remove");
        assert_eq!(
            store.create(job(&other, &request)).unwrap_err().0,
            "request-id-conflict"
        );
        assert_eq!(
            store
                .load(first["id"].as_str().unwrap(), Some(1001))
                .unwrap_err()
                .0,
            "job-owner-mismatch"
        );
    }

    #[test]
    fn transitions_follow_the_lifecycle_and_commits_never_replay() {
        let dir = private_dir();
        let store = JobStore::new(&dir.path().join("jobs"), uid()).unwrap();
        let r = review("install");
        let (record, _) = store.create(job(&r, &"b".repeat(32))).unwrap();
        let id = record["id"].as_str().unwrap();
        assert_eq!(
            store
                .transition(id, &["queued"], "committing", None, None)
                .unwrap_err()
                .0,
            "job-transition-refused"
        );
        store
            .transition(id, &["queued"], "validating", None, None)
            .unwrap();
        store
            .transition(id, &["validating"], "committing", None, None)
            .unwrap();
        assert_eq!(
            store.cancel(id, 1000).unwrap_err().0,
            "job-past-cancellation-boundary"
        );
        assert_eq!(
            store
                .settle(id, "package-transaction-not-completed")
                .unwrap()["state"],
            "uncertain"
        );
        assert_eq!(
            public(&store.load(id, None).unwrap()).unwrap()["failure"],
            "package-transaction-not-completed"
        );
    }

    #[test]
    fn finished_records_are_retired_and_previous_boot_jobs_settled() {
        let dir = private_dir();
        let store = JobStore::new(&dir.path().join("jobs"), uid()).unwrap();
        let r = review("install");
        let (live, _) = store.create(job(&r, &"e".repeat(32))).unwrap();
        let mut failed = Vec::new();
        for n in 0..70 {
            let (record, _) = store.create(job(&r, &format!("{n:032x}"))).unwrap();
            failed.push(
                store
                    .transition(
                        record["id"].as_str().unwrap(),
                        &["queued"],
                        "failed",
                        None,
                        Some("worker-start-refused"),
                    )
                    .unwrap()["id"]
                    .as_str()
                    .unwrap()
                    .to_owned(),
            );
            // Distinct modification times despite coarse filesystem clocks.
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let (stale, _) = store.create(job(&r, &"d".repeat(32))).unwrap();
        let stale = stale["id"].as_str().unwrap().to_owned();
        store
            .transition(&stale, &["queued"], "validating", None, None)
            .unwrap();
        let mut record = store
            .transition(&stale, &["validating"], "committing", None, None)
            .unwrap();
        record["boot_id"] = json!("1f0e0d0c-0b0a-0908-0706-050403020100");
        store.save(&record).unwrap();
        store.create(job(&r, &"f".repeat(32))).unwrap();
        let count = std::fs::read_dir(&store.directory)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".json")
            })
            .count();
        assert_eq!(count, KEEP_FINISHED + 2);
        let settled = store.load(&stale, None).unwrap();
        assert_eq!(
            (state(&settled), settled["failure"].as_str()),
            ("uncertain", Some("job-from-previous-boot"))
        );
        assert_eq!(
            state(&store.load(live["id"].as_str().unwrap(), None).unwrap()),
            "queued"
        );
        assert!(
            failed[..7]
                .iter()
                .all(|id| store.find(id, None).unwrap().is_none())
        );
        assert!(
            failed[7..]
                .iter()
                .all(|id| store.find(id, None).unwrap().is_some())
        );
    }
}
