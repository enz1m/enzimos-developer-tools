// SPDX-License-Identifier: MIT
//! Optional developer environment management: review-bound installation,
//! removal and cache download of fixed package profiles from an OS-cohort-bound
//! signed extension.
pub mod bundles;
pub mod developer;
pub mod dispatch;
pub mod downloads;
pub mod jobs;
pub mod planner;
pub mod profiles;
pub mod removal;
pub mod service;
pub mod storage;
pub mod subids;
pub mod system;
pub mod transport;
pub mod worker;

pub use enzimos_platform::{Error, Result, require};
use std::{future::Future, time::Duration};

/// A fixed public refusal code; peer text and paths never become codes.
pub fn refused(code: &str) -> Error {
    Error(code.into())
}

/// Only fixed lowercase codes are published; anything else is generic.
pub fn public_code(error: &Error) -> String {
    let code = &error.0;
    let fixed = code.len() <= 96
        && code.starts_with(|c: char| c.is_ascii_lowercase())
        && code
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    if fixed {
        code.clone()
    } else {
        "operation-unavailable-or-outcome-unknown".into()
    }
}

/// CLOCK_MONOTONIC milliseconds, comparable between the service and its workers.
#[allow(unsafe_code, reason = "Linux syscall ABI (clock_gettime).")]
pub fn monotonic_ms() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) };
    now.tv_sec as u64 * 1000 + now.tv_nsec as u64 / 1_000_000
}

pub async fn bounded<T, E, F: Future<Output = std::result::Result<T, E>>>(
    future: F,
    seconds: u64,
    code: &str,
) -> Result<T> {
    tokio::time::timeout(Duration::from_secs(seconds), future)
        .await
        .map_err(|_| refused(code))?
        .map_err(|_| refused(code))
}

/// Checks that the original caller is still present in the reviewed session.
pub trait Caller {
    fn live(&self, record: &serde_json::Value) -> impl Future<Output = Result<()>> + Send;
}
