// SPDX-License-Identifier: MIT
//! enzimos-developer-job@ID.service: run one queued developer transaction.
use std::process::ExitCode;

#[allow(
    unsafe_code,
    reason = "Sanitizes the environment before starting runtime threads."
)]
fn main() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [id] = args.as_slice() else {
        return ExitCode::from(2);
    };
    // SAFETY: startup has not created runtime threads or shared native environment borrows.
    if let Err(error) = unsafe { enzimos_developer_tools::service::guard_root() } {
        eprintln!("developer worker refused: {error}");
        return ExitCode::from(2);
    }
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    else {
        return ExitCode::from(2);
    };
    match runtime.block_on(enzimos_developer_tools::service::work(id)) {
        Ok(record) if record["state"] == "completed" => ExitCode::SUCCESS,
        Ok(record) => {
            eprintln!("developer job {}: {}", record["state"], record["failure"]);
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("developer job refused: {error}");
            ExitCode::FAILURE
        }
    }
}
