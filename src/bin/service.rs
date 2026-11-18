// SPDX-License-Identifier: MIT
//! D-Bus activated root service; arguments are never accepted.
use std::process::ExitCode;

#[allow(
    unsafe_code,
    reason = "Sanitizes the environment before starting runtime threads."
)]
fn main() -> ExitCode {
    if std::env::args_os().len() != 1 {
        return ExitCode::from(2);
    }
    // SAFETY: startup has not created runtime threads or shared native environment borrows.
    if let Err(error) = unsafe { enzimos_developer_tools::service::guard_root() } {
        eprintln!("developer service refused: {error}");
        return ExitCode::from(2);
    }
    let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    else {
        return ExitCode::from(2);
    };
    match runtime.block_on(enzimos_developer_tools::service::serve()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("developer service stopped: {error}");
            ExitCode::FAILURE
        }
    }
}
