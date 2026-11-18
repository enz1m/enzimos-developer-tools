// SPDX-License-Identifier: MIT
//! CLI client retaining its bus identity through developer transaction completion.
use serde_json::{Value, json};
use std::{
    process::ExitCode,
    time::{Duration, Instant},
};

const NAME: &str = "org.enzimos.Developer1";
const PATH: &str = "/org/enzimos/Developer1";
const PROFILES: [&str; 4] = ["build", "runtimes", "containers", "virtualization"];
const USAGE: &str = "usage: enzimos-developer capabilities | query | status JOB | cancel JOB
       enzimos-developer review|review-download|review-removal PROFILE...
       enzimos-developer install|download|remove [--allow-interaction] [--timeout SECONDS] PROFILE...
profiles: build runtimes containers virtualization";

async fn call(bus: &zbus::Connection, method: &str, body: Option<Value>) -> Result<Value, String> {
    let proxy = zbus::Proxy::new(bus, NAME, PATH, NAME)
        .await
        .map_err(|_| "service unavailable".to_owned())?;
    let call = async {
        match body {
            None => proxy.call::<_, _, String>(method, &()).await,
            Some(mut body) => {
                body["schema"] = json!(1);
                proxy
                    .call::<_, _, String>(method, &(body.to_string(),))
                    .await
            }
        }
    };
    match tokio::time::timeout(Duration::from_secs(160), call)
        .await
        .map_err(|_| "timed out".to_owned())?
    {
        Ok(text) => serde_json::from_str(&text).map_err(|_| "invalid reply".into()),
        Err(zbus::Error::MethodError(_, Some(message), _)) => Err(message),
        Err(_) => Err("service unavailable".into()),
    }
}

fn request_id() -> String {
    enzimos_platform::files::random_hex(16).unwrap_or_default()
}

async fn transaction(
    bus: &zbus::Connection,
    command: &str,
    args: &[String],
) -> Result<(Value, bool), String> {
    let mut interaction = false;
    let mut timeout = 1200u64;
    let mut profiles = Vec::new();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--allow-interaction" => interaction = true,
            "--timeout" => {
                timeout = rest
                    .next()
                    .and_then(|t| t.parse().ok())
                    .filter(|t| (1..=1800).contains(t))
                    .ok_or("timeout must be 1..1800 seconds")?
            }
            p if PROFILES.contains(&p) => profiles.push(p.to_owned()),
            _ => return Err(USAGE.into()),
        }
    }
    if profiles.is_empty() {
        return Err(USAGE.into());
    }
    let (review_method, commit_method) = match command {
        "install" => ("Review", "Start"),
        "download" => ("ReviewDownload", "Download"),
        _ => ("ReviewRemoval", "Remove"),
    };
    let reviewed = call(bus, review_method, Some(json!({"profiles": profiles}))).await?;
    let plan = &reviewed["plan"];
    println!(
        "Profiles: {}",
        plan["profiles"]
            .as_array()
            .map(|a| a
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", "))
            .unwrap_or_default()
    );
    let count = plan["transaction_packages"].as_array().map_or(0, Vec::len);
    if command == "remove" {
        println!("Remove packages: {count}; projects, images, disks and caches kept.");
        println!("Running containers/VMs are not stopped. Stop them before removing their tools.");
    } else {
        println!(
            "New packages: {count}; package bytes: {}",
            plan["download_bytes"]
        );
        if command == "download" {
            println!("Download only; installation requires a separate fresh review.");
        }
    }
    let mut result = call(
        bus,
        commit_method,
        Some(
            json!({"profiles": profiles, "plan_sha256": reviewed["plan_sha256"],
        "request_id": request_id(), "allow_interaction": interaction, "valid_for_ms": 150000}),
        ),
    )
    .await?;
    let id = result["id"].as_str().unwrap_or_default().to_owned();
    println!("Job: {id}");
    let deadline = Instant::now() + Duration::from_secs(timeout);
    let mut previous = String::new();
    while !["completed", "cancelled", "failed", "uncertain"]
        .contains(&result["state"].as_str().unwrap_or(""))
    {
        let state = result["state"].as_str().unwrap_or_default().to_owned();
        if state != previous {
            println!("{state}");
            previous = state;
        }
        if Instant::now() >= deadline {
            eprintln!("Client wait ended; inspect job status. Committed work may continue.");
            return Ok((result, false));
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(2)) => {}
            _ = tokio::signal::ctrl_c() => {
                match call(bus, "Cancel", Some(json!({"job": id}))).await {
                    Ok(_) => eprintln!("Cancelled before commit: {id}"),
                    Err(_) => eprintln!("Inspect job status: {id}. Committed work may continue."),
                }
                std::process::exit(130);
            }
        }
        result = call(bus, "Status", Some(json!({"job": id}))).await?;
    }
    Ok((result, true))
}

async fn run(args: &[String]) -> Result<(Value, bool), String> {
    let bus = zbus::connection::Builder::address("unix:path=/run/dbus/system_bus_socket")
        .map_err(|_| "system bus unavailable".to_owned())?
        .build()
        .await
        .map_err(|_| "system bus unavailable".to_owned())?;
    let profiles = |rest: &[String]| -> Result<Value, String> {
        if rest.is_empty() || rest.iter().any(|p| !PROFILES.contains(&p.as_str())) {
            return Err(USAGE.into());
        }
        Ok(json!({"profiles": rest}))
    };
    let single = |v: Value| Ok((v, true));
    match args {
        [c] if c == "capabilities" => single(call(&bus, "GetCapabilities", None).await?),
        [c] if c == "query" => single(call(&bus, "Query", None).await?),
        [c, job] if c == "status" => single(call(&bus, "Status", Some(json!({"job": job}))).await?),
        [c, job] if c == "cancel" => single(call(&bus, "Cancel", Some(json!({"job": job}))).await?),
        [c, rest @ ..] if c == "review" => {
            single(call(&bus, "Review", Some(profiles(rest)?)).await?)
        }
        [c, rest @ ..] if c == "review-download" => {
            single(call(&bus, "ReviewDownload", Some(profiles(rest)?)).await?)
        }
        [c, rest @ ..] if c == "review-removal" => {
            single(call(&bus, "ReviewRemoval", Some(profiles(rest)?)).await?)
        }
        [c, rest @ ..] if ["install", "download", "remove"].contains(&c.as_str()) => {
            transaction(&bus, c, rest).await
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    match runtime.block_on(run(&args)) {
        Ok((value, finished)) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&value).unwrap_or_default()
            );
            if !finished {
                return ExitCode::from(2);
            }
            if value.get("state").is_none_or(|s| s == "completed") {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(message) if message.starts_with("usage:") || message.starts_with("timeout") => {
            eprintln!("{message}");
            ExitCode::from(2)
        }
        Err(message) => {
            eprintln!("Developer setup refused: {message}");
            ExitCode::FAILURE
        }
    }
}
