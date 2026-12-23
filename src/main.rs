#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("Keyrun currently supports macOS and Linux");

mod audit;
mod broker;
mod cases;
mod cli;
mod executor;
mod model;
mod platform;
mod protocol;
mod setup;
mod vault;

use clap::{Parser, error::ErrorKind};
use std::process::ExitCode;

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("Keyrun encountered an internal error")
    }));
    let args: Vec<_> = std::env::args_os().collect();
    let json = args.iter().any(|arg| arg == "--json");
    let cli = match cli::Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            let _ = error.print();
            return ExitCode::SUCCESS;
        }
        Err(_) => return report_error("invalid command or arguments; run keyrun --help", json),
    };
    let json = cli.json;
    let broker = cli.broker_mode();
    let result = platform::harden_process().and_then(|()| {
        if let Some(result) = cli.run_offline() {
            return result.map(|()| None);
        }
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?
            .block_on(cli.dispatch())
    });
    match result {
        Ok(Some(reply)) => {
            if cli::print(&reply, json).is_err() {
                return ExitCode::FAILURE;
            }
            if reply.ok {
                ExitCode::SUCCESS
            } else if reply.code == "approval_required" {
                ExitCode::from(3)
            } else {
                ExitCode::FAILURE
            }
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(_) if broker => ExitCode::FAILURE,
        Err(error) => report_error(&error.to_string(), json),
    }
}

fn report_error(message: &str, json: bool) -> ExitCode {
    if json {
        let reply = protocol::Reply {
            ok: false,
            code: "cli_error".into(),
            data: Some(serde_json::json!({ "message": message })),
        };
        let _ = cli::print(&reply, true);
    } else {
        eprintln!("keyrun: {message}");
    }
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests;
