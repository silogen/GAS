// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

use std::{path::PathBuf, process::ExitCode, sync::Arc};

use sandbox_helper::{server, tree, Helper, HelperConfig};
use tokio::signal::unix::{signal, SignalKind};

#[tokio::main]
async fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if words.first().map(String::as_str) == Some("tree") {
        return tree::main(&words[1..]);
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let mut args = words.into_iter();
    let (Some("--config"), Some(config_path)) = (args.next().as_deref(), args.next()) else {
        eprintln!(
            "usage: sandbox-helper --config <helper.json> | sandbox-helper tree pack|unpack ..."
        );
        return ExitCode::from(2);
    };
    let config_path = PathBuf::from(config_path);
    let helper = match HelperConfig::load(&config_path) {
        Ok(config) => match Helper::new(config).await {
            Ok(helper) => Arc::new(helper),
            Err(error) => {
                tracing::error!(%error, "helper failed to start");
                return ExitCode::FAILURE;
            }
        },
        Err(error) => {
            tracing::error!(%error, "invalid configuration");
            return ExitCode::FAILURE;
        }
    };
    let listener = match server::bind_control_socket(&helper) {
        Ok(listener) => listener,
        Err(error) => {
            tracing::error!(%error, "cannot bind control socket");
            return ExitCode::FAILURE;
        }
    };
    tracing::info!(socket = %helper.config().control_socket.display(), "sandbox-helper listening");
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        return ExitCode::FAILURE;
    };
    tokio::select! {
        () = server::serve(Arc::clone(&helper), listener) => {}
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    tracing::info!("shutting down; destroying all sandboxes");
    helper.shutdown_all().await;
    let _ = std::fs::remove_file(&helper.config().control_socket);
    ExitCode::SUCCESS
}
