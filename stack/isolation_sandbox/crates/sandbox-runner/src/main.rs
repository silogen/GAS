// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

use std::process::ExitCode;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let result = match std::env::args().skip(1).collect::<Vec<_>>().as_slice() {
        [flag] if flag == "--lease-supervisor" => sandbox_runner::run_supervisor().await,
        [] => match sandbox_runner::RunnerConfig::from_env() {
            Ok(config) => sandbox_runner::run(config).await,
            Err(error) => Err(error),
        },
        _ => return ExitCode::from(2),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!(%error, "session runner failed");
            ExitCode::FAILURE
        }
    }
}
