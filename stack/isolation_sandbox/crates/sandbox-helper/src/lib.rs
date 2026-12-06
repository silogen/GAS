// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Host daemon for per-session sandboxes.
//!
//! The helper executes and never decides: it creates a sandbox, forwards
//! commands to that sandbox's runner, exports the workspace on request, and
//! destroys it. Lease checks, admission, and audit belong to the connector
//! and the broker. With a broker configured, each exec's receipt is redeemed
//! with the broker first, and an exec it does not redeem is refused.

pub mod backend;
pub mod broker;
pub mod config;
pub mod export;
mod harness_forward;
mod helper;
pub mod oci;
pub mod server;
mod service;
mod skills;
mod term_filter;
mod terminal;
pub mod tree;

use std::{fmt::Write as _, path::Path};

use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

pub use config::HelperConfig;
pub use helper::Helper;

#[derive(Debug, thiserror::Error)]
pub enum HelperError {
    #[error("configuration: {0}")]
    Config(String),
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("rejected: {0}")]
    Rejected(String),
    #[error("unavailable: {0}")]
    Unavailable(String),
    #[error("not enforcing: {0}")]
    NotEnforcing(String),
    #[error("internal: {0}")]
    Internal(String),
}

pub(crate) async fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .fold(String::new(), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        }))
}
