// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Wire protocols for the per-session sandbox.
//!
//! * [`control`]: client (MCP connector) <-> host `sandbox-helper`, one
//!   newline-delimited JSON request and response per Unix socket connection.
//! * [`runner`]: host `sandbox-helper` <-> in-sandbox `sandbox-runner`, a
//!   long-lived stream (vsock for microVMs, Unix socket for dev) carrying
//!   newline-delimited JSON frames, with raw tar payloads for export/import.
//! * [`terminal`]: an interactive harness's pty, runner -> helper -> one
//!   attached client, in binary frames.
//! * [`paths`]: the paths GAS never syncs, which both ends refuse.
//! * [`service`]: a server in the sandbox, host -> runner -> its socket,
//!   one connection at a time.

pub mod control;
pub mod framing;
pub mod paths;
pub mod runner;
pub mod service;
pub mod terminal;

pub use control::*;
pub use framing::{read_json_line, write_json_line};
pub use runner::*;
pub use service::*;
pub use terminal::*;
