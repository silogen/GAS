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

pub mod control;
pub mod framing;
pub mod runner;

pub use control::*;
pub use framing::{read_json_line, write_json_line};
pub use runner::*;
