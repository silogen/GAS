// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! Mint a connected HTTP fd and hand it to the agent with `SCM_RIGHTS`.
//! `SO_PEERCRED` is not the channel. A bearer is not the channel.

#![allow(unsafe_code)]

pub mod mint;
pub mod procstat;
pub mod sock;

pub use mint::{recv_minted_fd, serve_mint, MintError, COOKIE_BYTES, MINT_MAGIC};
pub use procstat::{is_descendant, starttime};
pub use sock::bind_private;
