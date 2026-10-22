// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

fn main() {
    println!("cargo:rerun-if-changed=src/preload.c");
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let so = out.join("libaxis_channel.so");
    let src = std::path::Path::new("src/preload.c");
    let status = std::process::Command::new("cc")
        .args(["-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-o"])
        .arg(&so)
        .arg(src)
        .arg("-ldl")
        .status()
        .expect("spawn cc to build libaxis_channel.so");
    if !status.success() {
        panic!("cc failed building libaxis_channel.so (need gcc and libc6-dev)");
    }
    println!("cargo:rustc-env=AXIS_CHANNEL_PRELOAD={}", so.display());
    // OUT_DIR is {target}/{profile}/build/{pkg}/out — parent 3 is the profile dir
    // (next to axis-channel). parent 3 + PROFILE would be {profile}/{profile}/.
    if let Some(profile_dir) = out.ancestors().nth(3) {
        let dest = profile_dir.join("libaxis_channel.so");
        let _ = std::fs::create_dir_all(dest.parent().unwrap());
        std::fs::copy(&so, &dest).unwrap_or_else(|e| {
            panic!("copy libaxis_channel.so to {}: {e}", dest.display())
        });
    }
}
