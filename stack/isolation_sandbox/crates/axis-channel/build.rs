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
    assert!(status.success(), "cc failed building libaxis_channel.so (need gcc and libc6-dev)");
    println!("cargo:rustc-env=AXIS_CHANNEL_PRELOAD={}", so.display());
    // OUT_DIR is {target}/{profile}/build/{pkg}-{hash}/out, or, from cargo 1.100,
    // {target}/{profile}/build/{pkg}/{hash}/out. The profile dir (next to
    // axis-channel) is the parent of that `build`; PROFILE would not name it for
    // a custom profile.
    let profile_dir = out
        .ancestors()
        .find(|p| p.file_name().is_some_and(|n| n == "build"))
        .and_then(|p| p.parent());
    if let Some(profile_dir) = profile_dir {
        let dest = profile_dir.join("libaxis_channel.so");
        let _ = std::fs::create_dir_all(dest.parent().unwrap());
        std::fs::copy(&so, &dest).unwrap_or_else(|e| {
            panic!("copy libaxis_channel.so to {}: {e}", dest.display())
        });
    }
}
