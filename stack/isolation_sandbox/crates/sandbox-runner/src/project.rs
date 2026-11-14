// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! The stable path: a call that asks for it runs in a mount namespace of its
//! own, with its lease bound at the project path and its working directory
//! there. Nothing mounted in that namespace is shared back to the runner's,
//! or to the next call's.

#![allow(unsafe_code)]

use std::{ffi::CStr, ffi::CString, io, os::unix::ffi::OsStrExt, path::Path};

use tokio::process::Command;

use crate::{ProjectMount, RunnerError};

/// Makes `command` enter `project` in the child, before it execs.
pub(crate) fn install(command: &mut Command, project: &ProjectMount) -> Result<(), RunnerError> {
    let (source, target, cwd) = (c_path(&project.source)?, c_path(&project.target)?, c_path(&project.cwd)?);
    // SAFETY: the closure runs between fork and exec, and only makes system
    // calls on the strings made here, which it owns.
    unsafe {
        command.pre_exec(move || enter(&source, &target, &cwd));
    }
    Ok(())
}

/// A mount namespace of the call's own, with nothing in it shared back, the
/// lease bound at the project path, and the working directory there. A bind
/// mount keeps the flags of the mount it comes from (nosuid and nodev on the
/// workspace drive). It must not allocate: it runs in the forked child.
pub(crate) fn enter(source: &CStr, target: &CStr, cwd: &CStr) -> io::Result<()> {
    let check = |rc: libc::c_int| if rc == 0 { Ok(()) } else { Err(io::Error::last_os_error()) };
    // SAFETY: every pointer is a NUL-terminated string that outlives the call.
    unsafe {
        check(libc::unshare(libc::CLONE_NEWNS))?;
        check(libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ))?;
        check(libc::mount(source.as_ptr(), target.as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null()))?;
        check(libc::chdir(cwd.as_ptr()))
    }
}

fn c_path(path: &Path) -> Result<CString, RunnerError> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| RunnerError::InvalidRequest(format!("{} has a NUL byte", path.display())))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// Set to the test's scratch directory in the child the test below starts.
    const CHILD: &str = "RUNNER_PROJECT_TEST_CHILD";

    /// Runs only in that child, which is root in a user namespace of its own
    /// and so may make a mount namespace: it enters the project, as a call
    /// does, and says what it sees there.
    #[test]
    fn child_enters_the_project() {
        let Ok(root) = std::env::var(CHILD) else {
            return;
        };
        let root = PathBuf::from(root);
        let c = |path: PathBuf| CString::new(path.as_os_str().as_bytes()).unwrap();
        enter(&c(root.join("L1")), &c(root.join("project")), &c(root.join("project/src"))).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let seen = std::fs::read_to_string("main.py").unwrap();
        std::fs::write(root.join("project/written-here"), "x").unwrap();
        println!("CHILD cwd={} seen={}", cwd.display(), seen.trim());
    }

    #[test]
    fn a_call_sees_its_lease_at_the_project_path_and_leaves_no_mount() {
        if std::env::var(CHILD).is_ok() {
            return;
        }
        let root = std::env::temp_dir().join(format!("runner-project-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("L1/src")).unwrap();
        std::fs::create_dir_all(root.join("project")).unwrap();
        std::fs::write(root.join("L1/src/main.py"), "print('lease')\n").unwrap();
        let out = match std::process::Command::new("unshare")
            .args(["--user", "--map-root-user"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "project::tests::child_enters_the_project", "--nocapture", "--test-threads=1"])
            .env(CHILD, &root)
            .output()
        {
            Ok(out) => out,
            Err(error) => {
                eprintln!("skipped: no unshare(1): {error}");
                return;
            }
        };
        let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        if !out.status.success() && stderr.contains("unshare failed") {
            eprintln!("skipped: no user namespaces here: {stderr}");
            return;
        }
        let want = format!("CHILD cwd={} seen=print('lease')", root.join("project/src").display());
        assert!(stdout.contains(&want), "{stdout}\n{stderr}");
        assert!(root.join("L1/written-here").exists(), "a write at the project path lands in the lease");
        assert_eq!(std::fs::read_dir(root.join("project")).unwrap().count(), 0, "nothing stays mounted at the project path");
        std::fs::remove_dir_all(&root).ok();
    }
}
