// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

//! The stable path. A call that asks for it runs in a mount namespace of its
//! own, with its lease bound at the project path and its working directory
//! there; a harness with the view runs the same way with the view bound
//! there, and the leases' directory covered by an empty one. Nothing mounted
//! in that namespace is shared back to the runner's, or to anyone else's.

#![allow(unsafe_code)]

use std::{ffi::CStr, ffi::CString, io, os::unix::ffi::OsStrExt, path::Path};

use crate::{ProjectMount, RunnerError};

/// The strings `enter` needs, made before the fork: the child must not allocate.
struct Prepared {
    source: CString,
    target: CString,
    cwd: CString,
    hide: Option<CString>,
}

impl Prepared {
    fn new(project: &ProjectMount) -> Result<Self, RunnerError> {
        Ok(Self {
            source: c_path(&project.source)?,
            target: c_path(&project.target)?,
            cwd: c_path(&project.cwd)?,
            hide: project.hide.as_deref().map(c_path).transpose()?,
        })
    }

    fn enter(&self) -> io::Result<()> {
        enter(&self.source, &self.target, &self.cwd, self.hide.as_deref())
    }
}

/// Makes `command` enter `project` in the child, before it execs. Install it
/// before the harness profile, which forbids mounts to what it confines.
pub(crate) fn install(command: &mut tokio::process::Command, project: &ProjectMount) -> Result<(), RunnerError> {
    let prepared = Prepared::new(project)?;
    // SAFETY: the closure runs between fork and exec, and only makes system
    // calls on the strings made here, which it owns.
    unsafe {
        command.pre_exec(move || prepared.enter());
    }
    Ok(())
}

/// The same for a std command (a detached harness).
pub(crate) fn install_std(command: &mut std::process::Command, project: &ProjectMount) -> Result<(), RunnerError> {
    let prepared = Prepared::new(project)?;
    // SAFETY: as for `install`.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(command, move || prepared.enter());
    }
    Ok(())
}

/// A mount namespace of the process's own, with nothing in it shared back,
/// `source` bound at `target`, `hide` (if any) covered by an empty read-only
/// directory, and the working directory `cwd`. A bind mount keeps the flags
/// of the mount it comes from (nosuid and nodev on the workspace drive;
/// noexec too on the view drive). It must not allocate: it runs in the
/// forked child.
pub(crate) fn enter(source: &CStr, target: &CStr, cwd: &CStr, hide: Option<&CStr>) -> io::Result<()> {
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
        if let Some(hide) = hide {
            check(libc::mount(
                c"none".as_ptr(),
                hide.as_ptr(),
                c"tmpfs".as_ptr(),
                libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                c"size=4k,mode=0555".as_ptr().cast(),
            ))?;
        }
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

    /// Set to the test's scratch directory, and the case, in the child the
    /// tests below start.
    const CHILD: &str = "RUNNER_PROJECT_TEST_CHILD";
    const CASE: &str = "RUNNER_PROJECT_TEST_CASE";

    /// Runs only in that child, which is root in a user namespace of its own
    /// and so may make a mount namespace: it enters the project, as a call or
    /// a harness does, and says what it sees there.
    #[test]
    fn child_enters_the_project() {
        let Ok(root) = std::env::var(CHILD) else {
            return;
        };
        let root = PathBuf::from(root);
        let c = |path: PathBuf| CString::new(path.as_os_str().as_bytes()).unwrap();
        if std::env::var(CASE).as_deref() == Ok("harness") {
            // The view at the project path, the leases covered.
            let hide = c(root.join("work"));
            enter(&c(root.join("view")), &c(root.join("project")), &c(root.join("project")), Some(&hide)).unwrap();
            let leases = std::fs::read_dir(root.join("work")).unwrap().count();
            let covered = std::fs::write(root.join("work/planted"), "x").is_err();
            let seen = std::fs::read_to_string("seen.txt").unwrap();
            std::fs::write(root.join("project/written-here"), "x").unwrap();
            println!("CHILD leases={leases} covered={covered} seen={}", seen.trim());
            return;
        }
        enter(&c(root.join("L1")), &c(root.join("project")), &c(root.join("project/src")), None).unwrap();
        let cwd = std::env::current_dir().unwrap();
        let seen = std::fs::read_to_string("main.py").unwrap();
        std::fs::write(root.join("project/written-here"), "x").unwrap();
        println!("CHILD cwd={} seen={}", cwd.display(), seen.trim());
    }

    /// The child above, in a user namespace, or `None` where there is none.
    /// With GAS_REQUIRE_USERNS=1 (CI) there is no skipping: a host without
    /// user namespaces fails the test rather than passing it untested.
    fn in_user_namespace(root: &Path, case: &str) -> Option<(String, String)> {
        let skip = |why: String| {
            assert!(std::env::var("GAS_REQUIRE_USERNS").as_deref() != Ok("1"), "GAS_REQUIRE_USERNS=1: {why}");
            eprintln!("skipped: {why}");
            None
        };
        let out = match std::process::Command::new("unshare")
            .args(["--user", "--map-root-user"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "project::tests::child_enters_the_project", "--nocapture", "--test-threads=1"])
            .env(CHILD, root)
            .env(CASE, case)
            .output()
        {
            Ok(out) => out,
            Err(error) => return skip(format!("no unshare(1): {error}")),
        };
        let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned());
        if no_user_namespace(out.status.success(), &stdout, &stderr) {
            return skip(format!("no user namespaces here: {stderr}"));
        }
        Some((stdout, stderr))
    }

    /// unshare(1) failed before the child ran: it names itself in what it
    /// says (`unshare: unshare failed: ...`, or on Ubuntu 26 `unshare: write
    /// failed /proc/self/uid_map: Operation not permitted`), and the test
    /// binary printed nothing. A child that ran and failed is never this.
    fn no_user_namespace(success: bool, stdout: &str, stderr: &str) -> bool {
        !success && !stdout.contains("running ") && stderr.lines().any(|line| line.starts_with("unshare: "))
    }

    #[test]
    fn only_unshare_failing_before_the_child_runs_is_no_user_namespace() {
        assert!(no_user_namespace(false, "", "unshare: unshare failed: Operation not permitted\n"));
        assert!(no_user_namespace(false, "", "unshare: write failed /proc/self/uid_map: Operation not permitted\n"));
        assert!(!no_user_namespace(true, "", "unshare: write failed /proc/self/uid_map: Operation not permitted\n"));
        let child_failed = "\nrunning 1 test\ntest project::tests::child_enters_the_project ... FAILED\n";
        assert!(!no_user_namespace(false, child_failed, "unshare: something the child printed\n"));
        assert!(!no_user_namespace(false, "", "thread 'main' panicked at src/project.rs:1:1\n"));
    }

    fn scratch(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("runner-project-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    #[test]
    fn a_call_sees_its_lease_at_the_project_path_and_leaves_no_mount() {
        if std::env::var(CHILD).is_ok() {
            return;
        }
        let root = scratch("call");
        std::fs::create_dir_all(root.join("L1/src")).unwrap();
        std::fs::create_dir_all(root.join("project")).unwrap();
        std::fs::write(root.join("L1/src/main.py"), "print('lease')\n").unwrap();
        let Some((stdout, stderr)) = in_user_namespace(&root, "call") else {
            return;
        };
        let want = format!("CHILD cwd={} seen=print('lease')", root.join("project/src").display());
        assert!(stdout.contains(&want), "{stdout}\n{stderr}");
        assert!(root.join("L1/written-here").exists(), "a write at the project path lands in the lease");
        assert_eq!(std::fs::read_dir(root.join("project")).unwrap().count(), 0, "nothing stays mounted at the project path");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_harness_sees_the_view_and_not_the_leases() {
        if std::env::var(CHILD).is_ok() {
            return;
        }
        let root = scratch("harness");
        std::fs::create_dir_all(root.join("work/L1")).unwrap();
        std::fs::create_dir_all(root.join("view")).unwrap();
        std::fs::create_dir_all(root.join("project")).unwrap();
        std::fs::write(root.join("work/L1/secret.txt"), "lease\n").unwrap();
        std::fs::write(root.join("view/seen.txt"), "view\n").unwrap();
        let Some((stdout, stderr)) = in_user_namespace(&root, "harness") else {
            return;
        };
        assert!(stdout.contains("CHILD leases=0 covered=true seen=view"), "{stdout}\n{stderr}");
        assert!(root.join("view/written-here").exists(), "a write at the project path lands in the view");
        assert!(root.join("work/L1/secret.txt").exists() && !root.join("work/planted").exists(), "the leases are untouched");
        assert_eq!(std::fs::read_dir(root.join("project")).unwrap().count(), 0, "nothing stays mounted at the project path");
        std::fs::remove_dir_all(&root).ok();
    }
}
