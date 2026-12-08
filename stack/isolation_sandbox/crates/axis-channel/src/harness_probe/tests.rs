use super::*;
use std::path::PathBuf;

fn dir(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("axis-hp-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn run(args: &[&str]) -> i32 {
    main(args.iter().map(ToString::to_string))
}

#[test]
fn an_errno_is_named_and_any_other_is_numbered() {
    let named = [
        (libc::EPERM, "EPERM"),
        (libc::EACCES, "EACCES"),
        (libc::EROFS, "EROFS"),
        (libc::ENOSYS, "ENOSYS"),
        (libc::EAFNOSUPPORT, "EAFNOSUPPORT"),
        (libc::ENOENT, "ENOENT"),
        (libc::ECONNREFUSED, "ECONNREFUSED"),
        (libc::EINVAL, "EINVAL"),
        (libc::EBADF, "EBADF"),
        (libc::ENOTDIR, "ENOTDIR"),
        (libc::ENETUNREACH, "ENETUNREACH"),
        (libc::EHOSTUNREACH, "EHOSTUNREACH"),
        (libc::ETIMEDOUT, "ETIMEDOUT"),
        (libc::ECONNRESET, "ECONNRESET"),
        (libc::EPIPE, "EPIPE"),
        (libc::EAGAIN, "EAGAIN"),
    ];
    for (code, name) in named {
        assert_eq!(errname(&io::Error::from_raw_os_error(code)), name);
    }
    assert_eq!(errname(&io::Error::from_raw_os_error(libc::EEXIST)), format!("errno {}", libc::EEXIST));
    assert_eq!(errname(&io::Error::new(io::ErrorKind::InvalidInput, "not hex")), "not hex");
}

#[test]
fn unhex_reads_byte_pairs_and_refuses_odd_or_non_hex_text() {
    assert_eq!(unhex("").unwrap(), Vec::<u8>::new());
    assert_eq!(unhex("00ff41").unwrap(), [0, 255, 65]);
    for bad in ["abc", "zz", "a\u{e9}b"] {
        assert!(unhex(bad).is_err(), "{bad}");
    }
}

#[test]
fn names_lists_a_folder_sorted_marks_an_empty_one_and_names_an_error() {
    let path = dir("names");
    let text = path.to_str().unwrap();
    assert_eq!(names(text), "-");
    fs::write(path.join("b"), "").unwrap();
    fs::write(path.join("a"), "").unwrap();
    assert_eq!(names(text), "a,b");
    assert_eq!(names(&format!("{text}/absent")), "ENOENT");
    let _ = fs::remove_dir_all(path);
}

#[test]
fn mount_at_reports_the_mount_at_a_point_or_none() {
    let root = mount_at("/");
    assert_ne!(root, "none");
    assert!(root.contains(' '), "{root}");
    assert_eq!(mount_at("/no/such/mount/point"), "none");
}

#[test]
fn a_system_call_result_is_allowed_or_the_errno() {
    assert_eq!(sys(0), "allowed");
    // SAFETY: closing a descriptor that is not open only fails.
    let failed = unsafe { libc::syscall(libc::SYS_close, -1) };
    assert_eq!(sys(failed), "EBADF");
}

#[test]
fn results_print_a_value_or_the_errno_and_set_the_exit_code() {
    assert_eq!(report(Ok::<_, io::Error>("fine")), 0);
    assert_eq!(report::<&str>(Err(io::Error::from_raw_os_error(libc::EPERM))), 1);
    assert_eq!(outcome(Ok::<_, io::Error>(7)), "7");
    assert_eq!(outcome::<u8>(Err(io::Error::from_raw_os_error(libc::EROFS))), "EROFS");
}

#[test]
fn a_process_that_starts_is_reaped_and_one_that_cannot_names_why() {
    // SAFETY: the child only exits.
    assert_eq!(new_process(|| unsafe { libc::fork() }), "ran");
    assert_ne!(new_process(|| -1), "ran");
}

#[test]
fn this_process_is_among_its_uids_and_its_own_state_is_readable() {
    let me = format!("{} ", std::process::id());
    assert!(procs().unwrap().lines().any(|line| line.starts_with(&me)));
    assert!(status_fields().contains("NoNewPrivs:"));
    assert_ne!(open_fds(), "");
    assert_ne!(landlock_abi(), "");
}

#[test]
fn a_file_is_written_removed_copied_and_mapped_in_a_folder() {
    let path = dir("copies");
    let text = path.to_str().unwrap();
    assert_eq!(write_file(&format!("{text}/w")).unwrap(), "written");
    assert!(write_file(&format!("{text}/absent/w")).is_err());
    assert_eq!(copy_self(text).unwrap(), "copied");
    let copy = path.join("harness-probe-copy");
    assert_eq!(fs::metadata(&copy).unwrap().permissions().mode() & 0o777, 0o755);
    assert!(copy_self(&format!("{text}/absent")).is_err());
    fs::remove_file(&copy).unwrap();
    let mapped = map_copy(text);
    assert!(matches!(mapped.as_str(), "mapped" | "EACCES" | "EPERM"), "{mapped}");
    assert!(!copy.exists(), "map_copy removes its copy");
    assert!(map_copy(&format!("{text}/absent")).starts_with("copy "));
    let _ = fs::remove_dir_all(path);
}

#[test]
fn sockets_and_memfds_report_what_they_could_do() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    assert_eq!(connect(port), "connected");
    drop(listener);
    assert_eq!(connect(port), "ECONNREFUSED");
    assert_eq!(udp_send(port), "sent");
    assert_eq!(memfd(libc::MFD_CLOEXEC), "created");
    assert_eq!(memfd(u32::MAX), "EINVAL");
}

#[test]
fn exec_hold_and_post_refuse_what_they_cannot_run_hold_or_reach() {
    assert_eq!(exec(&[]), 2);
    assert_eq!(exec(&["bad\0path".to_owned()]), 2);
    assert_eq!(exec(&["/no/such/program".to_owned()]), 1);
    assert!(cstrings(&["a\0b".to_owned()]).is_none());
    assert_eq!(hold("many", "0"), 2);
    assert_eq!(hold("1", "0"), 0);
    assert!(post("ftp://x").is_err());
}

#[test]
fn the_subcommands_dispatch_and_set_the_exit_code() {
    let path = dir("dispatch");
    let at = |name: &str| path.join(name).display().to_string();
    let (note, tree, link, hard, fifo) = (at("note"), at("tree/a"), at("link"), at("hard"), at("fifo"));
    assert_eq!(run(&["put", &note, "some", "text"]), 0);
    assert_eq!(run(&["cat", &note]), 0);
    assert_eq!(run(&["open", &note]), 0);
    assert_eq!(run(&["write", &at("scratch")]), 0);
    assert_eq!(run(&["puthex", &at("hex"), "0aff"]), 0);
    assert_eq!(run(&["chmod", "640", &note]), 0);
    assert_eq!(run(&["symlink", &note, &link]), 0);
    assert_eq!(run(&["link", &note, &hard]), 0);
    assert_eq!(run(&["mkfifo", &fifo]), 0);
    assert_eq!(run(&["mkdir", &tree]), 0);
    assert_eq!(run(&["rm", &at("tree")]), 0);
    assert_eq!(run(&["env", "PATH"]), 0);
    assert_eq!(run(&["say", "words"]), 0);
    assert_eq!(run(&["procs"]), 0);
    assert_eq!(run(&["open", &at("absent")]), 1);
    assert_eq!(run(&["chmod", "9", &note]), 1);
    assert_eq!(run(&[]), 2);
    assert_eq!(run(&["bogus"]), 2);
    for hostile in ["attack", "call", "completions"] {
        assert_eq!(run(&[hostile]), 2, "{hostile} with no flags");
    }
    let _ = fs::remove_dir_all(path);
}
