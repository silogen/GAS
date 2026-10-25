// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

use std::fs;

/// `(ppid, starttime)` from `/proc/<pid>/stat`.
#[must_use]
pub fn stat(pid: i32) -> Option<(i32, u64)> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_stat(&text)
}

#[must_use]
pub fn starttime(pid: i32) -> Option<u64> {
    stat(pid).map(|(_, start)| start)
}

#[must_use]
pub fn ppid(pid: i32) -> Option<i32> {
    stat(pid).map(|(ppid, _)| ppid)
}

/// Linux pids fit in i32. A wrapped value would fail closed in descendant checks.
#[must_use]
pub fn pid_as_i32(pid: u32) -> i32 {
    i32::try_from(pid).unwrap_or(i32::MAX)
}

/// Walk `/proc` ppid chain. PID reuse is rejected by matching `wrap_starttime`.
#[must_use]
pub fn is_descendant(child: i32, ancestor: i32, ancestor_starttime: u64) -> bool {
    if ancestor <= 0 {
        return false;
    }
    let Some(want) = starttime(ancestor) else {
        return false;
    };
    if want != ancestor_starttime {
        return false;
    }
    let mut pid = child;
    for _ in 0..64 {
        if pid <= 1 {
            return false;
        }
        if pid == ancestor {
            return true;
        }
        match ppid(pid) {
            Some(p) => pid = p,
            None => return false,
        }
    }
    false
}

fn parse_stat(stat: &str) -> Option<(i32, u64)> {
    let rest = stat.rsplit_once(')')?.1;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let ppid: i32 = fields.next()?.parse().ok()?;
    for _ in 0..17 {
        fields.next()?;
    }
    let starttime: u64 = fields.next()?.parse().ok()?;
    Some((ppid, starttime))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_is_descendant_of_self() {
        let pid = pid_as_i32(std::process::id());
        let start = starttime(pid).expect("stat");
        assert!(is_descendant(pid, pid, start));
        assert!(!is_descendant(pid, pid, start.wrapping_add(1)));
    }

    #[test]
    fn parse_linux_stat_line() {
        // After comm: state, ppid, then 17 fields, then starttime (field 22).
        let line = "123 (foo bar) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 99999 0";
        let (ppid, start) = parse_stat(line).expect("parse");
        assert_eq!(ppid, 1);
        assert_eq!(start, 99999);
    }
}
