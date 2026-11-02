// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

use std::{
    fs::{self, OpenOptions},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
};

use nix::unistd::Uid;

/// Parent opened `O_DIRECTORY|O_NOFOLLOW`, mode 0700, our uid; bind-to-temp-then-rename.
pub fn bind_private(path: &Path) -> Result<UnixListener, std::io::Error> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "socket path has no parent")
    })?;
    let name = path.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "socket path has no name")
    })?;
    verify_private_dir(parent)?;
    let tmp = parent.join(format!(".{}.bind-{}", name.to_string_lossy(), std::process::id()));
    let _ = fs::remove_file(&tmp);
    let listener = UnixListener::bind(&tmp)?;
    if let Err(error) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(error);
    }
    Ok(listener)
}

pub fn verify_private_dir(dir: &Path) -> Result<(), std::io::Error> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)?;
    let meta = file.metadata()?;
    let mode = meta.mode() & 0o777;
    if mode != 0o700 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("socket parent {} mode {mode:o} want 700", dir.display()),
        ));
    }
    let uid = Uid::current().as_raw();
    if meta.uid() != uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("socket parent {} uid {} want {uid}", dir.display(), meta.uid()),
        ));
    }
    Ok(())
}

pub fn ensure_private_dir(path: &Path) -> Result<PathBuf, std::io::Error> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    verify_private_dir(path)?;
    Ok(path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn bind_private_refuses_a_world_readable_parent() {
        let dir = std::env::temp_dir().join(format!("axch-bind-open-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let err = bind_private(&dir.join("mint.sock")).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("mode"), "{text}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_private_binds_in_a_0700_parent() {
        let dir = std::env::temp_dir().join(format!("axch-bind-ok-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let sock = dir.join("mint.sock");
        let listener = bind_private(&sock).expect("0700 parent");
        assert!(sock.exists());
        drop(listener);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bind_private_refuses_a_symlink_parent() {
        let root = std::env::temp_dir().join(format!("axch-bind-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let real = root.join("real");
        fs::create_dir_all(&real).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = bind_private(&link.join("mint.sock")).unwrap_err();
        // O_DIRECTORY|O_NOFOLLOW on a symlink is ELOOP on some kernels and
        // ENOTDIR on others (Ubuntu 24+/GitHub ubuntu-latest). Both refuse.
        let errno = err.raw_os_error();
        assert!(
            errno == Some(libc::ELOOP) || errno == Some(libc::ENOTDIR),
            "symlink parent must fail closed, got {err}"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
