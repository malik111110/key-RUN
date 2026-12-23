use anyhow::{Context, Result, bail, ensure};
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub fn uid() -> u32 {
    // getuid has no preconditions and queries the process's real identity.
    unsafe { libc::getuid() }
}

pub fn harden_process() -> Result<()> {
    // This runs before the runtime starts or the process handles secrets.
    unsafe {
        ensure!(
            libc::geteuid() == libc::getuid() && libc::getegid() == libc::getgid(),
            "Keyrun must not be setuid or setgid"
        );
        libc::umask(0o077);
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        ensure!(
            libc::setrlimit(libc::RLIMIT_CORE, &limit) == 0,
            "could not disable core dumps"
        );
        #[cfg(target_os = "linux")]
        ensure!(
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0,
            "could not disable process dumps"
        );
    }
    Ok(())
}

pub fn detach() -> Result<()> {
    // The broker is a freshly spawned child and becomes its own session leader.
    ensure!(unsafe { libc::setsid() } != -1, "could not detach broker");
    Ok(())
}

pub fn home(override_path: Option<PathBuf>) -> Result<PathBuf> {
    let home = match override_path {
        Some(path) => path,
        None => {
            PathBuf::from(std::env::var_os("HOME").context("HOME is not set; pass --vault-dir")?)
                .join(".keyrun")
        }
    };
    socket_path(&home, "control.sock")?;
    Ok(home)
}

pub fn socket_path(dir: &Path, name: &str) -> Result<PathBuf> {
    ensure!(
        dir.is_absolute()
            && !dir
                .components()
                .any(|part| matches!(part, Component::ParentDir)),
        "use an absolute directory path without parent traversal"
    );
    let path = dir.join(name);
    ensure!(
        path.as_os_str().as_bytes().len() <= 103,
        "Unix socket path too long; use a shorter directory"
    );
    Ok(path)
}

pub fn ancestors(path: &Path, owner: u32) -> Result<()> {
    let parent = path.parent().context("directory must have a parent")?;
    for ancestor in parent.ancestors() {
        let meta = fs::symlink_metadata(ancestor)
            .context("socket or vault parent directory is unavailable")?;
        let root_sticky = meta.uid() == 0 && meta.mode() & 0o1000 != 0;
        ensure!(
            meta.is_dir()
                && (meta.uid() == 0 || meta.uid() == owner)
                && (meta.mode() & 0o022 == 0 || root_sticky),
            "unsafe parent directory ownership, permissions, or symlink"
        );
        #[cfg(target_os = "macos")]
        mac_acl::path(ancestor)?;
    }
    Ok(())
}

pub fn owner_directory(path: &Path, shared: bool, create: bool) -> Result<()> {
    ancestors(path, uid())?;
    let mode = if shared { 0o711 } else { 0o700 };
    if create {
        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(mode))
                .context("could not set directory permissions")?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => bail!("could not create directory"),
        }
    }
    let meta = fs::symlink_metadata(path).context("Keyrun directory is unavailable")?;
    ensure!(
        meta.is_dir() && meta.uid() == uid() && meta.mode() & 0o7777 == mode,
        "Keyrun directory must be owned by you and have mode {mode:o}"
    );
    #[cfg(target_os = "macos")]
    mac_acl::path(path)?;
    Ok(())
}

pub fn check_private(meta: &Metadata) -> Result<()> {
    ensure!(
        meta.is_file() && meta.uid() == uid() && meta.mode() & 0o077 == 0 && meta.nlink() == 1,
        "expected a private, owner-controlled regular file"
    );
    Ok(())
}

pub fn open_checked(path: &Path, mut options: OpenOptions) -> Result<File> {
    let file = options
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600)
        .open(path)?;
    check_private(&file.metadata()?)?;
    #[cfg(target_os = "macos")]
    mac_acl::file(&file)?;
    Ok(file)
}

pub fn read_private(path: &Path, max: u64) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let file = open_checked(path, OpenOptions::new().read(true).clone())?;
    ensure!(
        file.metadata()?.len() <= max,
        "private file exceeds the size limit"
    );
    let mut data = zeroize::Zeroizing::new(Vec::new());
    file.take(max + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= max,
        "private file exceeds the size limit"
    );
    Ok(data)
}

pub fn cleanup_socket(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                meta.file_type().is_socket() && meta.uid() == uid(),
                "refusing to replace an unexpected socket path"
            );
            fs::remove_file(path)?;
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

pub fn delegated_socket_owner(path: &Path) -> Result<u32> {
    ensure!(
        path.is_absolute()
            && path.file_name().is_some_and(|name| name == "agent.sock")
            && !path
                .components()
                .any(|part| matches!(part, Component::ParentDir)),
        "use the configured absolute agent.sock path"
    );
    let parent = path.parent().context("socket directory is missing")?;
    let directory = fs::symlink_metadata(parent)?;
    let owner = directory.uid();
    ensure!(
        directory.is_dir() && directory.mode() & 0o7777 == 0o711,
        "unsafe delegated directory"
    );
    ancestors(parent, owner)?;
    #[cfg(target_os = "macos")]
    mac_acl::path(parent)?;
    let socket = fs::symlink_metadata(path)?;
    ensure!(
        socket.file_type().is_socket() && socket.uid() == owner && socket.mode() & 0o7777 == 0o666,
        "unsafe delegated socket"
    );
    Ok(owner)
}

#[cfg(target_os = "macos")]
mod mac_acl {
    use super::*;
    use std::{ffi::CString, os::fd::AsRawFd, ptr};

    const ACL_TYPE_EXTENDED: libc::c_uint = 0x100;
    const ACL_EXTENDED_DENY: libc::c_uint = 2;
    type Acl = *mut libc::c_void;

    unsafe extern "C" {
        fn acl_get_link_np(path: *const libc::c_char, ty: libc::c_uint) -> Acl;
        fn acl_get_fd_np(fd: libc::c_int, ty: libc::c_uint) -> Acl;
        fn acl_get_entry(acl: Acl, index: libc::c_int, entry: *mut Acl) -> libc::c_int;
        fn acl_get_tag_type(entry: Acl, tag: *mut libc::c_uint) -> libc::c_int;
        fn acl_free(acl: Acl) -> libc::c_int;
    }

    struct OwnedAcl(Acl);

    impl Drop for OwnedAcl {
        fn drop(&mut self) {
            // This is the original allocation returned by acl_get_*.
            unsafe { acl_free(self.0) };
        }
    }

    fn check(acl: Acl) -> Result<()> {
        if acl.is_null() {
            let error = io::Error::last_os_error();
            ensure!(
                error.raw_os_error() == Some(libc::ENOENT),
                "could not verify macOS access control list"
            );
            return Ok(());
        }
        let acl = OwnedAcl(acl);
        let mut entry = ptr::null_mut();
        // Darwin uses 0 to select the first ACL entry and -1 to advance.
        let mut index = 0;
        loop {
            // The ACL is live and the out pointers refer to writable stack memory.
            if unsafe { acl_get_entry(acl.0, index, &mut entry) } != 0 {
                ensure!(
                    io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL),
                    "could not enumerate macOS access control list"
                );
                return Ok(());
            }
            let mut tag = 0;
            ensure!(
                unsafe { acl_get_tag_type(entry, &mut tag) } == 0 && tag == ACL_EXTENDED_DENY,
                "macOS ACL grants access outside the required Unix permissions"
            );
            index = -1;
        }
    }

    pub fn path(path: &Path) -> Result<()> {
        let path = CString::new(path.as_os_str().as_bytes())?;
        // The C string is NUL-terminated and remains alive through the call.
        check(unsafe { acl_get_link_np(path.as_ptr(), ACL_TYPE_EXTENDED) })
    }

    pub fn file(file: &File) -> Result<()> {
        // The file descriptor remains owned by the caller.
        check(unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) })
    }
}
