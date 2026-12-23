use anyhow::{Context, Result, bail, ensure};
use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

pub fn directory(path: &Path) -> Result<File> {
    ensure!(
        !path.as_os_str().is_empty() && path.as_os_str().as_bytes().len() <= 1024,
        "case directory path must contain 1 to 1024 bytes"
    );
    let mut directory = File::open(if path.is_absolute() { "/" } else { "." })?;
    for component in path.components() {
        match component {
            Component::Normal(name) => {
                directory = open_at(&directory, name, libc::O_DIRECTORY)
                    .context("case directory must exist and contain no symlink components")?;
            }
            Component::RootDir | Component::CurDir => {}
            _ => bail!("case path must not contain parent traversal"),
        }
    }
    Ok(directory)
}

pub fn read(directory: &File, name: &str, limit: u64) -> Result<Vec<u8>> {
    let file = open_at(directory, OsStr::new(name), libc::O_NONBLOCK)
        .with_context(|| format!("required case file {name} is unavailable or symlinked"))?;
    let metadata = file.metadata()?;
    ensure!(metadata.is_file(), "{name} must be a regular file");
    ensure!(
        metadata.len() <= limit,
        "{name} exceeds the case file size limit"
    );
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("could not read {name}"))?;
    ensure!(
        bytes.len() as u64 <= limit,
        "{name} exceeds the case file size limit"
    );
    Ok(bytes)
}

fn open_at(directory: &File, name: &OsStr, flags: libc::c_int) -> Result<File> {
    let name = CString::new(name.as_bytes()).context("invalid case path component")?;
    // The descriptor and C string are live during openat. Each successful call returns an owned fd.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | flags,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
