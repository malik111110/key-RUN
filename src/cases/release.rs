use super::{CaseFiles, reader};
use crate::platform;
use anyhow::{Context, Result, ensure};
use std::{
    ffi::CString,
    fs::{File, OpenOptions, Permissions},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{OpenOptionsExt, PermissionsExt},
        },
    },
    path::Path,
};

pub(crate) fn validate_destination(destination: &Path) -> Result<()> {
    let (parent, _) = destination_parts(destination)?;
    reader::directory(parent)?;
    platform::owner_directory(parent, false, false)
        .context("choose a destination inside an owner-private directory with mode 0700")?;
    ensure!(
        destination
            .symlink_metadata()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
        "case destination already exists or is unavailable"
    );
    Ok(())
}

pub(crate) fn write(case: &CaseFiles, destination: &Path) -> Result<()> {
    validate_destination(destination)?;
    let (parent, target) = destination_parts(destination)?;
    let directory = reader::directory(parent)?;
    let staging = tempfile::Builder::new()
        .prefix(".keyrun-case-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    for (name, bytes) in case.documents() {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(staging.path().join(name))
            .context("could not stage case files")?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    File::open(staging.path())?.sync_all()?;
    let source = CString::new(
        staging
            .path()
            .file_name()
            .context("invalid staging name")?
            .as_bytes(),
    )?;
    let fd = directory.as_raw_fd();
    // Both names are single directory entries anchored to the live parent descriptor.
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::renameat2(
            fd,
            source.as_ptr(),
            fd,
            target.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    #[cfg(target_os = "macos")]
    let result =
        unsafe { libc::renameatx_np(fd, source.as_ptr(), fd, target.as_ptr(), libc::RENAME_EXCL) };
    if result != 0 {
        return Err(std::io::Error::last_os_error())
            .context("could not release the case without overwriting its destination");
    }
    drop(staging.keep());
    directory
        .sync_all()
        .context("case released, but directory sync failed")?;
    Ok(())
}

fn destination_parts(destination: &Path) -> Result<(&Path, CString)> {
    ensure!(
        destination.is_absolute(),
        "case destination must be an absolute path"
    );
    let parent = destination
        .parent()
        .context("case destination must have a parent directory")?;
    let name = destination
        .file_name()
        .context("case destination must name a new directory")?;
    Ok((parent, CString::new(name.as_bytes())?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cases::{CapturedPhone, FailureReport, inspect, transform_capture};
    use crate::model::Secret;

    #[test]
    fn release_contains_only_reviewed_files_and_refuses_replacement() {
        let temp = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(if cfg!(target_os = "macos") {
                "/private/tmp"
            } else {
                "/tmp"
            })
            .unwrap();
        let parent = temp.path().canonicalize().unwrap();
        let destination = parent.join("approved");
        let phone = "synthetic-original-phone-canary";
        let case = transform_capture(
            "synthetic".into(),
            &[CapturedPhone::Value(Secret::new(phone.into()))],
            FailureReport::Count { sync: 1, count: 1 },
        )
        .unwrap();
        write(&case, &destination).unwrap();
        assert_eq!(std::fs::read_dir(&destination).unwrap().count(), 4);
        for (_, bytes) in case.documents() {
            assert!(!String::from_utf8_lossy(bytes).contains(phone));
        }
        for (file, bytes) in case.documents() {
            assert_eq!(std::fs::read(destination.join(file)).unwrap(), bytes);
        }
        assert!(inspect(&destination).unwrap().ok);
        assert!(write(&case, &destination).is_err());
        let link = parent.join("existing-link");
        std::os::unix::fs::symlink(&destination, &link).unwrap();
        assert!(write(&case, &link).is_err());
        assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 2);
        let race = parent.join("race");
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|threads| {
            let first = threads.spawn(|| {
                start.wait();
                write(&case, &race)
            });
            start.wait();
            let second = write(&case, &race);
            assert_ne!(first.join().unwrap().is_ok(), second.is_ok());
        });
        assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 3);
    }
}
