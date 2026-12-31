//! Platform permissions for card creation and reader PIN input.
use std::{fs::File, io, path::Path};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::create_private_directory;

#[cfg(unix)]
pub(crate) fn create_private_directory(path: &Path) -> io::Result<()> {
    use std::{fs::DirBuilder, os::unix::fs::DirBuilderExt};
    DirBuilder::new().mode(0o700).create(path)
}

/// Create a new file inside a private directory and verify its inherited ACL on Windows.
pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = File::options();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(windows)]
    windows::check_private_file(&file)?;
    Ok(file)
}

#[cfg(any(all(test, unix), feature = "cli-support"))]
pub fn open_private_file(path: &Path) -> io::Result<File> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "reader PIN requires a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "reader PIN requires a private regular file",
            ));
        }
    }
    #[cfg(windows)]
    windows::check_private_file(&file)?;
    Ok(file)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn reader_pin_requires_a_private_regular_file() {
        let temp = tempfile::tempdir().unwrap();
        let directory = temp.path().join("private");
        create_private_directory(&directory).unwrap();
        assert_eq!(
            directory.metadata().unwrap().permissions().mode() & 0o077,
            0
        );
        assert!(open_private_file(&directory).is_err());

        let pin = directory.join("pin");
        create_private_file(&pin).unwrap();
        open_private_file(&pin).unwrap();
        fs::set_permissions(&pin, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(
            open_private_file(&pin).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
