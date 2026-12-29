//! Private files used for card creation and reader PIN input.
use std::{
    ffi::c_void,
    fs::File,
    io,
    mem::{size_of, MaybeUninit},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{addr_of_mut, null_mut},
};

use windows_sys::{
    core::w,
    Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
                SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            EqualSid, GetAce, GetTokenInformation, IsWellKnownSid, TokenUser,
            WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinLocalSystemSid,
            ACCESS_ALLOWED_ACE, ACE_HEADER, DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE,
            OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
            TOKEN_QUERY, TOKEN_USER,
        },
        Storage::FileSystem::CreateDirectoryW,
        System::{
            SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    },
};

struct LocalDescriptor(*mut c_void);

impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        // Both descriptor constructors transfer one LocalAlloc allocation to us.
        unsafe { LocalFree(self.0) };
    }
}

pub(crate) fn create_private_directory(path: &Path) -> io::Result<()> {
    // Protected DACL, inherited by child files and directories. OW denotes
    // the object's owner; SYSTEM and local administrators can also administer it.
    create_directory(
        path,
        w!("D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"),
    )
}

fn create_directory(path: &Path, sddl: *const u16) -> io::Result<()> {
    // Canonicalizing the existing parent also gives long paths a verbatim Windows prefix.
    let leaf = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "expected a directory name"))?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let path = parent.canonicalize()?.join(leaf);
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory name contains NUL",
        ));
    }
    name.push(0);
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl,
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let descriptor = LocalDescriptor(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// TokenUser returns a TOKEN_USER followed by the variable-length SID to which it points.
#[repr(C)]
struct UserInfo {
    user: TOKEN_USER,
    sid_buffer: [u8; SECURITY_MAX_SID_SIZE as usize],
}

pub(super) fn check_private_file(file: &File) -> io::Result<()> {
    let denied = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "file requires a private Windows ACL",
        )
    };
    let mut token = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut info = MaybeUninit::<UserInfo>::uninit();
    let mut length = 0;
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            info.as_mut_ptr().cast(),
            size_of::<UserInfo>() as u32,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // Only read the initialized TOKEN_USER; the tail of sid_buffer may be unused.
    let user = unsafe { (*info.as_ptr()).user.User.Sid };
    let trusted = |sid: PSID| unsafe {
        EqualSid(sid, user) != 0
            || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
            || IsWellKnownSid(sid, WinLocalSystemSid) != 0
    };
    let (mut owner, mut dacl, mut descriptor) = (null_mut(), null_mut(), null_mut());
    let error = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut dacl,
            null_mut(),
            &mut descriptor,
        )
    };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error as i32));
    }
    // owner, dacl and the ACEs all borrow from this descriptor.
    let _descriptor = LocalDescriptor(descriptor);
    if owner.is_null() || dacl.is_null() || !trusted(owner) {
        return Err(denied());
    }
    for index in 0..u32::from(unsafe { (*dacl).AceCount }) {
        let mut ace = null_mut();
        if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let header = unsafe { &*ace.cast::<ACE_HEADER>() };
        if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0
            || u32::from(header.AceType) == ACCESS_DENIED_ACE_TYPE
        {
            continue;
        }
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
            return Err(denied());
        }
        let sid = unsafe { addr_of_mut!((*ace.cast::<ACCESS_ALLOWED_ACE>()).SidStart).cast() };
        if !trusted(sid) && unsafe { IsWellKnownSid(sid, WinCreatorOwnerRightsSid) } == 0 {
            return Err(denied());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_files_inherit_owner_access_and_reject_shared_reads() {
        let temp = tempfile::tempdir().unwrap();
        let private = temp.path().join("private");
        create_private_directory(&private).unwrap();
        let path = private.join("pin");
        std::fs::write(&path, b"1234").unwrap();
        check_private_file(&File::open(&path).unwrap()).unwrap();
        let shared = temp.path().join("shared");
        create_directory(&shared, w!("D:P(A;OICI;FA;;;OW)(A;OICI;GR;;;WD)")).unwrap();
        let path = shared.join("pin");
        std::fs::write(&path, b"1234").unwrap();
        assert_eq!(
            check_private_file(&File::open(path).unwrap())
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
