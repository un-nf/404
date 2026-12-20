//! A token must be private from the instant CreateFileW publishes its name.
use std::{fs::File, io, os::windows::{ffi::OsStrExt, io::{AsRawHandle, FromRawHandle}}, path::Path, ptr::null_mut};
use windows_sys::Win32::{
    Foundation::{LocalFree, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE},
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
};

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied,
        "control token must be a private, single-link file owned by this user. Stop STATIC and move the legacy token aside to regenerate it")
}

fn current_user<T>(use_sid: impl FnOnce(PSID) -> io::Result<T>) -> io::Result<T> {
    // TOKEN_USER followed by a variable-length SID. usize provides pointer alignment.
    let mut buffer = [0usize; 128];
    let mut len = 0;
    // SAFETY: -4 is the documented current-process token pseudo-handle.
    // The SID is used synchronously, while its backing buffer is live.
    unsafe {
        if GetTokenInformation((-4isize) as _, TokenUser, buffer.as_mut_ptr().cast(),
            std::mem::size_of_val(&buffer) as u32, &mut len) == 0 {
            return Err(io::Error::last_os_error());
        }
        use_sid((*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid)
    }
}

pub fn create(path: &Path) -> io::Result<File> {
    let mut name = path.as_os_str().encode_wide().collect::<Vec<_>>();
    if name.contains(&0) { return Err(invalid()); }
    name.push(0);
    current_user(|sid| {
        // SAFETY: pointers refer to live stack or token storage through CreateFileW.
        // LocalFree owns the converted descriptor. File takes the new handle once.
        unsafe {
            let mut sid_text = null_mut();
            if ConvertSidToStringSidW(sid, &mut sid_text) == 0 { return Err(io::Error::last_os_error()); }
            let mut len = 0;
            while *sid_text.add(len) != 0 { len += 1; }
            let user = String::from_utf16_lossy(std::slice::from_raw_parts(sid_text, len));
            LocalFree(sid_text.cast());
            let descriptor: Vec<u16> = format!("D:P(A;;FA;;;{user})\0").encode_utf16().collect();
            let mut sd = null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(descriptor.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut()) == 0 {
                return Err(io::Error::last_os_error());
            }
            let attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd, bInheritHandle: 0,
            };
            let h = CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE,
                0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, null_mut());
            let result = if h == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) }
                else { Ok(File::from_raw_handle(h)) };
            LocalFree(sd);
            result
        }
    })
}

fn is_user_allow_entry(entry: &[u8], sid: &[u8]) -> bool {
    let offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
    entry.len() == offset + sid.len()
        && entry[0] == 0 // ACCESS_ALLOWED_ACE_TYPE
        && entry[1] == 0
        && usize::from(u16::from_le_bytes([entry[2], entry[3]])) == entry.len()
        && &entry[offset..] == sid
}

// The caller keeps the security descriptor and current user's token buffer alive.
unsafe fn private_acl(acl: *mut ACL, user: PSID) -> bool {
    unsafe {
        if acl.is_null() || IsValidAcl(acl) == 0 || user.is_null() || IsValidSid(user) == 0 {
            return false;
        }
        let mut info = ACL_SIZE_INFORMATION::default();
        if GetAclInformation(acl, (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of_val(&info) as u32, AclSizeInformation) == 0 || info.AceCount != 1 {
            return false;
        }
        let sid_len = GetLengthSid(user) as usize;
        let entry_len = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart) + sid_len;
        if info.AclBytesInUse as usize != std::mem::size_of::<ACL>() + entry_len {
            return false;
        }
        let mut ace = null_mut();
        if GetAce(acl, 0, &mut ace) == 0 || ace.is_null() {
            return false;
        }
        // The single entry occupies all used bytes after the ACL header.
        // Compare with the known SID without treating the entry as a typed SID.
        let entry = std::slice::from_raw_parts(ace.cast::<u8>(), entry_len);
        let sid = std::slice::from_raw_parts(user.cast::<u8>(), sid_len);
        is_user_allow_entry(entry, sid)
    }
}

pub fn check(file: &File) -> io::Result<()> {
    current_user(|user| {
        // SAFETY: inspect the opened handle, never a second path lookup. All
        // returned owner, ACL and ACE pointers borrow sd until LocalFree.
        unsafe {
            let h = file.as_raw_handle();
            let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            if GetFileInformationByHandle(h, &mut info) == 0 || info.nNumberOfLinks != 1
                || info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) != 0 {
                return Err(invalid());
            }
            let (mut owner, mut acl, mut sd) = (null_mut(), null_mut(), null_mut());
            let rc = GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner, null_mut(), &mut acl, null_mut(), &mut sd);
            if rc != 0 { return Err(io::Error::from_raw_os_error(rc as i32)); }
            if sd.is_null() { return Err(invalid()); }
            let (mut flags, mut rev) = (0, 0);
            let ok = IsValidSecurityDescriptor(sd) != 0
                && !owner.is_null() && IsValidSid(owner) != 0
                && !user.is_null() && IsValidSid(user) != 0 && EqualSid(owner, user) != 0
                && GetSecurityDescriptorControl(sd, &mut flags, &mut rev) != 0
                && flags & SE_DACL_PROTECTED != 0 && private_acl(acl, user);
            LocalFree(sd);
            if ok { Ok(()) } else { Err(invalid()) }
        }
    })
}

#[test]
fn only_complete_unflagged_user_allow_entries_are_accepted() {
    let sid = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    let mut entry = vec![0, 0, 20, 0, 255, 1, 31, 0];
    entry.extend_from_slice(&sid);
    assert!(is_user_allow_entry(&entry, &sid));
    for end in 0..entry.len() {
        assert!(!is_user_allow_entry(&entry[..end], &sid));
    }
    for index in [0, 1, 2, 3, 9, 19] {
        let mut changed = entry.clone();
        changed[index] ^= 1;
        assert!(!is_user_allow_entry(&changed, &sid));
    }
}
