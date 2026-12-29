use crate::Result;
use std::{
    fs, mem,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
    ptr,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, GetLastError, HANDLE, LocalFree},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER,
        Authorization::{
            EXPLICIT_ACCESS_W, GetSecurityInfo, SE_FILE_OBJECT, SET_ACCESS, SetEntriesInAclW,
            SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
        },
        DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl,
        GetTokenInformation, INHERITED_ACE, IsValidAcl, IsValidSid, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser,
    },
    Storage::FileSystem::{
        FILE_ALL_ACCESS, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL,
        WRITE_DAC, WRITE_OWNER,
    },
    System::{
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

struct Token(HANDLE);
impl Drop for Token {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
struct LocalAllocation(*mut std::ffi::c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn failure(initialize: bool, detail: &str) -> String {
    let mode = if initialize { "initialize" } else { "verify" };
    format!(
        "Credential storage must be owned by and accessible only to the current Windows user (Windows ACL {mode}: {detail})"
    )
}
fn native(initialize: bool, operation: &str, code: u32) -> String {
    failure(initialize, &format!("{operation} native={code}"))
}

// Request security rights when creating an empty file, before any secret writes.
pub(super) fn creation_options(options: &mut fs::OpenOptions) {
    options.access_mode(
        windows_sys::Win32::Foundation::GENERIC_WRITE | READ_CONTROL | WRITE_DAC | WRITE_OWNER,
    );
}

pub(super) fn path(path: &Path, initialize: bool) -> Result<()> {
    let access = READ_CONTROL
        | if initialize {
            WRITE_DAC | WRITE_OWNER
        } else {
            0
        };
    let file = fs::OpenOptions::new()
        .access_mode(access)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| native(initialize, "open", e.raw_os_error().unwrap_or(0) as u32))?;
    file_acl(&file, initialize)
}

pub(super) fn file_acl(file: &fs::File, initialize: bool) -> Result<()> {
    let metadata = file
        .metadata()
        .map_err(|e| native(initialize, "inspect", e.raw_os_error().unwrap_or(0) as u32))?;
    if metadata.file_type().is_symlink() {
        return Err(failure(initialize, "symlink"));
    }
    if initialize && metadata.is_file() && metadata.len() != 0 {
        return Err(failure(initialize, "not-empty"));
    }
    let handle = file.as_raw_handle();
    // All API pointers below refer to live aligned buffers or LocalAlloc-owned
    // descriptors. RAII releases the token, ACL and descriptor on every return.
    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(native(initialize, "open-token", GetLastError()));
        }
        let token = Token(token);
        let mut length = 0;
        if GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut length) != 0
            || GetLastError() != ERROR_INSUFFICIENT_BUFFER
        {
            return Err(native(initialize, "token-size", GetLastError()));
        }
        // Vec<u8> does not guarantee TOKEN_USER's pointer alignment.
        let mut buffer = vec![0usize; (length as usize).div_ceil(mem::size_of::<usize>())];
        if GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            length,
            &mut length,
        ) == 0
        {
            return Err(native(initialize, "token-user", GetLastError()));
        }
        let sid = (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        if IsValidSid(sid) == 0 {
            return Err(failure(initialize, "invalid-user-sid"));
        }
        if initialize {
            let entry = EXPLICIT_ACCESS_W {
                grfAccessPermissions: FILE_ALL_ACCESS,
                grfAccessMode: SET_ACCESS,
                grfInheritance: if metadata.is_dir() {
                    windows_sys::Win32::Security::CONTAINER_INHERIT_ACE
                        | windows_sys::Win32::Security::OBJECT_INHERIT_ACE
                } else {
                    0
                },
                Trustee: TRUSTEE_W {
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_USER,
                    ptstrName: sid.cast(),
                    ..Default::default()
                },
            };
            let mut acl = ptr::null_mut();
            let code = SetEntriesInAclW(1, &entry, ptr::null(), &mut acl);
            let _acl_allocation = LocalAllocation(acl.cast());
            if code != 0 {
                return Err(native(initialize, "build-dacl", code));
            }
            let code = SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                sid,
                ptr::null_mut(),
                acl,
                ptr::null(),
            );
            if code != 0 {
                return Err(native(initialize, "set-security", code));
            }
        }
        let mut owner = ptr::null_mut();
        let mut acl = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        let code = GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut descriptor,
        );
        let _descriptor_allocation = LocalAllocation(descriptor);
        if code != 0 {
            return Err(native(initialize, "get-security", code));
        }
        if owner.is_null() || IsValidSid(owner) == 0 || EqualSid(owner, sid) == 0 {
            return Err(failure(initialize, "owner-mismatch"));
        }
        let mut control = 0;
        let mut revision = 0;
        if GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) == 0 {
            return Err(native(initialize, "get-control", GetLastError()));
        }
        if control & SE_DACL_PROTECTED == 0 {
            return Err(failure(initialize, "unprotected-dacl"));
        }
        // A null DACL grants everyone access, an empty one grants nobody access.
        if acl.is_null() || IsValidAcl(acl) == 0 {
            return Err(failure(initialize, "invalid-dacl"));
        }
        let mut allowed = false;
        for index in 0..u32::from((*acl).AceCount) {
            let mut ace = ptr::null_mut();
            if GetAce(acl, index, &mut ace) == 0 {
                return Err(native(initialize, "get-ace", GetLastError()));
            }
            let header = &*ace.cast::<ACE_HEADER>();
            match u32::from(header.AceType) {
                ACCESS_ALLOWED_ACE_TYPE => {
                    // Bound the variable-length SID before asking Windows to
                    // inspect it. SID's header is 8 bytes, each subauthority 4.
                    let sid_offset = mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                    let size = usize::from(header.AceSize);
                    if size < sid_offset + 8 {
                        return Err(failure(initialize, "invalid-ace"));
                    }
                    let sid_bytes = ace.cast::<u8>().add(sid_offset);
                    if size < sid_offset + 8 + usize::from(*sid_bytes.add(1)) * 4 {
                        return Err(failure(initialize, "invalid-ace"));
                    }
                    let rule = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                    let rule_sid = ptr::addr_of!(rule.SidStart).cast_mut().cast();
                    if IsValidSid(rule_sid) == 0 || EqualSid(rule_sid, sid) == 0 {
                        return Err(failure(initialize, "other-user-allow"));
                    }
                    if u32::from(header.AceFlags) & INHERITED_ACE != 0
                        || rule.Mask != FILE_ALL_ACCESS
                    {
                        return Err(failure(initialize, "not-private-full-control"));
                    }
                    allowed = true;
                }
                ACCESS_DENIED_ACE_TYPE => (),
                // Object/callback ACEs are not produced here. Fail closed rather
                // than overlooking an unfamiliar rule that might grant access.
                _ => return Err(failure(initialize, "unsupported-ace")),
            }
        }
        if !allowed {
            return Err(failure(initialize, "no-user-allow"));
        }
    }
    Ok(())
}
