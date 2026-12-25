//! A separate, invisible Windows desktop for the sandboxed program.
//!
//! Window messages, hooks, input and screen capture are all scoped to a
//! desktop, so a program started on its own desktop cannot see, screenshot,
//! keylog or send input to the windows on your real desktop (and vice versa;
//! you never see its windows by accident). SecureSandbox Desktop opens the
//! same desktop by name to show those windows and pass clicks and typing on.

use std::ffi::c_void;

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows::Win32::System::StationsAndDesktops::{CloseDesktop, CreateDesktopW, DESKTOP_CONTROL_FLAGS, HDESK};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{Error, HSTRING, PCWSTR, PWSTR, Result};

use crate::handle::OwnedHandle;

/// GENERIC_ALL for a desktop object.
const DESKTOP_ALL_ACCESS: u32 = 0x01FF;

pub struct HiddenDesktop {
    handle: HDESK,
    name: String,
}

impl HiddenDesktop {
    /// Creates (or opens, if it already exists) the desktop `name` in the
    /// interactive window station. Only your user account, SYSTEM and
    /// AppContainer processes get access, and it carries a Low integrity
    /// label so the Low integrity sandboxed program may create windows on it.
    pub fn create(name: &str) -> Result<Self> {
        if name.is_empty() || name.len() > 64 || !name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
            return Err(Error::new(windows::Win32::Foundation::E_INVALIDARG, "desktop name: 1-64 of A-Z a-z 0-9 - _ ."));
        }
        let user = current_user_sid()?;
        let sddl = format!("D:P(A;;GA;;;{user})(A;;GA;;;SY)(A;;GA;;;AC)S:(ML;;NW;;;LW)");
        unsafe {
            let mut sd = PSECURITY_DESCRIPTOR::default();
            ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut sd, None)?;
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: false.into(),
            };
            let result = CreateDesktopW(
                &HSTRING::from(name),
                PCWSTR::null(),
                None,
                DESKTOP_CONTROL_FLAGS(0),
                DESKTOP_ALL_ACCESS,
                Some(&sa),
            );
            let _ = LocalFree(Some(HLOCAL(sd.0)));
            Ok(Self { handle: result?, name: name.to_string() })
        }
    }

    /// The value for STARTUPINFO.lpDesktop.
    pub fn spec(&self) -> String {
        format!("WinSta0\\{}", self.name)
    }
}

impl Drop for HiddenDesktop {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseDesktop(self.handle);
        }
    }
}

/// The current user's SID as a string ("S-1-5-21-...").
fn current_user_sid() -> Result<String> {
    unsafe {
        let mut token = Default::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let token = OwnedHandle(token);
        let mut len = 0u32;
        let _ = GetTokenInformation(token.raw(), TokenUser, None, 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        GetTokenInformation(token.raw(), TokenUser, Some(buf.as_mut_ptr() as *mut c_void), len, &mut len)?;
        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut s = PWSTR::null();
        ConvertSidToStringSidW(user.User.Sid, &mut s)?;
        let out = s.to_string().unwrap_or_default();
        let _ = LocalFree(Some(HLOCAL(s.0 as *mut c_void)));
        Ok(out)
    }
}
