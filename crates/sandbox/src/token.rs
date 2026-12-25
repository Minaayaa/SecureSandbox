//! Builds the restricted, low-integrity token the sandboxed program runs with.

use std::ffi::c_void;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{
    CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, PSID, SID_AND_ATTRIBUTES,
    SetTokenInformation, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel, WinBuiltinAdministratorsSid, WinLowLabelSid,
};
use windows::Win32::System::SystemServices::SE_GROUP_INTEGRITY;
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::Result;

use crate::handle::OwnedHandle;

/// Max size of a SID in bytes (SECURITY_MAX_SID_SIZE).
const MAX_SID_SIZE: usize = 68;

/// Creates a copy of our own token with every privilege removed (except
/// SeChangeNotify), the Administrators group made deny-only, and the
/// integrity level lowered to Low.
///
/// A Low integrity process can still *read* most of the system, your
/// files included, and use the network; it just cannot write to anything
/// labelled Medium or higher: your user profile, Program Files, HKCU, other
/// processes. The writable places left are things like
/// `%USERPROFILE%\AppData\LocalLow`. For read and network confinement too,
/// see `appcontainer`.
pub fn create_low_integrity_token() -> Result<OwnedHandle> {
    unsafe {
        let mut own = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
            &mut own,
        )?;
        let own = OwnedHandle(own);

        // BUILTIN\Administrators becomes deny-only: if the sandbox runs
        // elevated, membership would otherwise still grant the program read
        // access to everything only admins may read. (When not elevated it
        // already is deny-only, and this changes nothing.)
        let mut admins_buf = [0u8; MAX_SID_SIZE];
        let mut admins_len = admins_buf.len() as u32;
        let admins = PSID(admins_buf.as_mut_ptr() as *mut c_void);
        CreateWellKnownSid(WinBuiltinAdministratorsSid, None, Some(admins), &mut admins_len)?;
        let disable = [SID_AND_ATTRIBUTES { Sid: admins, Attributes: 0 }];

        let mut restricted = HANDLE::default();
        CreateRestrictedToken(own.raw(), DISABLE_MAX_PRIVILEGE, Some(&disable), None, None, &mut restricted)?;
        let restricted = OwnedHandle(restricted);

        let mut sid_buf = [0u8; MAX_SID_SIZE];
        let mut sid_len = sid_buf.len() as u32;
        let sid = PSID(sid_buf.as_mut_ptr() as *mut c_void);
        CreateWellKnownSid(WinLowLabelSid, None, Some(sid), &mut sid_len)?;

        let label = TOKEN_MANDATORY_LABEL {
            Label: SID_AND_ATTRIBUTES {
                Sid: sid,
                Attributes: SE_GROUP_INTEGRITY as u32,
            },
        };
        SetTokenInformation(
            restricted.raw(),
            TokenIntegrityLevel,
            &label as *const _ as *const c_void,
            (size_of::<TOKEN_MANDATORY_LABEL>() + sid_len as usize) as u32,
        )?;

        Ok(restricted)
    }
}
