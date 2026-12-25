//! Optional AppContainer isolation (`--appcontainer`, `--no-network`).
//!
//! The default restricted, low-integrity token stops writes, but the
//! program can still read everything you can (documents, browser
//! profiles, SSH keys) and send it anywhere. An AppContainer closes both:
//! - **Files:** besides the normal checks, every access needs an ACE for
//!   this container (or for ALL APPLICATION PACKAGES, which Windows grants
//!   on System32, Program Files and similar). Your profile and data drives
//!   have neither, so they can't be read.
//! - **Network:** only what its capabilities allow. With `internetClient`
//!   (`--appcontainer`) it can make outbound internet connections, so the
//!   sandbox can still watch what it contacts; with none (`--no-network`)
//!   it has no network at all, loopback and the local network included.
//!
//! Each run gets a fresh profile with a random name. The program's own
//! executable, the DLLs next to it, and the hook DLL are granted read and
//! execute access for this container only, and the grants are removed
//! again when the run ends. If the sandbox is killed before that, what's
//! left behind is an ACE for a container that no longer exists, which
//! grants nothing to anyone.

use std::ffi::c_void;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, REVOKE_ACCESS,
    SE_FILE_OBJECT, SE_OBJECT_TYPE, SE_REGISTRY_KEY, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
};
use windows::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, GetAppContainerFolderPath,
};
use windows::Win32::Security::{
    ACL, ACE_FLAGS, CreateWellKnownSid, DACL_SECURITY_INFORMATION, FreeSid, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, WinCapabilityInternetClientSid,
};
use windows::Win32::Storage::FileSystem::SearchPathW;
use windows::Win32::System::SystemServices::SE_GROUP_ENABLED;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::core::{HSTRING, PCWSTR, PWSTR};

/// SECURITY_MAX_SID_SIZE.
const MAX_SID_SIZE: usize = 68;
/// FILE_GENERIC_READ | FILE_GENERIC_EXECUTE.
const READ_EXECUTE: u32 = 0x0012_0089 | 0x0012_00A0;
/// KEY_READ.
const KEY_READ: u32 = 0x0002_0019;
/// Most files next to the program that get a grant (its own DLLs).
const MAX_GRANTS: usize = 256;

pub struct AppContainer {
    name: String,
    sid: PSID,
    /// Backing storage for the capability SIDs `capabilities` points into.
    _capability_sids: Vec<[u8; MAX_SID_SIZE]>,
    capabilities: Vec<SID_AND_ATTRIBUTES>,
    /// The container's own folder (`%LOCALAPPDATA%\Packages\<name>\AC`),
    /// which it can write to.
    pub folder: PathBuf,
    /// Files given an ACE for this container, to take it off again.
    granted: Vec<PathBuf>,
    /// HKCU subkeys given a read ACE for this container, likewise.
    granted_keys: Vec<String>,
    pub network: bool,
}

impl AppContainer {
    /// Creates a fresh, randomly named container profile. With `network`,
    /// it gets the `internetClient` capability (outbound internet only).
    pub fn create(network: bool) -> Result<Self, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!("{:016x}", (nanos as u64) ^ ((std::process::id() as u64) << 32));
        let sid = unsafe {
            CreateAppContainerProfile(&HSTRING::from(&name), &HSTRING::from("App"), &HSTRING::from("App"), None)
        }
        .map_err(|e| format!("CreateAppContainerProfile: {e}"))?;

        let mut container = AppContainer {
            name,
            sid,
            _capability_sids: Vec::new(),
            capabilities: Vec::new(),
            folder: PathBuf::new(),
            granted: Vec::new(),
            granted_keys: Vec::new(),
            network,
        };
        container.folder = container.folder_path()?;

        if network {
            let mut buf = [0u8; MAX_SID_SIZE];
            let mut len = buf.len() as u32;
            unsafe {
                CreateWellKnownSid(
                    WinCapabilityInternetClientSid,
                    None,
                    Some(PSID(buf.as_mut_ptr() as *mut c_void)),
                    &mut len,
                )
            }
            .map_err(|e| format!("internetClient capability SID: {e}"))?;
            container._capability_sids.push(buf);
            let sid = PSID(container._capability_sids.last_mut().unwrap().as_mut_ptr() as *mut c_void);
            container.capabilities.push(SID_AND_ATTRIBUTES { Sid: sid, Attributes: SE_GROUP_ENABLED as u32 });
        }
        Ok(container)
    }

    /// For `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`. Points into
    /// `self`, which must outlive the process creation call.
    pub fn security_capabilities(&self) -> SECURITY_CAPABILITIES {
        SECURITY_CAPABILITIES {
            AppContainerSid: self.sid,
            // Must be null when there are none (Windows rejects a dangling
            // pointer with a zero count as an invalid parameter).
            Capabilities: if self.capabilities.is_empty() {
                std::ptr::null_mut()
            } else {
                self.capabilities.as_ptr() as *mut SID_AND_ATTRIBUTES
            },
            CapabilityCount: self.capabilities.len() as u32,
            Reserved: 0,
        }
    }

    /// A TEMP folder the program can write to, inside the container's own
    /// folder (where a packaged app's TEMP really is). Deleted with the profile.
    /// Unlike that folder itself, which the container can't list, it is
    /// usable as the program's current folder.
    pub fn temp_dir(&self) -> Option<PathBuf> {
        let dir = self.folder.join("Temp");
        std::fs::create_dir_all(&dir).ok()?;
        Some(dir)
    }

    fn folder_path(&self) -> Result<PathBuf, String> {
        unsafe {
            let mut sid_string = PWSTR::null();
            ConvertSidToStringSidW(self.sid, &mut sid_string).map_err(|e| format!("ConvertSidToStringSid: {e}"))?;
            let result = GetAppContainerFolderPath(PCWSTR(sid_string.0));
            let _ = LocalFree(Some(HLOCAL(sid_string.0 as *mut c_void)));
            let folder = result.map_err(|e| format!("GetAppContainerFolderPath: {e}"))?;
            let path = PathBuf::from(folder.to_string().unwrap_or_default());
            CoTaskMemFree(Some(folder.0 as *const c_void));
            Ok(path)
        }
    }

    /// Lets the container run `program` (as found the way CreateProcess
    /// would find it) and load the DLLs next to it, plus `extra` files.
    /// Files under the Windows folder already allow all app containers and
    /// are left alone. Returns a line per file that couldn't be granted.
    pub fn grant_program(&mut self, program: &str, extra: &[PathBuf]) -> Vec<String> {
        let mut problems = Vec::new();
        let mut files: Vec<PathBuf> = extra.to_vec();
        match find_program(program) {
            Some(exe) => {
                files.extend(dlls_next_to(&exe));
                files.push(exe);
            }
            None => problems.push(format!("couldn't find {program} to give the container access to it")),
        }
        problems.extend(self.grant_all(files));
        problems
    }

    /// Lets the container read (and execute) each of `paths` too, such as
    /// the script an interpreter runs or the DLL rundll32 loads. A DLL also
    /// brings the DLLs next to it, which it may depend on. Returns a line
    /// per file that couldn't be granted.
    pub fn grant_files(&mut self, paths: &[PathBuf]) -> Vec<String> {
        let mut problems = Vec::new();
        let mut files = Vec::new();
        for path in paths {
            let file = match std::path::absolute(path) {
                Ok(p) if p.is_file() => p,
                _ => {
                    problems.push(format!("{}: not a file", path.display()));
                    continue;
                }
            };
            if file.extension().is_some_and(|x| ["dll", "ocx", "cpl"].iter().any(|d| x.eq_ignore_ascii_case(d))) {
                files.extend(dlls_next_to(&file));
            }
            files.push(file);
        }
        problems.extend(self.grant_all(files));
        problems
    }

    /// Copies `path` into the container's Temp folder (keeping its name) and
    /// returns where the copy is. Unlike `grant_files`, this needs no access
    /// to the folders along the original path, which cmd.exe insists on for
    /// a batch file, and it leaves the original's permissions untouched. The
    /// copy is deleted with the profile.
    pub fn copy_in(&self, path: &Path) -> Result<PathBuf, String> {
        let name = path.file_name().ok_or_else(|| format!("{}: not a file", path.display()))?;
        let dir = self.temp_dir().ok_or("couldn't create the container's Temp folder")?;
        let dest = dir.join(name);
        std::fs::copy(path, &dest).map_err(|e| format!("{}: copying it into the container failed: {e}", path.display()))?;
        Ok(dest)
    }

    fn grant_all(&mut self, files: Vec<PathBuf>) -> Vec<String> {
        let mut problems = Vec::new();
        let windir = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
        for file in files {
            if starts_with_ignore_case(&file, &windir) || self.granted.contains(&file) {
                continue;
            }
            match self.set_access(&file, true) {
                Ok(()) => self.granted.push(file),
                Err(e) => problems.push(format!("{}: {e}", file.display())),
            }
        }
        problems
    }

    /// Adds (or with `grant` false, removes) this container's read+execute ACE on `path`.
    fn set_access(&self, path: &Path, grant: bool) -> Result<(), String> {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
        self.set_access_on(&wide, SE_FILE_OBJECT, READ_EXECUTE, grant)
    }

    /// Lets the container read the registry key `HKCU\<subkey>` (not its
    /// subkeys), until the run ends. A key that doesn't exist is fine: there
    /// is then nothing to read.
    pub fn grant_registry_read(&mut self, subkey: &str) -> Result<(), String> {
        if self.granted_keys.iter().any(|k| k.eq_ignore_ascii_case(subkey)) {
            return Ok(());
        }
        match self.set_registry_access(subkey, true) {
            Ok(()) => {
                self.granted_keys.push(subkey.to_string());
                Ok(())
            }
            // ERROR_FILE_NOT_FOUND, as set_access_on words it.
            Err(e) if e.contains("(error 2)") => Ok(()),
            Err(e) => Err(format!(r"HKCU\{subkey}: {e}")),
        }
    }

    fn set_registry_access(&self, subkey: &str, grant: bool) -> Result<(), String> {
        let wide: Vec<u16> = format!(r"CURRENT_USER\{subkey}").encode_utf16().chain(std::iter::once(0)).collect();
        self.set_access_on(&wide, SE_REGISTRY_KEY, KEY_READ, grant)
    }

    /// Adds (or with `grant` false, removes) this container's `rights` ACE,
    /// without inheritance, on the object named by the NUL-terminated `wide`.
    fn set_access_on(&self, wide: &[u16], kind: SE_OBJECT_TYPE, rights: u32, grant: bool) -> Result<(), String> {
        let name = PCWSTR(wide.as_ptr());
        unsafe {
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let e = GetNamedSecurityInfoW(
                name,
                kind,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(&mut dacl),
                None,
                &mut sd,
            );
            if e != ERROR_SUCCESS {
                return Err(format!("reading its permissions failed (error {})", e.0));
            }
            let entry = EXPLICIT_ACCESS_W {
                grfAccessPermissions: rights,
                grfAccessMode: if grant { GRANT_ACCESS } else { REVOKE_ACCESS },
                grfInheritance: ACE_FLAGS(0),
                Trustee: TRUSTEE_W {
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_UNKNOWN,
                    ptstrName: PWSTR(self.sid.0 as *mut u16),
                    ..Default::default()
                },
            };
            let mut new_dacl: *mut ACL = std::ptr::null_mut();
            let e = SetEntriesInAclW(Some(&[entry]), Some(dacl), &mut new_dacl);
            let result = if e != ERROR_SUCCESS {
                Err(format!("building its new permissions failed (error {})", e.0))
            } else {
                let e = SetNamedSecurityInfoW(name, kind, DACL_SECURITY_INFORMATION, None, None, Some(new_dacl), None);
                let _ = LocalFree(Some(HLOCAL(new_dacl as *mut c_void)));
                if e == ERROR_SUCCESS { Ok(()) } else { Err(format!("changing its permissions failed (error {})", e.0)) }
            };
            let _ = LocalFree(Some(HLOCAL(sd.0)));
            result
        }
    }
}

impl Drop for AppContainer {
    fn drop(&mut self) {
        for file in std::mem::take(&mut self.granted) {
            let _ = self.set_access(&file, false);
        }
        for key in std::mem::take(&mut self.granted_keys) {
            let _ = self.set_registry_access(&key, false);
        }
        unsafe {
            let _ = DeleteAppContainerProfile(&HSTRING::from(&self.name));
            FreeSid(self.sid);
        }
    }
}

/// The DLLs in the same folder as `file` (at most MAX_GRANTS).
fn dlls_next_to(file: &Path) -> Vec<PathBuf> {
    let Some(dir) = file.parent() else { return Vec::new() };
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("dll")))
        .take(MAX_GRANTS)
        .collect()
}

/// Full path of `program` the way CreateProcess searches for it.
fn find_program(program: &str) -> Option<PathBuf> {
    let mut buf = vec![0u16; 32 * 1024];
    let len = unsafe { SearchPathW(PCWSTR::null(), &HSTRING::from(program), windows::core::w!(".exe"), Some(&mut buf), None) };
    (len > 0 && (len as usize) < buf.len()).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
}

fn starts_with_ignore_case(path: &Path, prefix: &Path) -> bool {
    let (p, pre) = (path.to_string_lossy().to_lowercase(), prefix.to_string_lossy().to_lowercase());
    p.starts_with(&pre) && p[pre.len()..].starts_with(['\\', '/'])
}
