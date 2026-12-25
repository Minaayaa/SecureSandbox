//! Starting the target program suspended, and small process helpers.
//!
//! `spawn_suspended`'s `spoof_parent` implements PPID spoofing
//! (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`): verified working for plain
//! process creation, but verified *unreliable* combined with
//! `CREATE_SUSPENDED` against explorer.exe specifically on this build —
//! see the `--spoof-parent` flag's help text in `main.rs` for what that
//! looks like when it happens and why.

use std::ffi::c_void;

use windows::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, MAX_PATH,
};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, STD_HANDLE};
use windows::Win32::Security::SECURITY_CAPABILITIES;
use windows::Win32::System::ProcessStatus::EnumProcesses;
use windows::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcess, PROCESS_CREATE_PROCESS,
    PROCESS_INFORMATION, PROCESS_NAME_WIN32, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, QueryFullProcessImageNameW, ResumeThread,
    GetCurrentProcess, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, UpdateProcThreadAttribute,
};
use windows::core::{HSTRING, PCWSTR, PWSTR, Result, w};

use crate::handle::OwnedHandle;

pub struct Child {
    pub process: OwnedHandle,
    pub thread: OwnedHandle,
    pub pid: u32,
}

impl Child {
    pub fn resume(&self) {
        unsafe {
            ResumeThread(self.thread.raw());
        }
    }

    pub fn exit_code(&self) -> Option<u32> {
        let mut code = 0u32;
        unsafe { GetExitCodeProcess(self.process.raw(), &mut code).ok().map(|_| code) }
    }
}

/// Standard handles to give the program instead of letting it share the
/// sandbox's console. Inheritable copies; only these three are inherited
/// (via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), nothing else of ours leaks.
pub struct ChildStdio {
    input: OwnedHandle,
    output: OwnedHandle,
    error: OwnedHandle,
}

impl ChildStdio {
    /// Input from NUL, so the program can't read what's typed to the
    /// sandbox; output and errors go to the sandbox's own stdout/stderr.
    pub fn isolated_input() -> Result<Self> {
        Ok(Self {
            input: open_nul(false)?,
            output: inheritable_copy(STD_OUTPUT_HANDLE)?,
            error: inheritable_copy(STD_ERROR_HANDLE)?,
        })
    }
}

fn inheritable_sa() -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: true.into(),
    }
}

fn open_nul(write: bool) -> Result<OwnedHandle> {
    let sa = inheritable_sa();
    let access = if write { GENERIC_WRITE.0 } else { GENERIC_READ.0 };
    unsafe {
        CreateFileW(
            w!("NUL"),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            Some(&sa),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        .map(OwnedHandle)
    }
}

/// An inheritable duplicate of one of our standard handles (NUL if we have none).
fn inheritable_copy(which: STD_HANDLE) -> Result<OwnedHandle> {
    unsafe {
        let src = GetStdHandle(which).unwrap_or_default();
        if src.is_invalid() || src.0.is_null() {
            return open_nul(true);
        }
        let mut dup = HANDLE::default();
        let me = GetCurrentProcess();
        match DuplicateHandle(me, src, me, &mut dup, 0, true, DUPLICATE_SAME_ACCESS) {
            Ok(()) => Ok(OwnedHandle(dup)),
            Err(_) => open_nul(true),
        }
    }
}

/// Extra lockdown for the sandboxed process itself, on top of the token,
/// job and AppContainer. Windows only applies these to the first process;
/// its children (with `--allow-children`) don't inherit them.
#[derive(Clone, Copy, Default)]
pub struct Hardening {
    /// Process mitigation policies that shrink the ways out through the
    /// kernel and other programs: no fonts from outside the Windows Fonts
    /// folder (font parsing has a long history of kernel exploits), no
    /// legacy extension-point DLLs (AppInit DLLs, global window hooks, old
    /// IMEs, Winsock LSPs), and no DLLs loaded from network shares.
    pub mitigations: bool,
    /// Windows refuses every attempt by the process to start another one,
    /// in addition to the job's one-process limit.
    pub no_child_processes: bool,
}

impl Hardening {
    /// PROCESS_CREATION_MITIGATION_POLICY_* bits (winbase.h).
    fn mitigation_policy(&self) -> u64 {
        const EXTENSION_POINT_DISABLE_ALWAYS_ON: u64 = 1 << 32;
        const FONT_DISABLE_ALWAYS_ON: u64 = 1 << 48;
        const IMAGE_LOAD_NO_REMOTE_ALWAYS_ON: u64 = 1 << 52;
        if self.mitigations {
            EXTENSION_POINT_DISABLE_ALWAYS_ON | FONT_DISABLE_ALWAYS_ON | IMAGE_LOAD_NO_REMOTE_ALWAYS_ON
        } else {
            0
        }
    }
}

/// Starts `args` suspended. With a token, the process runs as that token.
/// With an environment block (see `env::to_block`), the process gets that
/// environment instead of inheriting ours. With `spoof_parent`, a handle
/// (opened with `PROCESS_CREATE_PROCESS` access) to another process, the
/// new process's recorded parent is that process instead of us — see
/// `find_process_by_name` and the module doc below. With `app_container`,
/// it starts inside that AppContainer (see `appcontainer`); `token` must
/// then be None. With `cwd`, the program starts in that folder instead of
/// ours (an AppContainer can't open ours, and without a usable current
/// folder its own CreateProcess calls fail). `hardening` adds the
/// mitigations described there.
pub fn spawn_suspended(
    args: &[String],
    token: Option<HANDLE>,
    env: Option<&[u16]>,
    spoof_parent: Option<HANDLE>,
    app_container: Option<&SECURITY_CAPABILITIES>,
    stdio: Option<&ChildStdio>,
    desktop: Option<&str>,
    cwd: Option<&std::path::Path>,
    hardening: Hardening,
) -> Result<Child> {
    let mut flags = CREATE_SUSPENDED;
    if env.is_some() {
        flags |= CREATE_UNICODE_ENVIRONMENT;
    }
    let env_ptr = env.map(|b| b.as_ptr() as *const c_void);
    let cmdline = build_command_line(args);
    let mut wide: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
    let cwd_w: Option<HSTRING> = cwd.map(|d| HSTRING::from(d.as_os_str()));
    let cwd_ptr = cwd_w.as_ref().map_or(PCWSTR::null(), |d| PCWSTR(d.as_ptr()));

    // PROC_THREAD_ATTRIBUTE_*: not bound by name in the `windows` crate
    // (they're raw macro constants in processthreadsapi.h, not metadata),
    // so their well-known numeric values are hardcoded here.
    const PROC_THREAD_ATTRIBUTE_PARENT_PROCESS: usize = 0x0002_0000;
    const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;
    const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
    const PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY: usize = 0x0002_0007;
    const PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY: usize = 0x0002_000E;
    const PROCESS_CREATION_CHILD_PROCESS_RESTRICTED: u32 = 0x01;

    let mut siex = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            ..Default::default()
        },
        ..Default::default()
    };
    // Everything below is kept alive until after CreateProcess*: the
    // attribute list and the STARTUPINFOEXW hold raw pointers into it, and
    // UpdateProcThreadAttribute takes a pointer to the handle *value*
    // itself (not an Option<HANDLE>, which isn't guaranteed to be the
    // same size as a raw HANDLE).
    let mut parent_handle_value: HANDLE = spoof_parent.unwrap_or_default();
    let mut capabilities: Option<SECURITY_CAPABILITIES> = app_container.copied();
    // With a spoofed parent, handles are inherited from *that* process, so
    // ours can't be passed down; callers don't combine the two.
    let stdio = stdio.filter(|_| spoof_parent.is_none());
    let mut inherit_list: Vec<HANDLE> =
        stdio.map(|s| vec![s.input.raw(), s.output.raw(), s.error.raw()]).unwrap_or_default();
    if let Some(s) = stdio {
        siex.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        siex.StartupInfo.hStdInput = s.input.raw();
        siex.StartupInfo.hStdOutput = s.output.raw();
        siex.StartupInfo.hStdError = s.error.raw();
    }
    // "WinSta0\name": start on that desktop instead of ours.
    let mut desktop_w: Vec<u16> = desktop.map(|d| d.encode_utf16().chain(std::iter::once(0)).collect()).unwrap_or_default();
    if !desktop_w.is_empty() {
        siex.StartupInfo.lpDesktop = PWSTR(desktop_w.as_mut_ptr());
    }
    let mut mitigation_policy: u64 = hardening.mitigation_policy();
    let mut child_policy: u32 = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
    let count = spoof_parent.is_some() as u32
        + capabilities.is_some() as u32
        + stdio.is_some() as u32
        + (mitigation_policy != 0) as u32
        + hardening.no_child_processes as u32;
    let mut attr_buf: Vec<u8> = Vec::new();
    if count > 0 {
        let mut size = 0usize;
        unsafe {
            let _ = InitializeProcThreadAttributeList(None, count, None, &mut size);
        }
        attr_buf = vec![0u8; size];
        let attr_list = LPPROC_THREAD_ATTRIBUTE_LIST(attr_buf.as_mut_ptr() as *mut _);
        unsafe {
            InitializeProcThreadAttributeList(Some(attr_list), count, None, &mut size)?;
            if spoof_parent.is_some() {
                UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
                    Some(&mut parent_handle_value as *mut _ as *mut c_void),
                    size_of::<HANDLE>(),
                    None,
                    None,
                )?;
            }
            if !inherit_list.is_empty() {
                UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    Some(inherit_list.as_mut_ptr() as *mut c_void),
                    inherit_list.len() * size_of::<HANDLE>(),
                    None,
                    None,
                )?;
            }
            if let Some(caps) = capabilities.as_mut() {
                UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                    Some(caps as *mut _ as *mut c_void),
                    size_of::<SECURITY_CAPABILITIES>(),
                    None,
                    None,
                )?;
            }
            if mitigation_policy != 0 {
                UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                    Some(&mut mitigation_policy as *mut _ as *mut c_void),
                    size_of::<u64>(),
                    None,
                    None,
                )?;
            }
            if hardening.no_child_processes {
                UpdateProcThreadAttribute(
                    attr_list,
                    0,
                    PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                    Some(&mut child_policy as *mut _ as *mut c_void),
                    size_of::<u32>(),
                    None,
                    None,
                )?;
            }
        }
        siex.lpAttributeList = attr_list;
        flags |= EXTENDED_STARTUPINFO_PRESENT;
    }

    let mut pi = PROCESS_INFORMATION::default();
    let result: Result<()> = unsafe {
        match token {
            Some(token) => CreateProcessAsUserW(
                Some(token),
                PCWSTR::null(),
                Some(PWSTR(wide.as_mut_ptr())),
                None,
                None,
                stdio.is_some(),
                flags,
                env_ptr,
                cwd_ptr,
                &siex.StartupInfo,
                &mut pi,
            ),
            None => CreateProcessW(
                PCWSTR::null(),
                Some(PWSTR(wide.as_mut_ptr())),
                None,
                None,
                stdio.is_some(),
                flags,
                env_ptr,
                cwd_ptr,
                &siex.StartupInfo,
                &mut pi,
            ),
        }
    };
    if count > 0 {
        unsafe {
            DeleteProcThreadAttributeList(siex.lpAttributeList);
        }
    }
    drop(attr_buf);
    drop(desktop_w);
    result?;

    Ok(Child {
        process: OwnedHandle(pi.hProcess),
        thread: OwnedHandle(pi.hThread),
        pid: pi.dwProcessId,
    })
}

/// PID of a running process matching `name` (case-insensitive, exe name
/// only), or None if it isn't running or can't be inspected.
pub fn find_process_by_name(name: &str) -> Option<u32> {
    let mut pids = vec![0u32; 4096];
    let mut needed = 0u32;
    unsafe {
        EnumProcesses(pids.as_mut_ptr(), (pids.len() * size_of::<u32>()) as u32, &mut needed).ok()?;
    }
    let count = (needed as usize / size_of::<u32>()).min(pids.len());
    pids[..count].iter().copied().find(|&pid| {
        image_path(pid)
            .and_then(|p| p.rsplit(['\\', '/']).next().map(str::to_lowercase))
            .as_deref()
            == Some(name.to_lowercase().as_str())
    })
}

/// Opens `pid` with just enough access to use it as a spoofed parent via
/// `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`.
pub fn open_for_parent_spoofing(pid: u32) -> Result<OwnedHandle> {
    unsafe { OpenProcess(PROCESS_CREATE_PROCESS, false, pid).map(OwnedHandle) }
}

/// Opens a process for memory reading.
pub fn open_for_reading(pid: u32) -> Result<OwnedHandle> {
    unsafe {
        OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid).map(OwnedHandle)
    }
}

/// Full Win32 path of a process's executable, or None if it can't be read.
pub fn image_path(pid: u32) -> Option<String> {
    unsafe {
        let h = OwnedHandle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?);
        let mut buf = [0u16; MAX_PATH as usize * 4];
        let mut len = buf.len() as u32;
        QueryFullProcessImageNameW(h.raw(), PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
            .ok()?;
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }
}

/// Joins arguments into a command line using the MSVC quoting rules.
fn build_command_line(args: &[String]) -> String {
    args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ")
}

fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}
