//! Loads sandbox_hook.dll (or, into a 32-bit program, sandbox_hook32.dll)
//! into the suspended program and connects it to an event pipe.
//!
//! Sequence (the program's main thread stays suspended throughout, so the
//! hooks are live before any of its own code runs):
//! 1. Write the DLL path into the program and run `LoadLibraryW` there with a
//!    remote thread. That thread also performs the process's loader
//!    initialisation, which is why kernel32 is available to it.
//!    A 32-bit (WOW64) program needs its own, 32-bit LoadLibraryW, and its
//!    32-bit kernel32 isn't loaded until that initialisation has run: a
//!    first remote thread runs only 32-bit ntdll's `RtlExitUserThread`, for
//!    the initialisation, and then kernel32 is found in its memory map.
//! 2. Create an anonymous pipe and duplicate its write end into the program.
//! 3. Write a small `SandboxConfig` (the pipe handle, plus sleep-timing
//!    settings) into the program and run the DLL's exported `sandbox_init`
//!    on a pointer to it, with a third remote thread. The executable memory
//!    that appears during that call is recorded as the hooks' trampolines.

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, HMODULE, WAIT_OBJECT_0};
use windows::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx, VirtualFreeEx,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, GetMappedFileNameW, GetModuleBaseNameW, LIST_MODULES_ALL,
};
use windows::Win32::System::SystemInformation::{IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_UNKNOWN};
use windows::Win32::System::Threading::{
    CreateRemoteThread, GetCurrentProcess, GetExitCodeThread, IsWow64Process2, LPTHREAD_START_ROUTINE,
    WaitForSingleObject,
};
use windows::core::{s, w};

use crate::handle::OwnedHandle;

pub const DLL_NAME: &str = "sandbox_hook.dll";
/// The same hook library built for 32-bit (i686), for WOW64 programs.
pub const DLL32_NAME: &str = "sandbox_hook32.dll";
const INIT_EXPORT: &str = "sandbox_init";

/// Must match `sandbox_hook::SandboxConfig` field-for-field. It is written
/// for the 64-bit and the 32-bit DLL alike, so only fixed-size fields,
/// explicitly padded: 32 bytes on both.
#[repr(C)]
struct SandboxConfig {
    pipe: u64,
    sleep_cap_ms: u64,
    child_ack_event: u64,
    accel_enabled: u32,
    _pad: u32,
}

const _: () = assert!(size_of::<SandboxConfig>() == 32);

/// What injection left in the target.
pub struct Injected {
    /// Read end of the event pipe.
    pub pipe: File,
    /// (base, size) of the executable memory the hook library allocated
    /// for its trampolines.
    pub trampolines: Vec<(usize, usize)>,
}

/// Injects the hook DLL: `dll` (64-bit) into a 64-bit program, or
/// `DLL32_NAME` next to it into a 32-bit one.
///
/// `accelerate` and `sleep_cap_ms` configure the DLL's sleep-shortening:
/// see `hooks::configure_sleep` in the hook crate for what they do.
/// `child_ack` is an event (ours) the DLL waits on after reporting a child
/// process; it gets its own duplicate of it.
pub fn inject(
    process: HANDLE,
    dll: &Path,
    accelerate: bool,
    sleep_cap_ms: u64,
    child_ack: HANDLE,
) -> Result<Injected, String> {
    unsafe {
        let mut machine = IMAGE_FILE_MACHINE_UNKNOWN;
        let wow64 = IsWow64Process2(process, &mut machine, None).is_ok() && machine != IMAGE_FILE_MACHINE_UNKNOWN;
        if wow64 && machine != IMAGE_FILE_MACHINE_I386 {
            return Err(format!(
                "it is a program for another processor (machine type 0x{:04X}, emulated); there is no hook DLL for it",
                machine.0
            ));
        }
        let dll32 = dll.with_file_name(DLL32_NAME);
        let dll = if wow64 {
            if !dll32.exists() {
                return Err(format!(
                    "it is a 32-bit program, and {} isn't there (building the sandbox builds it when the \
                     i686-pc-windows-msvc Rust target is installed: rustup target add i686-pc-windows-msvc)",
                    dll32.display()
                ));
            }
            dll32.as_path()
        } else {
            dll
        };
        let dll_wide: Vec<u16> = dll.as_os_str().encode_wide_nul();

        // --- 1. LoadLibraryW(dll) in the target -------------------------
        let load_library = if wow64 {
            load_library_32(process)?
        } else {
            let k32 = GetModuleHandleW(w!("kernel32.dll")).map_err(|e| e.to_string())?;
            GetProcAddress(k32, s!("LoadLibraryW")).ok_or("LoadLibraryW not found")? as usize
        };
        let bytes = dll_wide.len() * 2;
        let remote = VirtualAllocEx(process, None, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if remote.is_null() {
            return Err("VirtualAllocEx failed".into());
        }
        WriteProcessMemory(process, remote, dll_wide.as_ptr() as *const c_void, bytes, None)
            .map_err(|e| format!("WriteProcessMemory: {e}"))?;
        let load_result = run_remote(process, std::mem::transmute(load_library), remote)?;
        let _ = VirtualFreeEx(process, remote, 0, MEM_RELEASE);

        // --- find where it landed and where sandbox_init is ---------------
        let landed = if wow64 {
            remote_image_base(process, &format!("\\{DLL32_NAME}"))
        } else {
            remote_module_base(process, DLL_NAME)
        };
        let base = landed.ok_or_else(|| {
            format!(
                "hook DLL did not load in the target (remote LoadLibraryW returned 0x{load_result:X})"
            )
        })?;
        // A 32-bit stdcall export may carry its decorated name.
        let init_rva = file_export_rva(dll, INIT_EXPORT)
            .or_else(|e| file_export_rva(dll, "_sandbox_init@4").map_err(|_| e))?;

        // --- 2. event pipe ------------------------------------------------
        let mut read = HANDLE::default();
        let mut write = HANDLE::default();
        CreatePipe(&mut read, &mut write, None, 1 << 20).map_err(|e| format!("CreatePipe: {e}"))?;
        let write = OwnedHandle(write);
        let mut remote_write = HANDLE::default();
        DuplicateHandle(
            GetCurrentProcess(),
            write.raw(),
            process,
            &mut remote_write,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )
        .map_err(|e| format!("DuplicateHandle: {e}"))?;
        // Our copy of the write end closes here, so reads hit EOF once the
        // target exits.
        drop(write);

        let mut remote_ack = HANDLE::default();
        DuplicateHandle(
            GetCurrentProcess(),
            child_ack,
            process,
            &mut remote_ack,
            0,
            false,
            DUPLICATE_SAME_ACCESS,
        )
        .map_err(|e| format!("DuplicateHandle (event): {e}"))?;

        // --- 3. SandboxConfig + sandbox_init(&config) ----------------------
        let config = SandboxConfig {
            pipe: remote_write.0 as usize as u64,
            sleep_cap_ms,
            child_ack_event: remote_ack.0 as usize as u64,
            accel_enabled: accelerate as u32,
            _pad: 0,
        };
        let cfg_remote = VirtualAllocEx(
            process,
            None,
            size_of::<SandboxConfig>(),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        );
        if cfg_remote.is_null() {
            return Err("VirtualAllocEx (config) failed".into());
        }
        WriteProcessMemory(
            process,
            cfg_remote,
            &config as *const _ as *const c_void,
            size_of::<SandboxConfig>(),
            None,
        )
        .map_err(|e| format!("WriteProcessMemory (config): {e}"))?;
        // Not freed: sandbox_init reads it on its own thread at some point
        // after this call returns, and it's a few bytes for the life of
        // the process either way — the same trade-off as the hooks below.

        // The program's own code hasn't run yet (its main thread is still
        // suspended), so any executable private memory that appears during
        // sandbox_init is the hook library's trampolines. Measured from out
        // here rather than reported by the DLL over the pipe, which the
        // program can write to as well.
        let before = exec_private_regions(process);
        let init = base + init_rva;
        run_remote(process, std::mem::transmute(init), cfg_remote)?;
        let trampolines = exec_private_regions(process).into_iter().filter(|r| !before.contains(r)).collect();

        Ok(Injected { pipe: File::from_raw_handle(read.0), trampolines })
    }
}

/// (base, size) of every committed, executable, private region in `process`.
fn exec_private_regions(process: HANDLE) -> Vec<(usize, usize)> {
    crate::inspect::regions(process)
        .into_iter()
        .filter(|r| r.State == MEM_COMMIT && r.Type == MEM_PRIVATE && r.Protect.0 & 0xF0 != 0)
        .map(|r| (r.BaseAddress as usize, r.RegionSize))
        .collect()
}

/// Runs `start(param)` on a new thread in the target and waits for it.
unsafe fn run_remote(process: HANDLE, start: LPTHREAD_START_ROUTINE, param: *mut c_void) -> Result<u32, String> {
    unsafe {
        let thread = OwnedHandle(
            CreateRemoteThread(process, None, 0, start, Some(param as *const c_void), 0, None)
                .map_err(|e| format!("CreateRemoteThread: {e}"))?,
        );
        if WaitForSingleObject(thread.raw(), 15_000) != WAIT_OBJECT_0 {
            return Err("remote thread timed out".into());
        }
        let mut code = 0u32;
        GetExitCodeThread(thread.raw(), &mut code).map_err(|e| e.to_string())?;
        Ok(code)
    }
}

/// Base address of a module (by file name) in another process.
fn remote_module_base(process: HANDLE, name: &str) -> Option<usize> {
    let mut mods = vec![HMODULE::default(); 1024];
    let mut needed = 0u32;
    unsafe {
        EnumProcessModulesEx(
            process,
            mods.as_mut_ptr(),
            (mods.len() * size_of::<HMODULE>()) as u32,
            &mut needed,
            LIST_MODULES_ALL,
        )
        .ok()?;
    }
    let count = (needed as usize / size_of::<HMODULE>()).min(mods.len());
    mods[..count].iter().find_map(|&m| {
        let mut buf = [0u16; 260];
        let len = unsafe { GetModuleBaseNameW(process, Some(m), &mut buf) };
        let mod_name = String::from_utf16_lossy(&buf[..len as usize]);
        mod_name.eq_ignore_ascii_case(name).then_some(m.0 as usize)
    })
}

/// Address of 32-bit kernel32's `LoadLibraryW` in the WOW64 `process`,
/// first letting the process's loader initialise (which loads that
/// kernel32) if it hasn't yet.
fn load_library_32(process: HANDLE) -> Result<usize, String> {
    let wow = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("SysWOW64");
    let k32 = || remote_image_base(process, r"\SysWOW64\kernel32.dll");
    let k32_base = match k32() {
        Some(b) => b,
        None => {
            // The kernel maps 32-bit ntdll into every WOW64 process up front.
            let ntdll = remote_image_base(process, r"\SysWOW64\ntdll.dll")
                .ok_or("32-bit ntdll.dll not found in the 32-bit program")?;
            let exit = ntdll + file_export_rva(&wow.join("ntdll.dll"), "RtlExitUserThread")?;
            unsafe { run_remote(process, std::mem::transmute(exit), std::ptr::null_mut())? };
            k32().ok_or("32-bit kernel32.dll didn't load in the 32-bit program")?
        }
    };
    Ok(k32_base + file_export_rva(&wow.join("kernel32.dll"), "LoadLibraryW")?)
}

/// Base address of the image mapped in `process` whose file path ends with
/// `suffix` (case-insensitive, e.g. `\SysWOW64\ntdll.dll`). Found from the
/// memory map rather than the loader's module lists, so it works before
/// the loader has run, and for 32-bit modules seen from here.
fn remote_image_base(process: HANDLE, suffix: &str) -> Option<usize> {
    let suffix = suffix.to_lowercase();
    crate::inspect::regions(process)
        .into_iter()
        .filter(|r| r.Type == MEM_IMAGE && r.BaseAddress == r.AllocationBase)
        .find_map(|r| {
            let mut buf = [0u16; 1024];
            let len = unsafe { GetMappedFileNameW(process, r.BaseAddress, &mut buf) } as usize;
            let path = String::from_utf16_lossy(&buf[..len.min(buf.len())]).to_lowercase();
            path.ends_with(&suffix).then_some(r.BaseAddress as usize)
        })
}

/// Offset of the export `name` inside the PE file at `path` (32- or 64-bit),
/// read from the file: a 32-bit DLL can't be mapped into this 64-bit
/// process to ask GetProcAddress.
fn file_export_rva(path: &Path, name: &str) -> Result<usize, String> {
    let data = std::fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    pe_export_rva(&data, name).ok_or_else(|| format!("{name} isn't exported by {} (or is forwarded)", path.display()))
}

fn pe_export_rva(d: &[u8], name: &str) -> Option<usize> {
    let u16_at = |o: usize| d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32_at = |o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let nt = u32_at(0x3C)?;
    if d.get(nt..nt + 4)? != b"PE\0\0" {
        return None;
    }
    let file_header = nt + 4;
    let section_count = u16_at(file_header + 2)?;
    let optional = file_header + 20;
    let sections = optional + u16_at(file_header + 16)?;
    // The data directories follow the optional header's fixed part, which
    // is longer in PE32+ (64-bit) than in PE32.
    let directories = match u16_at(optional)? {
        0x10B => optional + 96,
        0x20B => optional + 112,
        _ => return None,
    };
    let (export_dir, export_size) = (u32_at(directories)?, u32_at(directories + 4)?);
    let offset = |rva: usize| {
        (0..section_count).find_map(|i| {
            let s = sections + i * 40;
            let (virtual_size, va, raw_size, raw) = (u32_at(s + 8)?, u32_at(s + 12)?, u32_at(s + 16)?, u32_at(s + 20)?);
            (rva >= va && rva < va + virtual_size.max(raw_size)).then_some(raw + (rva - va))
        })
    };
    let dir = offset(export_dir)?;
    let (functions, names, ordinals) =
        (offset(u32_at(dir + 28)?)?, offset(u32_at(dir + 32)?)?, offset(u32_at(dir + 36)?)?);
    for i in 0..u32_at(dir + 24)? {
        let start = offset(u32_at(names + i * 4)?)?;
        let len = d.get(start..)?.iter().position(|&b| b == 0)?;
        if &d[start..start + len] == name.as_bytes() {
            let rva = u32_at(functions + u16_at(ordinals + i * 2)? * 4)?;
            // A forwarder ("OTHER.Function") points back into the export
            // directory instead of at code.
            return (rva < export_dir || rva >= export_dir + export_size).then_some(rva);
        }
    }
    None
}

trait EncodeWideNul {
    fn encode_wide_nul(&self) -> Vec<u16>;
}

impl EncodeWideNul for std::ffi::OsStr {
    fn encode_wide_nul(&self) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        self.encode_wide().chain(std::iter::once(0)).collect()
    }
}
