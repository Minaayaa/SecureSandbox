//! Hides this DLL from module enumeration by unlinking its loader entry
//! from the PEB's three `PEB_LDR_DATA` lists — the lists that
//! `EnumProcessModules[Ex]`, `Module32First/Next` (Toolhelp) and most
//! "what's loaded in me?" introspection walk.
//!
//! What this does **not** defeat, so a program can still notice the hook
//! in other ways:
//! - A full memory/VAD scan that recognizes a mapped PE image regardless
//!   of whether it's in the loader lists (what serious AV/EDR does).
//! - `LdrGetDllHandle`'s internal name-hash table (`LdrpHashTable`),
//!   which is separate from these lists on modern Windows and isn't
//!   touched here — finding and patching it reliably needs version-
//!   specific offsets or pattern scanning ntdll, which is out of scope
//!   for now.
//! - A hooked function's bytes, or a return address pointing into this
//!   module, if the program walks its own call stack.
//!
//! The struct layouts below hold on both x86_64 and x86: every offset is
//! a count of pointer-sized fields, so it follows the target's pointer size.

use std::ffi::c_void;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GetModuleHandleExW, GetModuleHandleW, GetProcAddress,
};
use windows::Win32::System::Threading::GetCurrentProcess;
use windows::core::{PCWSTR, s, w};

#[repr(C)]
struct ListEntry {
    flink: *mut ListEntry,
    blink: *mut ListEntry,
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ProcessBasicInformation {
    reserved1: *mut c_void,
    peb_base_address: *mut Peb,
    reserved2: [*mut c_void; 2],
    unique_process_id: usize,
    reserved3: *mut c_void,
}

/// Only the one field we need (`Ldr`: 0x18 on x64, 0x0C on x86, after
/// four flag bytes padded to a pointer, `Mutant` and `ImageBaseAddress`).
#[repr(C)]
struct Peb {
    _reserved: [usize; 3],
    ldr: *mut PebLdrData,
}

/// `Length` (u32), `Initialized` (padded to 4 bytes), `SsHandle`: 0x10
/// bytes on x64, 0x0C on x86.
#[repr(C)]
struct PebLdrData {
    _length_initialized: [u32; 2],
    _ss_handle: usize,
    in_load_order: ListEntry,
    in_memory_order: ListEntry,
    in_initialization_order: ListEntry,
}

/// Only the fields up to `BaseDllName`; later fields are left alone.
#[repr(C)]
struct LdrDataTableEntry {
    in_load_order_links: ListEntry,
    in_memory_order_links: ListEntry,
    in_initialization_order_links: ListEntry,
    dll_base: *mut c_void,
    entry_point: *mut c_void,
    size_of_image: u32,
    full_dll_name: UnicodeString,
    base_dll_name: UnicodeString,
}

type NtQueryInformationProcessFn =
    unsafe extern "system" fn(HANDLE, u32, *mut c_void, u32, *mut u32) -> i32;
const PROCESS_BASIC_INFORMATION: u32 = 0;

/// Splices a node out of its doubly-linked list, then turns it into a
/// one-element list pointing at itself, so if anything still walks from
/// this node it loops back here instead of reading freed/garbage memory.
unsafe fn unlink(entry: *mut ListEntry) {
    unsafe {
        let flink = (*entry).flink;
        let blink = (*entry).blink;
        (*blink).flink = flink;
        (*flink).blink = blink;
        (*entry).flink = entry;
        (*entry).blink = entry;
    }
}

fn current_peb() -> Result<*mut Peb, String> {
    unsafe {
        let ntdll = GetModuleHandleW(w!("ntdll.dll")).map_err(|e| e.to_string())?;
        let addr = GetProcAddress(ntdll, s!("NtQueryInformationProcess"))
            .ok_or("NtQueryInformationProcess not found")?;
        let nt_query: NtQueryInformationProcessFn = std::mem::transmute(addr);

        let mut pbi = std::mem::zeroed::<ProcessBasicInformation>();
        let status = nt_query(
            GetCurrentProcess(),
            PROCESS_BASIC_INFORMATION,
            &mut pbi as *mut _ as *mut c_void,
            size_of::<ProcessBasicInformation>() as u32,
            std::ptr::null_mut(),
        );
        if status != 0 {
            return Err(format!("NtQueryInformationProcess failed: 0x{status:08X}"));
        }
        if pbi.peb_base_address.is_null() {
            return Err("null PEB".into());
        }
        Ok(pbi.peb_base_address)
    }
}

/// This module's own base address, the way the loader itself reports it
/// (rather than assuming where the linker put `current_peb`).
fn own_module_base() -> Result<*mut c_void, String> {
    unsafe {
        let mut m = Default::default();
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            PCWSTR(current_peb as *const () as *const u16),
            &mut m,
        )
        .map_err(|e| e.to_string())?;
        Ok(m.0 as *mut c_void)
    }
}

/// Removes this module's loader entry from all three PEB lists and blanks
/// its name fields. Call once, early, from `sandbox_init`.
pub fn hide_self() -> Result<(), String> {
    unsafe {
        let peb = current_peb()?;
        let ldr = (*peb).ldr;
        if ldr.is_null() {
            return Err("null PEB_LDR_DATA".into());
        }
        let this_module = own_module_base()?;

        // Walk InMemoryOrderModuleList (an InMemoryOrderLinks, at offset
        // 0x10 in LDR_DATA_TABLE_ENTRY on x64, 0x08 on x86) to find our own
        // entry by DllBase.
        let head = &mut (*ldr).in_memory_order as *mut ListEntry;
        let mut cur = (*head).flink;
        let mut found: Option<*mut LdrDataTableEntry> = None;
        while cur != head {
            let entry = (cur as *mut u8).sub(std::mem::offset_of!(LdrDataTableEntry, in_memory_order_links)) as *mut LdrDataTableEntry;
            if (*entry).dll_base == this_module {
                found = Some(entry);
                break;
            }
            cur = (*cur).flink;
        }
        let entry = found.ok_or("own module entry not found in loader list")?;

        unlink(&mut (*entry).in_load_order_links);
        unlink(&mut (*entry).in_memory_order_links);
        unlink(&mut (*entry).in_initialization_order_links);
        (*entry).full_dll_name.length = 0;
        (*entry).base_dll_name.length = 0;

        Ok(())
    }
}
