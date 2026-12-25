//! Live inspection of the sandboxed processes while they run: commands
//! typed on the sandbox's stdin (see `HELP`) to freeze and thaw the
//! program, and to look at its processes, threads, modules, memory map,
//! registers and raw memory.
//!
//! Everything here reads from the outside (VirtualQueryEx, ReadProcessMemory,
//! snapshots), so it also sees what the program hides from itself — e.g. the
//! hook DLL, which unlinks itself from the loader lists but still shows up
//! as a mapped image here.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::sync::Mutex;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Diagnostics::Debug::{CONTEXT, CONTEXT_FLAGS, GetThreadContext, ReadProcessMemory};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, VirtualQueryEx,
};
use windows::Win32::System::ProcessStatus::{GetMappedFileNameW, GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{
    OpenProcess, OpenThread, PROCESS_SUSPEND_RESUME, ResumeThread, SuspendThread, THREAD_GET_CONTEXT,
    THREAD_QUERY_INFORMATION, THREAD_SUSPEND_RESUME,
};
use windows::core::PCWSTR;

use crate::handle::OwnedHandle;
use crate::inject::{DLL32_NAME, DLL_NAME};
use crate::job::Job;
use crate::memory::for_each_chunk;
use crate::process;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtSuspendProcess(process: HANDLE) -> i32;
    fn NtResumeProcess(process: HANDLE) -> i32;
    fn NtQueryInformationThread(thread: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
}
const THREAD_QUERY_SET_WIN32_START_ADDRESS: u32 = 9;

const MAX_DUMP: usize = 64 * 1024;
const MAX_SAVE: usize = 256 * 1024 * 1024;
const MAX_FIND_HITS: usize = 50;

pub const HELP: &str = "\
inspection commands (addresses are hex, other numbers decimal or 0x-hex;
an address can also be module+offset, e.g. probe.exe+0x1000):
  help                      this list
  ps                        processes in the sandbox
  target <pid>              choose which process the commands below act on
  pause [pid]               freeze every process in the sandbox (or just one)
  resume [pid]              let them run again
  threads                   threads, with the module each one started in
  regs [tid]                registers of a thread (default: all threads)
  modules                   loaded images, including ones hidden from the loader lists
  maps [exec]               committed memory regions; 'exec' = only executable memory not backed by a file
  dump <addr> [len]         hex dump (default 256 bytes, max 64 KB)
  find <text>               search readable memory for text (ASCII and UTF-16)
  save <addr> <len> <file>  write memory to a file (unreadable pages become zeros)
  kill                      terminate everything in the sandbox";

/// Memory the sandbox itself put into a sandboxed process: (pid, base, size, label).
static SANDBOX_REGIONS: Mutex<Vec<(u32, usize, usize, &'static str)>> = Mutex::new(Vec::new());

/// Records a region the sandbox created inside `pid`, so `maps` and address
/// lookups label it instead of flagging it as suspicious.
pub fn note_sandbox_region(pid: u32, base: usize, size: usize, label: &'static str) {
    SANDBOX_REGIONS.lock().unwrap_or_else(|e| e.into_inner()).push((pid, base, size, label));
}

/// The sandbox's own label for the region containing (or overlapping) `addr..addr+len` in `pid`.
pub(crate) fn sandbox_label(pid: u32, addr: usize, len: usize) -> Option<(&'static str, usize)> {
    SANDBOX_REGIONS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .find(|&&(p, base, size, _)| p == pid && addr < base + size && base < addr + len.max(1))
        .map(|&(_, base, _, label)| (label, base))
}

pub struct Inspector {
    main_pid: u32,
    target: u32,
    paused: HashSet<u32>,
    devices: Vec<(String, String)>,
}

/// One loaded image, found by walking the address space.
struct Module {
    base: usize,
    end: usize,
    path: String,
}

impl Module {
    fn name(&self) -> &str {
        self.path.rsplit(['\\', '/']).next().unwrap_or(&self.path)
    }
}

impl Inspector {
    pub fn new(main_pid: u32) -> Self {
        Self {
            main_pid,
            target: main_pid,
            paused: HashSet::new(),
            devices: dos_devices(),
        }
    }

    pub fn is_paused(&self) -> bool {
        !self.paused.is_empty()
    }

    /// Runs one command line and returns the lines to print.
    pub fn run(&mut self, line: &str, job: &Job) -> Vec<String> {
        let pids = job.pids().unwrap_or_default();
        self.paused.retain(|p| pids.contains(p));
        if !pids.contains(&self.target) {
            self.target = if pids.contains(&self.main_pid) { self.main_pid } else { pids.first().copied().unwrap_or(0) };
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some((&cmd, rest)) = words.split_first() else {
            return Vec::new();
        };
        let result = match cmd.to_ascii_lowercase().as_str() {
            "help" | "?" => Ok(HELP.lines().map(String::from).collect()),
            "ps" => Ok(self.ps(&pids)),
            "target" => self.set_target(rest, &pids),
            "pause" => self.pause_cmd(rest, &pids, true),
            "resume" | "go" => self.pause_cmd(rest, &pids, false),
            "threads" => self.threads(),
            "regs" => self.regs(rest),
            "modules" => self.modules_cmd(),
            "maps" => self.maps(rest),
            "dump" => self.dump(rest),
            "find" => self.find(line.trim_start()[cmd.len()..].trim()),
            "save" => self.save(rest),
            "kill" => {
                let _ = job.terminate(1);
                Ok(vec!["terminated the sandbox".into()])
            }
            _ => Err(format!("unknown command '{cmd}' (type help)")),
        };
        result.unwrap_or_else(|e| vec![format!("error: {e}")])
    }

    /// Freezes `pid` (used for --pause-at-start before the first resume).
    pub fn pause(&mut self, pid: u32) -> Result<(), String> {
        suspend(pid, true)?;
        self.paused.insert(pid);
        Ok(())
    }

    fn pause_cmd(&mut self, rest: &[&str], pids: &[u32], pause: bool) -> Result<Vec<String>, String> {
        let which: Vec<u32> = match rest.first() {
            Some(p) => vec![parse_num(p)? as u32],
            None => pids.to_vec(),
        };
        let mut out = Vec::new();
        for pid in which {
            if pause == self.paused.contains(&pid) {
                out.push(format!("pid {pid} already {}", if pause { "paused" } else { "running" }));
                continue;
            }
            match suspend(pid, pause) {
                Ok(()) => {
                    if pause {
                        self.paused.insert(pid);
                    } else {
                        self.paused.remove(&pid);
                    }
                    out.push(format!("pid {pid} {}", if pause { "paused" } else { "resumed" }));
                }
                Err(e) => out.push(format!("pid {pid}: {e}")),
            }
        }
        Ok(out)
    }

    fn set_target(&mut self, rest: &[&str], pids: &[u32]) -> Result<Vec<String>, String> {
        let pid = parse_num(rest.first().ok_or("usage: target <pid>")?)? as u32;
        if !pids.contains(&pid) {
            return Err(format!("pid {pid} is not in the sandbox"));
        }
        self.target = pid;
        Ok(vec![format!("target is now pid {pid}")])
    }

    fn ps(&self, pids: &[u32]) -> Vec<String> {
        let entries = process_entries();
        let mut out = vec![format!("{:>7} {:>7} {:>7} {:>10} {:>10}  {:<7} image", "pid", "parent", "threads", "working", "private", "state")];
        for &pid in pids {
            let (parent, threads) = entries.get(&pid).copied().unwrap_or((0, 0));
            let (ws, private) = memory_counters(pid).unwrap_or((0, 0));
            out.push(format!(
                "{}{pid:>6} {parent:>7} {threads:>7} {:>10} {:>10}  {:<7} {}",
                if pid == self.target { '*' } else { ' ' },
                kb(ws),
                kb(private),
                if self.paused.contains(&pid) { "paused" } else { "running" },
                process::image_path(pid).unwrap_or_else(|| "?".into()),
            ));
        }
        out
    }

    fn threads(&self) -> Result<Vec<String>, String> {
        let modules = self.modules()?;
        let mut out = vec![format!("{:>7} {:>4}  start address", "tid", "prio")];
        for (tid, prio) in thread_ids(self.target) {
            let start = start_address(tid);
            let place = match start {
                Some(a) => self.symbolize(&modules, a),
                None => "?".into(),
            };
            out.push(format!("{tid:>7} {prio:>4}  {place}"));
        }
        Ok(out)
    }

    fn regs(&self, rest: &[&str]) -> Result<Vec<String>, String> {
        let modules = self.modules()?;
        let tids: Vec<u32> = match rest.first() {
            Some(t) => vec![parse_num(t)? as u32],
            None => thread_ids(self.target).into_iter().map(|(t, _)| t).collect(),
        };
        let mut out = Vec::new();
        for tid in tids {
            match thread_context(tid) {
                Ok(c) => {
                    out.push(format!("thread {tid}: rip {}", self.symbolize(&modules, c.Rip as usize)));
                    out.push(format!(
                        "  rax {:016X} rbx {:016X} rcx {:016X} rdx {:016X}",
                        c.Rax, c.Rbx, c.Rcx, c.Rdx
                    ));
                    out.push(format!(
                        "  rsi {:016X} rdi {:016X} rbp {:016X} rsp {:016X}",
                        c.Rsi, c.Rdi, c.Rbp, c.Rsp
                    ));
                    out.push(format!(
                        "  r8  {:016X} r9  {:016X} r10 {:016X} r11 {:016X}",
                        c.R8, c.R9, c.R10, c.R11
                    ));
                    out.push(format!(
                        "  r12 {:016X} r13 {:016X} r14 {:016X} r15 {:016X}  eflags {:08X}",
                        c.R12, c.R13, c.R14, c.R15, c.EFlags
                    ));
                }
                Err(e) => out.push(format!("thread {tid}: {e}")),
            }
        }
        Ok(out)
    }

    fn modules_cmd(&self) -> Result<Vec<String>, String> {
        let mut out = vec![format!("{:<16} {:>10}  path", "base", "size")];
        for m in self.modules()? {
            let hook = m.name().eq_ignore_ascii_case(DLL_NAME) || m.name().eq_ignore_ascii_case(DLL32_NAME);
            let note = if hook { "  [sandbox hook]" } else { "" };
            out.push(format!("{:016X} {:>10}  {}{note}", m.base, kb(m.end - m.base), m.path));
        }
        Ok(out)
    }

    fn maps(&self, rest: &[&str]) -> Result<Vec<String>, String> {
        let only_exec = rest.first().is_some_and(|w| w.eq_ignore_ascii_case("exec"));
        let h = open(self.target)?;
        let mut out = vec![format!("{:<16} {:>10} {:<5} {:<6} {}", "base", "size", "type", "prot", "backing")];
        let mut names: HashMap<usize, String> = HashMap::new();
        let mut flagged = 0;
        for r in regions(h.raw()) {
            if r.State != MEM_COMMIT {
                continue;
            }
            let exec = r.Protect.0 & 0xF0 != 0;
            let own = sandbox_label(self.target, r.BaseAddress as usize, r.RegionSize);
            let suspicious = exec && r.Type != MEM_IMAGE && own.is_none();
            if only_exec && !(exec && r.Type != MEM_IMAGE) {
                continue;
            }
            let backing = if r.Type == MEM_PRIVATE {
                String::new()
            } else {
                names
                    .entry(r.AllocationBase as usize)
                    .or_insert_with(|| self.mapped_name(h.raw(), r.AllocationBase as usize))
                    .clone()
            };
            out.push(format!(
                "{:016X} {:>10} {:<5} {:<6} {}{}",
                r.BaseAddress as usize,
                kb(r.RegionSize),
                region_type(&r),
                protection(r.Protect.0),
                backing,
                match own {
                    Some((label, _)) => format!("[{label}]"),
                    None if suspicious => "  <- executable, not from a file".into(),
                    None => String::new(),
                }
            ));
            if suspicious {
                flagged += 1;
            }
        }
        if only_exec {
            out.push(match flagged {
                0 => "nothing suspicious: all other executable memory is backed by an image file".into(),
                n => format!("{n} executable region(s) not from a file and not created by the sandbox"),
            });
        }
        Ok(out)
    }

    fn dump(&self, rest: &[&str]) -> Result<Vec<String>, String> {
        let addr = self.parse_addr(rest.first().ok_or("usage: dump <addr> [len]")?)?;
        let len = match rest.get(1) {
            Some(l) => parse_num(l)? as usize,
            None => 256,
        }
        .clamp(1, MAX_DUMP);
        let h = open(self.target)?;
        let bytes = read_partial(h.raw(), addr, len);
        Ok(hexdump(addr, &bytes))
    }

    fn save(&self, rest: &[&str]) -> Result<Vec<String>, String> {
        let [a, l, file, ..] = rest else {
            return Err("usage: save <addr> <len> <file>".into());
        };
        let addr = self.parse_addr(a)?;
        let len = parse_num(l)? as usize;
        if len == 0 || len > MAX_SAVE {
            return Err(format!("length must be 1..{MAX_SAVE}"));
        }
        let h = open(self.target)?;
        let bytes = read_partial(h.raw(), addr, len);
        let unreadable = bytes.iter().filter(|b| b.is_none()).count();
        let data: Vec<u8> = bytes.into_iter().map(|b| b.unwrap_or(0)).collect();
        std::fs::write(file, &data).map_err(|e| format!("{file}: {e}"))?;
        Ok(vec![format!(
            "wrote {len} bytes from 0x{addr:X} to {file}{}",
            if unreadable > 0 { format!(" ({unreadable} unreadable bytes zeroed)") } else { String::new() }
        )])
    }

    fn find(&self, text: &str) -> Result<Vec<String>, String> {
        if text.len() < 3 {
            return Err("usage: find <text> (at least 3 characters)".into());
        }
        let ascii = text.as_bytes().to_vec();
        let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let h = open(self.target)?;
        let modules = self.modules()?;
        let mut out = Vec::new();
        let mut hits = 0;
        for r in regions(h.raw()) {
            if hits >= MAX_FIND_HITS {
                break;
            }
            if r.State != MEM_COMMIT || !readable(r.Protect.0) {
                continue;
            }
            for_each_chunk(h.raw(), r.BaseAddress as usize, r.RegionSize, |chunk_base, buf, own_len| {
                for (enc, needle) in [("ascii", &ascii), ("utf16", &wide)] {
                    // Hits starting in the overlap belong to the next chunk.
                    for off in find_all(buf, needle).into_iter().filter(|&o| o < own_len) {
                        let at = chunk_base + off;
                        let ctx_end = (off + needle.len() + 48).min(buf.len());
                        let context: String = buf[off..ctx_end]
                            .iter()
                            .filter(|&&b| b != 0 || enc == "ascii")
                            .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
                            .collect();
                        let place = match modules.iter().find(|m| (m.base..m.end).contains(&at)) {
                            Some(m) => format!("{}+0x{:X}", m.name(), at - m.base),
                            None => String::new(),
                        };
                        out.push(format!("0x{at:X} {enc:<5} {:<5} {place}  \"{context}\"", region_type(&r)));
                        hits += 1;
                        if hits >= MAX_FIND_HITS {
                            out.push(format!("(stopped after {MAX_FIND_HITS} hits)"));
                            return false;
                        }
                    }
                }
                true
            });
        }
        if hits == 0 {
            out.push(format!("'{text}' not found in pid {}", self.target));
        }
        Ok(out)
    }

    /// Loaded images of the target, found by walking its address space
    /// (so modules unlinked from the loader lists still show up).
    fn modules(&self) -> Result<Vec<Module>, String> {
        let h = open(self.target)?;
        let mut by_base: BTreeMap<usize, usize> = BTreeMap::new();
        for r in regions(h.raw()) {
            if r.Type == MEM_IMAGE {
                let end = r.BaseAddress as usize + r.RegionSize;
                let e = by_base.entry(r.AllocationBase as usize).or_insert(end);
                *e = (*e).max(end);
            }
        }
        Ok(by_base
            .into_iter()
            .map(|(base, end)| Module { base, end, path: self.mapped_name(h.raw(), base) })
            .collect())
    }

    fn mapped_name(&self, h: HANDLE, addr: usize) -> String {
        let mut buf = [0u16; 1024];
        let len = unsafe { GetMappedFileNameW(h, addr as *const c_void, &mut buf) } as usize;
        let name = String::from_utf16_lossy(&buf[..len]);
        for (device, drive) in &self.devices {
            if let Some(rest) = name.strip_prefix(device.as_str()) {
                if rest.starts_with('\\') {
                    return format!("{drive}{rest}");
                }
            }
        }
        name
    }

    fn symbolize(&self, modules: &[Module], addr: usize) -> String {
        match modules.iter().find(|m| (m.base..m.end).contains(&addr)) {
            Some(m) => format!("{}+0x{:X}", m.name(), addr - m.base),
            None => match sandbox_label(self.target, addr, 1) {
                Some((label, base)) => format!("0x{addr:X} ({label}+0x{:X})", addr - base),
                None => format!("0x{addr:X} (not in any module)"),
            },
        }
    }

    /// Parses `1A2B`, `0x1A2B` or `module+offset`.
    fn parse_addr(&self, s: &str) -> Result<usize, String> {
        if let Some((module, off)) = s.rsplit_once('+') {
            let off = parse_hex(off)?;
            let modules = self.modules()?;
            let m = modules
                .iter()
                .find(|m| m.name().eq_ignore_ascii_case(module) || m.name().to_lowercase().strip_suffix(".dll") == Some(&module.to_lowercase()))
                .ok_or_else(|| format!("no module named {module} in pid {}", self.target))?;
            return Ok(m.base + off);
        }
        parse_hex(s)
    }
}

fn open(pid: u32) -> Result<OwnedHandle, String> {
    if pid == 0 {
        return Err("no process left in the sandbox".into());
    }
    process::open_for_reading(pid).map_err(|e| format!("can't open pid {pid}: {e}"))
}

fn suspend(pid: u32, pause: bool) -> Result<(), String> {
    let h = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) }
        .map(OwnedHandle)
        .map_err(|e| format!("can't open: {e}"))?;
    let status = unsafe { if pause { NtSuspendProcess(h.raw()) } else { NtResumeProcess(h.raw()) } };
    if status < 0 { Err(format!("NTSTATUS 0x{status:08X}")) } else { Ok(()) }
}

pub(crate) fn regions(h: HANDLE) -> Vec<MEMORY_BASIC_INFORMATION> {
    let mut out = Vec::new();
    let mut addr = 0usize;
    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let n = unsafe { VirtualQueryEx(h, Some(addr as *const c_void), &mut mbi, size_of_val(&mbi)) };
        if n == 0 {
            break;
        }
        let next = (mbi.BaseAddress as usize).wrapping_add(mbi.RegionSize);
        out.push(mbi);
        if next <= addr {
            break;
        }
        addr = next;
    }
    out
}

/// Reads `len` bytes page by page, so one unreadable page doesn't hide the rest.
fn read_partial(h: HANDLE, addr: usize, len: usize) -> Vec<Option<u8>> {
    let mut out = Vec::with_capacity(len);
    let mut pos = addr;
    let end = addr.saturating_add(len);
    while pos < end {
        let chunk = ((pos & !0xFFF) + 0x1000).min(end) - pos;
        let mut buf = vec![0u8; chunk];
        let mut read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(h, pos as *const c_void, buf.as_mut_ptr() as *mut c_void, chunk, Some(&mut read)).is_ok()
        };
        if ok && read == chunk {
            out.extend(buf.into_iter().map(Some));
        } else {
            out.extend(std::iter::repeat_n(None, chunk));
        }
        pos += chunk;
    }
    out
}

fn hexdump(addr: usize, bytes: &[Option<u8>]) -> Vec<String> {
    bytes
        .chunks(16)
        .enumerate()
        .map(|(i, row)| {
            let mut hex = String::new();
            let mut text = String::new();
            for (j, b) in row.iter().enumerate() {
                if j == 8 {
                    hex.push(' ');
                }
                match b {
                    Some(b) => {
                        hex.push_str(&format!("{b:02X} "));
                        text.push(if (0x20..0x7f).contains(b) { *b as char } else { '.' });
                    }
                    None => {
                        hex.push_str("?? ");
                        text.push('?');
                    }
                }
            }
            format!("{:016X}  {hex:<49} {text}", addr + i * 16)
        })
        .collect()
}

fn find_all(hay: &[u8], needle: &[u8]) -> Vec<usize> {
    let first = needle[0];
    let mut out = Vec::new();
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if hay[i] == first && &hay[i..i + needle.len()] == needle {
            out.push(i);
            i += needle.len();
        } else {
            i += 1;
        }
    }
    out
}

fn thread_ids(pid: u32) -> Vec<(u32, i32)> {
    let mut out = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0).map(OwnedHandle) else {
            return out;
        };
        let mut te = THREADENTRY32 { dwSize: size_of::<THREADENTRY32>() as u32, ..Default::default() };
        let mut ok = Thread32First(snap.raw(), &mut te).is_ok();
        while ok {
            if te.th32OwnerProcessID == pid {
                out.push((te.th32ThreadID, te.tpBasePri));
            }
            ok = Thread32Next(snap.raw(), &mut te).is_ok();
        }
    }
    out
}

/// pid -> (parent pid, thread count)
fn process_entries() -> HashMap<u32, (u32, u32)> {
    let mut out = HashMap::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map(OwnedHandle) else {
            return out;
        };
        let mut pe = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut ok = Process32FirstW(snap.raw(), &mut pe).is_ok();
        while ok {
            out.insert(pe.th32ProcessID, (pe.th32ParentProcessID, pe.cntThreads));
            ok = Process32NextW(snap.raw(), &mut pe).is_ok();
        }
    }
    out
}

fn start_address(tid: u32) -> Option<usize> {
    unsafe {
        let h = OwnedHandle(OpenThread(THREAD_QUERY_INFORMATION, false, tid).ok()?);
        let mut addr = 0usize;
        let status = NtQueryInformationThread(
            h.raw(),
            THREAD_QUERY_SET_WIN32_START_ADDRESS,
            &mut addr as *mut usize as *mut c_void,
            size_of::<usize>() as u32,
            std::ptr::null_mut(),
        );
        (status >= 0).then_some(addr)
    }
}

/// Reads a thread's registers, suspending it for the moment it takes.
fn thread_context(tid: u32) -> Result<CONTEXT, String> {
    // CONTEXT_FULL for x64: control, integer and floating-point registers.
    const CONTEXT_FULL_AMD64: u32 = 0x0010_000B;
    unsafe {
        let h = OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, false, tid)
            .map(OwnedHandle)
            .map_err(|e| format!("can't open: {e}"))?;
        if SuspendThread(h.raw()) == u32::MAX {
            return Err("can't suspend".into());
        }
        let mut ctx = CONTEXT { ContextFlags: CONTEXT_FLAGS(CONTEXT_FULL_AMD64), ..Default::default() };
        let r = GetThreadContext(h.raw(), &mut ctx);
        ResumeThread(h.raw());
        r.map_err(|e| e.to_string())?;
        Ok(ctx)
    }
}

pub(crate) fn memory_counters(pid: u32) -> Option<(usize, usize)> {
    let h = process::open_for_reading(pid).ok()?;
    let mut pmc = PROCESS_MEMORY_COUNTERS { cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32, ..Default::default() };
    unsafe { GetProcessMemoryInfo(h.raw(), &mut pmc, pmc.cb).ok()? };
    Some((pmc.WorkingSetSize, pmc.PagefileUsage))
}

/// `\Device\HarddiskVolume3` -> `C:` for every drive letter.
fn dos_devices() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let wide: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = [0u16; 512];
        let len = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buf)) } as usize;
        if len > 0 {
            let target = buf[..len].split(|&c| c == 0).next().unwrap_or(&[]);
            out.push((String::from_utf16_lossy(target), drive));
        }
    }
    out
}

pub(crate) fn region_type(r: &MEMORY_BASIC_INFORMATION) -> &'static str {
    match r.Type {
        t if t == MEM_IMAGE => "image",
        t if t == MEM_MAPPED => "map",
        t if t == MEM_PRIVATE => "priv",
        _ => "?",
    }
}

pub(crate) fn protection(p: u32) -> String {
    let base = match p & 0xFF {
        0x01 => "---",
        0x02 => "r--",
        0x04 => "rw-",
        0x08 => "rc-",
        0x10 => "--x",
        0x20 => "r-x",
        0x40 => "rwx",
        0x80 => "rcx",
        _ => "?",
    };
    let mut s = base.to_string();
    if p & 0x100 != 0 {
        s.push('g');
    }
    s
}

fn readable(p: u32) -> bool {
    p & 0x101 == 0 && p & 0xEE != 0
}

fn kb(bytes: usize) -> String {
    format!("{} K", bytes.div_ceil(1024))
}

fn parse_num(s: &str) -> Result<u64, String> {
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16),
        None => s.parse(),
    }
    .map_err(|_| format!("'{s}' is not a number"))
}

fn parse_hex(s: &str) -> Result<usize, String> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    usize::from_str_radix(&h.replace('`', ""), 16).map_err(|_| format!("'{s}' is not a hex address"))
}
