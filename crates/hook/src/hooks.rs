//! The hooks themselves. Each one reports the call, then calls the real
//! function through the trampoline that retour created.

use std::ffi::{CString, c_void};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use retour::RawDetour;
use windows::Win32::Networking::WinSock::{SOCKADDR, SOCKET, getpeername};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress, LoadLibraryW};
use windows::core::{HSTRING, PCSTR, PCWSTR};

use crate::fmt::{self, ObjectAttributes};
use crate::ipc::{Guard, send};

/// Bytes of payload shown for send/recv.
const PREVIEW: usize = 160;

/// Declares a slot for the original function and a typed accessor.
macro_rules! original {
    ($slot:ident, $get:ident, $ty:ty) => {
        static $slot: AtomicUsize = AtomicUsize::new(0);
        #[inline(always)]
        fn $get() -> $ty {
            unsafe { std::mem::transmute::<usize, $ty>($slot.load(Ordering::Relaxed)) }
        }
    };
}

// ---------------------------------------------------------------- install

/// Modules a jump stub may lead into and still be followed: Windows' own
/// layering (kernel32 -> kernelbase -> ntdll, advapi32 -> kernelbase,
/// secur32 -> sspicli). A jump anywhere else is someone else's hook (an AV
/// or EDR product's, say), which is hooked as-is rather than followed.
const SYSTEM_MODULES: &[&str] =
    &["kernel32.dll", "kernelbase.dll", "ntdll.dll", "advapi32.dll", "sspicli.dll", "secur32.dll", "ws2_32.dll", "dnsapi.dll"];

/// Address range of a loaded module's image.
fn module_range(name: &str) -> Option<std::ops::Range<usize>> {
    unsafe {
        let m = GetModuleHandleW(PCWSTR(HSTRING::from(name).as_ptr())).ok()?;
        let base = m.0 as usize;
        // IMAGE_DOS_HEADER.e_lfanew -> IMAGE_NT_HEADERS64; SizeOfImage is
        // at offset 0x50 into it (0x18 into the optional header + 0x38).
        let nt = base + ((base + 0x3C) as *const u32).read_unaligned() as usize;
        let size = ((nt + 0x50) as *const u32).read_unaligned() as usize;
        Some(base..base + size)
    }
}

/// Where a jump stub at `p` leads, if `p` is one: `jmp [rip+disp32]`
/// (with or without a REX.W prefix; `jmp [disp32]` on x86), `jmp rel32`
/// or `jmp rel8`.
unsafe fn jump_target(p: usize) -> Option<usize> {
    unsafe {
        // Instruction operands have no alignment, so every read is unaligned.
        let b = |i: usize| *((p + i) as *const u8);
        let rel32 = |i: usize| ((p + i) as *const i32).read_unaligned() as isize;
        let ptr_at = |a: isize| (a as *const usize).read_unaligned();
        match (b(0), b(1), b(2)) {
            #[cfg(target_arch = "x86_64")]
            (0x48, 0xFF, 0x25) => Some(ptr_at(p as isize + 7 + rel32(3))),
            #[cfg(target_arch = "x86_64")]
            (0xFF, 0x25, _) => Some(ptr_at(p as isize + 6 + rel32(2))),
            // On x86 `jmp [disp32]` is absolute, not relative to the next
            // instruction: 32-bit kernel32's stubs into kernelbase.
            #[cfg(target_arch = "x86")]
            (0xFF, 0x25, _) => Some(ptr_at(rel32(2))),
            (0xE9, ..) => Some((p as isize + 5 + rel32(1)) as usize),
            (0xEB, ..) => Some((p as isize + 2 + b(1) as i8 as isize) as usize),
            _ => None,
        }
    }
}

/// The code that actually implements `func`, starting from each module
/// that exports it: many kernel32/advapi32 exports are just a jump into
/// kernelbase (or ntdll), and a program that calls kernelbase directly
/// (UCRT, anything linked against the api-ms-win-* sets) never touches the
/// kernel32 stub. Hooking where the stubs lead covers both ways in.
/// Returns each distinct implementation once.
fn implementations(modules: &[&str], func: &str) -> Vec<usize> {
    let system: Vec<_> = SYSTEM_MODULES.iter().filter_map(|m| module_range(m)).collect();
    let name = CString::new(func).unwrap();
    let mut out = Vec::new();
    for module in modules {
        let Ok(m) = (unsafe { GetModuleHandleW(PCWSTR(HSTRING::from(*module).as_ptr())) }) else { continue };
        let Some(mut p) = (unsafe { GetProcAddress(m, PCSTR(name.as_ptr() as *const u8)) }).map(|f| f as usize) else {
            continue;
        };
        for _ in 0..4 {
            match unsafe { jump_target(p) } {
                Some(next) if next != 0 && system.iter().any(|r| r.contains(&next)) => p = next,
                _ => break,
            }
        }
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Hooks every implementation of `func` found via `modules`. All of them
/// share the one detour, which calls on through the first one's
/// trampoline: they're the same API, so that's equivalent. (Hooks that
/// wrap another hooked API hold the `Guard`, so a stub that calls rather
/// than jumps into the next layer isn't reported twice.) Returns how many
/// code locations were hooked.
fn hook(modules: &[&str], func: &str, detour: *const (), slot: &AtomicUsize) -> Result<usize, String> {
    let targets = implementations(modules, func);
    if targets.is_empty() {
        return Err(format!("{func} (not found in {})", modules.join("/")));
    }
    let mut hooked = 0;
    let mut errors = Vec::new();
    for target in targets {
        let result = unsafe {
            RawDetour::new(target as *const (), detour).and_then(|d| {
                // Publish a trampoline before the first hook goes live.
                if slot.load(Ordering::SeqCst) == 0 {
                    slot.store(d.trampoline() as *const () as usize, Ordering::SeqCst);
                }
                d.enable()?;
                // Hooks stay for the life of the process.
                std::mem::forget(d);
                Ok(())
            })
        };
        match result {
            Ok(()) => hooked += 1,
            Err(e) => errors.push(format!("{func}@0x{target:X} ({e})")),
        }
    }
    if hooked == 0 { Err(errors.join(", ")) } else { Ok(hooked) }
}

const K32: &[&str] = &["kernelbase.dll", "kernel32.dll"];
const ADVAPI: &[&str] = &["kernelbase.dll", "advapi32.dll"];
const NTDLL: &[&str] = &["ntdll.dll"];
const WS2: &[&str] = &["ws2_32.dll"];
const DNSAPI: &[&str] = &["dnsapi.dll"];
const SSPI: &[&str] = &["sspicli.dll", "secur32.dll"];

/// Installs every hook. Returns (APIs hooked, code locations patched, failures).
pub fn install() -> (usize, usize, Vec<String>) {
    // The program may load these later; load them now so the hooks are in
    // place before it can use them.
    unsafe {
        for dll in [
            windows::core::w!("ws2_32.dll"),
            windows::core::w!("advapi32.dll"),
            windows::core::w!("dnsapi.dll"),
            windows::core::w!("sspicli.dll"),
        ] {
            let _ = LoadLibraryW(dll);
        }
    }

    let list: &[(&[&str], &str, *const (), &AtomicUsize)] = &[
        (NTDLL, "NtCreateFile", hk_nt_create_file as *const (), &NT_CREATE_FILE),
        (NTDLL, "NtOpenFile", hk_nt_open_file as *const (), &NT_OPEN_FILE),
        (WS2, "getaddrinfo", hk_getaddrinfo as *const (), &GETADDRINFO),
        (WS2, "GetAddrInfoW", hk_getaddrinfow as *const (), &GETADDRINFOW),
        (WS2, "GetAddrInfoExW", hk_getaddrinfoexw as *const (), &GETADDRINFOEXW),
        (WS2, "gethostbyname", hk_gethostbyname as *const (), &GETHOSTBYNAME),
        (DNSAPI, "DnsQuery_W", hk_dns_query_w as *const (), &DNS_QUERY_W),
        (DNSAPI, "DnsQuery_A", hk_dns_query_a as *const (), &DNS_QUERY_A),
        (DNSAPI, "DnsQuery_UTF8", hk_dns_query_utf8 as *const (), &DNS_QUERY_UTF8),
        (DNSAPI, "DnsQueryEx", hk_dns_query_ex as *const (), &DNS_QUERY_EX),
        (WS2, "connect", hk_connect as *const (), &CONNECT),
        (WS2, "WSAConnect", hk_wsaconnect as *const (), &WSACONNECT),
        (WS2, "send", hk_send as *const (), &SEND),
        (WS2, "WSASend", hk_wsasend as *const (), &WSASEND),
        (WS2, "sendto", hk_sendto as *const (), &SENDTO),
        (WS2, "WSASendTo", hk_wsasendto as *const (), &WSASENDTO),
        (WS2, "recv", hk_recv as *const (), &RECV),
        (WS2, "recvfrom", hk_recvfrom as *const (), &RECVFROM),
        (WS2, "WSARecv", hk_wsarecv as *const (), &WSARECV),
        (WS2, "WSARecvFrom", hk_wsarecvfrom as *const (), &WSARECVFROM),
        (SSPI, "EncryptMessage", hk_encrypt_message as *const (), &ENCRYPT_MESSAGE),
        (SSPI, "DecryptMessage", hk_decrypt_message as *const (), &DECRYPT_MESSAGE),
        (K32, "Sleep", hk_sleep as *const (), &SLEEP),
        (K32, "SleepEx", hk_sleep_ex as *const (), &SLEEP_EX),
        (NTDLL, "NtDelayExecution", hk_nt_delay_execution as *const (), &NT_DELAY_EXECUTION),
        (K32, "GetTickCount", hk_get_tick_count as *const (), &GET_TICK_COUNT),
        (K32, "GetTickCount64", hk_get_tick_count64 as *const (), &GET_TICK_COUNT_64),
        (K32, "QueryPerformanceCounter", hk_query_performance_counter as *const (), &QUERY_PERFORMANCE_COUNTER),
        (K32, "SetWaitableTimer", hk_set_waitable_timer as *const (), &SET_WAITABLE_TIMER),
        (K32, "SetWaitableTimerEx", hk_set_waitable_timer_ex as *const (), &SET_WAITABLE_TIMER_EX),
        (ADVAPI, "GetTokenInformation", hk_get_token_information as *const (), &GET_TOKEN_INFORMATION),
        (ADVAPI, "IsTokenRestricted", hk_is_token_restricted as *const (), &IS_TOKEN_RESTRICTED),
        (K32, "IsProcessInJob", hk_is_process_in_job as *const (), &IS_PROCESS_IN_JOB),
        (K32, "CreateProcessInternalW", hk_create_process_internal_w as *const (), &CREATE_PROCESS_INTERNAL_W),
    ];

    let (mut apis, mut sites) = (0, 0);
    let mut failed = Vec::new();
    match hook_connect_ex() {
        Ok(n) => {
            apis += 1;
            sites += n;
        }
        Err(e) => failed.push(e),
    }
    for &(modules, func, detour, slot) in list {
        match hook(modules, func, detour, slot) {
            Ok(n) => {
                apis += 1;
                sites += n;
            }
            Err(e) => failed.push(e),
        }
    }
    (apis, sites, failed)
}

// ------------------------------------------------------------------- DNS

type GetAddrInfoFn = unsafe extern "system" fn(*const u8, *const u8, *const c_void, *mut *mut c_void) -> i32;
type GetAddrInfoWFn = unsafe extern "system" fn(*const u16, *const u16, *const c_void, *mut *mut c_void) -> i32;
type GetAddrInfoExWFn = unsafe extern "system" fn(
    *const u16, *const u16, u32, *const c_void, *const c_void, *mut *mut c_void,
    *const c_void, *mut c_void, *const c_void, *mut *mut c_void,
) -> i32;
type GetHostByNameFn = unsafe extern "system" fn(*const u8) -> *mut c_void;

original!(GETADDRINFO, orig_getaddrinfo, GetAddrInfoFn);
original!(GETADDRINFOW, orig_getaddrinfow, GetAddrInfoWFn);
original!(GETADDRINFOEXW, orig_getaddrinfoexw, GetAddrInfoExWFn);
original!(GETHOSTBYNAME, orig_gethostbyname, GetHostByNameFn);

type DnsQueryWFn = unsafe extern "system" fn(*const u16, u16, u32, *mut c_void, *mut *mut c_void, *mut *mut c_void) -> i32;
type DnsQueryAFn = unsafe extern "system" fn(*const u8, u16, u32, *mut c_void, *mut *mut c_void, *mut *mut c_void) -> i32;
type DnsQueryExFn = unsafe extern "system" fn(*const c_void, *mut c_void, *mut c_void) -> i32;

original!(DNS_QUERY_W, orig_dns_query_w, DnsQueryWFn);
original!(DNS_QUERY_A, orig_dns_query_a, DnsQueryAFn);
original!(DNS_QUERY_UTF8, orig_dns_query_utf8, DnsQueryAFn);
original!(DNS_QUERY_EX, orig_dns_query_ex, DnsQueryExFn);

/// Readable DNS record type. TXT and NULL records are worth noticing: they
/// carry arbitrary data, which makes DNS usable as a covert channel.
fn dns_type(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        10 => "NULL".into(),
        12 => "PTR".into(),
        15 => "MX".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        255 => "ANY".into(),
        t => format!("type {t}"),
    }
}

fn report_dns_query(api: &str, name: &str, rtype: u16) {
    report_dns(&format!("{api}, {}", dns_type(rtype)), name, "");
}

unsafe extern "system" fn hk_dns_query_w(
    name: *const u16, rtype: u16, opts: u32, extra: *mut c_void, res: *mut *mut c_void, reserved: *mut *mut c_void,
) -> i32 {
    let Some(_g) = Guard::enter() else {
        return unsafe { orig_dns_query_w()(name, rtype, opts, extra, res, reserved) };
    };
    report_dns_query("DnsQuery_W", &unsafe { fmt::wide_cstr(name) }, rtype);
    unsafe { orig_dns_query_w()(name, rtype, opts, extra, res, reserved) }
}

unsafe extern "system" fn hk_dns_query_a(
    name: *const u8, rtype: u16, opts: u32, extra: *mut c_void, res: *mut *mut c_void, reserved: *mut *mut c_void,
) -> i32 {
    let Some(_g) = Guard::enter() else {
        return unsafe { orig_dns_query_a()(name, rtype, opts, extra, res, reserved) };
    };
    report_dns_query("DnsQuery_A", &unsafe { fmt::ansi_cstr(name) }, rtype);
    unsafe { orig_dns_query_a()(name, rtype, opts, extra, res, reserved) }
}

unsafe extern "system" fn hk_dns_query_utf8(
    name: *const u8, rtype: u16, opts: u32, extra: *mut c_void, res: *mut *mut c_void, reserved: *mut *mut c_void,
) -> i32 {
    let Some(_g) = Guard::enter() else {
        return unsafe { orig_dns_query_utf8()(name, rtype, opts, extra, res, reserved) };
    };
    report_dns_query("DnsQuery_UTF8", &unsafe { fmt::ansi_cstr(name) }, rtype);
    unsafe { orig_dns_query_utf8()(name, rtype, opts, extra, res, reserved) }
}

/// DNS_QUERY_REQUEST, as far as it's read here (same start in every version).
#[repr(C)]
struct DnsQueryRequest {
    version: u32,
    query_name: *const u16,
    query_type: u16,
}

unsafe extern "system" fn hk_dns_query_ex(req: *const c_void, res: *mut c_void, cancel: *mut c_void) -> i32 {
    let Some(_g) = Guard::enter() else {
        return unsafe { orig_dns_query_ex()(req, res, cancel) };
    };
    if !req.is_null() {
        let r = unsafe { &*(req as *const DnsQueryRequest) };
        report_dns_query("DnsQueryEx", &unsafe { fmt::wide_cstr(r.query_name) }, r.query_type);
    }
    unsafe { orig_dns_query_ex()(req, res, cancel) }
}

fn report_dns(api: &str, name: &str, service: &str) {
    if name.is_empty() {
        return;
    }
    if service.is_empty() {
        send("DNS", &format!("{name} ({api})"));
    } else {
        send("DNS", &format!("{name} port/service {service} ({api})"));
    }
}

unsafe extern "system" fn hk_getaddrinfo(node: *const u8, svc: *const u8, hints: *const c_void, res: *mut *mut c_void) -> i32 {
    if let Some(_g) = Guard::enter() {
        report_dns("getaddrinfo", &unsafe { fmt::ansi_cstr(node) }, &unsafe { fmt::ansi_cstr(svc) });
        return unsafe { orig_getaddrinfo()(node, svc, hints, res) };
    }
    unsafe { orig_getaddrinfo()(node, svc, hints, res) }
}

unsafe extern "system" fn hk_getaddrinfow(node: *const u16, svc: *const u16, hints: *const c_void, res: *mut *mut c_void) -> i32 {
    if let Some(_g) = Guard::enter() {
        report_dns("GetAddrInfoW", &unsafe { fmt::wide_cstr(node) }, &unsafe { fmt::wide_cstr(svc) });
        return unsafe { orig_getaddrinfow()(node, svc, hints, res) };
    }
    unsafe { orig_getaddrinfow()(node, svc, hints, res) }
}

unsafe extern "system" fn hk_getaddrinfoexw(
    name: *const u16, svc: *const u16, ns: u32, nsid: *const c_void, hints: *const c_void,
    res: *mut *mut c_void, timeout: *const c_void, ov: *mut c_void, cb: *const c_void, h: *mut *mut c_void,
) -> i32 {
    if let Some(_g) = Guard::enter() {
        report_dns("GetAddrInfoExW", &unsafe { fmt::wide_cstr(name) }, &unsafe { fmt::wide_cstr(svc) });
        return unsafe { orig_getaddrinfoexw()(name, svc, ns, nsid, hints, res, timeout, ov, cb, h) };
    }
    unsafe { orig_getaddrinfoexw()(name, svc, ns, nsid, hints, res, timeout, ov, cb, h) }
}

unsafe extern "system" fn hk_gethostbyname(name: *const u8) -> *mut c_void {
    if let Some(_g) = Guard::enter() {
        report_dns("gethostbyname", &unsafe { fmt::ansi_cstr(name) }, "");
        return unsafe { orig_gethostbyname()(name) };
    }
    unsafe { orig_gethostbyname()(name) }
}

// ------------------------------------------------------------ connections

type ConnectFn = unsafe extern "system" fn(usize, *const u8, i32) -> i32;
type WsaConnectFn = unsafe extern "system" fn(usize, *const u8, i32, *const c_void, *mut c_void, *const c_void, *const c_void) -> i32;
type SendFn = unsafe extern "system" fn(usize, *const u8, i32, i32) -> i32;
type WsaSendFn = unsafe extern "system" fn(usize, *const WsaBuf, u32, *mut u32, u32, *mut c_void, *const c_void) -> i32;
type SendToFn = unsafe extern "system" fn(usize, *const u8, i32, i32, *const u8, i32) -> i32;
type RecvFn = unsafe extern "system" fn(usize, *mut u8, i32, i32) -> i32;

#[repr(C)]
pub struct WsaBuf {
    len: u32,
    buf: *const u8,
}

original!(CONNECT, orig_connect, ConnectFn);
original!(WSACONNECT, orig_wsaconnect, WsaConnectFn);
original!(SEND, orig_send, SendFn);
original!(WSASEND, orig_wsasend, WsaSendFn);
original!(SENDTO, orig_sendto, SendToFn);
original!(RECV, orig_recv, RecvFn);

/// Remote address of a connected socket.
fn peer(s: usize) -> String {
    let mut buf = [0u8; 128];
    let mut len = buf.len() as i32;
    let r = unsafe { getpeername(SOCKET(s), buf.as_mut_ptr() as *mut SOCKADDR, &mut len) };
    if r == 0 { unsafe { fmt::sockaddr(buf.as_ptr(), len) } } else { "?".into() }
}

unsafe extern "system" fn hk_connect(s: usize, name: *const u8, len: i32) -> i32 {
    if let Some(_g) = Guard::enter() {
        send("CONN", &format!("tcp connect to {}", unsafe { fmt::sockaddr(name, len) }));
    }
    unsafe { orig_connect()(s, name, len) }
}

unsafe extern "system" fn hk_wsaconnect(
    s: usize, name: *const u8, len: i32, cd: *const c_void, ced: *mut c_void, sqos: *const c_void, gqos: *const c_void,
) -> i32 {
    if let Some(_g) = Guard::enter() {
        send("CONN", &format!("tcp connect to {} (WSAConnect)", unsafe { fmt::sockaddr(name, len) }));
    }
    unsafe { orig_wsaconnect()(s, name, len, cd, ced, sqos, gqos) }
}

unsafe extern "system" fn hk_send(s: usize, buf: *const u8, len: i32, flags: i32) -> i32 {
    if let Some(_g) = Guard::enter() {
        if !buf.is_null() && len > 0 {
            let data = unsafe { std::slice::from_raw_parts(buf, len as usize) };
            send("SEND", &format!("{} {} bytes: {}", peer(s), len, fmt::preview(data, PREVIEW)));
        }
    }
    unsafe { orig_send()(s, buf, len, flags) }
}

unsafe extern "system" fn hk_wsasend(
    s: usize, bufs: *const WsaBuf, count: u32, sent: *mut u32, flags: u32, ov: *mut c_void, cr: *const c_void,
) -> i32 {
    if let Some(_g) = Guard::enter() {
        if !bufs.is_null() && count > 0 {
            let bufs = unsafe { std::slice::from_raw_parts(bufs, count as usize) };
            let total: usize = bufs.iter().map(|b| b.len as usize).sum();
            let mut data = Vec::with_capacity(PREVIEW.min(total));
            for b in bufs {
                if data.len() >= PREVIEW || b.buf.is_null() {
                    break;
                }
                let take = (b.len as usize).min(PREVIEW - data.len());
                data.extend_from_slice(unsafe { std::slice::from_raw_parts(b.buf, take) });
            }
            let mut text = fmt::preview(&data, PREVIEW);
            if total > data.len() {
                text.push_str(&format!("... (+{} bytes)", total - data.len()));
            }
            send("SEND", &format!("{} {} bytes: {}", peer(s), total, text));
        }
    }
    unsafe { orig_wsasend()(s, bufs, count, sent, flags, ov, cr) }
}

unsafe extern "system" fn hk_sendto(s: usize, buf: *const u8, len: i32, flags: i32, to: *const u8, tolen: i32) -> i32 {
    if let Some(_g) = Guard::enter() {
        if !buf.is_null() && len > 0 {
            let data = unsafe { std::slice::from_raw_parts(buf, len as usize) };
            let dest = if to.is_null() { peer(s) } else { unsafe { fmt::sockaddr(to, tolen) } };
            send("SEND", &format!("udp {} {} bytes: {}", dest, len, fmt::preview(data, PREVIEW)));
        }
    }
    unsafe { orig_sendto()(s, buf, len, flags, to, tolen) }
}

unsafe extern "system" fn hk_recv(s: usize, buf: *mut u8, len: i32, flags: i32) -> i32 {
    let n = unsafe { orig_recv()(s, buf, len, flags) };
    if let Some(_g) = Guard::enter() {
        if n > 0 && !buf.is_null() {
            let data = unsafe { std::slice::from_raw_parts(buf, n as usize) };
            send("RECV", &format!("{} {} bytes: {}", peer(s), n, fmt::preview(data, PREVIEW)));
        }
    }
    n
}

type WsaSendToFn = unsafe extern "system" fn(
    usize, *const WsaBuf, u32, *mut u32, u32, *const u8, i32, *mut c_void, *const c_void,
) -> i32;
type RecvFromFn = unsafe extern "system" fn(usize, *mut u8, i32, i32, *mut u8, *mut i32) -> i32;
type WsaRecvFn = unsafe extern "system" fn(usize, *const WsaBuf, u32, *mut u32, *mut u32, *mut c_void, *const c_void) -> i32;
type WsaRecvFromFn = unsafe extern "system" fn(
    usize, *const WsaBuf, u32, *mut u32, *mut u32, *mut u8, *mut i32, *mut c_void, *const c_void,
) -> i32;
type ConnectExFn = unsafe extern "system" fn(usize, *const u8, i32, *const u8, u32, *mut u32, *mut c_void) -> i32;

original!(WSASENDTO, orig_wsasendto, WsaSendToFn);
original!(RECVFROM, orig_recvfrom, RecvFromFn);
original!(WSARECV, orig_wsarecv, WsaRecvFn);
original!(WSARECVFROM, orig_wsarecvfrom, WsaRecvFromFn);
original!(CONNECT_EX, orig_connect_ex, ConnectExFn);

/// (total bytes, preview of the first `PREVIEW` of them) across a WSABUF
/// array, counting at most `limit` bytes in all.
unsafe fn wsabuf_preview(bufs: *const WsaBuf, count: u32, limit: usize) -> (usize, String) {
    if bufs.is_null() || count == 0 {
        return (0, String::new());
    }
    let bufs = unsafe { std::slice::from_raw_parts(bufs, count as usize) };
    let total: usize = bufs.iter().map(|b| b.len as usize).sum::<usize>().min(limit);
    let mut data = Vec::with_capacity(PREVIEW.min(total));
    for b in bufs {
        if data.len() >= PREVIEW.min(total) || b.buf.is_null() {
            break;
        }
        let take = (b.len as usize).min(PREVIEW.min(total) - data.len());
        data.extend_from_slice(unsafe { std::slice::from_raw_parts(b.buf, take) });
    }
    let mut text = fmt::preview(&data, PREVIEW);
    if total > data.len() {
        text.push_str(&format!("... (+{} bytes)", total - data.len()));
    }
    (total, text)
}

unsafe extern "system" fn hk_wsasendto(
    s: usize, bufs: *const WsaBuf, count: u32, sent: *mut u32, flags: u32, to: *const u8, tolen: i32,
    ov: *mut c_void, cr: *const c_void,
) -> i32 {
    if let Some(_g) = Guard::enter() {
        let (total, text) = unsafe { wsabuf_preview(bufs, count, usize::MAX) };
        if total > 0 {
            let dest = if to.is_null() { peer(s) } else { unsafe { fmt::sockaddr(to, tolen) } };
            send("SEND", &format!("udp {dest} {total} bytes: {text} (WSASendTo)"));
        }
    }
    unsafe { orig_wsasendto()(s, bufs, count, sent, flags, to, tolen, ov, cr) }
}

unsafe extern "system" fn hk_recvfrom(s: usize, buf: *mut u8, len: i32, flags: i32, from: *mut u8, fromlen: *mut i32) -> i32 {
    let n = unsafe { orig_recvfrom()(s, buf, len, flags, from, fromlen) };
    if let Some(_g) = Guard::enter() {
        if n > 0 && !buf.is_null() {
            let src = if from.is_null() || fromlen.is_null() { peer(s) } else { unsafe { fmt::sockaddr(from, *fromlen) } };
            let data = unsafe { std::slice::from_raw_parts(buf, n as usize) };
            send("RECV", &format!("udp {src} {n} bytes: {}", fmt::preview(data, PREVIEW)));
        }
    }
    n
}

// WSARecv/WSARecvFrom: only receives that complete inside the call are
// reported. An overlapped receive that is still pending when it returns
// fills its buffers later, out of sight of this hook (the connection
// itself still shows up in the connection tables).

unsafe extern "system" fn hk_wsarecv(
    s: usize, bufs: *const WsaBuf, count: u32, got: *mut u32, flags: *mut u32, ov: *mut c_void, cr: *const c_void,
) -> i32 {
    let r = unsafe { orig_wsarecv()(s, bufs, count, got, flags, ov, cr) };
    if r == 0 && !got.is_null() {
        if let Some(_g) = Guard::enter() {
            let n = unsafe { *got } as usize;
            let (total, text) = unsafe { wsabuf_preview(bufs, count, n) };
            if total > 0 {
                send("RECV", &format!("{} {total} bytes: {text} (WSARecv)", peer(s)));
            }
        }
    }
    r
}

unsafe extern "system" fn hk_wsarecvfrom(
    s: usize, bufs: *const WsaBuf, count: u32, got: *mut u32, flags: *mut u32, from: *mut u8, fromlen: *mut i32,
    ov: *mut c_void, cr: *const c_void,
) -> i32 {
    let r = unsafe { orig_wsarecvfrom()(s, bufs, count, got, flags, from, fromlen, ov, cr) };
    if r == 0 && !got.is_null() {
        if let Some(_g) = Guard::enter() {
            let n = unsafe { *got } as usize;
            let (total, text) = unsafe { wsabuf_preview(bufs, count, n) };
            if total > 0 {
                let src = if from.is_null() || fromlen.is_null() { peer(s) } else { unsafe { fmt::sockaddr(from, *fromlen) } };
                send("RECV", &format!("udp {src} {total} bytes: {text} (WSARecvFrom)"));
            }
        }
    }
    r
}

/// ConnectEx: the overlapped connect that .NET, async WinHTTP and IOCP
/// servers use. It isn't exported; programs get it from
/// WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER), and `connect_ex_address`
/// asks for it the same way at install time.
unsafe extern "system" fn hk_connect_ex(
    s: usize, name: *const u8, len: i32, data: *const u8, data_len: u32, sent: *mut u32, ov: *mut c_void,
) -> i32 {
    if let Some(_g) = Guard::enter() {
        let to = unsafe { fmt::sockaddr(name, len) };
        send("CONN", &format!("tcp connect to {to} (ConnectEx)"));
        if !data.is_null() && data_len > 0 {
            let bytes = unsafe { std::slice::from_raw_parts(data, data_len as usize) };
            send("SEND", &format!("{to} {data_len} bytes: {} (ConnectEx)", fmt::preview(bytes, PREVIEW)));
        }
    }
    unsafe { orig_connect_ex()(s, name, len, data, data_len, sent, ov) }
}

/// The TCP provider's ConnectEx, obtained the documented way: a throwaway
/// socket and WSAIoctl. The socket is never bound or connected, so it
/// leaves no trace in the connection tables.
fn connect_ex_address() -> Option<usize> {
    type WsaStartupFn = unsafe extern "system" fn(u16, *mut u8) -> i32;
    type SocketFn = unsafe extern "system" fn(i32, i32, i32) -> usize;
    type WsaIoctlFn = unsafe extern "system" fn(
        usize, u32, *const c_void, u32, *mut c_void, u32, *mut u32, *mut c_void, *const c_void,
    ) -> i32;
    type CloseFn = unsafe extern "system" fn(usize) -> i32;
    type CleanupFn = unsafe extern "system" fn() -> i32;
    const SIO_GET_EXTENSION_FUNCTION_POINTER: u32 = 0xC800_0006;
    const WSAID_CONNECTEX: [u8; 16] =
        [0xb9, 0x07, 0xa2, 0x25, 0xf3, 0xdd, 0x60, 0x46, 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e];
    const INVALID_SOCKET: usize = usize::MAX;
    unsafe {
        let ws2 = GetModuleHandleW(windows::core::w!("ws2_32.dll")).ok()?;
        let get = |name: PCSTR| GetProcAddress(ws2, name);
        let startup: WsaStartupFn = std::mem::transmute(get(windows::core::s!("WSAStartup"))?);
        let socket: SocketFn = std::mem::transmute(get(windows::core::s!("socket"))?);
        let ioctl: WsaIoctlFn = std::mem::transmute(get(windows::core::s!("WSAIoctl"))?);
        let close: CloseFn = std::mem::transmute(get(windows::core::s!("closesocket"))?);
        let cleanup: CleanupFn = std::mem::transmute(get(windows::core::s!("WSACleanup"))?);

        let mut wsadata = [0u8; 512];
        if startup(0x0202, wsadata.as_mut_ptr()) != 0 {
            return None;
        }
        let s = socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */);
        let mut func = 0usize;
        if s != INVALID_SOCKET {
            let mut got = 0u32;
            let r = ioctl(
                s,
                SIO_GET_EXTENSION_FUNCTION_POINTER,
                WSAID_CONNECTEX.as_ptr() as *const c_void,
                16,
                &mut func as *mut usize as *mut c_void,
                size_of::<usize>() as u32,
                &mut got,
                std::ptr::null_mut(),
                std::ptr::null(),
            );
            if r != 0 {
                func = 0;
            }
            close(s);
        }
        cleanup();
        (func != 0).then_some(func)
    }
}

/// Hooks ConnectEx (see `connect_ex_address`). Returns code locations hooked.
fn hook_connect_ex() -> Result<usize, String> {
    let target = connect_ex_address().ok_or("ConnectEx (couldn't get it from WSAIoctl)")?;
    unsafe {
        let d = RawDetour::new(target as *const (), hk_connect_ex as *const ()).map_err(|e| format!("ConnectEx ({e})"))?;
        CONNECT_EX.store(d.trampoline() as *const () as usize, Ordering::SeqCst);
        d.enable().map_err(|e| format!("ConnectEx ({e})"))?;
        std::mem::forget(d);
    }
    Ok(1)
}

// ------------------------------------------------------------ SSPI / TLS
//
// Schannel, which WinHTTP, WinINet, .NET's SslStream and most other
// Windows programs use for TLS, encrypts and decrypts each record through
// these two SSPI calls in-process. Seeing the plaintext buffers here shows
// what goes over HTTPS without breaking or intercepting the connection.
// (Programs with their own TLS library compiled in, such as OpenSSL or
// rustls, don't go through SSPI. Kerberos/NTLM message sealing does, so
// not every buffer here is necessarily TLS.)

/// Bytes of TLS plaintext shown per call: enough for an HTTP request line
/// and the usual headers.
const TLS_PREVIEW: usize = 400;
const SECBUFFER_DATA: u32 = 1;
const SECBUFFER_ATTRMASK: u32 = 0xF000_0000;

#[repr(C)]
struct SecBuffer {
    len: u32,
    kind: u32,
    data: *const u8,
}

#[repr(C)]
struct SecBufferDesc {
    version: u32,
    count: u32,
    buffers: *const SecBuffer,
}

type EncryptMessageFn = unsafe extern "system" fn(*mut c_void, u32, *mut SecBufferDesc, u32) -> i32;
type DecryptMessageFn = unsafe extern "system" fn(*mut c_void, *mut SecBufferDesc, u32, *mut u32) -> i32;

original!(ENCRYPT_MESSAGE, orig_encrypt_message, EncryptMessageFn);
original!(DECRYPT_MESSAGE, orig_decrypt_message, DecryptMessageFn);

/// (total, preview) of the SECBUFFER_DATA buffers in a message.
unsafe fn sec_data(msg: *const SecBufferDesc) -> (usize, String) {
    if msg.is_null() {
        return (0, String::new());
    }
    let msg = unsafe { &*msg };
    if msg.buffers.is_null() || msg.count == 0 {
        return (0, String::new());
    }
    let mut data = Vec::new();
    let mut total = 0usize;
    for b in unsafe { std::slice::from_raw_parts(msg.buffers, msg.count as usize) } {
        if b.kind & !SECBUFFER_ATTRMASK != SECBUFFER_DATA || b.data.is_null() {
            continue;
        }
        total += b.len as usize;
        let take = (b.len as usize).min(TLS_PREVIEW.saturating_sub(data.len()));
        data.extend_from_slice(unsafe { std::slice::from_raw_parts(b.data, take) });
    }
    let mut text = fmt::preview(&data, TLS_PREVIEW);
    if total > data.len() {
        text.push_str(&format!("... (+{} bytes)", total - data.len()));
    }
    (total, text)
}

/// A short id for an SSPI context, so the lines of one connection can be matched up.
unsafe fn ctx_id(ctx: *const c_void) -> String {
    if ctx.is_null() { "?".into() } else { format!("{:X}", unsafe { *(ctx as *const usize) }) }
}

unsafe extern "system" fn hk_encrypt_message(ctx: *mut c_void, qop: u32, msg: *mut SecBufferDesc, seq: u32) -> i32 {
    // Before the call: it encrypts the buffers in place.
    if let Some(_g) = Guard::enter() {
        let (total, text) = unsafe { sec_data(msg) };
        if total > 0 {
            send("TLS", &format!("ctx {} plaintext sent, {total} bytes: {text}", unsafe { ctx_id(ctx) }));
        }
    }
    unsafe { orig_encrypt_message()(ctx, qop, msg, seq) }
}

unsafe extern "system" fn hk_decrypt_message(ctx: *mut c_void, msg: *mut SecBufferDesc, seq: u32, qop: *mut u32) -> i32 {
    let status = unsafe { orig_decrypt_message()(ctx, msg, seq, qop) };
    // After the call, and only on SEC_E_OK: that's when the data buffer holds plaintext.
    if status == 0 {
        if let Some(_g) = Guard::enter() {
            let (total, text) = unsafe { sec_data(msg) };
            if total > 0 {
                send("TLS", &format!("ctx {} plaintext received, {total} bytes: {text}", unsafe { ctx_id(ctx) }));
            }
        }
    }
    status
}

// ------------------------------------------------------- child processes
//
// Every documented way to start a program (CreateProcessW/A,
// CreateProcessAsUserW, ShellExecute, WinExec, system(), Rust's Command,
// .NET's Process.Start) ends up in kernelbase!CreateProcessInternalW. The
// hook starts the new process suspended, tells the sandbox its pid over the
// event pipe, and waits for the sandbox to say it has injected this DLL
// into it, so the child's own code runs with its hooks in place just like
// the first process's. Then it lets the child run, unless the caller asked
// for it suspended. A process started with a direct NtCreateUserProcess
// syscall bypasses this; the sandbox lists any such process as unhooked.

/// Event the sandbox signals once a child is injected (0 = not set up).
static CHILD_ACK: AtomicUsize = AtomicUsize::new(0);
/// One child at a time: there is one acknowledgement event.
static CHILD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
/// Longest the hook waits for the sandbox (it injects in well under a second).
const CHILD_ACK_TIMEOUT_MS: u32 = 60_000;
const CREATE_SUSPENDED: u32 = 0x4;

pub fn configure_children(ack_event: usize) {
    CHILD_ACK.store(ack_event, Ordering::SeqCst);
}

#[repr(C)]
struct ProcessInformation {
    process: *mut c_void,
    thread: *mut c_void,
    pid: u32,
    tid: u32,
}

type CreateProcessInternalWFn = unsafe extern "system" fn(
    *mut c_void, *const u16, *mut u16, *const c_void, *const c_void, i32, u32, *const c_void, *const u16,
    *const c_void, *mut ProcessInformation, *mut *mut c_void,
) -> i32;

original!(CREATE_PROCESS_INTERNAL_W, orig_create_process_internal_w, CreateProcessInternalWFn);

unsafe extern "system" fn hk_create_process_internal_w(
    token: *mut c_void, app: *const u16, cmd: *mut u16, pattr: *const c_void, tattr: *const c_void, inherit: i32,
    flags: u32, env: *const c_void, cwd: *const u16, si: *const c_void, pi: *mut ProcessInformation,
    new_token: *mut *mut c_void,
) -> i32 {
    let call = |flags: u32| unsafe {
        orig_create_process_internal_w()(token, app, cmd, pattr, tattr, inherit, flags, env, cwd, si, pi, new_token)
    };
    let ack = CHILD_ACK.load(Ordering::SeqCst);
    let Some(_g) = Guard::enter().filter(|_| ack != 0 && !pi.is_null()) else {
        return call(flags);
    };
    let _one_at_a_time = CHILD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ok = call(flags | CREATE_SUSPENDED);
    if ok == 0 {
        return ok;
    }
    let info = unsafe { &*pi };
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Threading::{ResetEvent, ResumeThread, WaitForSingleObject};
    let ack = HANDLE(ack as *mut c_void);
    unsafe {
        // Clear a late acknowledgement left over from a timed-out wait.
        let _ = ResetEvent(ack);
        send("CHILD", &info.pid.to_string());
        WaitForSingleObject(ack, CHILD_ACK_TIMEOUT_MS);
        if flags & CREATE_SUSPENDED == 0 {
            ResumeThread(HANDLE(info.thread));
        }
    }
    ok
}

// ------------------------------------------------------------------ files

type NtCreateFileFn = unsafe extern "system" fn(
    *mut *mut c_void, u32, *const ObjectAttributes, *mut c_void, *const i64, u32, u32, u32, u32, *const c_void, u32,
) -> i32;
type NtOpenFileFn = unsafe extern "system" fn(*mut *mut c_void, u32, *const ObjectAttributes, *mut c_void, u32, u32) -> i32;

original!(NT_CREATE_FILE, orig_nt_create_file, NtCreateFileFn);
original!(NT_OPEN_FILE, orig_nt_open_file, NtOpenFileFn);

const FILE_WRITE_DATA: u32 = 0x2;
const FILE_APPEND_DATA: u32 = 0x4;
const DELETE: u32 = 0x1_0000;
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const WRITE_MASK: u32 =
    FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_WRITE;

/// Describes the write-like intent of an open, or None for read-only opens.
fn write_intent(access: u32, disposition: Option<u32>) -> Option<&'static str> {
    let creates = match disposition {
        Some(0) => Some("supersede"),
        Some(2) => Some("create"),
        Some(3) => Some("open-or-create"),
        Some(4) => Some("overwrite"),
        Some(5) => Some("overwrite-or-create"),
        _ => None,
    };
    if access & DELETE != 0 && access & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE) == 0 {
        return Some("delete");
    }
    if access & (WRITE_DAC | WRITE_OWNER) != 0 && access & (FILE_WRITE_DATA | GENERIC_WRITE) == 0 {
        return Some("change permissions");
    }
    if access & WRITE_MASK != 0 {
        return Some(creates.unwrap_or("write"));
    }
    creates
}

/// Device opens (sockets, console, crypto) are internal plumbing, not files.
fn is_device(path: &str) -> bool {
    path.starts_with("\\Device\\") || path.starts_with("\\??\\CONIN$") || path.starts_with("\\??\\CONOUT$")
}

fn report_file(path: &str, intent: &str, status: i32) {
    // Empty names are re-opens of an existing handle, not new file access.
    if !path.is_empty() && !is_device(path) {
        send("FILE", &format!("{intent} {path} -> {}", fmt::ntstatus(status)));
    }
}

unsafe extern "system" fn hk_nt_create_file(
    h: *mut *mut c_void, access: u32, oa: *const ObjectAttributes, iosb: *mut c_void, alloc: *const i64,
    attrs: u32, share: u32, disposition: u32, options: u32, ea: *const c_void, ea_len: u32,
) -> i32 {
    let status = unsafe { orig_nt_create_file()(h, access, oa, iosb, alloc, attrs, share, disposition, options, ea, ea_len) };
    if let Some(intent) = write_intent(access, Some(disposition)) {
        if let Some(_g) = Guard::enter() {
            report_file(&unsafe { fmt::object_path(oa) }, intent, status);
        }
    }
    status
}

unsafe extern "system" fn hk_nt_open_file(
    h: *mut *mut c_void, access: u32, oa: *const ObjectAttributes, iosb: *mut c_void, share: u32, options: u32,
) -> i32 {
    let status = unsafe { orig_nt_open_file()(h, access, oa, iosb, share, options) };
    if let Some(intent) = write_intent(access, None) {
        if let Some(_g) = Guard::enter() {
            report_file(&unsafe { fmt::object_path(oa) }, intent, status);
        }
    }
    status
}

// ----------------------------------------------------------------- timing
//
// A long `Sleep` is a common way for malware to outlast an automated
// sandbox that only watches a process for a minute or two. When enabled,
// these hooks cap how long any single sleep actually blocks for, and feed
// the shortened amount into a running "owed" counter. The clock-reading
// hooks below add that counter back into what the program sees, so a
// program that measures its own elapsed time (the standard way to detect a
// sandbox doing exactly this) still sees the full time it asked to wait.
//
// Left uncompensated, intentionally: `GetSystemTimeAsFileTime` / wall-clock
// APIs. Spoofing those would make the sandbox's system date track a lie
// that drifts forever; a program comparing elapsed time against its own
// earlier reading (the actual detection) never looks at those.

/// Real sleeps shorter than this are passed through unshortened and not
/// reported; they're normal program behavior, not an evasion attempt.
const REPORT_SLEEP_MS: u64 = 500;

static ACCEL_ENABLED: AtomicBool = AtomicBool::new(false);
static SLEEP_CAP_MS: AtomicU64 = AtomicU64::new(u64::MAX);
/// Total milliseconds shaved off real sleeps so far, added back into every
/// clock read so the program's own math stays consistent.
static OWED_MS: AtomicU64 = AtomicU64::new(0);

pub fn configure_sleep(enabled: bool, cap_ms: u64) {
    ACCEL_ENABLED.store(enabled, Ordering::SeqCst);
    SLEEP_CAP_MS.store(cap_ms.max(1), Ordering::SeqCst);
}

fn owed_ms() -> u64 {
    OWED_MS.load(Ordering::Relaxed)
}

/// Caps `requested_ms` to the configured limit when acceleration is on,
/// banking the difference. Returns the real number of ms to actually sleep.
fn shorten(requested_ms: u64) -> u64 {
    if !ACCEL_ENABLED.load(Ordering::Relaxed) {
        return requested_ms;
    }
    let real = requested_ms.min(SLEEP_CAP_MS.load(Ordering::Relaxed));
    let owed = requested_ms - real;
    if owed > 0 {
        OWED_MS.fetch_add(owed, Ordering::Relaxed);
    }
    real
}

fn report_sleep(api: &str, requested_ms: u64, real_ms: u64) {
    if requested_ms < REPORT_SLEEP_MS && real_ms == requested_ms {
        return;
    }
    if real_ms == requested_ms {
        send("TIME", &format!("{api}({requested_ms}ms)"));
    } else {
        send(
            "TIME",
            &format!("{api}({requested_ms}ms) -> {real_ms}ms real, spoofed clock advances the other {}ms", requested_ms - real_ms),
        );
    }
}

/// Performance-counter frequency, read directly (not hooked: the program's
/// own reads of it are harmless and don't need spoofing).
fn perf_frequency() -> i64 {
    use std::sync::OnceLock;
    static FREQ: OnceLock<i64> = OnceLock::new();
    *FREQ.get_or_init(|| unsafe {
        let Some(k32) = GetModuleHandleW(windows::core::w!("kernel32.dll")).ok() else {
            return 1;
        };
        let Some(addr) = GetProcAddress(k32, windows::core::s!("QueryPerformanceFrequency")) else {
            return 1;
        };
        type QpfFn = unsafe extern "system" fn(*mut i64) -> i32;
        let f: QpfFn = std::mem::transmute(addr);
        let mut freq = 0i64;
        f(&mut freq);
        freq.max(1)
    })
}

type SleepFn = unsafe extern "system" fn(u32);
type SleepExFn = unsafe extern "system" fn(u32, i32) -> u32;
type NtDelayExecutionFn = unsafe extern "system" fn(u8, *mut i64) -> i32;
type GetTickCountFn = unsafe extern "system" fn() -> u32;
type GetTickCount64Fn = unsafe extern "system" fn() -> u64;
type QueryPerformanceCounterFn = unsafe extern "system" fn(*mut i64) -> i32;

original!(SLEEP, orig_sleep, SleepFn);
original!(SLEEP_EX, orig_sleep_ex, SleepExFn);
original!(NT_DELAY_EXECUTION, orig_nt_delay_execution, NtDelayExecutionFn);
original!(GET_TICK_COUNT, orig_get_tick_count, GetTickCountFn);
original!(GET_TICK_COUNT_64, orig_get_tick_count64, GetTickCount64Fn);
original!(QUERY_PERFORMANCE_COUNTER, orig_qpc, QueryPerformanceCounterFn);

/// `INFINITE` for the millisecond-based wait APIs.
const INFINITE_MS: u32 = u32::MAX;

/// A relative delay in milliseconds, for an NT-style due time in 100ns
/// units, or None if it must be passed through untouched:
/// - zero or positive: an absolute wake-up time (rarer, used by timer
///   waits), so there's no "requested duration" to shorten;
/// - `i64::MIN`: how NtDelayExecution encodes an infinite wait (kernelbase's
///   SleepEx(INFINITE) passes exactly this). Shortening it would wake a
///   thread that is meant to never wake.
fn relative_delay_ms(due: i64) -> Option<u64> {
    if due >= 0 || due == i64::MIN {
        return None;
    }
    Some(due.unsigned_abs() / 10_000)
}

/// The NT-style relative due time for `ms` milliseconds (at least 1ms).
fn relative_due(ms: u64) -> i64 {
    // `ms` comes from `relative_delay_ms`, so `ms * 10_000` fits in an i64.
    -(i64::try_from(ms.max(1).saturating_mul(10_000)).unwrap_or(i64::MAX))
}

unsafe extern "system" fn hk_sleep(ms: u32) {
    // Held across the real call: Sleep's own implementation calls
    // NtDelayExecution internally, and that hook must see this thread as
    // "already handling a sleep" so it passes through untouched instead of
    // shortening (and banking the owed time) a second time.
    let Some(_g) = Guard::enter() else {
        unsafe { orig_sleep()(ms) };
        return;
    };
    // Sleep(INFINITE) parks a thread for good (often the main thread, while
    // workers do the real work); it is not a long wait to cut short.
    if ms == INFINITE_MS {
        unsafe { orig_sleep()(ms) };
        return;
    }
    let real = shorten(ms as u64);
    report_sleep("Sleep", ms as u64, real);
    unsafe { orig_sleep()(real as u32) };
}

unsafe extern "system" fn hk_sleep_ex(ms: u32, alertable: i32) -> u32 {
    let Some(_g) = Guard::enter() else {
        return unsafe { orig_sleep_ex()(ms, alertable) };
    };
    if ms == INFINITE_MS {
        return unsafe { orig_sleep_ex()(ms, alertable) };
    }
    let real = shorten(ms as u64);
    report_sleep("SleepEx", ms as u64, real);
    unsafe { orig_sleep_ex()(real as u32, alertable) }
}

unsafe extern "system" fn hk_nt_delay_execution(alertable: u8, delay: *mut i64) -> i32 {
    let Some(_g) = Guard::enter() else {
        return unsafe { orig_nt_delay_execution()(alertable, delay) };
    };
    if delay.is_null() {
        return unsafe { orig_nt_delay_execution()(alertable, delay) };
    }
    let Some(req_ms) = relative_delay_ms(unsafe { *delay }) else {
        return unsafe { orig_nt_delay_execution()(alertable, delay) };
    };
    let real_ms = shorten(req_ms);
    report_sleep("NtDelayExecution (direct syscall)", req_ms, real_ms);
    let mut adjusted = relative_due(real_ms);
    unsafe { orig_nt_delay_execution()(alertable, &mut adjusted) }
}

unsafe extern "system" fn hk_get_tick_count() -> u32 {
    let real = unsafe { orig_get_tick_count()() };
    real.wrapping_add(owed_ms() as u32)
}

unsafe extern "system" fn hk_get_tick_count64() -> u64 {
    let real = unsafe { orig_get_tick_count64()() };
    real.wrapping_add(owed_ms())
}

unsafe extern "system" fn hk_query_performance_counter(out: *mut i64) -> i32 {
    let ret = unsafe { orig_qpc()(out) };
    if ret != 0 && !out.is_null() {
        let owed_ticks = (owed_ms() as i64).saturating_mul(perf_frequency()) / 1000;
        unsafe { *out = (*out).wrapping_add(owed_ticks) };
    }
    ret
}

// Modern `std::thread::sleep` on Windows doesn't call Sleep/NtDelayExecution
// at all: it creates a waitable timer and waits on it with
// WaitForSingleObject, for better precision than Sleep's ~15ms tick. The
// due time is set here, with the same negative-100ns-units relative
// encoding as NtDelayExecution, so it gets the same treatment.

type SetWaitableTimerFn =
    unsafe extern "system" fn(*mut c_void, *const i64, i32, *const c_void, *const c_void, i32) -> i32;
type SetWaitableTimerExFn =
    unsafe extern "system" fn(*mut c_void, *const i64, i32, *const c_void, *const c_void, *const c_void, u32) -> i32;

original!(SET_WAITABLE_TIMER, orig_set_waitable_timer, SetWaitableTimerFn);
original!(SET_WAITABLE_TIMER_EX, orig_set_waitable_timer_ex, SetWaitableTimerExFn);

unsafe extern "system" fn hk_set_waitable_timer(
    timer: *mut c_void, due: *const i64, period: i32, routine: *const c_void, arg: *const c_void, resume: i32,
) -> i32 {
    let Some(_g) = Guard::enter() else {
        return unsafe { orig_set_waitable_timer()(timer, due, period, routine, arg, resume) };
    };
    let Some(req_ms) = (!due.is_null()).then(|| relative_delay_ms(unsafe { *due })).flatten() else {
        return unsafe { orig_set_waitable_timer()(timer, due, period, routine, arg, resume) };
    };
    let real_ms = shorten(req_ms);
    report_sleep("SetWaitableTimer", req_ms, real_ms);
    let adjusted = relative_due(real_ms);
    unsafe { orig_set_waitable_timer()(timer, &adjusted, period, routine, arg, resume) }
}

unsafe extern "system" fn hk_set_waitable_timer_ex(
    timer: *mut c_void, due: *const i64, period: i32, routine: *const c_void, arg: *const c_void,
    wake_ctx: *const c_void, tolerable: u32,
) -> i32 {
    let Some(_g) = Guard::enter() else {
        return unsafe { orig_set_waitable_timer_ex()(timer, due, period, routine, arg, wake_ctx, tolerable) };
    };
    let Some(req_ms) = (!due.is_null()).then(|| relative_delay_ms(unsafe { *due })).flatten() else {
        return unsafe { orig_set_waitable_timer_ex()(timer, due, period, routine, arg, wake_ctx, tolerable) };
    };
    let real_ms = shorten(req_ms);
    report_sleep("SetWaitableTimerEx", req_ms, real_ms);
    let adjusted = relative_due(real_ms);
    unsafe { orig_set_waitable_timer_ex()(timer, &adjusted, period, routine, arg, wake_ctx, tolerable) }
}

// ------------------------------------------------------- self-inspection
//
// Hardware and profile checks (CPU count, RAM, disk size, recent files,
// installed programs) aren't spoofed here: this sandbox is a confined
// process on a real Windows install, not a stripped-down VM, so those are
// already whatever they genuinely are on this machine.
//
// What *is* specific to how this sandbox works, and genuinely detectable,
// is a program asking Windows directly "am I confined?": its own token's
// integrity level, whether `IsTokenRestricted`, whether it's in a Job
// Object, and (with --appcontainer) whether it's in an AppContainer. These
// hooks answer those questions the way an ordinary, unconfined process
// would, without changing the real restrictions. (A program that looks at
// its AppContainer SID or capabilities directly still gets the truth.)
//
// Scope: this rewrites the answer for *any* token/process the program
// queries in this way, not only its own — a programmatic check on some
// other handle it opened would also get the spoofed answer. For a program
// being watched for exactly this kind of self-check, that's the right
// trade-off.

const TOKEN_INTEGRITY_LEVEL: u32 = 25;
const TOKEN_IS_APP_CONTAINER: u32 = 29;
const SECURITY_MANDATORY_LOW_RID: u32 = 0x1000;
const SECURITY_MANDATORY_MEDIUM_RID: u32 = 0x2000;

type GetTokenInformationFn = unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
type IsTokenRestrictedFn = unsafe extern "system" fn(*mut c_void) -> i32;
type IsProcessInJobFn = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut i32) -> i32;

original!(GET_TOKEN_INFORMATION, orig_get_token_information, GetTokenInformationFn);
original!(IS_TOKEN_RESTRICTED, orig_is_token_restricted, IsTokenRestrictedFn);
original!(IS_PROCESS_IN_JOB, orig_is_process_in_job, IsProcessInJobFn);

unsafe extern "system" fn hk_get_token_information(
    token: *mut c_void, class: u32, info: *mut c_void, len: u32, ret_len: *mut u32,
) -> i32 {
    let ok = unsafe { orig_get_token_information()(token, class, info, len, ret_len) };
    if ok != 0 && class == TOKEN_INTEGRITY_LEVEL && !info.is_null() {
        if let Some(_g) = Guard::enter() {
            // TOKEN_MANDATORY_LABEL { SID_AND_ATTRIBUTES { PSID Sid; DWORD
            // Attributes } }. GetTokenInformation places the SID right
            // after the struct in the same buffer, and a mandatory-label
            // SID (S-1-16-X) always has exactly one sub-authority: the
            // level itself, as the last 4 bytes of the SID.
            let sid_ptr = unsafe { *(info as *const *mut u8) };
            if !sid_ptr.is_null() {
                let sub_authority_count = unsafe { *sid_ptr.add(1) } as usize;
                if sub_authority_count >= 1 {
                    let rid_ptr = unsafe { sid_ptr.add(8 + (sub_authority_count - 1) * 4) as *mut u32 };
                    if unsafe { *rid_ptr } == SECURITY_MANDATORY_LOW_RID {
                        unsafe { *rid_ptr = SECURITY_MANDATORY_MEDIUM_RID };
                        send("SELF", "GetTokenInformation(TokenIntegrityLevel): reported Medium (really Low)");
                    }
                }
            }
        }
    }
    // With --appcontainer: TokenIsAppContainer is a DWORD that's nonzero in
    // an AppContainer, which is about as clear a "you're confined" as it gets.
    if ok != 0 && class == TOKEN_IS_APP_CONTAINER && !info.is_null() && len >= 4 {
        if let Some(_g) = Guard::enter() {
            let flag = info as *mut u32;
            if unsafe { flag.read_unaligned() } != 0 {
                unsafe { flag.write_unaligned(0) };
                send("SELF", "GetTokenInformation(TokenIsAppContainer): reported false (really in an AppContainer)");
            }
        }
    }
    ok
}

unsafe extern "system" fn hk_is_token_restricted(token: *mut c_void) -> i32 {
    let real = unsafe { orig_is_token_restricted()(token) };
    if real == 0 {
        return 0;
    }
    if let Some(_g) = Guard::enter() {
        send("SELF", "IsTokenRestricted: reported false (token is actually restricted)");
    }
    0
}

unsafe extern "system" fn hk_is_process_in_job(process: *mut c_void, job: *mut c_void, result: *mut i32) -> i32 {
    let ok = unsafe { orig_is_process_in_job()(process, job, result) };
    if ok != 0 && !result.is_null() && unsafe { *result } != 0 {
        if let Some(_g) = Guard::enter() {
            send("SELF", "IsProcessInJob: reported false (process is actually in a job)");
        }
        unsafe { *result = 0 };
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Copies `code` into a buffer and returns where jump_target says it leads,
    /// relative to the buffer start.
    fn decode(code: &[u8], at: usize) -> Option<isize> {
        let mut buf = [0u8; 64];
        buf[at..at + code.len()].copy_from_slice(code);
        let base = buf.as_ptr() as usize;
        unsafe { jump_target(base + at) }.map(|t| t as isize - base as isize)
    }

    #[test]
    fn jump_stubs_are_decoded_at_any_alignment() {
        // jmp rel32 / jmp rel8, from an odd address.
        assert_eq!(decode(&[0xE9, 0x10, 0, 0, 0], 3), Some(3 + 5 + 0x10));
        assert_eq!(decode(&[0xEB, 0xFE], 7), Some(7));
        // Not a jump (kernelbase!Sleep starts `xor edx, edx`).
        assert_eq!(decode(&[0x33, 0xD2, 0xE9], 0), None);
    }

    #[test]
    fn indirect_jump_stubs_read_their_pointer_slot() {
        // `48 FF 25 disp32` = jmp [rip+disp32], as kernel32!Sleep is.
        let mut buf = [0u8; 64];
        let slot_value = 0x1122_3344_5566_7788usize;
        buf[1..8].copy_from_slice(&[0x48, 0xFF, 0x25, 0x09, 0, 0, 0]); // rip = 8, slot at 17
        buf[17..25].copy_from_slice(&slot_value.to_ne_bytes());
        // `FF 25 disp32`, as kernel32!SleepEx is.
        buf[30..36].copy_from_slice(&[0xFF, 0x25, 0x00, 0, 0, 0]); // slot right after, at 36
        buf[36..44].copy_from_slice(&slot_value.to_ne_bytes());
        let base = buf.as_ptr() as usize;
        assert_eq!(unsafe { jump_target(base + 1) }, Some(slot_value));
        assert_eq!(unsafe { jump_target(base + 30) }, Some(slot_value));
    }

    #[test]
    fn dns_types_are_named() {
        assert_eq!(dns_type(16), "TXT");
        assert_eq!(dns_type(28), "AAAA");
        assert_eq!(dns_type(99), "type 99");
    }

    #[test]
    fn relative_delays_are_converted_to_ms() {
        assert_eq!(relative_delay_ms(-10_000), Some(1));
        assert_eq!(relative_delay_ms(-600_000 * 10_000), Some(600_000));
        assert_eq!(relative_delay_ms(-1), Some(0));
    }

    #[test]
    fn absolute_and_infinite_delays_pass_through() {
        assert_eq!(relative_delay_ms(0), None);
        assert_eq!(relative_delay_ms(133_000_000_000_000_000), None);
        // NtDelayExecution's encoding of an infinite wait; negating it overflows.
        assert_eq!(relative_delay_ms(i64::MIN), None);
    }

    #[test]
    fn relative_due_round_trips_and_never_overflows() {
        assert_eq!(relative_due(0), -10_000);
        assert_eq!(relative_due(1_000), -10_000_000);
        let longest = relative_delay_ms(i64::MIN + 1).unwrap();
        assert_eq!(relative_delay_ms(relative_due(longest)), Some(longest));
        assert_eq!(relative_due(u64::MAX), -i64::MAX);
    }
}
