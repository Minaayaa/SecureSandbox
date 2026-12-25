//! Turning raw API arguments into readable text.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Formats a SOCKADDR (IPv4 or IPv6) as `ip:port`.
pub unsafe fn sockaddr(p: *const u8, len: i32) -> String {
    if p.is_null() || len < 2 {
        return "?".into();
    }
    let b = unsafe { std::slice::from_raw_parts(p, len as usize) };
    let family = u16::from_ne_bytes([b[0], b[1]]);
    match family {
        2 if b.len() >= 8 => {
            let port = u16::from_be_bytes([b[2], b[3]]);
            format!("{}:{port}", Ipv4Addr::new(b[4], b[5], b[6], b[7]))
        }
        23 if b.len() >= 24 => {
            let port = u16::from_be_bytes([b[2], b[3]]);
            let mut a = [0u8; 16];
            a.copy_from_slice(&b[8..24]);
            let ip = Ipv6Addr::from(a);
            match ip.to_ipv4_mapped() {
                Some(v4) => format!("{v4}:{port}"),
                None => format!("[{ip}]:{port}"),
            }
        }
        f => format!("<address family {f}>"),
    }
}

/// Printable preview of a data buffer: ASCII as-is, other bytes as \xNN.
pub fn preview(data: &[u8], max: usize) -> String {
    let mut out = String::new();
    for &b in data.iter().take(max) {
        match b {
            b'\r' => out.push_str("\\r"),
            b'\n' => out.push_str("\\n"),
            b'\\' => out.push_str("\\\\"),
            0x20..0x7f => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    if data.len() > max {
        out.push_str(&format!("... (+{} bytes)", data.len() - max));
    }
    out
}

pub unsafe fn wide_cstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    while unsafe { *p.add(len) } != 0 && len < 4096 {
        len += 1;
    }
    String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) })
}

pub unsafe fn ansi_cstr(p: *const u8) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { std::ffi::CStr::from_ptr(p as *const i8) }
        .to_string_lossy()
        .into_owned()
}

#[repr(C)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *const u16,
}

#[repr(C)]
pub struct ObjectAttributes {
    pub length: u32,
    pub root_directory: *mut std::ffi::c_void,
    pub object_name: *const UnicodeString,
    pub attributes: u32,
    pub security_descriptor: *mut std::ffi::c_void,
    pub security_qos: *mut std::ffi::c_void,
}

/// The path in an OBJECT_ATTRIBUTES (relative names get a `<rel>\` prefix).
pub unsafe fn object_path(oa: *const ObjectAttributes) -> String {
    if oa.is_null() {
        return "?".into();
    }
    let oa = unsafe { &*oa };
    if oa.object_name.is_null() {
        return "?".into();
    }
    let us = unsafe { &*oa.object_name };
    if us.buffer.is_null() {
        return String::new();
    }
    let name = String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(us.buffer, us.length as usize / 2)
    });
    if oa.root_directory.is_null() {
        name
    } else {
        format!("<rel>\\{name}")
    }
}

pub fn ntstatus(s: i32) -> String {
    match s as u32 {
        0 => "ok".into(),
        0xC000_0022 => "ACCESS_DENIED".into(),
        0xC000_0034 => "NOT_FOUND".into(),
        0xC000_003A => "PATH_NOT_FOUND".into(),
        0xC000_0035 => "ALREADY_EXISTS".into(),
        0xC000_0043 => "SHARING_VIOLATION".into(),
        0xC000_0056 => "DELETE_PENDING".into(),
        s => format!("0x{s:08X}"),
    }
}
