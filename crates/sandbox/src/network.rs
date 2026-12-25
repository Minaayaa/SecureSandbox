//! Watches the TCP/UDP endpoints owned by the sandboxed processes by polling
//! the system connection tables (no admin rights or driver needed).
//!
//! Limits of this approach: very short-lived connections that open and close
//! between two polls can be missed, and it sees *where* the program connects,
//! not the bytes it sends. DNS lookups also do not show up here, because
//! Windows resolves names in the DNS Client service, not in the program.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
    MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Endpoint {
    pub pid: u32,
    pub proto: Proto,
    pub local: SocketAddr,
    /// None for UDP (connectionless) and listening TCP sockets.
    pub remote: Option<SocketAddr>,
}

#[derive(Debug)]
pub enum NetEvent {
    Opened { ep: Endpoint, state: &'static str },
    StateChanged { ep: Endpoint, from: &'static str, to: &'static str },
    Closed { ep: Endpoint, last_state: &'static str },
}

#[derive(Default)]
pub struct NetMonitor {
    current: HashMap<Endpoint, &'static str>,
    /// Every remote address ever contacted, for the summary.
    pub remotes: HashSet<SocketAddr>,
}

impl NetMonitor {
    pub fn poll(&mut self, pids: &[u32]) -> Vec<NetEvent> {
        let pids: HashSet<u32> = pids.iter().copied().collect();
        let mut now: HashMap<Endpoint, &'static str> = HashMap::new();
        for (ep, state) in snapshot() {
            if pids.contains(&ep.pid) {
                now.insert(ep, state);
            }
        }

        let mut events = Vec::new();
        for (ep, &state) in &now {
            match self.current.get(ep) {
                None => {
                    if let Some(r) = ep.remote {
                        self.remotes.insert(r);
                    }
                    events.push(NetEvent::Opened { ep: *ep, state });
                }
                Some(&old) if old != state => {
                    events.push(NetEvent::StateChanged { ep: *ep, from: old, to: state })
                }
                _ => {}
            }
        }
        for (ep, &state) in &self.current {
            if !now.contains_key(ep) {
                events.push(NetEvent::Closed { ep: *ep, last_state: state });
            }
        }
        self.current = now;
        events
    }
}

fn tcp_state(s: u32) -> &'static str {
    match s {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn port(p: u32) -> u16 {
    u16::from_be(p as u16)
}

fn v4(addr: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(addr.to_ne_bytes()))
}

/// Calls one of the GetExtended*Table functions with a growing buffer.
fn fetch(call: impl Fn(Option<*mut c_void>, &mut u32) -> u32) -> Option<Vec<u64>> {
    let mut size = 0u32;
    let _ = call(None, &mut size);
    for _ in 0..4 {
        // u64 elements keep the buffer 8-byte aligned for the row structs.
        let mut buf = vec![0u64; (size as usize).div_ceil(8) + 1];
        size = (buf.len() * 8) as u32;
        match call(Some(buf.as_mut_ptr() as *mut c_void), &mut size) {
            0 => return Some(buf),
            e if e == ERROR_INSUFFICIENT_BUFFER.0 => continue,
            _ => return None,
        }
    }
    None
}

/// Reads `T`'s row array from a MIB_*TABLE buffer (a u32 count, then rows).
unsafe fn rows<'a, Table, Row>(buf: &'a [u64], table: impl Fn(&Table) -> *const Row) -> &'a [Row] {
    unsafe {
        let t = &*(buf.as_ptr() as *const Table);
        let count = *(buf.as_ptr() as *const u32) as usize;
        std::slice::from_raw_parts(table(t), count)
    }
}

/// All TCP and UDP endpoints on the system, with their owning PID.
fn snapshot() -> Vec<(Endpoint, &'static str)> {
    let mut out = Vec::new();
    unsafe {
        if let Some(buf) = fetch(|p, s| {
            GetExtendedTcpTable(p, s, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
        }) {
            for r in rows::<MIB_TCPTABLE_OWNER_PID, MIB_TCPROW_OWNER_PID>(&buf, |t| t.table.as_ptr()) {
                let state = tcp_state(r.dwState);
                out.push((
                    Endpoint {
                        pid: r.dwOwningPid,
                        proto: Proto::Tcp,
                        local: SocketAddr::new(v4(r.dwLocalAddr), port(r.dwLocalPort)),
                        remote: (state != "LISTEN")
                            .then(|| SocketAddr::new(v4(r.dwRemoteAddr), port(r.dwRemotePort))),
                    },
                    state,
                ));
            }
        }
        if let Some(buf) = fetch(|p, s| {
            GetExtendedTcpTable(p, s, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
        }) {
            for r in rows::<MIB_TCP6TABLE_OWNER_PID, MIB_TCP6ROW_OWNER_PID>(&buf, |t| t.table.as_ptr()) {
                let state = tcp_state(r.dwState);
                let local = IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr));
                let remote = IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr));
                out.push((
                    Endpoint {
                        pid: r.dwOwningPid,
                        proto: Proto::Tcp,
                        local: SocketAddr::new(local, port(r.dwLocalPort)),
                        remote: (state != "LISTEN")
                            .then(|| SocketAddr::new(remote, port(r.dwRemotePort))),
                    },
                    state,
                ));
            }
        }
        if let Some(buf) = fetch(|p, s| {
            GetExtendedUdpTable(p, s, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
        }) {
            for r in rows::<MIB_UDPTABLE_OWNER_PID, MIB_UDPROW_OWNER_PID>(&buf, |t| t.table.as_ptr()) {
                out.push((
                    Endpoint {
                        pid: r.dwOwningPid,
                        proto: Proto::Udp,
                        local: SocketAddr::new(v4(r.dwLocalAddr), port(r.dwLocalPort)),
                        remote: None,
                    },
                    "BOUND",
                ));
            }
        }
        if let Some(buf) = fetch(|p, s| {
            GetExtendedUdpTable(p, s, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
        }) {
            for r in rows::<MIB_UDP6TABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID>(&buf, |t| t.table.as_ptr()) {
                out.push((
                    Endpoint {
                        pid: r.dwOwningPid,
                        proto: Proto::Udp,
                        local: SocketAddr::new(
                            IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                            port(r.dwLocalPort),
                        ),
                        remote: None,
                    },
                    "BOUND",
                ));
            }
        }
    }
    out
}
