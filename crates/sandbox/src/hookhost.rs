//! The sandbox's side of the hook DLL: injects it into the first process
//! and into every child process a hooked process starts, and reads each
//! process's event pipe on a thread of its own.
//!
//! A child arrives like this: the parent's hook (on CreateProcessInternalW)
//! starts it suspended and writes `CHILD\t<pid>` to its pipe, then waits on
//! an event. The parent's reader thread here checks that pid really is a
//! process in the sandbox's job, injects the DLL into it (measuring the
//! trampolines from outside, as for the first process), starts a reader for
//! the child's own pipe, and signals the event so the parent lets the child
//! run. Grandchildren go the same way through the child's reader.
//!
//! Everything read from a pipe is written by code inside the sandboxed
//! program and is treated as untrusted: lines are length-capped, a `CHILD`
//! pid is checked against the job before anything is done with it, and
//! the DLL never reports its own memory (see `inject`).

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::JobObjects::IsProcessInJob;
use windows::Win32::System::Threading::{
    CreateEventW, OpenProcess, PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_QUERY_INFORMATION,
    PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE, SetEvent,
};
use windows::core::{BOOL, PCWSTR};

use crate::handle::OwnedHandle;
use crate::inject;
use crate::job::Job;

/// Longest hook event line kept, in bytes; anything past it is dropped.
/// The program can write to its event pipe itself, so a line is not
/// trusted to ever end.
const MAX_EVENT_LINE: usize = 16 * 1024;

/// Most messages handed to the main loop per `drain`, so a program
/// flooding its pipe can't keep the loop from doing anything else.
const MAX_DRAIN: usize = 10_000;

pub enum HookMsg {
    /// An event line from a process's hook DLL.
    Event { pid: u32, tag: String, text: String },
    /// Hooks are now in `pid`, a child that `parent` started (held
    /// suspended until now). `trampolines` were measured by the sandbox.
    ChildHooked { pid: u32, parent: u32, trampolines: Vec<(usize, usize)> },
    /// `parent` started `child`, but the hooks couldn't be injected into it.
    ChildFailed { parent: u32, child: u32, error: String },
    /// A `CHILD` message that doesn't name a new process in the sandbox:
    /// the program writing to its own event pipe.
    Forged { pid: u32, text: String },
}

#[derive(Clone)]
struct Host {
    dll: Arc<PathBuf>,
    accelerate: bool,
    sleep_cap_ms: u64,
    /// Our own handle to the job, for checking a reported child is in it.
    job: Arc<OwnedHandle>,
    tx: Sender<HookMsg>,
    hooked: Arc<Mutex<HashSet<u32>>>,
    readers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

/// Events from every hooked process in the sandbox.
pub struct HookEvents {
    host: Host,
    rx: Receiver<HookMsg>,
}

/// Injects the hook DLL into the (suspended) first process. Returns its
/// events and the trampoline regions the injection created in it.
pub fn start(
    job: &Job,
    process: HANDLE,
    pid: u32,
    accelerate: bool,
    sleep_cap_ms: u64,
) -> Result<(HookEvents, Vec<(usize, usize)>), String> {
    let dll = std::env::current_exe().map_err(|e| e.to_string())?.with_file_name(inject::DLL_NAME);
    if !dll.exists() {
        return Err(format!("{} not found (build the whole workspace)", dll.display()));
    }
    let (tx, rx) = mpsc::channel();
    let host = Host {
        dll: Arc::new(dll),
        accelerate,
        sleep_cap_ms,
        job: Arc::new(job.duplicate_handle().map_err(|e| format!("duplicating the job handle: {e}"))?),
        tx,
        hooked: Arc::default(),
        readers: Arc::default(),
    };
    let trampolines = host.attach(pid, process)?;
    Ok((HookEvents { host, rx }, trampolines))
}

impl Host {
    /// Injects into `process` and starts reading its events.
    fn attach(&self, pid: u32, process: HANDLE) -> Result<Vec<(usize, usize)>, String> {
        // Auto-reset; the DLL waits on it after reporting a child.
        let ack = unsafe { CreateEventW(None, false, false, PCWSTR::null()) }
            .map(OwnedHandle)
            .map_err(|e| format!("CreateEvent: {e}"))?;
        let injected = inject::inject(process, &self.dll, self.accelerate, self.sleep_cap_ms, ack.raw())?;
        self.hooked.lock().unwrap_or_else(|e| e.into_inner()).insert(pid);
        let host = self.clone();
        let reader = std::thread::spawn(move || host.read_events(pid, injected.pipe, ack));
        self.readers.lock().unwrap_or_else(|e| e.into_inner()).push(reader);
        Ok(injected.trampolines)
    }

    fn read_events(&self, pid: u32, pipe: File, ack: OwnedHandle) {
        let mut pipe = BufReader::new(pipe);
        while let Some(line) = read_event_line(&mut pipe, MAX_EVENT_LINE) {
            let (tag, text) = line.split_once('\t').unwrap_or(("HOOK", line.as_str()));
            if tag == "CHILD" {
                self.child_started(pid, text);
                // Always: the parent is waiting, whatever happened.
                unsafe {
                    let _ = SetEvent(ack.raw());
                }
                continue;
            }
            if self.tx.send(HookMsg::Event { pid, tag: tag.to_string(), text: text.to_string() }).is_err() {
                break;
            }
        }
    }

    fn child_started(&self, parent: u32, text: &str) {
        let forged = |why: &str| {
            let _ = self.tx.send(HookMsg::Forged { pid: parent, text: format!("CHILD {text} ({why})") });
        };
        let Ok(child) = text.trim().parse::<u32>() else {
            return forged("not a process id");
        };
        if self.hooked.lock().unwrap_or_else(|e| e.into_inner()).contains(&child) {
            return forged("that process is already hooked");
        }
        let access = PROCESS_CREATE_THREAD
            | PROCESS_VM_OPERATION
            | PROCESS_VM_READ
            | PROCESS_VM_WRITE
            | PROCESS_QUERY_INFORMATION
            | PROCESS_DUP_HANDLE;
        let process = match unsafe { OpenProcess(access, false, child) } {
            Ok(h) => OwnedHandle(h),
            Err(e) => {
                let _ = self.tx.send(HookMsg::ChildFailed { parent, child, error: format!("can't open it: {e}") });
                return;
            }
        };
        let mut in_job = BOOL(0);
        let checked = unsafe { IsProcessInJob(process.raw(), Some(self.job.raw()), &mut in_job) };
        if checked.is_err() || !in_job.as_bool() {
            return forged("that process isn't in the sandbox");
        }
        let _ = self.tx.send(match self.attach(child, process.raw()) {
            Ok(trampolines) => HookMsg::ChildHooked { pid: child, parent, trampolines },
            Err(error) => HookMsg::ChildFailed { parent, child, error },
        });
    }
}

impl HookEvents {
    /// Messages that have arrived so far (at most `MAX_DRAIN`).
    pub fn drain(&self) -> Vec<HookMsg> {
        self.rx.try_iter().take(MAX_DRAIN).collect()
    }

    /// Processes the hooks were injected into.
    pub fn hooked(&self) -> HashSet<u32> {
        self.host.hooked.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Waits for every pipe to close (they all do once the sandboxed
    /// processes are gone) and returns what's left.
    pub fn finish(self) -> Vec<HookMsg> {
        loop {
            let readers = std::mem::take(&mut *self.host.readers.lock().unwrap_or_else(|e| e.into_inner()));
            if readers.is_empty() {
                break;
            }
            for r in readers {
                let _ = r.join();
            }
        }
        self.rx.try_iter().collect()
    }
}

/// Reads one `\n`-terminated line of at most `max` bytes (the rest of a
/// longer line is skipped and marked), decoding invalid UTF-8 lossily
/// instead of failing, so neither can stop the event stream. None at EOF.
fn read_event_line(r: &mut impl BufRead, max: usize) -> Option<String> {
    let mut buf = Vec::new();
    let n = r.by_ref().take(max as u64).read_until(b'\n', &mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let mut truncated = false;
    if buf.last() != Some(&b'\n') && buf.len() >= max {
        // Skip to the end of this line without holding on to it.
        truncated = true;
        loop {
            let chunk = r.fill_buf().ok()?;
            if chunk.is_empty() {
                break;
            }
            match chunk.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    r.consume(i + 1);
                    break;
                }
                None => {
                    let len = chunk.len();
                    r.consume(len);
                }
            }
        }
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    let mut line = String::from_utf8_lossy(&buf).into_owned();
    if truncated {
        line.push_str(" ... (line too long, rest dropped)");
    }
    Some(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(input: &[u8], max: usize) -> Vec<String> {
        let mut r = BufReader::with_capacity(8, input);
        std::iter::from_fn(|| read_event_line(&mut r, max)).collect()
    }

    #[test]
    fn event_lines_are_split_and_trimmed() {
        assert_eq!(lines(b"DNS\ta\nCONN\tb\r\nlast", 64), ["DNS\ta", "CONN\tb", "last"]);
        assert!(lines(b"", 64).is_empty());
    }

    #[test]
    fn overlong_event_lines_are_cut_and_the_stream_continues() {
        let mut input = vec![b'x'; 1000];
        input.extend_from_slice(b"\nDNS\tnext\n");
        let got = lines(&input, 16);
        assert_eq!(got.len(), 2);
        assert!(got[0].starts_with(&"x".repeat(16)) && got[0].ends_with("(line too long, rest dropped)"));
        assert_eq!(got[1], "DNS\tnext");
    }

    #[test]
    fn invalid_utf8_does_not_end_the_stream() {
        assert_eq!(lines(b"FILE\t\xff\xfe\nDNS\tok\n", 64), ["FILE\t\u{fffd}\u{fffd}", "DNS\tok"]);
    }
}
