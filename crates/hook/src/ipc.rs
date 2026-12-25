//! Event channel to the sandbox, plus a per-thread re-entrancy guard.

use std::cell::Cell;
use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicIsize, Ordering};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::WriteFile;

static PIPE: AtomicIsize = AtomicIsize::new(0);
static WRITE_LOCK: Mutex<()> = Mutex::new(());

pub fn set_pipe(handle: *mut c_void) {
    PIPE.store(handle as isize, Ordering::SeqCst);
}

/// Sends one event line: `TAG\ttext\n`. Tabs and newlines in the text are
/// escaped so one event is always one line.
pub fn send(tag: &str, text: &str) {
    let pipe = PIPE.load(Ordering::Relaxed);
    if pipe == 0 {
        return;
    }
    let mut line = String::with_capacity(tag.len() + text.len() + 2);
    line.push_str(tag);
    line.push('\t');
    for c in text.chars() {
        match c {
            '\n' => line.push_str("\\n"),
            '\r' => line.push_str("\\r"),
            '\t' => line.push_str("\\t"),
            c => line.push(c),
        }
    }
    line.push('\n');
    let _g = WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut written = 0u32;
    unsafe {
        let _ = WriteFile(
            HANDLE(pipe as *mut c_void),
            Some(line.as_bytes()),
            Some(&mut written),
            None,
        );
    }
}

thread_local! {
    static BUSY: Cell<bool> = const { Cell::new(false) };
}

/// Held while a hook is reporting. A hooked API called from inside another
/// hook (e.g. getaddrinfo calling GetAddrInfoW) passes straight through
/// instead of being reported twice or recursing.
pub struct Guard;

impl Guard {
    pub fn enter() -> Option<Guard> {
        BUSY.try_with(|b| {
            if b.get() {
                None
            } else {
                b.set(true);
                Some(Guard)
            }
        })
        .ok()
        .flatten()
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = BUSY.try_with(|b| b.set(false));
    }
}
