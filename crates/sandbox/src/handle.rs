use windows::Win32::Foundation::{CloseHandle, HANDLE};

/// A Win32 handle that is closed when dropped.
pub struct OwnedHandle(pub HANDLE);

// A kernel handle is a process-wide index, usable from any thread.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}
