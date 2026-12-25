//! Job Object wrapper: resource limits, UI restrictions, and process tracking.

use std::ffi::c_void;

use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS, JOB_OBJECT_UILIMIT_GLOBALATOMS,
    JOB_OBJECT_UILIMIT_HANDLES,
    JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS,
    JOB_OBJECT_UILIMIT_WRITECLIPBOARD, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicAccountingInformation, JobObjectBasicProcessIdList,
    JobObjectBasicUIRestrictions, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject,
};
use windows::Win32::Foundation::{ERROR_MORE_DATA, HANDLE};
use windows::core::{PCWSTR, Result};

use crate::handle::OwnedHandle;

pub struct JobConfig {
    /// Allow the sandboxed program to start child processes.
    pub allow_children: bool,
    /// With `allow_children`: most processes alive in the job at once
    /// (None = no limit). Without it, the limit is always 1.
    pub max_processes: Option<u32>,
    /// Total committed memory limit for all processes in the job, in MB.
    pub memory_limit_mb: Option<usize>,
    /// Cut the job off from windows and global atoms outside it: its
    /// processes can't use window handles that belong to other processes
    /// (no messages to, or poking at, windows outside the sandbox, even on
    /// a shared desktop), and they get their own global atom table (no DDE
    /// or atom tricks with programs outside). Programs outside can still
    /// reach the job's windows, which SecureSandbox Desktop relies on.
    pub isolate_ui: bool,
}

pub struct Job {
    handle: OwnedHandle,
}

/// PIDs `pids()` makes room for on its first try; it grows from there.
const INITIAL_PID_CAPACITY: usize = 256;
/// Upper bound on that growth (a 512 KB buffer), so a runaway job can't
/// make the sandbox allocate without limit.
const MAX_PID_CAPACITY: usize = 64 * 1024;

impl Job {
    pub fn new(cfg: &JobConfig) -> Result<Self> {
        unsafe {
            let handle = OwnedHandle(CreateJobObjectW(None, PCWSTR::null())?);

            let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            // Closing the job handle (i.e. the sandbox exiting or crashing)
            // kills everything inside it.
            let mut flags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
            let process_limit = if cfg.allow_children { cfg.max_processes } else { Some(1) };
            if let Some(n) = process_limit {
                flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
                limits.BasicLimitInformation.ActiveProcessLimit = n.max(1);
            }
            if let Some(mb) = cfg.memory_limit_mb {
                flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                limits.JobMemoryLimit = mb * 1024 * 1024;
            }
            limits.BasicLimitInformation.LimitFlags = flags;
            SetInformationJobObject(
                handle.raw(),
                JobObjectExtendedLimitInformation,
                &limits as *const _ as *const c_void,
                size_of_val(&limits) as u32,
            )?;

            let mut ui_class = JOB_OBJECT_UILIMIT_READCLIPBOARD
                | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
                | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
                | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
                | JOB_OBJECT_UILIMIT_DESKTOP
                | JOB_OBJECT_UILIMIT_EXITWINDOWS;
            if cfg.isolate_ui {
                ui_class |= JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_GLOBALATOMS;
            }
            let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS { UIRestrictionsClass: ui_class };
            SetInformationJobObject(
                handle.raw(),
                JobObjectBasicUIRestrictions,
                &ui as *const _ as *const c_void,
                size_of_val(&ui) as u32,
            )?;

            Ok(Self { handle })
        }
    }

    pub fn assign(&self, process: HANDLE) -> Result<()> {
        unsafe { AssignProcessToJobObject(self.handle.raw(), process) }
    }

    /// Number of processes currently alive in the job.
    pub fn active_processes(&self) -> Result<u32> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        unsafe {
            QueryInformationJobObject(
                Some(self.handle.raw()),
                JobObjectBasicAccountingInformation,
                &mut info as *mut _ as *mut c_void,
                size_of_val(&info) as u32,
                None,
            )?;
        }
        Ok(info.ActiveProcesses)
    }

    /// PIDs of all processes currently in the job, however many there are.
    pub fn pids(&self) -> Result<Vec<u32>> {
        // JOBOBJECT_BASIC_PROCESS_ID_LIST: two u32 counts, then a ULONG_PTR
        // per PID. Built in a usize buffer so the PID array is aligned.
        const HEADER_WORDS: usize = (2 * size_of::<u32>()).div_ceil(size_of::<usize>());
        let mut capacity = INITIAL_PID_CAPACITY;
        loop {
            let mut buf = vec![0usize; HEADER_WORDS + capacity];
            let result = unsafe {
                QueryInformationJobObject(
                    Some(self.handle.raw()),
                    JobObjectBasicProcessIdList,
                    buf.as_mut_ptr() as *mut c_void,
                    (buf.len() * size_of::<usize>()) as u32,
                    None,
                )
            };
            let counts = buf.as_ptr() as *const u32;
            let (assigned, in_list) = unsafe { (*counts as usize, *counts.add(1) as usize) };
            match result {
                Ok(()) => {
                    let in_list = in_list.min(capacity);
                    return Ok(buf[HEADER_WORDS..HEADER_WORDS + in_list].iter().map(|&p| p as u32).collect());
                }
                // More processes than room: grow (with headroom, since more
                // can start between calls) and ask again.
                Err(e) if e.code() == ERROR_MORE_DATA.to_hresult() && capacity < MAX_PID_CAPACITY => {
                    capacity = (assigned + 64).max(capacity * 2).min(MAX_PID_CAPACITY);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// A second handle to this job, for a thread that may outlive this `Job`.
    pub fn duplicate_handle(&self) -> Result<OwnedHandle> {
        use windows::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
        use windows::Win32::System::Threading::GetCurrentProcess;
        let mut out = HANDLE::default();
        unsafe {
            DuplicateHandle(GetCurrentProcess(), self.handle.raw(), GetCurrentProcess(), &mut out, 0, false, DUPLICATE_SAME_ACCESS)?;
        }
        Ok(OwnedHandle(out))
    }

    pub fn terminate(&self, exit_code: u32) -> Result<()> {
        unsafe { TerminateJobObject(self.handle.raw(), exit_code) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// More processes than the first buffer holds must still all be listed.
    #[test]
    fn pids_lists_more_than_the_initial_capacity() {
        let job = Job::new(&JobConfig { allow_children: true, max_processes: None, memory_limit_mb: None, isolate_ui: true }).unwrap();
        let cmd = vec![std::env::var("ComSpec").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".into())];
        let mut expected = Vec::new();
        // Suspended, so they never run; closing the job kills them all.
        let children: Vec<_> = (0..INITIAL_PID_CAPACITY + 20)
            .map(|_| {
                let child = crate::process::spawn_suspended(&cmd, None, None, None, None, None, None, None, Default::default()).unwrap();
                job.assign(child.process.raw()).unwrap();
                expected.push(child.pid);
                child
            })
            .collect();
        let mut got = job.pids().unwrap();
        got.sort_unstable();
        expected.sort_unstable();
        assert_eq!(got, expected);
        job.terminate(0).unwrap();
        drop(children);
    }

    #[test]
    fn process_limit_applies_with_children_allowed() {
        let job = Job::new(&JobConfig { allow_children: true, max_processes: Some(2), memory_limit_mb: None, isolate_ui: true }).unwrap();
        let cmd = vec![std::env::var("ComSpec").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".into())];
        let spawn = || crate::process::spawn_suspended(&cmd, None, None, None, None, None, None, None, Default::default()).unwrap();
        let (a, b, c) = (spawn(), spawn(), spawn());
        job.assign(a.process.raw()).unwrap();
        job.assign(b.process.raw()).unwrap();
        assert!(job.assign(c.process.raw()).is_err(), "a third process got past a limit of 2");
        job.terminate(0).unwrap();
        unsafe {
            let _ = windows::Win32::System::Threading::TerminateProcess(c.process.raw(), 0);
        }
    }
}
