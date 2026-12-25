//! sandbox_hook.dll: injected into the sandboxed program by the sandbox
//! before the program's first instruction runs. It hooks networking, file
//! and timing APIs and reports every call over a pipe the sandbox handed it.
//!
//! The DLL has no DllMain logic. The sandbox calls `sandbox_init` with a
//! remote thread, passing a pointer to a small `SandboxConfig` it wrote
//! into this process (see `crates/sandbox/src/inject.rs`, which must agree
//! on this struct's layout). No named objects or environment variables are
//! involved, so there's nothing for the program to find by name.

mod fmt;
mod hide;
mod hooks;
mod ipc;

use std::ffi::c_void;

/// Must match `inject::SandboxConfig` field-for-field. The 64-bit sandbox
/// writes it for both the 64-bit and the 32-bit build of this DLL, so it
/// uses only fixed-size fields, explicitly padded: 32 bytes either way.
/// Handle values always fit in 32 bits, so they travel as u64.
#[repr(C)]
struct SandboxConfig {
    /// Handle value of the event pipe's write end, already duplicated into
    /// this process.
    pipe: u64,
    /// See `hooks::configure_sleep`.
    sleep_cap_ms: u64,
    /// Handle value of an event, already duplicated into this process,
    /// that the sandbox signals once it has injected a child process this
    /// one started (0 = don't hold children for injection).
    child_ack_event: u64,
    accel_enabled: u32,
    _pad: u32,
}

const _: () = assert!(size_of::<SandboxConfig>() == 32);

/// Entry point called by the sandbox (as a thread start routine).
/// `config` points at a `SandboxConfig` the sandbox wrote into this
/// process's memory; it's left allocated for the process's lifetime.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn sandbox_init(config: *mut c_void) -> u32 {
    let cfg = unsafe { &*(config as *const SandboxConfig) };
    ipc::set_pipe(cfg.pipe as usize as *mut c_void);
    hooks::configure_sleep(cfg.accel_enabled != 0, cfg.sleep_cap_ms);
    hooks::configure_children(cfg.child_ack_event as usize);

    // Hide before installing hooks, so the window where a self-check in
    // the program could see this module is as short as possible.
    let hide_result = hide::hide_self();

    // The hooking library allocates executable trampolines next to the
    // hooked modules. The sandbox finds them itself, by comparing this
    // process's memory map before and after this call, rather than taking
    // our word for it over the pipe: the program can write to that pipe
    // too, and could otherwise get its own unpacked code labelled as ours.
    let (installed, sites, failed) = hooks::install();
    let mut msg = format!("{installed} hooks installed ({sites} code locations)");
    if !failed.is_empty() {
        msg.push_str(&format!(", failed: {}", failed.join(", ")));
    }
    match hide_result {
        Ok(()) => msg.push_str("; hidden from module enumeration"),
        Err(e) => msg.push_str(&format!("; hide failed: {e}")),
    }
    if cfg.accel_enabled != 0 {
        msg.push_str(&format!("; sleep acceleration on (cap {}ms)", cfg.sleep_cap_ms));
    }
    ipc::send("INFO", &msg);
    0
}
