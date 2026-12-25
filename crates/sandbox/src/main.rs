//! SecureSandbox: runs a program inside a Job Object with a restricted,
//! low-integrity token, and reports the network endpoints it opens and the
//! URLs / IP addresses that appear in its memory.

mod appcontainer;
mod desktop;
mod env;
mod handle;
mod hookhost;
mod inject;
mod inspect;
mod job;
mod memanalysis;
mod memory;
mod network;
mod process;
mod report;
mod token;

use std::collections::{BTreeSet, HashSet};
use std::io::BufRead;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;
use std::sync::mpsc::{self, Receiver};

use hookhost::HookMsg;
use std::time::{Duration, Instant};

use clap::Parser;

use job::{Job, JobConfig};
use memory::MemoryScanner;
use network::{NetEvent, NetMonitor, Proto};

#[derive(Parser)]
#[command(about = "Run a program in a restricted sandbox and watch what it does")]
struct Args {
    /// Run with your normal user token instead of a restricted low-integrity one.
    #[arg(long, conflicts_with_all = ["appcontainer", "no_network"])]
    no_restrict: bool,

    /// Also confine reads and network: run inside a fresh AppContainer, so
    /// the program can't read your files (only system folders and its own
    /// executable and DLLs, which get a temporary grant) and can only make
    /// outbound internet connections. See also --no-network.
    #[arg(long)]
    appcontainer: bool,

    /// Run inside an AppContainer with no network access at all, local
    /// network and loopback included (implies --appcontainer).
    #[arg(long)]
    no_network: bool,

    /// With --appcontainer or --no-network: also let the program read this
    /// file where it is, such as the DLL rundll32.exe loads (which also
    /// brings the DLLs next to it). Repeatable. The grant is taken back when
    /// the run ends. cmd.exe can't run a batch file this way (it needs every
    /// folder on the path); use --copy-in for scripts.
    #[arg(long = "grant-read", value_name = "PATH")]
    grant_read: Vec<PathBuf>,

    /// With --appcontainer or --no-network: copy this file (a script, say)
    /// into the container's Temp folder and run that copy instead: every
    /// command argument containing PATH exactly as written gets the copy's
    /// path. Your original stays out of reach. Repeatable.
    #[arg(long = "copy-in", value_name = "PATH")]
    copy_in: Vec<PathBuf>,

    /// Turn off the extra lockdown that is on by default: process
    /// mitigations (no fonts from outside the Windows Fonts folder, no
    /// legacy extension-point DLLs, no DLLs from network shares, and,
    /// without --allow-children, no child processes at all) and the job's
    /// window-handle and global-atom isolation. For a program that won't
    /// run with them.
    #[arg(long)]
    no_hardening: bool,

    /// Allow the program to start child processes (they join the sandbox).
    #[arg(long)]
    allow_children: bool,

    /// With --allow-children: the most processes that can be alive in the
    /// sandbox at once; starting more fails (0 = no limit). Stops a fork
    /// bomb from swamping the machine.
    #[arg(long, default_value_t = 64)]
    max_processes: u32,

    /// Memory limit for the whole sandbox in MB (0 = no limit).
    #[arg(long, default_value_t = 1024)]
    memory_mb: usize,

    /// Kill the program after this many seconds.
    #[arg(long)]
    timeout: Option<u64>,

    /// How often to scan process memory, in milliseconds.
    #[arg(long, default_value_t = 1000)]
    scan_interval_ms: u64,

    /// Print a grouped overview of the memory findings every this many
    /// seconds while the program runs, when something new turned up (0 = off).
    #[arg(long, default_value_t = 10)]
    mem_digest_secs: u64,

    /// How often to poll the connection tables, in milliseconds.
    #[arg(long, default_value_t = 100)]
    net_interval_ms: u64,

    /// Don't scan process memory.
    #[arg(long)]
    no_memory_scan: bool,

    /// Don't inject the hook DLL (no DNS / connect / send / file-write reports).
    #[arg(long)]
    no_hooks: bool,

    /// Shorten long Sleep/SleepEx/direct NtDelayExecution calls, so a
    /// program that waits out a sandbox (e.g. Sleep(600000)) finishes
    /// quickly. Its own GetTickCount/QueryPerformanceCounter reads still
    /// show the full time it asked to wait, so it can't tell.
    #[arg(long)]
    accelerate_sleeps: bool,

    /// With --accelerate-sleeps: the most real time, in ms, any single
    /// sleep call is allowed to actually block for.
    #[arg(long, default_value_t = 1000)]
    sleep_cap_ms: u64,

    /// Make the program's recorded parent process explorer.exe instead of
    /// this sandbox, defeating the common "my parent isn't explorer, I'm
    /// being run by an analysis tool" check. EXPERIMENTAL: on this build,
    /// this reliably makes the target fail at its own startup with
    /// STATUS_DLL_INIT_FAILED (0xC0000142) instead — a documented
    /// fragility of PPID spoofing combined with launching suspended, not
    /// something fixed on the sandbox's side. Verify it actually works
    /// before relying on it; --no-hooks is unaffected either way.
    #[arg(long)]
    spoof_parent: bool,

    /// Read inspection commands (pause, threads, maps, dump, ...) from
    /// stdin while the program runs; type `help` for the list. The program
    /// then gets empty input (its output still shows), unless --spoof-parent
    /// is also used, in which case it shares the console.
    #[arg(long)]
    inspect: bool,

    /// Freeze the program before its first instruction (hooks are already
    /// in place) so it can be inspected; `resume` lets it run. Implies --inspect.
    #[arg(long)]
    pause_at_start: bool,

    /// Start the program on its own hidden Windows desktop with this name
    /// (letters, digits, - _ .). Its windows are then invisible to you and
    /// it can't see, screenshot, keylog or send input to your real desktop.
    /// SecureSandbox Desktop shows such a desktop's windows and passes input on.
    #[arg(long, value_name = "NAME")]
    desktop: Option<String>,

    /// Pass your full environment to the program (may leak API keys and tokens).
    #[arg(long)]
    inherit_env: bool,

    /// Add an environment variable for the program (repeatable).
    #[arg(long = "env", value_name = "KEY=VALUE", value_parser = env::parse_pair)]
    extra_env: Vec<(String, String)>,

    /// Where to write the HTML timeline report (default: sandbox-report-<pid>.html
    /// in the current directory).
    #[arg(long)]
    report: Option<PathBuf>,

    /// Don't write an HTML report.
    #[arg(long)]
    no_report: bool,

    /// The program to run, followed by its arguments.
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

fn start_time() -> Instant {
    static START: OnceLock<Instant> = OnceLock::new();
    *START.get_or_init(Instant::now)
}

macro_rules! log {
    ($tag:expr, $($arg:tt)*) => {
        eprintln!("[{:>7.3}s] {:<5} {}", start_time().elapsed().as_secs_f64(), $tag, format!($($arg)*))
    };
}

/// Same as `log!`, but also records the event (with its timestamp) into a
/// `report::Timeline` for the HTML report.
macro_rules! tlog {
    ($timeline:expr, $tag:expr, $($arg:tt)*) => {{
        let t = start_time().elapsed().as_secs_f64();
        let msg = format!($($arg)*);
        eprintln!("[{:>7.3}s] {:<5} {}", t, $tag, msg);
        $timeline.push(t, $tag, msg);
    }};
}

fn main() -> ExitCode {
    start_time();
    let args = Args::parse();
    match run(&args) {
        Ok(code) => ExitCode::from(code.min(255) as u8),
        Err(e) => {
            log!("ERROR", "{e}");
            ExitCode::from(1)
        }
    }
}

fn run(args: &Args) -> windows::core::Result<u32> {
    let job = Job::new(&JobConfig {
        allow_children: args.allow_children,
        max_processes: (args.max_processes > 0).then_some(args.max_processes),
        memory_limit_mb: (args.memory_mb > 0).then_some(args.memory_mb),
        isolate_ui: !args.no_hardening,
    })?;

    // Dropped (profile deleted, file grants taken back) after run_child,
    // once everything in the sandbox has exited.
    let container = if args.appcontainer || args.no_network {
        let mut c = appcontainer::AppContainer::create(!args.no_network).map_err(|e| windows::core::Error::new(windows::Win32::Foundation::E_FAIL, e))?;
        let mut grant = Vec::new();
        if !args.no_hooks {
            let exe = std::env::current_exe().map_err(windows::core::Error::from)?;
            grant.push(exe.with_file_name(inject::DLL_NAME));
            // For a 32-bit program (or 32-bit child), if it was built.
            let dll32 = exe.with_file_name(inject::DLL32_NAME);
            if dll32.exists() {
                grant.push(dll32);
            }
        }
        for problem in c.grant_program(&args.command[0], &grant) {
            log!("WARN", "AppContainer access grant: {problem}");
        }
        for problem in c.grant_files(&args.grant_read) {
            log!("WARN", "AppContainer access grant: {problem}");
        }
        // cscript.exe and wscript.exe refuse to start ("loading your
        // settings failed") unless they can read their settings key, which
        // holds nothing private. Granted on every run, since a script or
        // program may start them as a child.
        if let Err(e) = c.grant_registry_read(r"Software\Microsoft\Windows Script Host\Settings") {
            log!("WARN", "AppContainer access grant: {e}");
        }
        Some(c)
    } else {
        if !args.grant_read.is_empty() || !args.copy_in.is_empty() {
            log!("WARN", "--grant-read and --copy-in only apply with --appcontainer or --no-network; ignored");
        }
        None
    };

    // The command as it is started: --copy-in paths point at the copies.
    let mut command = args.command.clone();
    if let Some(c) = &container {
        for path in &args.copy_in {
            match c.copy_in(path) {
                Ok(copy) => {
                    let (from, to) = (path.to_string_lossy(), copy.to_string_lossy());
                    let mut used = false;
                    for arg in &mut command {
                        if arg.contains(&*from) {
                            *arg = arg.replace(&*from, &to);
                            used = true;
                        }
                    }
                    if used {
                        log!("INFO", "copied {from} into the container as {to}");
                    } else {
                        log!("WARN", "--copy-in {from}: no command argument contains that path, so the copy isn't used");
                    }
                }
                Err(e) => log!("WARN", "{e}"),
            }
        }
    }

    // An AppContainer process gets its own (Low integrity) token from
    // Windows; otherwise the program runs with our restricted copy.
    let token = if args.no_restrict || container.is_some() {
        None
    } else {
        Some(token::create_low_integrity_token()?)
    };

    let environment = (!args.inherit_env).then(|| {
        env::build(&env::EnvOptions {
            low_integrity: !args.no_restrict,
            temp_dir: container.as_ref().and_then(|c| c.temp_dir()),
            extra: args.extra_env.clone(),
        })
    });
    let env_block = environment.as_ref().map(|e| env::to_block(&e.vars));

    let code = run_child(args, &command, &job, token.as_ref().map(|t| t.raw()), env_block.as_deref(), container.as_ref());
    drop(container);

    if let Some(dir) = environment.and_then(|e| e.temp_to_clean) {
        let _ = std::fs::remove_dir_all(dir);
    }
    code
}

fn run_child(
    args: &Args,
    command: &[String],
    job: &Job,
    token: Option<windows::Win32::Foundation::HANDLE>,
    env_block: Option<&[u16]>,
    container: Option<&appcontainer::AppContainer>,
) -> windows::core::Result<u32> {
    let integrity = match container {
        Some(c) if c.network => "LOW, AppContainer (no file access, outbound internet only)",
        Some(_) => "LOW, AppContainer (no file access, no network)",
        None if args.no_restrict => "normal",
        None => "LOW",
    };
    let mut timeline = report::Timeline::default();
    let parent_handle = if args.spoof_parent {
        match process::find_process_by_name("explorer.exe").and_then(|pid| process::open_for_parent_spoofing(pid).ok())
        {
            Some(h) => Some(h),
            None => {
                tlog!(timeline, "ERROR", "--spoof-parent: couldn't open explorer.exe, continuing without it");
                None
            }
        }
    } else {
        None
    };
    let parent_handle_used = parent_handle.is_some();
    let caps = container.map(|c| c.security_capabilities());
    // With --inspect, the sandbox's stdin carries commands, so the program
    // gets empty input instead of competing for it.
    let stdio = if (args.inspect || args.pause_at_start) && !parent_handle_used {
        Some(process::ChildStdio::isolated_input()?)
    } else {
        None
    };
    // Kept open for the whole run: the desktop disappears with its last handle.
    let hidden_desktop = match &args.desktop {
        Some(name) => Some(desktop::HiddenDesktop::create(name)?),
        None => None,
    };
    let child = process::spawn_suspended(
        command,
        token,
        env_block,
        parent_handle.as_ref().map(|h| h.raw()),
        caps.as_ref(),
        stdio.as_ref(),
        hidden_desktop.as_ref().map(|d| d.spec()).as_deref(),
        container.and_then(|c| c.temp_dir()).as_deref(),
        process::Hardening { mitigations: !args.no_hardening, no_child_processes: !args.no_hardening && !args.allow_children },
    )?;
    drop(stdio);
    drop(parent_handle);
    let kill = || unsafe {
        let _ = windows::Win32::System::Threading::TerminateProcess(child.process.raw(), 1);
    };
    if let Err(e) = job.assign(child.process.raw()) {
        kill();
        return Err(e);
    }

    let events = if args.no_hooks {
        None
    } else {
        match hookhost::start(job, child.process.raw(), child.pid, args.accelerate_sleeps, args.sleep_cap_ms) {
            Ok((events, trampolines)) => {
                for (base, size) in trampolines {
                    inspect::note_sandbox_region(child.pid, base, size, "sandbox hook trampolines");
                    tlog!(timeline, "OWN", "pid {} hook trampolines at 0x{base:X}, {size} bytes", child.pid);
                }
                Some(events)
            }
            Err(e) => {
                kill();
                tlog!(timeline, "ERROR", "hook injection failed: {e} (use --no-hooks to run without it)");
                if parent_handle_used && e.contains("0xC0000142") {
                    tlog!(
                        timeline,
                        "ERROR",
                        "0xC0000142 = STATUS_DLL_INIT_FAILED: --spoof-parent to explorer.exe appears to break \
                         CreateRemoteThread-based DLL loading into a suspended process on this Windows build. \
                         Try again without --spoof-parent."
                    );
                }
                write_report(args, &timeline, child.pid, 1, "n/a");
                return Ok(1);
            }
        }
    };
    let hooks_label = match (events.is_some(), args.accelerate_sleeps) {
        (true, true) => format!("on (sleep accel, cap {}ms)", args.sleep_cap_ms),
        (true, false) => "on".to_string(),
        (false, _) => "off".to_string(),
    };
    tlog!(
        timeline,
        "START",
        "pid {} {} | integrity: {} | desktop: {} | env: {} | hooks: {} | parent: {} | children: {} | hardening: {} | memory limit: {}",
        child.pid,
        args.command.join(" "),
        integrity,
        match &args.desktop {
            Some(name) => format!("hidden ({name})"),
            None => "yours".to_string(),
        },
        if args.inherit_env { "INHERITED" } else { "clean" },
        hooks_label,
        if parent_handle_used { "explorer.exe (spoofed)" } else { "sandbox (real)" },
        match (args.allow_children, args.max_processes) {
            (false, _) => "blocked".to_string(),
            (true, 0) => "allowed (no limit)".to_string(),
            (true, n) => format!("allowed (max {n} processes)"),
        },
        if args.no_hardening { "OFF" } else { "on" },
        if args.memory_mb > 0 { format!("{} MB", args.memory_mb) } else { "none".into() },
    );

    let mut scanner = MemoryScanner::new();
    let mut net = NetMonitor::default();
    let mut known_pids: HashSet<u32> = HashSet::from([child.pid]);
    let mut seen = HookSummary::default();
    let mut analysis = memanalysis::MemAnalysis::default();

    // Scan once while suspended: catches strings baked into the executable.
    if !args.no_memory_scan {
        let act = memanalysis::Activity { looked_up: &seen.dns, contacted: &BTreeSet::new() };
        report_memory(&mut scanner, &mut analysis, &act, &[child.pid], &mut timeline);
    }

    let inspecting = args.inspect || args.pause_at_start;
    let mut inspector = inspect::Inspector::new(child.pid);
    let commands = inspecting.then(start_command_reader);
    if args.pause_at_start {
        if let Err(e) = inspector.pause(child.pid) {
            tlog!(timeline, "ERROR", "--pause-at-start: couldn't pause pid {}: {e}", child.pid);
        }
    }
    child.resume();
    if inspecting {
        log!(
            "INSP",
            "{}type `help` for inspection commands",
            if inspector.is_paused() { "program is paused at its first instruction; `resume` lets it run. " } else { "" }
        );
    }

    let deadline = args.timeout.map(|s| Instant::now() + Duration::from_secs(s));
    let net_every = Duration::from_millis(args.net_interval_ms.max(10));
    let scan_every = Duration::from_millis(args.scan_interval_ms.max(100));
    let mut last_scan = Instant::now();
    let digest_every = (args.mem_digest_secs > 0).then(|| Duration::from_secs(args.mem_digest_secs));
    let mut last_digest = Instant::now();

    // Last good list of the sandbox's processes. If listing them fails,
    // monitoring keeps going with this instead of silently watching nothing.
    let mut pids: Vec<u32> = vec![child.pid];
    let mut pid_list_failing = false;
    loop {
        match job.pids() {
            Ok(now) => {
                if pid_list_failing {
                    tlog!(timeline, "PROC", "listing the sandbox's processes works again");
                    pid_list_failing = false;
                }
                pids = now;
            }
            Err(e) if !pid_list_failing => {
                tlog!(timeline, "ERROR", "couldn't list the sandbox's processes ({e}); still watching the last known ones");
                pid_list_failing = true;
            }
            Err(_) => {}
        }
        for &pid in &pids {
            if known_pids.insert(pid) {
                let path = process::image_path(pid).unwrap_or_else(|| "?".into());
                tlog!(timeline, "PROC", "child process started: pid {pid} {path}");
            }
        }

        if let Some(hooks) = &events {
            for msg in hooks.drain() {
                handle_hook_msg(msg, &mut seen, &mut timeline);
            }
        }

        for ev in net.poll(&pids) {
            report_net(&ev, &mut timeline);
        }

        // Inspection commands; the commands themselves go into the report
        // timeline, so it shows when the program was paused or poked at.
        if let Some(commands) = &commands {
            for line in commands.try_iter() {
                if line.trim().is_empty() {
                    continue;
                }
                tlog!(timeline, "INSP", "> {}", line.trim());
                for out in inspector.run(&line, job) {
                    eprintln!("    {out}");
                }
            }
        }

        if !args.no_memory_scan && last_scan.elapsed() >= scan_every {
            let contacted = contacted_so_far(&net, &seen);
            let act = memanalysis::Activity { looked_up: &seen.dns, contacted: &contacted };
            report_memory(&mut scanner, &mut analysis, &act, &pids, &mut timeline);
            let t = start_time().elapsed().as_secs_f64();
            for line in analysis.scan_exec(t, &pids).into_iter().chain(analysis.sample_usage(&pids)) {
                tlog!(timeline, "MEM", "{line}");
            }
            last_scan = Instant::now();
            if digest_every.is_some_and(|d| last_digest.elapsed() >= d) {
                for line in analysis.digest(t, &act) {
                    log!("MEM", "{line}");
                }
                last_digest = Instant::now();
            }
        }

        if job.active_processes().unwrap_or(0) == 0 {
            break;
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            tlog!(timeline, "KILL", "timeout reached, terminating sandbox");
            let _ = job.terminate(1);
            break;
        }
        std::thread::sleep(net_every);
    }

    // Report connections that disappeared together with the process.
    for ev in net.poll(&[]) {
        report_net(&ev, &mut timeline);
    }
    // The pipe hits EOF once the program is gone; collect what's left.
    if let Some(hooks) = events {
        let hooked = hooks.hooked();
        // Short-lived children can come and go between two polls of the
        // job; the hooks still saw them.
        known_pids.extend(hooked.iter().copied());
        for msg in hooks.finish() {
            handle_hook_msg(msg, &mut seen, &mut timeline);
        }
        let mut unhooked: Vec<u32> = known_pids.iter().copied().filter(|p| !hooked.contains(p)).collect();
        unhooked.sort_unstable();
        for pid in unhooked {
            tlog!(
                timeline,
                "PROC",
                "pid {pid} ran without hooks: it wasn't started through CreateProcess (e.g. a direct                  NtCreateUserProcess syscall), or injecting into it failed (see above)"
            );
        }
    }

    let code = child.exit_code().unwrap_or(1);
    tlog!(timeline, "EXIT", "pid {} exited with code {code} (0x{code:08X})", child.pid);
    if parent_handle_used && code == 0xC000_0142 {
        tlog!(
            timeline,
            "ERROR",
            "0xC0000142 = STATUS_DLL_INIT_FAILED: --spoof-parent to explorer.exe broke this process's own \
             startup before it ran any of its code. This is a known fragility of PPID spoofing combined with \
             launching the process suspended, not a bug in the target program; it doesn't reproduce on every \
             Windows build. Try again without --spoof-parent."
        );
    }

    let contacted = contacted_so_far(&net, &seen);
    tlog!(
        timeline,
        "SUM",
        "{} process(es), {} host name(s) looked up, {} remote endpoint(s), {} file write(s), {} self-check(s) spoofed, {} memory indicator(s)",
        known_pids.len(),
        seen.dns.len(),
        contacted.len(),
        seen.file_writes,
        seen.self_checks_spoofed,
        scanner.total_found()
    );
    for name in &seen.dns {
        log!("SUM", "  looked up {name}");
    }
    for r in &contacted {
        log!("SUM", "  contacted {r}");
    }

    let memory_text = if args.no_memory_scan {
        String::new()
    } else {
        let act = memanalysis::Activity { looked_up: &seen.dns, contacted: &contacted };
        analysis.summary(&act).join("
")
    };
    if !memory_text.is_empty() {
        eprintln!();
        for line in memory_text.lines() {
            eprintln!("    {line}");
        }
        eprintln!();
    }

    if !args.no_report {
        let path = report_path(args, child.pid);
        if !memory_text.is_empty() {
            let txt = path.with_extension("memory.txt");
            match std::fs::write(&txt, format!("{}

{memory_text}
", args.command.join(" "))) {
                Ok(()) => log!("REPORT", "wrote {}", txt.display()),
                Err(e) => log!("ERROR", "couldn't write {}: {e}", txt.display()),
            }
        }
        let summary = report::Summary {
            command: args.command.join(" "),
            pid: child.pid,
            exit_code: code,
            duration_s: start_time().elapsed().as_secs_f64(),
            integrity: integrity.into(),
            hooks: hooks_label,
            children: known_pids.len().saturating_sub(1),
            dns_count: seen.dns.len(),
            endpoint_count: contacted.len(),
            file_writes: seen.file_writes,
            self_checks: seen.self_checks_spoofed,
            memory_hits: scanner.total_found(),
            memory_text,
        };
        match report::write_html(&path, &timeline, &summary) {
            Ok(()) => log!("REPORT", "wrote {}", path.display()),
            Err(e) => log!("ERROR", "couldn't write report to {}: {e}", path.display()),
        }
    }

    Ok(code)
}

fn report_path(args: &Args, pid: u32) -> PathBuf {
    args.report.clone().unwrap_or_else(|| PathBuf::from(format!("sandbox-report-{pid}.html")))
}

/// Writes a minimal report for the early-exit path (hook injection failed
/// before the program ever really started).
fn write_report(args: &Args, timeline: &report::Timeline, pid: u32, exit_code: u32, integrity: &str) {
    if args.no_report {
        return;
    }
    let path = report_path(args, pid);
    let summary = report::Summary {
        command: args.command.join(" "),
        pid,
        exit_code,
        duration_s: start_time().elapsed().as_secs_f64(),
        integrity: integrity.to_string(),
        hooks: "failed".to_string(),
        children: 0,
        dns_count: 0,
        endpoint_count: 0,
        file_writes: 0,
        self_checks: 0,
        memory_hits: 0,
        memory_text: String::new(),
    };
    match report::write_html(&path, timeline, &summary) {
        Ok(()) => log!("REPORT", "wrote {}", path.display()),
        Err(e) => log!("ERROR", "couldn't write report to {}: {e}", path.display()),
    }
}

#[derive(Default)]
struct HookSummary {
    dns: BTreeSet<String>,
    connects: BTreeSet<String>,
    file_writes: usize,
    self_checks_spoofed: usize,
}

/// Reads inspection commands from stdin, one per line, on its own thread.
fn start_command_reader() -> Receiver<String> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

fn handle_hook_msg(msg: HookMsg, seen: &mut HookSummary, timeline: &mut report::Timeline) {
    match msg {
        HookMsg::Event { pid, tag, text } => report_hook(pid, &tag, &text, seen, timeline),
        HookMsg::ChildHooked { pid, parent, trampolines } => {
            for (base, size) in trampolines {
                inspect::note_sandbox_region(pid, base, size, "sandbox hook trampolines");
                tlog!(timeline, "OWN", "pid {pid} hook trampolines at 0x{base:X}, {size} bytes");
            }
            tlog!(timeline, "PROC", "pid {parent} started pid {pid}; hooks injected before it ran (held suspended until then)");
        }
        HookMsg::ChildFailed { parent, child, error } => {
            tlog!(timeline, "ERROR", "pid {parent} started pid {child}, but its hooks couldn't be injected ({error}); it runs unhooked");
        }
        HookMsg::Forged { pid, text } => {
            tlog!(timeline, "ALERT", "pid {pid} wrote a forged sandbox message into the hook event pipe (ignored): {text}");
        }
    }
}

fn report_hook(pid: u32, tag: &str, text: &str, seen: &mut HookSummary, timeline: &mut report::Timeline) {
    match tag {
        "DNS" => {
            if let Some(name) = text.split(' ').next() {
                seen.dns.insert(name.to_string());
            }
        }
        "CONN" => {
            if let Some(addr) = text.strip_prefix("tcp connect to ") {
                seen.connects.insert(addr.split(' ').next().unwrap_or(addr).to_string());
            }
        }
        "FILE" => seen.file_writes += 1,
        "SELF" => seen.self_checks_spoofed += 1,
        "OWN" => {
            // The hook DLL no longer sends this (the sandbox measures the
            // trampolines itself), so it can only come from the program
            // writing to the event pipe: most likely trying to get its own
            // executable memory labelled as the sandbox's.
            tlog!(
                timeline,
                "ALERT",
                "pid {pid} wrote a forged sandbox message into the hook event pipe (ignored): OWN {text}"
            );
            return;
        }
        _ => {}
    }
    tlog!(timeline, tag, "pid {pid} {text}");
}

fn report_memory(
    scanner: &mut MemoryScanner,
    analysis: &mut memanalysis::MemAnalysis,
    act: &memanalysis::Activity,
    pids: &[u32],
    timeline: &mut report::Timeline,
) {
    for &pid in pids {
        let mut found = scanner.scan(pid);
        // Longest first, so a full URL is seen before partial copies of it.
        found.sort_by_key(|i| std::cmp::Reverse(i.value.len()));
        for ind in found {
            let t = start_time().elapsed().as_secs_f64();
            if let Some(line) = analysis.ingest(t, &ind, act) {
                tlog!(timeline, "MEM", "{line}");
            }
        }
    }
}

/// Remote endpoints seen in the connection tables or reported by the hooks.
fn contacted_so_far(net: &NetMonitor, seen: &HookSummary) -> BTreeSet<String> {
    let mut contacted: BTreeSet<String> = net.remotes.iter().map(|r| r.to_string()).collect();
    contacted.extend(seen.connects.iter().cloned());
    contacted
}

fn report_net(ev: &NetEvent, timeline: &mut report::Timeline) {
    let fmt = |ep: &network::Endpoint| {
        let proto = match ep.proto {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        };
        match ep.remote {
            Some(r) => format!("pid {} {proto} {} -> {r}", ep.pid, ep.local),
            None => format!("pid {} {proto} {}", ep.pid, ep.local),
        }
    };
    match ev {
        NetEvent::Opened { ep, state } => tlog!(timeline, "NET", "{} [{state}]", fmt(ep)),
        NetEvent::StateChanged { ep, from, to } => tlog!(timeline, "NET", "{} [{from} -> {to}]", fmt(ep)),
        NetEvent::Closed { ep, last_state } => {
            tlog!(timeline, "NET", "{} [closed, was {last_state}]", fmt(ep))
        }
    }
}
