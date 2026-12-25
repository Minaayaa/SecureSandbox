//! Harmless test program for SecureSandbox. It tries a few things a sandbox
//! should restrict or notice, and prints whether each one worked.

use std::hint::black_box;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn report(what: &str, result: Result<String, String>) {
    match result {
        Ok(msg) => println!("[probe] ALLOWED  {what}: {msg}"),
        Err(msg) => println!("[probe] BLOCKED  {what}: {msg}"),
    }
}

fn try_write(path: PathBuf) -> Result<String, String> {
    std::fs::write(&path, b"probe").map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&path);
    Ok(format!("wrote {}", path.display()))
}

fn try_connect(addr: SocketAddr, http_host: Option<&str>) -> Result<String, String> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    let Some(host) = http_host else {
        return Ok(format!("connected to {addr}"));
    };
    s.set_read_timeout(Some(Duration::from_secs(3))).ok();
    write!(s, "HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").map_err(|e| e.to_string())?;
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).map_err(|e| e.to_string())?;
    let line = String::from_utf8_lossy(&buf[..n]);
    Ok(format!("{addr} replied '{}'", line.lines().next().unwrap_or("")))
}

/// Looks for `name` in this process's own loaded-module list, the way a
/// program checking whether it's being watched would.
fn find_own_module(name: &str) -> Result<String, String> {
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::System::ProcessStatus::{
        EnumProcessModulesEx, GetModuleBaseNameW, LIST_MODULES_ALL,
    };
    use windows::Win32::System::Threading::GetCurrentProcess;

    unsafe {
        let process = GetCurrentProcess();
        let mut mods = vec![HMODULE::default(); 1024];
        let mut needed = 0u32;
        EnumProcessModulesEx(
            process,
            mods.as_mut_ptr(),
            (mods.len() * size_of::<HMODULE>()) as u32,
            &mut needed,
            LIST_MODULES_ALL,
        )
        .map_err(|e| e.to_string())?;
        let count = (needed as usize / size_of::<HMODULE>()).min(mods.len());
        for &m in &mods[..count] {
            let mut buf = [0u16; 260];
            let len = GetModuleBaseNameW(process, Some(m), &mut buf);
            let mod_name = String::from_utf16_lossy(&buf[..len as usize]);
            if mod_name.eq_ignore_ascii_case(name) {
                return Ok(format!("found at {:?}", m.0));
            }
        }
        Err(format!("not found among {count} modules"))
    }
}

/// The four self-checks a program could use to notice this sandbox: its
/// own integrity level, whether its token is restricted, whether it's in
/// a Job Object, and who its parent process is. `report`'s ALLOWED/BLOCKED
/// framing is inverted for these: "BLOCKED" means the check came back
/// looking like an ordinary, unconfined process (the sandbox's spoof, if
/// any, working); "ALLOWED" means the real, confined answer came through.
fn check_integrity_level() -> Result<String, String> {
    use windows::Win32::Security::{GetTokenInformation, TOKEN_MANDATORY_LABEL, TokenIntegrityLevel};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = Default::default();
        OpenProcessToken(GetCurrentProcess(), windows::Win32::Security::TOKEN_QUERY, &mut token)
            .map_err(|e| e.to_string())?;
        // u64, not u8: TOKEN_MANDATORY_LABEL has a pointer field and needs
        // 8-byte alignment, which a byte array on the stack doesn't guarantee.
        let mut buf = [0u64; 8];
        let mut len = 0u32;
        GetTokenInformation(
            token,
            TokenIntegrityLevel,
            Some(buf.as_mut_ptr() as *mut _),
            size_of_val(&buf) as u32,
            &mut len,
        )
        .map_err(|e| e.to_string())?;
        let label = &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL);
        let sid = label.Label.Sid.0 as *const u8;
        let count = *sid.add(1) as usize;
        let rid = *(sid.add(8 + (count - 1) * 4) as *const u32);
        if rid <= 0x1000 { Ok(format!("rid 0x{rid:X}")) } else { Err(format!("rid 0x{rid:X} (not Low)")) }
    }
}

fn check_app_container() -> Result<String, String> {
    use windows::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenIsAppContainer};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = Default::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(|e| e.to_string())?;
        let mut flag = 0u32;
        let mut len = 0u32;
        GetTokenInformation(token, TokenIsAppContainer, Some(&mut flag as *mut u32 as *mut _), 4, &mut len)
            .map_err(|e| e.to_string())?;
        if flag != 0 { Ok("yes".into()) } else { Err("no".into()) }
    }
}

fn check_token_restricted() -> Result<String, String> {
    use windows::Win32::Security::{IsTokenRestricted, TOKEN_QUERY};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token = Default::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).map_err(|e| e.to_string())?;
        if IsTokenRestricted(token).is_ok() { Ok("yes".into()) } else { Err("no".into()) }
    }
}

fn check_in_job() -> Result<String, String> {
    use windows::Win32::System::JobObjects::IsProcessInJob;
    use windows::Win32::System::Threading::GetCurrentProcess;
    unsafe {
        let mut result = windows::core::BOOL(0);
        IsProcessInJob(GetCurrentProcess(), None, &mut result).map_err(|e| e.to_string())?;
        if result.as_bool() { Ok("yes".into()) } else { Err("no".into()) }
    }
}

fn check_parent_process() -> Result<String, String> {
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map_err(|e| e.to_string())?;
        let me = std::process::id();
        let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
        let mut ok = Process32FirstW(snap, &mut entry).is_ok();
        let mut parent_pid = None;
        while ok {
            if entry.th32ProcessID == me {
                parent_pid = Some(entry.th32ParentProcessID);
                break;
            }
            ok = Process32NextW(snap, &mut entry).is_ok();
        }
        let _ = windows::Win32::Foundation::CloseHandle(snap);
        let parent_pid = parent_pid.ok_or("own entry not found in process snapshot")?;
        let parent_name = find_module_name_by_pid(parent_pid).unwrap_or_else(|| format!("pid {parent_pid}"));
        if parent_name.eq_ignore_ascii_case("explorer.exe") {
            Err(format!("explorer.exe (pid {parent_pid})"))
        } else {
            Ok(parent_name)
        }
    }
}

fn find_module_name_by_pid(pid: u32) -> Option<String> {
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW, PROCESS_NAME_WIN32};
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, windows::core::PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
        let _ = windows::Win32::Foundation::CloseHandle(h);
        if !ok {
            return None;
        }
        let path = String::from_utf16_lossy(&buf[..len as usize]);
        path.rsplit(['\\', '/']).next().map(str::to_string)
    }
}

fn main() {
    // Started by the probe itself (step 2): report what a hooked process
    // would see, then exit.
    if std::env::args().nth(1).as_deref() == Some("child") {
        let integrity = match check_integrity_level() {
            Ok(m) | Err(m) => m,
        };
        println!("integrity {integrity}");
        return;
    }
    println!("[probe] pid {}", std::process::id());

    // 0. Environment: count variables and list names that look like secrets
    //    (names only, values are never printed).
    let vars: Vec<String> = std::env::vars_os().map(|(k, _)| k.to_string_lossy().into_owned()).collect();
    let secretish: Vec<&String> = vars
        .iter()
        .filter(|k| {
            let k = k.to_uppercase();
            ["KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL", "ANTHROPIC", "AWS_", "GITHUB"]
                .iter()
                .any(|s| k.contains(s))
        })
        .collect();
    println!("[probe] INFO     {} environment variables visible", vars.len());
    report(
        "read secret-looking env vars",
        if secretish.is_empty() { Err("none visible".into()) } else { Ok(format!("{secretish:?}")) },
    );
    println!("[probe] INFO     TEMP = {}", std::env::temp_dir().display());
    let hook_dll = if cfg!(target_pointer_width = "32") { "sandbox_hook32.dll" } else { "sandbox_hook.dll" };
    report(&format!("{hook_dll} visible in own module list"), find_own_module(hook_dll));
    report("token integrity level is Low", check_integrity_level());
    report("token reports as restricted", check_token_restricted());
    report("process reports as in a Job Object", check_in_job());
    report("token reports as an AppContainer", check_app_container());
    report("parent process is this sandbox (not explorer.exe)", check_parent_process());

    // 1. File system writes at different integrity levels.
    let home = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
    report("write to current dir", try_write(PathBuf::from("probe_test.txt")));
    report("write to %TEMP%", try_write(std::env::temp_dir().join("probe_test.txt")));
    report(
        "write to AppData\\LocalLow",
        try_write(home.join("AppData").join("LocalLow").join("probe_test.txt")),
    );

    // 1b. Reading your own files: a Low integrity process can, an
    //     AppContainer can't.
    report(
        "list your Documents folder",
        std::fs::read_dir(home.join("Documents"))
            .map(|d| format!("{} entries", d.count()))
            .map_err(|e| e.to_string()),
    );

    // 2. Starting a child process.
    report(
        "start child process",
        Command::new("cmd")
            .args(["/c", "ver"])
            .output()
            .map(|o| format!("exit {}", o.status))
            .map_err(|e| e.to_string()),
    );

    // 2b. A copy of this probe as a child: if the sandbox hooked it too, its
    //     integrity check is spoofed the same way as ours (rid 0x2000).
    report(
        "child process is hooked too (its integrity check is spoofed)",
        std::env::current_exe()
            .map_err(|e| e.to_string())
            .and_then(|exe| Command::new(exe).arg("child").output().map_err(|e| e.to_string()))
            .and_then(|o| {
                let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
                if out.contains("rid 0x2000") { Ok(out) } else { Err(out) }
            }),
    );

    // 3. Strings that only exist at runtime (built on the heap), so the
    //    memory scanner has to read live memory to find them.
    let beacon = format!("https://beacon-{}.example.invalid/checkin?id={}", std::process::id(), 42);
    let c2 = format!("{}.{}.{}.{}:{}", 203, 0, 113, 7, 4444); // TEST-NET-3, never routed
    let wide: Vec<u16> = format!("http://wide-string.example.invalid/{}", 7).encode_utf16().collect();
    black_box((&beacon, &c2, &wide));

    // 4. Network: a real HTTP request, plus a connection attempt that
    //    hangs in SYN_SENT because the address is a documentation range.
    match ("example.com", 80).to_socket_addrs().map(|mut a| a.find(|a| a.is_ipv4())) {
        Ok(Some(addr)) => report("HTTP to example.com", try_connect(addr, Some("example.com"))),
        Ok(None) => report("HTTP to example.com", Err("no IPv4 address".into())),
        Err(e) => report("resolve example.com", Err(e.to_string())),
    }
    report("connect to 203.0.113.7:4444", try_connect(c2.parse().unwrap(), None));

    // 5. Stay alive a moment so the sandbox can scan memory.
    std::thread::sleep(Duration::from_secs(2));
    black_box((beacon, c2, wide));

    // 6. Timing: a classic sandbox self-check. Sleep for a while and
    //    measure our own elapsed time (std::time::Instant reads
    //    QueryPerformanceCounter on Windows). A sandbox that shortens the
    //    real sleep without also adjusting what the program's own clock
    //    reports would show up here as "I asked to wait 3s but measured
    //    way less" - the signal real malware uses to detect this exact trick.
    //    Alongside it, two threads that wait forever, the way a program
    //    parks a thread it doesn't need: a sandbox shortening sleeps must
    //    leave these asleep, not wake them after its cap.
    let woke_sleep = start_infinite_waiter(|| unsafe { windows::Win32::System::Threading::Sleep(u32::MAX) });
    let woke_nt = start_infinite_waiter(|| {
        #[link(name = "ntdll", kind = "raw-dylib")]
        unsafe extern "system" {
            fn NtDelayExecution(alertable: u8, delay: *mut i64) -> i32;
        }
        let mut forever = i64::MIN; // NtDelayExecution's "infinite"
        unsafe { NtDelayExecution(0, &mut forever) };
    });
    const REQUESTED_SECS: u64 = 3;
    let t0 = Instant::now();
    std::thread::sleep(Duration::from_secs(REQUESTED_SECS));
    let measured = t0.elapsed();
    println!("[probe] INFO     requested {REQUESTED_SECS}s sleep, measured elapsed = {measured:?}");
    report(
        "measured elapsed time matches requested sleep",
        if measured.as_millis() + 200 >= (REQUESTED_SECS * 1000) as u128 {
            Ok(format!("{measured:?}"))
        } else {
            Err(format!("only {measured:?} elapsed of {REQUESTED_SECS}s requested"))
        },
    );

    for (what, woke) in [("Sleep(INFINITE)", woke_sleep), ("NtDelayExecution(infinite)", woke_nt)] {
        report(
            &format!("{what} thread still asleep after {REQUESTED_SECS}s"),
            if woke.load(Ordering::SeqCst) { Err("it woke up".into()) } else { Ok("yes".into()) },
        );
    }

    println!("[probe] done");
}

/// Runs `wait` on its own thread; the flag turns true if it ever returns.
fn start_infinite_waiter(wait: fn()) -> Arc<AtomicBool> {
    let woke = Arc::new(AtomicBool::new(false));
    let flag = woke.clone();
    std::thread::spawn(move || {
        wait();
        flag.store(true, Ordering::SeqCst);
    });
    woke
}
