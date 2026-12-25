//! A harmless, visual demo program for SecureSandbox.
//!
//! It plays a little animated show in the console and, along the way, does a
//! handful of ordinary, safe things the sandbox is built to notice:
//!   - writes (and then deletes) a small file in its own %TEMP%
//!   - looks up example.com and sends one HTTP HEAD request to it
//!   - keeps a few URLs / IPs in memory for the memory scanner to find
//!   - starts `cmd /c echo` as a child process (blocked unless --allow-children)
//!   - sleeps for a few seconds (shortened if run with --accelerate-sleeps)
//!
//! Nothing here touches your own files, changes settings, or connects anywhere
//! except example.com (a domain reserved for exactly this kind of test).

use std::hint::black_box;
use std::io::{Read, Write, stdout};
use std::net::{TcpStream, ToSocketAddrs};
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const GREEN: &str = "\x1b[92m";
const RED: &str = "\x1b[91m";
const YELLOW: &str = "\x1b[93m";
const CYAN: &str = "\x1b[96m";
const MAGENTA: &str = "\x1b[95m";

/// Turn on ANSI colour / cursor codes in the Windows console.
fn enable_ansi() {
    use windows::Win32::System::Console::*;
    unsafe {
        if let Ok(h) = GetStdHandle(STD_OUTPUT_HANDLE) {
            let mut mode = CONSOLE_MODE(0);
            if GetConsoleMode(h, &mut mode).is_ok() {
                let _ = SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
            }
        }
    }
}

fn banner() {
    let art = [
        r"  ____                  _ _              ____                       ",
        r" / ___|  __ _ _ __   __| | |__   _____  _|  _ \  ___ _ __ ___   ___  ",
        r" \___ \ / _` | '_ \ / _` | '_ \ / _ \ \/ / | | |/ _ \ '_ ` _ \ / _ \ ",
        r"  ___) | (_| | | | | (_| | |_) | (_) >  <| |_| |  __/ | | | | | (_) |",
        r" |____/ \__,_|_| |_|\__,_|_.__/ \___/_/\_\____/ \___|_| |_| |_|\___/ ",
    ];
    let colors = [RED, YELLOW, GREEN, CYAN, MAGENTA];
    println!();
    for (i, line) in art.iter().enumerate() {
        println!("{BOLD}{}{line}{RESET}", colors[i % colors.len()]);
        sleep(Duration::from_millis(80));
    }
    println!("{DIM}  harmless test program  ·  pid {}{RESET}\n", std::process::id());
}

/// A spinner shown while `work` runs on this thread's behalf, then a ✔ or ✘.
fn step<T>(title: &str, work: impl FnOnce() -> Result<T, String> + Send + 'static) -> Option<T>
where
    T: Send + 'static,
{
    let frames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
    let handle = std::thread::spawn(work);
    let mut i = 0;
    while !handle.is_finished() {
        print!("\r  {CYAN}{}{RESET} {title}   ", frames[i % frames.len()]);
        let _ = stdout().flush();
        sleep(Duration::from_millis(70));
        i += 1;
    }
    // Keep the spinner visible briefly even for instant steps.
    for _ in 0..6 {
        print!("\r  {CYAN}{}{RESET} {title}   ", frames[i % frames.len()]);
        let _ = stdout().flush();
        sleep(Duration::from_millis(60));
        i += 1;
    }
    match handle.join().unwrap_or_else(|_| Err("panicked".into())) {
        Ok(v) => {
            println!("\r  {GREEN}✔{RESET} {title}   ");
            Some(v)
        }
        Err(e) => {
            println!("\r  {RED}✘{RESET} {title}  {DIM}({e}){RESET}");
            None
        }
    }
}

fn detail(msg: &str) {
    println!("      {DIM}↳ {msg}{RESET}");
}

fn progress_bar(title: &str, secs: u64) {
    let width = 30;
    let total = Duration::from_secs(secs);
    let t0 = Instant::now();
    loop {
        let frac = (t0.elapsed().as_secs_f64() / total.as_secs_f64()).min(1.0);
        let filled = (frac * width as f64) as usize;
        print!(
            "\r  {YELLOW}⏳{RESET} {title} [{GREEN}{}{DIM}{}{RESET}] {:>3}%",
            "█".repeat(filled),
            "░".repeat(width - filled),
            (frac * 100.0) as u32
        );
        let _ = stdout().flush();
        if frac >= 1.0 {
            break;
        }
        sleep(Duration::from_millis(100));
    }
    println!();
}

/// A small colourful "plasma" animation, just to show the program is alive.
fn rainbow_wave(frames: usize) {
    let palette = [196, 202, 208, 214, 220, 226, 190, 154, 118, 82, 46, 47, 48, 49, 50, 51, 45, 39, 33, 27, 21, 57, 93, 129, 165, 201];
    let (w, h) = (60usize, 6usize);
    for f in 0..frames {
        let mut out = String::new();
        for y in 0..h {
            out.push_str("  ");
            for x in 0..w {
                let v = ((x as f64 / 5.0 + f as f64 / 3.0).sin() + (y as f64 / 2.0 + f as f64 / 5.0).cos()) * 6.0;
                let idx = ((v + 12.0) as usize + f) % palette.len();
                out.push_str(&format!("\x1b[38;5;{}m█", palette[idx]));
            }
            out.push_str(RESET);
            out.push('\n');
        }
        print!("{out}");
        let _ = stdout().flush();
        sleep(Duration::from_millis(50));
        if f + 1 < frames {
            print!("\x1b[{h}A"); // move cursor back up to redraw in place
        }
    }
}

fn main() {
    enable_ansi();
    banner();

    // 1. A file in our own temp folder: written, read back, deleted.
    let path = std::env::temp_dir().join(format!("sandbox_demo_{}.txt", std::process::id()));
    let p = path.clone();
    if step("Writing a test file to %TEMP%", move || {
        std::fs::write(&p, b"hello from the sandbox demo").map_err(|e| e.to_string())?;
        let back = std::fs::read_to_string(&p).map_err(|e| e.to_string())?;
        std::fs::remove_file(&p).map_err(|e| e.to_string())?;
        Ok(back)
    })
    .is_some()
    {
        detail(&format!("{} (deleted again)", path.display()));
    }

    // 2. Something for the memory scanner: strings that only exist at runtime.
    let urls = vec![
        format!("https://demo-{}.example.invalid/hello", std::process::id()),
        format!("http://{}.{}.{}.{}:8080/status", 192, 0, 2, 123), // TEST-NET-1, never routed
    ];
    step("Keeping a few demo URLs in memory", || Ok(()));
    for u in &urls {
        detail(u);
    }

    // 3. DNS + a tiny HTTP request to example.com.
    if let Some(reply) = step("Asking example.com for its HTTP headers", || {
        let addr = ("example.com", 80)
            .to_socket_addrs()
            .map_err(|e| e.to_string())?
            .find(|a| a.is_ipv4())
            .ok_or("no IPv4 address")?;
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(4)).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(4))).ok();
        write!(s, "HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n").map_err(|e| e.to_string())?;
        let mut buf = [0u8; 128];
        let n = s.read(&mut buf).map_err(|e| e.to_string())?;
        Ok(format!("{addr} → {}", String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("")))
    }) {
        detail(&reply);
    }

    // 4. A harmless child process.
    if let Some(out) = step("Starting a child process (cmd /c echo)", || {
        let o = Command::new("cmd")
            .args(["/c", "echo", "hi from the child"])
            .output()
            .map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
    }) {
        detail(&out);
    }

    // 5. Waiting around (try --accelerate-sleeps to see it shortened).
    progress_bar("Waiting 5 seconds", 5);

    // 6. Something nice to look at.
    println!("\n  {MAGENTA}{BOLD}All done — here's a rainbow:{RESET}\n");
    rainbow_wave(60);
    println!("\n  {GREEN}{BOLD}Demo finished cleanly.{RESET} {DIM}Nothing on your PC was changed.{RESET}\n");

    black_box(urls);
}
