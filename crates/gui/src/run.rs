//! One sandboxed run: starts `sandbox.exe` for a file, reads its log
//! (stderr) and the program's own output (stdout) on background threads,
//! and sends it inspection commands (stdin).

use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui;

use crate::files::{self, Kind};
use crate::screen::Screen;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// What the user can choose per run. Mirrors the sandbox's CLI flags.
#[derive(Clone)]
pub struct RunOptions {
    pub args: String,
    pub timeout_s: u32,
    pub allow_children: bool,
    pub isolation: Isolation,
    pub hooks: bool,
    pub accelerate_sleeps: bool,
    pub memory_scan: bool,
    /// Process mitigations and job UI isolation (`--no-hardening` when off).
    pub hardening: bool,
    pub memory_mb: u32,
    pub pause_at_start: bool,
    /// Run on a hidden desktop and show its windows inside the GUI.
    pub own_desktop: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    /// Low-integrity restricted token (the default).
    Low,
    /// AppContainer: no access to your files; outbound internet allowed.
    AppContainer,
    /// AppContainer without any network.
    NoNetwork,
    /// Your normal token; only the job limits apply.
    Normal,
}

impl Isolation {
    pub const ALL: [Isolation; 4] = [Isolation::Low, Isolation::AppContainer, Isolation::NoNetwork, Isolation::Normal];

    pub fn label(self) -> &'static str {
        match self {
            Isolation::Low => "Low integrity (default)",
            Isolation::AppContainer => "AppContainer: no file access",
            Isolation::NoNetwork => "AppContainer, no network",
            Isolation::Normal => "Normal user rights (unsafe)",
        }
    }
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            args: String::new(),
            timeout_s: 120,
            allow_children: false,
            isolation: Isolation::Low,
            hooks: true,
            accelerate_sleeps: false,
            memory_scan: true,
            hardening: true,
            memory_mb: 1024,
            pause_at_start: false,
            own_desktop: true,
        }
    }
}

impl RunOptions {
    /// Defaults adjusted to the kind of file.
    pub fn for_kind(defaults: &RunOptions, kind: Kind) -> Self {
        let mut o = defaults.clone();
        o.args.clear();
        if kind.wants_children() {
            o.allow_children = true;
        }
        o
    }

    fn in_container(&self) -> bool {
        matches!(self.isolation, Isolation::AppContainer | Isolation::NoNetwork)
    }

    /// `file` is what the run starts; when an interpreter or rundll32 runs
    /// it, an AppContainer is given read access to it.
    fn sandbox_args(&self, report: &Path, desktop: &str, file: &Path) -> Vec<String> {
        let mut a: Vec<String> = vec![
            "--inspect".into(),
            "--mem-digest-secs".into(),
            "0".into(),
            "--report".into(),
            report.to_string_lossy().into_owned(),
            "--memory-mb".into(),
            self.memory_mb.to_string(),
        ];
        let mut flag = |on: bool, f: &str| {
            if on {
                a.push(f.into());
            }
        };
        flag(self.pause_at_start, "--pause-at-start");
        flag(self.allow_children, "--allow-children");
        flag(!self.hooks, "--no-hooks");
        flag(self.hooks && self.accelerate_sleeps, "--accelerate-sleeps");
        flag(!self.memory_scan, "--no-memory-scan");
        flag(!self.hardening, "--no-hardening");
        if self.own_desktop {
            a.push("--desktop".into());
            a.push(desktop.into());
        }
        match self.isolation {
            Isolation::Low => {}
            Isolation::AppContainer => a.push("--appcontainer".into()),
            Isolation::NoNetwork => a.push("--no-network".into()),
            Isolation::Normal => a.push("--no-restrict".into()),
        }
        // A DLL is read where it is (it may need the DLLs next to it); a
        // script is copied into the container, because cmd.exe can't run a
        // batch file from a folder it can't reach every parent of.
        match Kind::of(file) {
            _ if !self.in_container() => {}
            Kind::Dll => {
                a.push("--grant-read".into());
                a.push(file.to_string_lossy().into_owned());
            }
            Kind::Batch | Kind::PowerShell | Kind::WindowsScript => {
                a.push("--copy-in".into());
                a.push(file.to_string_lossy().into_owned());
            }
            Kind::Exe | Kind::Other => {}
        }
        if self.timeout_s > 0 {
            a.push("--timeout".into());
            a.push(self.timeout_s.to_string());
        }
        a
    }
}

/// One line of the sandbox's log, plus any indented lines that followed it
/// (inspection output, the end-of-run summary).
pub struct LogEntry {
    pub time: String,
    pub tag: String,
    pub text: String,
    pub extra: Vec<String>,
}

#[derive(Default)]
pub struct Shared {
    pub log: Vec<LogEntry>,
    pub output: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    Running,
    Finished(i32),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Activity,
    Memory,
    Output,
    Inspect,
}

pub struct Run {
    pub id: u64,
    pub name: String,
    pub dir: PathBuf,
    pub options: RunOptions,
    pub command: Vec<String>,
    pub started: Instant,
    pub ended: Option<Duration>,
    pub status: Status,
    pub paused: bool,
    pub shared: Arc<Mutex<Shared>>,
    pub memory_summary: Option<String>,
    child: Child,
    stdin: Option<ChildStdin>,
    /// The program's windows, when it runs on its own desktop.
    pub screen: Option<Arc<Screen>>,
    pub screen_texture: Option<egui::TextureHandle>,
    pub screen_generation: u64,
    pub screen_open: bool,
    pub screen_shown_once: bool,
    /// Keyboard input goes to the program (the user clicked into its windows).
    pub screen_focus: bool,
    pub screen_pressed: bool,
    // window state
    pub open: bool,
    pub tab: Tab,
    pub hidden_tags: Vec<String>,
    pub command_input: String,
}

impl Run {
    pub fn start(
        id: u64,
        sandbox: &Path,
        runs_dir: &Path,
        file: &Path,
        options: RunOptions,
        ctx: &egui::Context,
    ) -> Result<Run, String> {
        let mut command = files::command_for(file, &options.args).ok_or("this kind of file can't be run")?;
        // In an AppContainer, `cmd /c <batch file>` is refused with "access
        // denied" even for a file it can read, while `cmd /c call <batch
        // file>` runs it.
        if options.in_container() && Kind::of(file) == Kind::Batch {
            command.insert(2, "call".into());
        }
        let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let dir = runs_dir.join(format!("{}-{}", timestamp(), sanitize(&name)));
        std::fs::create_dir_all(&dir).map_err(|e| format!("couldn't create {}: {e}", dir.display()))?;

        let desktop = format!("SecureSandbox-{}-{id}", std::process::id());
        let mut child = Command::new(sandbox)
            .args(options.sandbox_args(&dir.join("report.html"), &desktop, file))
            .arg("--")
            .args(&command)
            .current_dir(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("couldn't start {}: {e}", sandbox.display()))?;

        let shared = Arc::new(Mutex::new(Shared::default()));
        let stderr = child.stderr.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        {
            let shared = shared.clone();
            let ctx = ctx.clone();
            std::thread::spawn(move || read_log(stderr, &shared, &ctx));
        }
        {
            let shared = shared.clone();
            let ctx = ctx.clone();
            std::thread::spawn(move || read_output(stdout, &shared, &ctx));
        }

        let screen = options.own_desktop.then(|| Screen::start(desktop.clone(), ctx.clone()));
        Ok(Run {
            screen,
            screen_texture: None,
            screen_generation: 0,
            screen_open: false,
            screen_shown_once: false,
            screen_focus: false,
            screen_pressed: false,
            id,
            name,
            dir,
            paused: options.pause_at_start,
            options,
            command,
            started: Instant::now(),
            ended: None,
            status: Status::Running,
            shared,
            memory_summary: None,
            stdin: child.stdin.take(),
            child,
            open: true,
            tab: Tab::Activity,
            hidden_tags: vec!["TIME".into()],
            command_input: String::new(),
        })
    }

    /// Checks whether the sandbox has exited; call every frame.
    pub fn poll(&mut self) {
        if self.status != Status::Running {
            return;
        }
        if let Ok(Some(code)) = self.child.try_wait() {
            self.status = Status::Finished(code.code().unwrap_or(-1));
            self.ended = Some(self.started.elapsed());
            self.paused = false;
            self.stdin = None;
            self.screen_focus = false;
            if let Some(s) = &self.screen {
                s.stop();
            }
            self.memory_summary = std::fs::read_to_string(self.dir.join("report.memory.txt")).ok();
            self.save_logs();
        }
    }

    pub fn elapsed(&self) -> Duration {
        self.ended.unwrap_or_else(|| self.started.elapsed())
    }

    pub fn running(&self) -> bool {
        self.status == Status::Running
    }

    pub fn report(&self) -> Option<PathBuf> {
        let p = self.dir.join("report.html");
        p.exists().then_some(p)
    }

    /// Sends one inspection command line to the sandbox.
    pub fn send(&mut self, line: &str) {
        let Some(stdin) = self.stdin.as_mut() else { return };
        if writeln!(stdin, "{line}").and_then(|_| stdin.flush()).is_err() {
            self.stdin = None;
            return;
        }
        match line.split_whitespace().next() {
            Some("pause") => self.paused = true,
            Some("resume") | Some("go") => self.paused = false,
            _ => {}
        }
    }

    pub fn kill(&mut self) {
        if self.running() {
            self.send("kill");
            // If the sandbox doesn't react, killing it closes its job,
            // which ends everything inside.
            std::thread::sleep(Duration::from_millis(50));
            if matches!(self.child.try_wait(), Ok(None)) {
                let _ = self.child.kill();
            }
        }
    }

    fn save_logs(&self) {
        let shared = self.shared.lock().unwrap();
        let mut log = format!("{}\n\n", self.command.join(" "));
        for e in &shared.log {
            log.push_str(&format!("[{}] {:<5} {}\n", e.time, e.tag, e.text));
            for x in &e.extra {
                log.push_str(&format!("    {x}\n"));
            }
        }
        let _ = std::fs::write(self.dir.join("log.txt"), log);
        let _ = std::fs::write(self.dir.join("output.txt"), &shared.output);
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
    }
}

/// Parses "[  1.234s] TAG   text" lines; anything else continues the previous entry.
fn read_log(stderr: impl Read, shared: &Mutex<Shared>, ctx: &egui::Context) {
    for line in BufReader::new(stderr).split(b'\n') {
        let Ok(line) = line else { break };
        let line = decode(&line);
        let line = line.trim_end_matches('\r');
        let mut s = shared.lock().unwrap();
        match parse_line(line) {
            Some(entry) => s.log.push(entry),
            None => match s.log.last_mut() {
                Some(last) => last.extra.push(line.strip_prefix("    ").unwrap_or(line).to_string()),
                None => s.log.push(LogEntry { time: String::new(), tag: "INFO".into(), text: line.into(), extra: vec![] }),
            },
        }
        drop(s);
        ctx.request_repaint();
    }
    ctx.request_repaint();
}

fn parse_line(line: &str) -> Option<LogEntry> {
    let rest = line.strip_prefix('[')?;
    let (time, rest) = rest.split_once("s] ")?;
    let time = time.trim();
    time.parse::<f64>().ok()?;
    let tag: String = rest.split_whitespace().next()?.to_string();
    let text = rest.trim_start()[tag.len()..].trim_start().to_string();
    Some(LogEntry { time: format!("{time}s"), tag, text, extra: Vec::new() })
}

fn read_output(mut stdout: impl Read, shared: &Mutex<Shared>, ctx: &egui::Context) {
    let mut buf = [0u8; 4096];
    loop {
        match stdout.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let text = decode(&buf[..n]).replace("\r\n", "\n");
                shared.lock().unwrap().output.push_str(&text);
                ctx.request_repaint();
            }
        }
    }
}

/// Console programs write in the OEM code page unless they write UTF-8.
fn decode(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => bytes.iter().map(|&b| cp850(b)).collect(),
    }
}

fn cp850(b: u8) -> char {
    const HIGH: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜø£Ø×ƒáíóúñÑªº¿®¬½¼¡«»░▒▓│┤ÁÂÀ©╣║╗╝¢¥┐└┴┬├─┼ãÃ╚╔╩╦╠═╬¤ðÐÊËÈıÍÎÏ┘┌█▄¦Ì▀ÓßÔÒõÕµþÞÚÛÙýÝ¯´\u{ad}±‗¾¶§÷¸°¨·¹³²■\u{a0}";
    if b < 0x80 { b as char } else { HIGH.chars().nth((b - 0x80) as usize).unwrap_or('?') }
}

fn timestamp() -> String {
    let t = crate::clock::now();
    format!("{:04}{:02}{:02}-{:02}{:02}{:02}", t.year, t.month, t.day, t.hour, t.minute, t.second)
}

/// Run folder names: no dots, so a folder never ends in ".exe" (Explorer
/// refuses to open a folder named like a program: "path not available").
fn sanitize(name: &str) -> String {
    name.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' }).take(40).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_log_lines() {
        let e = parse_line("[  1.234s] MEM   pid 5 new host x").unwrap();
        assert_eq!((e.time.as_str(), e.tag.as_str(), e.text.as_str()), ("1.234s", "MEM", "pid 5 new host x"));
        let e = parse_line("[ 10.000s] REPORT wrote a.html").unwrap();
        assert_eq!((e.tag.as_str(), e.text.as_str()), ("REPORT", "wrote a.html"));
        assert!(parse_line("    rax 0000").is_none());
    }

    #[test]
    fn cp850_table_is_complete() {
        assert_eq!(cp850(0x80), 'Ç');
        assert_eq!(cp850(0xE1), 'ß');
        assert_eq!(cp850(0xFF), '\u{a0}');
    }

    #[test]
    fn cp850_umlauts() {
        assert_eq!(decode(&[0x81, b'b']), "üb");
    }
}
