//! Explorer integration: "Send to → SecureSandbox".
//!
//! `install` puts a shortcut to this exe into the user's Send to folder, so
//! right-click → Send to → SecureSandbox starts `sandbox-desktop.exe <files…>`
//! and every runnable file is imported and run in the sandbox.
//!
//! Why Send to and not a verb of its own on the right-click menu: a verb runs
//! *on the clicked file*, so for a downloaded program Windows first shows its
//! SmartScreen warning, and choosing "Run anyway" there did not reliably hand
//! the file to us — the program could end up started outside the sandbox.
//! With Send to, the program Windows starts is this exe; the clicked files are
//! only arguments. Earlier versions added such verbs; `install` and
//! `uninstall` remove them.
//!
//! If a SecureSandbox Desktop window is already open, the new process doesn't
//! open a second one: it drops the request into an inbox folder that the open
//! window picks up, and exits.

use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, GetLastError};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, IPersistFile, STGM_READ,
};
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteTreeW};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
use windows::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};
use windows::core::{HSTRING, Interface, PCWSTR};

/// What a Send to (or the command line) asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Import and run straight away with the default options.
    Run(PathBuf),
    /// Import and open the run-options dialog.
    Options(PathBuf),
}

impl Request {
    /// Reads the command line (without the program name): plain paths (what
    /// Send to passes) and `--run <file>` mean Run, `--options <file>` means
    /// Options. Other `--flags` are ignored.
    pub fn from_args(args: impl IntoIterator<Item = String>) -> Vec<Self> {
        let mut out = Vec::new();
        let mut args = args.into_iter();
        while let Some(a) = args.next() {
            match a.as_str() {
                "--run" => out.extend(args.next().map(|p| Request::Run(p.into()))),
                "--options" => out.extend(args.next().map(|p| Request::Options(p.into()))),
                f if f.starts_with("--") => {}
                p => out.push(Request::Run(p.into())),
            }
        }
        out
    }

    fn encode(&self) -> String {
        match self {
            Request::Run(p) => format!("run\n{}", p.display()),
            Request::Options(p) => format!("options\n{}", p.display()),
        }
    }

    fn decode(s: &str) -> Option<Self> {
        let (kind, path) = s.split_once('\n')?;
        let path = PathBuf::from(path.trim_end());
        match kind.trim() {
            "run" => Some(Request::Run(path)),
            "options" => Some(Request::Options(path)),
            _ => None,
        }
    }
}

// ---------------------------------------------------------- Send to shortcut

fn this_exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("can't find this program's path: {e}"))
}

/// %APPDATA%\Microsoft\Windows\SendTo\SecureSandbox.lnk
fn shortcut_path() -> Result<PathBuf, String> {
    let appdata = std::env::var_os("APPDATA").ok_or("APPDATA is not set")?;
    Ok(PathBuf::from(appdata).join(r"Microsoft\Windows\SendTo\SecureSandbox.lnk"))
}

fn com_init() {
    // Already initialised on this thread (eframe/rfd do) is fine.
    let _ = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
}

fn new_link() -> Result<IShellLinkW, String> {
    com_init();
    unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }.map_err(|e| format!("can't create a shortcut: {e}"))
}

/// Where an existing shortcut points, if there is one.
fn shortcut_target(lnk: &Path) -> Option<PathBuf> {
    if !lnk.is_file() {
        return None;
    }
    let link = new_link().ok()?;
    let file: IPersistFile = link.cast().ok()?;
    unsafe { file.Load(&HSTRING::from(lnk.as_os_str()), STGM_READ) }.ok()?;
    let mut buf = [0u16; 1024];
    unsafe { link.GetPath(&mut buf, std::ptr::null_mut(), 0) }.ok()?;
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

/// Adds "Send to → SecureSandbox", pointing at this exe, and removes the
/// right-click verbs older versions added.
pub fn install() -> Result<(), String> {
    remove_old_verbs()?;
    let exe = this_exe()?;
    let lnk = shortcut_path()?;
    let link = new_link()?;
    unsafe {
        link.SetPath(&HSTRING::from(exe.as_os_str())).map_err(|e| e.to_string())?;
        link.SetDescription(&HSTRING::from("Run in SecureSandbox")).map_err(|e| e.to_string())?;
        if let Some(dir) = exe.parent() {
            link.SetWorkingDirectory(&HSTRING::from(dir.as_os_str())).map_err(|e| e.to_string())?;
        }
        let file: IPersistFile = link.cast().map_err(|e| e.to_string())?;
        file.Save(&HSTRING::from(lnk.as_os_str()), true).map_err(|e| format!("couldn't save {}: {e}", lnk.display()))?;
    }
    Ok(())
}

/// Removes the Send to shortcut and any old right-click verbs.
pub fn uninstall() -> Result<(), String> {
    remove_old_verbs()?;
    let lnk = shortcut_path()?;
    match std::fs::remove_file(&lnk) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("couldn't remove {}: {e}", lnk.display())),
        _ => Ok(()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    NotInstalled,
    Installed,
    /// Installed, but for an exe somewhere else (the program was moved).
    OtherLocation(PathBuf),
}

pub fn status() -> Status {
    let Some(target) = shortcut_path().ok().and_then(|p| shortcut_target(&p)) else {
        return Status::NotInstalled;
    };
    match this_exe() {
        Ok(exe) if exe.as_os_str().eq_ignore_ascii_case(target.as_os_str()) => Status::Installed,
        _ => Status::OtherLocation(target),
    }
}

/// Right-click verbs added by earlier versions (unsafe for downloaded files,
/// see the top of this file).
const OLD_EXTENSIONS: &[&str] =
    &["exe", "com", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "vbe", "wsf", "dll", "ocx", "cpl"];
const OLD_VERBS: &[&str] = &["SecureSandbox.Run", "SecureSandbox.Options"];

fn remove_old_verbs() -> Result<(), String> {
    for ext in OLD_EXTENSIONS {
        for verb in OLD_VERBS {
            let key = format!(r"Software\Classes\SystemFileAssociations\.{ext}\shell\{verb}");
            let key_h = HSTRING::from(key.as_str());
            let r = unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, PCWSTR(key_h.as_ptr())) };
            if r.is_err() && r != ERROR_FILE_NOT_FOUND {
                return Err(format!(r"couldn't remove HKCU\{key}: {}", r.to_hresult().message()));
            }
        }
    }
    Ok(())
}

// ------------------------------------------------------ single instance

/// True if another SecureSandbox Desktop window is already open. Keeps a
/// named mutex open for the rest of this process so later starts see us.
pub fn another_instance_running() -> bool {
    let name = HSTRING::from(r"Local\SecureSandboxDesktop");
    match unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) } {
        // The handle is deliberately leaked: it must live as long as we do.
        Ok(_handle) => (unsafe { GetLastError() }) == ERROR_ALREADY_EXISTS,
        Err(_) => false,
    }
}

/// Hands requests to the window that's already open.
pub fn send_to_running(inbox: &Path, reqs: &[Request]) -> Result<(), String> {
    std::fs::create_dir_all(inbox).map_err(|e| e.to_string())?;
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos();
    for (i, req) in reqs.iter().enumerate() {
        let name = format!("{nanos}-{}-{i:04}", std::process::id());
        // Write under a temporary name, then rename, so the reader never
        // sees half a file.
        let tmp = inbox.join(format!("{name}.tmp"));
        std::fs::write(&tmp, req.encode()).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, inbox.join(format!("{name}.req"))).map_err(|e| e.to_string())?;
    }
    // We were started by Explorer, so we may bring windows forward; pass that
    // right on so the open window can come to the front.
    let _ = unsafe { AllowSetForegroundWindow(ASFW_ANY) };
    Ok(())
}

/// Takes all waiting requests out of the inbox, oldest first.
pub fn take_requests(inbox: &Path) -> Vec<Request> {
    let Ok(rd) = std::fs::read_dir(inbox) else { return Vec::new() };
    let mut files: Vec<PathBuf> =
        rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "req")).collect();
    files.sort();
    files
        .into_iter()
        .filter_map(|p| {
            let text = std::fs::read_to_string(&p).ok();
            let _ = std::fs::remove_file(&p);
            Request::decode(&text?)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<Request> {
        Request::from_args(v.iter().map(|s| s.to_string()))
    }

    #[test]
    fn parses_args() {
        assert_eq!(args(&["--run", r"C:\a b\c.exe"]), vec![Request::Run(r"C:\a b\c.exe".into())]);
        assert_eq!(args(&["--options", "d.bat"]), vec![Request::Options("d.bat".into())]);
        assert_eq!(args(&["--run"]), vec![]);
        assert_eq!(args(&[]), vec![]);
    }

    #[test]
    fn send_to_passes_plain_paths() {
        assert_eq!(
            args(&[r"C:\x\a.exe", r"C:\y z\b.bat"]),
            vec![Request::Run(r"C:\x\a.exe".into()), Request::Run(r"C:\y z\b.bat".into())]
        );
    }

    #[test]
    fn requests_round_trip() {
        for r in [Request::Run(r"C:\x\y z.exe".into()), Request::Options(r"D:\a.ps1".into())] {
            assert_eq!(Request::decode(&r.encode()), Some(r));
        }
    }
}
