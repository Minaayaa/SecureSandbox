//! The desktop's files: where they live, importing them, and how each kind
//! of file is started inside the sandbox.

use std::path::{Path, PathBuf};

use eframe::egui::Color32;

pub struct Paths {
    /// Imported files; what the desktop shows.
    pub desktop: PathBuf,
    /// One folder per run: report, memory summary, log, output.
    pub runs: PathBuf,
    /// Requests from Explorer's right-click menu for an already-open window.
    pub inbox: PathBuf,
}

impl Paths {
    pub fn new() -> Self {
        let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let root = base.join("SecureSandbox");
        let p = Self { desktop: root.join("desktop"), runs: root.join("runs"), inbox: root.join("inbox") };
        let _ = std::fs::create_dir_all(&p.desktop);
        let _ = std::fs::create_dir_all(&p.runs);
        p
    }
}

/// Copies `src` onto the desktop, renaming it "name (2).ext" etc. if taken.
pub fn import(paths: &Paths, src: &Path) -> Result<PathBuf, String> {
    if !src.is_file() {
        return Err(format!("{} is not a file", src.display()));
    }
    let name = src.file_name().ok_or("no file name")?.to_string_lossy().into_owned();
    if src.parent() == Some(paths.desktop.as_path()) {
        return Ok(src.to_path_buf());
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.clone(), String::new()),
    };
    let mut dest = paths.desktop.join(&name);
    let mut n = 2;
    while dest.exists() {
        dest = paths.desktop.join(format!("{stem} ({n}){ext}"));
        n += 1;
    }
    std::fs::copy(src, &dest).map_err(|e| format!("couldn't copy {}: {e}", src.display()))?;
    Ok(dest)
}

/// Like `import`, but if the desktop already has an identical copy under
/// the same name, uses that instead of adding "name (2)".
pub fn import_or_reuse(paths: &Paths, src: &Path) -> Result<PathBuf, String> {
    if let Some(name) = src.file_name() {
        let existing = paths.desktop.join(name);
        if existing.is_file() {
            if let (Ok(a), Ok(b)) = (std::fs::read(src), std::fs::read(&existing)) {
                if a == b {
                    return Ok(existing);
                }
            }
        }
    }
    import(paths, src)
}

/// Files on the desktop, sorted by name.
pub fn list(paths: &Paths) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(&paths.desktop)
        .map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_file()).collect())
        .unwrap_or_default();
    v.sort_by_key(|p| p.file_name().map(|n| n.to_string_lossy().to_lowercase()));
    v
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Exe,
    Batch,
    PowerShell,
    WindowsScript,
    Dll,
    Other,
}

impl Kind {
    pub fn of(path: &Path) -> Self {
        let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        match ext.as_str() {
            "exe" | "com" | "scr" => Kind::Exe,
            "bat" | "cmd" => Kind::Batch,
            "ps1" => Kind::PowerShell,
            "vbs" | "js" | "jse" | "vbe" | "wsf" => Kind::WindowsScript,
            "dll" | "ocx" | "cpl" => Kind::Dll,
            _ => Kind::Other,
        }
    }

    pub fn runnable(self) -> bool {
        self != Kind::Other
    }

    /// Scripts start other programs all the time, so they need children.
    pub fn wants_children(self) -> bool {
        matches!(self, Kind::Batch | Kind::PowerShell | Kind::WindowsScript)
    }

    pub fn color(self) -> Color32 {
        match self {
            Kind::Exe => Color32::from_rgb(70, 130, 220),
            Kind::Batch => Color32::from_rgb(110, 110, 120),
            Kind::PowerShell => Color32::from_rgb(40, 90, 170),
            Kind::WindowsScript => Color32::from_rgb(200, 150, 40),
            Kind::Dll => Color32::from_rgb(140, 90, 200),
            Kind::Other => Color32::from_rgb(150, 150, 150),
        }
    }

    pub fn args_hint(self) -> &'static str {
        match self {
            Kind::Dll => "export to call, e.g. DllRegisterServer or #1 (default #1)",
            _ => "arguments",
        }
    }
}

/// The command line that runs `path` (with `args`) inside the sandbox, or
/// None if this kind of file can't be run.
pub fn command_for(path: &Path, args: &str) -> Option<Vec<String>> {
    let p = path.to_string_lossy().into_owned();
    let mut extra = split_args(args);
    let mut cmd: Vec<String> = match Kind::of(path) {
        Kind::Exe => vec![p],
        Kind::Batch => vec!["cmd.exe".into(), "/c".into(), p],
        Kind::PowerShell => ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]
            .iter()
            .map(|s| s.to_string())
            .chain([p])
            .collect(),
        Kind::WindowsScript => vec!["cscript.exe".into(), "//nologo".into(), p],
        Kind::Dll => {
            let export = if extra.is_empty() { "#1".to_string() } else { extra.remove(0) };
            vec!["rundll32.exe".into(), format!("{p},{export}")]
        }
        Kind::Other => return None,
    };
    cmd.extend(extra);
    Some(cmd)
}

/// Splits on whitespace, keeping "quoted parts" together.
fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in s.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => {
                cur.push(c);
                any = true;
            }
        }
    }
    if any {
        out.push(cur);
    }
    out
}

/// Opens a file or folder with its default program (Explorer, browser...).
pub fn open_external(path: &Path) {
    // A trailing backslash makes Explorer treat it as a folder even if its
    // name looks like a file (older run folders end in ".exe").
    let arg = if path.is_dir() { format!("{}\\", path.display()) } else { path.display().to_string() };
    let _ = std::process::Command::new("explorer.exe").arg(arg).spawn();
}

/// Opens a run's report in the default browser. Firefox won't load file://
/// pages from under %APPDATA% or %LOCALAPPDATA% (Temp excepted) and says
/// "file not found", and runs live in %LOCALAPPDATA%, so the browser gets a
/// copy in the temp folder, named after the run folder. The report is one
/// self-contained file, so the copy shows the same.
pub fn open_report(report: &Path) {
    let name = report
        .parent()
        .and_then(|d| d.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "report".into());
    let dir = std::env::temp_dir().join("SecureSandbox-reports");
    let copy = dir.join(format!("{name}.html"));
    match std::fs::create_dir_all(&dir).and_then(|_| std::fs::copy(report, &copy)) {
        Ok(_) => open_external(&copy),
        Err(_) => open_external(report),
    }
}

/// Opens Explorer with `path` selected.
pub fn show_in_folder(path: &Path) {
    let _ = std::process::Command::new("explorer.exe").arg(format!("/select,{}", path.display())).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_split_with_quotes() {
        assert_eq!(split_args(r#"a "b c"  d"#), vec!["a", "b c", "d"]);
        assert_eq!(split_args(r#""""#), vec![""]);
        assert!(split_args("   ").is_empty());
    }

    #[test]
    fn dll_uses_export_argument() {
        let c = command_for(Path::new(r"C:\x\a.dll"), "Run 1").unwrap();
        assert_eq!(c, vec!["rundll32.exe", r"C:\x\a.dll,Run", "1"]);
        let c = command_for(Path::new(r"C:\x\a.dll"), "").unwrap();
        assert_eq!(c[1], r"C:\x\a.dll,#1");
    }
}
