//! Builds a clean environment for the sandboxed program, so it does not
//! inherit API keys, tokens, or other secrets from the launching shell.
//!
//! The variable set mirrors what a fresh Windows logon has, so the program
//! still sees a normal-looking environment (an empty or odd one is itself a
//! sandbox fingerprint).

use std::path::PathBuf;

/// Variables copied from the real environment if present. Everything else
/// (user-defined variables, tool configuration, credentials) is dropped.
const PASSTHROUGH: &[&str] = &[
    "ALLUSERSPROFILE",
    "APPDATA",
    "CommonProgramFiles",
    "CommonProgramFiles(x86)",
    "CommonProgramW6432",
    "COMPUTERNAME",
    "ComSpec",
    "HOMEDRIVE",
    "HOMEPATH",
    "LOCALAPPDATA",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "ProgramData",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
    "PUBLIC",
    "SystemDrive",
    "SystemRoot",
    "USERDOMAIN",
    "USERNAME",
    "USERPROFILE",
    "windir",
];

pub struct EnvOptions {
    /// Point TEMP/TMP at a folder the low-integrity program can write to.
    pub low_integrity: bool,
    /// Use this folder for TEMP/TMP instead (an AppContainer's own; it is
    /// cleaned up with the container, not here).
    pub temp_dir: Option<PathBuf>,
    /// Extra KEY=VALUE pairs from the command line.
    pub extra: Vec<(String, String)>,
}

pub struct Environment {
    /// Variables for the sandboxed program, sorted by name.
    pub vars: Vec<(String, String)>,
    /// Per-run temp folder to delete when the sandbox finishes.
    pub temp_to_clean: Option<PathBuf>,
}

pub fn build(opts: &EnvOptions) -> Environment {
    let mut vars: Vec<(String, String)> = PASSTHROUGH
        .iter()
        .filter_map(|&k| std::env::var(k).ok().map(|v| (k.to_string(), v)))
        .collect();

    // Only system directories on PATH: the user's PATH can point at
    // personal tool folders and leaks what is installed.
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    vars.push((
        "Path".into(),
        format!(
            r"{root}\system32;{root};{root}\System32\Wbem;{root}\System32\WindowsPowerShell\v1.0\;{root}\System32\OpenSSH\"
        ),
    ));

    let temp_to_clean = if opts.low_integrity && opts.temp_dir.is_none() { per_run_temp_dir() } else { None };
    let temp = opts.temp_dir.clone().or_else(|| temp_to_clean.clone()).unwrap_or_else(std::env::temp_dir);
    let temp = temp.to_string_lossy().into_owned();
    vars.push(("TEMP".into(), temp.clone()));
    vars.push(("TMP".into(), temp));

    for (k, v) in &opts.extra {
        vars.retain(|(existing, _)| !existing.eq_ignore_ascii_case(k));
        vars.push((k.clone(), v.clone()));
    }

    vars.sort_by_key(|(k, _)| k.to_uppercase());
    Environment { vars, temp_to_clean }
}

/// A low-integrity process can't write to the normal %TEMP%, so each run
/// gets a fresh folder under AppData\LocalLow (which carries a Low
/// integrity label that new subfolders inherit). The random hex name looks
/// like an ordinary temp folder rather than announcing a sandbox.
fn per_run_temp_dir() -> Option<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos();
    let id = (nanos as u64) ^ ((std::process::id() as u64) << 32);
    let dir = PathBuf::from(std::env::var("USERPROFILE").ok()?)
        .join("AppData")
        .join("LocalLow")
        .join("Temp")
        .join(format!("{id:016x}"));
    std::fs::create_dir_all(&dir).ok()?;
    Some(dir)
}

/// Encodes variables as a CreateProcess Unicode environment block:
/// `KEY=VALUE\0KEY=VALUE\0\0`.
pub fn to_block(vars: &[(String, String)]) -> Vec<u16> {
    let mut block = Vec::new();
    for (k, v) in vars {
        block.extend(format!("{k}={v}").encode_utf16());
        block.push(0);
    }
    if vars.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

/// Parses a `KEY=VALUE` command-line argument.
pub fn parse_pair(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.to_string(), v.to_string())),
        _ => Err(format!("expected KEY=VALUE, got '{s}'")),
    }
}
