//! Builds the hook DLL a second time for 32-bit (i686) and puts it next to
//! sandbox.exe as sandbox_hook32.dll, for injecting into 32-bit (WOW64)
//! programs. The 64-bit sandbox_hook.dll comes from the normal workspace
//! build.
//!
//! Needs the i686-pc-windows-msvc Rust target; without it this only warns,
//! and 32-bit programs then run without hooks, with an error that says so.

use std::path::{Path, PathBuf};
use std::process::Command;

const TARGET: &str = "i686-pc-windows-msvc";

fn main() {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let workspace = manifest.join("..").join("..");
    for p in ["crates/hook/src", "crates/hook/Cargo.toml", "vendor/retour/src", "Cargo.lock"] {
        println!("cargo:rerun-if-changed={}", workspace.join(p).display());
    }

    // OUT_DIR is <target>/<profile>/build/sandbox-<hash>/out; sandbox.exe
    // lands in <target>/<profile>.
    let out = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let Some(profile_dir) = out.ancestors().nth(3).map(Path::to_path_buf) else { return };
    let Some(target_dir) = profile_dir.parent() else { return };
    let release = std::env::var("PROFILE").as_deref() == Ok("release");

    if !target_installed() {
        println!(
            "cargo:warning=sandbox_hook32.dll not built: the {TARGET} Rust target isn't installed \
             (rustup target add {TARGET}); 32-bit programs will run without hooks"
        );
        return;
    }

    // Its own target folder: the outer build holds the lock on this one.
    let hook_target = target_dir.join("hook32");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = Command::new(cargo);
    cmd.current_dir(&workspace)
        .args(["build", "--offline", "-p", "hook", "--target", TARGET, "--target-dir"])
        .arg(&hook_target);
    if release {
        cmd.arg("--release");
    }
    // Settings meant for the outer build only.
    for var in ["CARGO_TARGET_DIR", "CARGO_BUILD_TARGET", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_MAKEFLAGS"] {
        cmd.env_remove(var);
    }
    match cmd.status() {
        Ok(s) if s.success() => {}
        Ok(s) => panic!("building the 32-bit hook DLL failed ({s})"),
        Err(e) => panic!("couldn't run cargo for the 32-bit hook DLL: {e}"),
    }

    let built = hook_target.join(TARGET).join(if release { "release" } else { "debug" }).join("sandbox_hook.dll");
    let dest = profile_dir.join("sandbox_hook32.dll");
    if let Err(e) = std::fs::copy(&built, &dest) {
        panic!("copying {} to {}: {e}", built.display(), dest.display());
    }
}

fn target_installed() -> bool {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    Command::new(rustc)
        .args(["--print", "target-libdir", "--target", TARGET])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
        .is_some_and(|dir| dir.is_dir())
}
