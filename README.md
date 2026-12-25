# SecureSandbox

A Windows sandbox that runs a program with reduced rights and shows you what it does: the processes it starts, the hosts it looks up and connects to, the files it writes, and the URLs and IP addresses that turn up in its memory. Written in Rust.

> **Not a guarantee of safety.** This is a user-mode sandbox, not a virtual machine. The default mode stops most writes but **does not stop the program reading your files or using the network**. Run suspected malware in a disposable VM.

## Features

- **Restriction:** a Low integrity token with privileges removed, inside a Job Object with memory and process limits, extra process mitigations and a clean environment (your tokens and API keys are not passed on).
- **Optional AppContainer:** blocks access to your files, and optionally all networking.
- **API hooks:** an injected DLL reports DNS lookups, connections, data sent and received, and file writes, in child processes too.
- **Memory analysis:** finds URLs and IPs, including ones built or downloaded at runtime, and flags executable memory not backed by a file.
- **Live inspection:** pause the program and look at its threads, modules, memory map, registers and raw memory.
- **HTML report:** a self-contained timeline of the run that loads nothing from the network.
- **Desktop GUI:** drag files in, double-click to run them sandboxed, and optionally keep their windows on a separate hidden desktop.

## Build

You need Windows and a recent stable Rust toolchain with the MSVC build tools (the project uses edition 2024).

```powershell
rustup target add i686-pc-windows-msvc
```

```powershell
cargo build --release
```

The first command is optional. Without the 32-bit target, 32-bit programs run without hooks.

The output is in `target\release`. Keep the executables and hook DLLs together in one folder.

| File | What it is |
| --- | --- |
| `sandbox.exe` | The command-line sandbox |
| `sandbox-desktop.exe` | The GUI, which runs `sandbox.exe` for you |
| `sandbox_hook.dll`, `sandbox_hook32.dll` | Hooks injected into the sandboxed program |
| `demo.exe` | Harmless demo that does things the sandbox notices (connects to example.com) |
| `probe.exe` | Test program that reports what the sandbox blocks |

## Usage

```powershell
.\target\release\sandbox.exe .\target\release\demo.exe
```

Run with no access to your files and no network:

```powershell
.\target\release\sandbox.exe --no-network .\target\release\probe.exe
```

Or start the GUI:

```powershell
.\target\release\sandbox-desktop.exe
```

The command line writes `sandbox-report-<pid>.html` to the current folder, plus a `.memory.txt` file when there are memory findings. These can contain local paths and data from the program, so check them before sharing.

### Isolation levels

| Option | Writes to your profile | Reads your files | Network |
| --- | --- | --- | --- |
| (default) | Blocked | **Allowed** | **Allowed** |
| `--appcontainer` | Blocked | Blocked | Outbound internet only |
| `--no-network` | Blocked | Blocked | None |
| `--no-restrict` | **Allowed** | **Allowed** | **Allowed** |

### Common options

| Option | Effect |
| --- | --- |
| `--allow-children` | Let the program start other processes (blocked by default) |
| `--timeout <secs>` | Kill the program after this long |
| `--memory-mb <n>` | Memory limit for the whole sandbox (default 1024) |
| `--copy-in <path>` | With an AppContainer, run a copy of a script or file from inside it |
| `--grant-read <path>` | With an AppContainer, let the program read one file |
| `--inspect`, `--pause-at-start` | Type inspection commands while it runs (`help` lists them) |
| `--accelerate-sleeps` | Shorten long sleeps |
| `--desktop <name>` | Run on a hidden Windows desktop |
| `--no-hooks`, `--no-hardening` | Turn off hooks or the extra lockdown for programs that fail with them |

`sandbox.exe --help` lists everything.

## Limitations

- Network connections are found by polling, so very short ones can be missed, especially with `--no-hooks`.
- A program can detect or get around the hooks, for example by making system calls directly.
- The hidden desktop view may show GPU-drawn windows as black.
- `--spoof-parent` is experimental and can make the program fail to start.

## Layout

| Folder | Contents |
| --- | --- |
| `crates/sandbox` | Command-line sandbox |
| `crates/hook` | Injected hook DLL |
| `crates/gui` | Desktop GUI |
| `crates/demo`, `crates/probe` | Test programs |
| `vendor/retour` | Copy of retour 0.3.1 with a fix for 32-bit builds (has its own license) |
