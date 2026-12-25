//! Scripted walk-through for testing the GUI without a person at the mouse.
//! Started by setting SANDBOX_DESKTOP_SELFTEST to a folder: the app imports a
//! file, runs memtest.exe, hello.bat and probe.exe (paused) from its desktop,
//! sends inspection commands, switches tabs, opens the options dialog, saves
//! a screenshot of each step into that folder, and quits.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui;

use crate::run::{RunOptions, Tab};
use crate::{Action, App, LaunchDialog};

pub struct SelfTest {
    dir: PathBuf,
    step: usize,
    at: Instant,
    /// Screenshot to take once new windows have finished appearing.
    pending: Option<&'static str>,
}

impl SelfTest {
    pub fn from_env() -> Option<Self> {
        let dir = PathBuf::from(std::env::var_os("SANDBOX_DESKTOP_SELFTEST")?);
        let _ = std::fs::create_dir_all(&dir);
        Some(Self { dir, step: 0, at: Instant::now(), pending: None })
    }
}

fn shot(ctx: &egui::Context, dir: &std::path::Path, name: &str) {
    let path = dir.join(format!("{name}.png"));
    ctx.request_screenshot(move |img| {
        let bytes: Vec<u8> = img.pixels.iter().flat_map(|c| c.to_array()).collect();
        let [w, h] = img.size;
        let _ = image::save_buffer(&path, &bytes, w as u32, h as u32, image::ColorType::Rgba8);
    });
}

impl App {
    fn find_file(&self, name: &str) -> Option<PathBuf> {
        self.files.iter().find(|p| p.file_name().is_some_and(|n| n.eq_ignore_ascii_case(name))).cloned()
    }

    fn focus_run(&mut self, idx: usize, tab: Tab) {
        for (i, r) in self.runs.iter_mut().enumerate() {
            r.open = i == idx;
        }
        if let Some(r) = self.runs.get_mut(idx) {
            r.tab = tab;
        }
    }

    pub(crate) fn selftest_tick(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some(t) = self.selftest.as_mut() else { return };
        ctx.request_repaint_after(Duration::from_millis(100));
        let waited = t.at.elapsed();
        let dir = t.dir.clone();
        // egui lays a new window out invisibly in its first frame and then
        // fades it in, so screenshots wait until that has settled.
        if let Some(name) = t.pending {
            if waited >= Duration::from_millis(700) {
                shot(ctx, &dir, name);
                t.pending = None;
                t.at = Instant::now();
            }
            return;
        }
        // (minimum wait before this step, what it does)
        let wait = [1500, 0, 3000, 5000, 0, 1500, 1500, 1500, 500, 500, 2500, 300, 800, 1500, 500][t.step.min(14)];
        if waited < Duration::from_millis(wait) {
            return;
        }
        let step = t.step;
        t.step += 1;
        t.at = Instant::now();
        let mut t_pending: Option<&'static str> = None;
        let log = |m: &str| {
            let _ = std::fs::write(dir.join(format!("step{step}.txt")), m);
        };

        match step {
            0 => t_pending = Some("1-desktop"),
            1 => {
                let src = dir.join("imported-note.txt");
                let _ = std::fs::write(&src, "imported by the self-test");
                actions.push(Action::Import(vec![src]));
                for name in ["memtest.exe", "hello.bat"] {
                    match self.find_file(name) {
                        Some(f) => actions.push(self.quick_run(&f, false)),
                        None => log(&format!("{name} missing from the desktop")),
                    }
                }
            }
            2 => {
                self.focus_run(0, Tab::Activity);
                t_pending = Some("2-activity");
            }
            3 => {
                self.focus_run(0, Tab::Memory);
                t_pending = Some("3-memory");
            }
            4 => match self.find_file("probe.exe") {
                Some(f) => actions.push(self.quick_run(&f, true)),
                None => log("probe.exe missing"),
            },
            5 => {
                let i = self.runs.len() - 1;
                self.runs[i].send("ps");
                self.runs[i].send("modules");
                self.focus_run(i, Tab::Inspect);
            }
            6 => t_pending = Some("4-inspect"),
            7 => {
                let i = self.runs.len() - 1;
                self.runs[i].send("resume");
                self.focus_run(1, Tab::Output);
                t_pending = Some("5-output");
            }
            8 => {
                if let Some(f) = self.find_file("memtest.exe") {
                    self.launch = Some(LaunchDialog { options: RunOptions::for_kind(&self.defaults, crate::files::Kind::of(&f)), file: f });
                }
                for r in &mut self.runs {
                    r.open = false;
                }
                t_pending = Some("6-dialog");
            }
            // Hidden desktop: run a windowed program, look at it, type into it.
            9 => {
                self.launch = None;
                match self.find_file("wintest.exe") {
                    Some(f) => actions.push(self.quick_run(&f, false)),
                    None => log("wintest.exe missing"),
                }
            }
            10 => t_pending = Some("7-windows"),
            11 | 12 => {
                // wintest: 420x160 window, text box at client (12,36)-(292,62),
                // OK button at (300,36)-(390,62). Non-client offset ~ (8,31).
                let i = self.runs.len() - 1;
                let Some(screen) = self.runs[i].screen.clone() else {
                    log("no screen for wintest run");
                    return;
                };
                let (origin, w) = match screen.frame.lock().unwrap().as_ref() {
                    Some(f) if f.size[0] > 0 => (f.origin, f.size[0]),
                    _ => {
                        log("no window captured");
                        return;
                    }
                };
                let s = w as f32 / 420.0;
                let at = |cx: f32, cy: f32| (origin.0 + ((8.0 + cx) * s) as i32, origin.1 + ((31.0 + cy) * s) as i32);
                use crate::screen::{Button, Input};
                if step == 11 {
                    let (x, y) = at(150.0, 49.0);
                    screen.send(Input::Press(x, y, Button::Left));
                    screen.send(Input::Release(x, y, Button::Left));
                    screen.send(Input::Text("hello sandbox".into()));
                    log(&format!("typed at {x},{y} (scale {s})"));
                } else {
                    let (x, y) = at(345.0, 49.0);
                    screen.send(Input::Press(x, y, Button::Left));
                    screen.send(Input::Release(x, y, Button::Left));
                    log(&format!("clicked OK at {x},{y}"));
                }
            }
            13 => {
                let i = self.runs.len() - 1;
                self.focus_run(i, Tab::Output);
                t_pending = Some("8-wintest-output");
            }
            _ => {
                let summary: Vec<String> = self
                    .runs
                    .iter()
                    .map(|r| format!("{}: {:?} paused={} log_entries={}", r.name, r.status, r.paused, r.shared.lock().unwrap().log.len()))
                    .collect();
                let _ = std::fs::write(dir.join("done.txt"), summary.join("\n"));
                // Don't leave the imported test notes on the user's desktop.
                for f in self.files.iter().filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("imported-note"))) {
                    let _ = std::fs::remove_file(f);
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                self.selftest = None;
            }
        }
        if let Some(t) = self.selftest.as_mut() {
            t.pending = t_pending;
        }
    }
}
