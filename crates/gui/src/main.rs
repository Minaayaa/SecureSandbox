//! SecureSandbox Desktop: a small desktop for running files in the sandbox.
//! Files are imported onto the desktop (drag & drop or the menu), started
//! with a double-click, and every run gets a window with its live activity,
//! memory analysis, program output and an inspection console. The actual
//! sandboxing is done by `sandbox.exe`, which must sit next to this exe.

#![windows_subsystem = "windows"]

mod clock;
mod files;
mod run;
mod runwin;
mod screen;
mod screenwin;
mod selftest;
mod shell;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, Color32, CornerRadius, FontId, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2};

use files::{Kind, Paths};
use run::{Run, RunOptions, Status};

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();
    // `--install-shell` / `--uninstall-shell`: add or remove Explorer's
    // "Send to → SecureSandbox" without opening a window (exit code 0 = done).
    for (flag, f) in [("--install-shell", shell::install as fn() -> Result<(), String>), ("--uninstall-shell", shell::uninstall)] {
        if args.iter().any(|a| a == flag) {
            std::process::exit(if f().is_ok() { 0 } else { 1 });
        }
    }
    // Files from Send to (plain paths), or `--run` / `--options <file>`.
    let requests = shell::Request::from_args(args.into_iter().skip(1));
    let others = shell::another_instance_running();
    if others && !requests.is_empty() && shell::send_to_running(&Paths::new().inbox, &requests).is_ok() {
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("SecureSandbox Desktop")
            .with_inner_size([1100.0, 720.0])
            .with_min_inner_size([640.0, 420.0])
            .with_drag_and_drop(true),
        ..Default::default()
    };
    eframe::run_native("SecureSandbox Desktop", options, Box::new(move |_cc| Ok(Box::new(App::new(requests)))))
}

/// Something the user asked for during this frame, applied after drawing.
enum Action {
    Import(Vec<PathBuf>),
    Run(PathBuf, RunOptions),
    ConfigureRun(PathBuf, bool),
    Remove(PathBuf),
    Toast(String),
    /// Send to → SecureSandbox from Explorer: import the file, then run it.
    FromShell(shell::Request),
}

struct LaunchDialog {
    file: PathBuf,
    options: RunOptions,
}

struct App {
    paths: Paths,
    sandbox: PathBuf,
    files: Vec<PathBuf>,
    files_checked: Instant,
    selected: Option<PathBuf>,
    runs: Vec<Run>,
    next_id: u64,
    defaults: RunOptions,
    launch: Option<LaunchDialog>,
    editing_defaults: bool,
    confirm_remove: Option<PathBuf>,
    toasts: Vec<(String, Instant)>,
    selftest: Option<selftest::SelfTest>,
    /// Send to requests not yet handled (the ones we were started with).
    pending: Vec<shell::Request>,
    inbox_checked: Instant,
}

impl App {
    fn new(requests: Vec<shell::Request>) -> Self {
        let paths = Paths::new();
        let sandbox = std::env::current_exe().unwrap_or_default().with_file_name("sandbox.exe");
        let files = files::list(&paths);
        Self {
            paths,
            sandbox,
            files,
            files_checked: Instant::now(),
            selected: None,
            runs: Vec::new(),
            next_id: 1,
            defaults: RunOptions::default(),
            launch: None,
            editing_defaults: false,
            confirm_remove: None,
            toasts: Vec::new(),
            selftest: selftest::SelfTest::from_env(),
            pending: requests,
            inbox_checked: Instant::now(),
        }
    }

    fn toast(&mut self, msg: impl Into<String>) {
        self.toasts.push((msg.into(), Instant::now()));
    }

    fn apply(&mut self, action: Action, ctx: &egui::Context) {
        match action {
            Action::Import(paths) => {
                let mut ok = 0;
                for p in paths {
                    match files::import(&self.paths, &p) {
                        Ok(_) => ok += 1,
                        Err(e) => self.toast(e),
                    }
                }
                if ok > 0 {
                    self.toast(format!("imported {ok} file(s)"));
                }
                self.files = files::list(&self.paths);
            }
            Action::Run(file, options) => {
                if !self.sandbox.exists() {
                    self.toast(format!("{} not found: build the whole workspace", self.sandbox.display()));
                    return;
                }
                match Run::start(self.next_id, &self.sandbox, &self.paths.runs, &file, options, ctx) {
                    Ok(run) => {
                        self.next_id += 1;
                        self.runs.push(run);
                    }
                    Err(e) => self.toast(e),
                }
            }
            Action::ConfigureRun(file, paused) => {
                let mut options = RunOptions::for_kind(&self.defaults, Kind::of(&file));
                options.pause_at_start = paused;
                self.launch = Some(LaunchDialog { file, options });
            }
            Action::Remove(file) => self.confirm_remove = Some(file),
            Action::Toast(t) => self.toast(t),
            Action::FromShell(req) => {
                let (src, configure) = match &req {
                    shell::Request::Run(p) => (p, false),
                    shell::Request::Options(p) => (p, true),
                };
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                if !Kind::of(src).runnable() {
                    self.toast(format!("{} isn't something that can be run", src.display()));
                    return;
                }
                match files::import_or_reuse(&self.paths, src) {
                    Ok(dest) => {
                        self.files = files::list(&self.paths);
                        self.selected = Some(dest.clone());
                        let next = if configure { Action::ConfigureRun(dest, false) } else { self.quick_run(&dest, false) };
                        self.apply(next, ctx);
                    }
                    Err(e) => self.toast(e),
                }
            }
        }
    }

    fn quick_run(&self, file: &PathBuf, paused: bool) -> Action {
        let kind = Kind::of(file);
        if !kind.runnable() {
            return Action::Toast(format!(
                "{} isn't something that can be run (exe, dll, bat/cmd, ps1, vbs/js)",
                file.file_name().unwrap_or_default().to_string_lossy()
            ));
        }
        let mut options = RunOptions::for_kind(&self.defaults, kind);
        options.pause_at_start = paused;
        Action::Run(file.clone(), options)
    }

    fn taskbar(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        egui::Panel::bottom("taskbar")
            .exact_size(40.0)
            .frame(egui::Frame::new().fill(Color32::from_rgb(24, 26, 32)).inner_margin(egui::Margin::symmetric(8, 4)))
            .show(ui, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.menu_button(egui::RichText::new("🖥  Sandbox").strong(), |ui| {
                        if ui.button("Import files…").clicked() {
                            if let Some(picked) = rfd::FileDialog::new().set_title("Import into the sandbox desktop").pick_files() {
                                actions.push(Action::Import(picked));
                            }
                            ui.close();
                        }
                        if ui.button("Default run options…").clicked() {
                            self.editing_defaults = true;
                            ui.close();
                        }
                        ui.separator();
                        if ui.button("Open desktop folder").clicked() {
                            files::open_external(&self.paths.desktop);
                            ui.close();
                        }
                        if ui.button("Open runs folder").clicked() {
                            files::open_external(&self.paths.runs);
                            ui.close();
                        }
                        ui.separator();
                        let status = shell::status();
                        if status == shell::Status::Installed {
                            if ui.button("Remove \"Send to → SecureSandbox\"").clicked() {
                                let msg = match shell::uninstall() {
                                    Ok(()) => "removed \"Send to → SecureSandbox\"".to_string(),
                                    Err(e) => e,
                                };
                                actions.push(Action::Toast(msg));
                                ui.close();
                            }
                        } else {
                            let label = if matches!(status, shell::Status::OtherLocation(_)) {
                                "Fix \"Send to → SecureSandbox\" (program moved)"
                            } else {
                                "Add \"Send to → SecureSandbox\" to Explorer"
                            };
                            if ui.button(label).clicked() {
                                let msg = match shell::install() {
                                    Ok(()) => "added: right-click a file → Send to → SecureSandbox (on Windows 11 under \"Show more options\")".to_string(),
                                    Err(e) => e,
                                };
                                actions.push(Action::Toast(msg));
                                ui.close();
                            }
                        }
                        ui.separator();
                        if ui.button("Quit").clicked() {
                            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    });
                    ui.separator();

                    for run in &mut self.runs {
                        let (dot, color) = match run.status {
                            Status::Running if run.paused => ("⏸", Color32::from_rgb(230, 180, 60)),
                            Status::Running => ("●", Color32::from_rgb(80, 200, 120)),
                            Status::Finished(_) => ("■", Color32::GRAY),
                        };
                        let label = egui::RichText::new(format!("{dot} {}", short(&run.name, 18))).color(if run.open {
                            Color32::WHITE
                        } else {
                            Color32::from_gray(170)
                        });
                        let r = ui.add(egui::Button::selectable(run.open, label)).on_hover_text(format!(
                            "{}\n{}",
                            run.command.join(" "),
                            match run.status {
                                Status::Running => "running".to_string(),
                                Status::Finished(c) => format!("exited with code {c} (0x{c:08X})"),
                            }
                        ));
                        let _ = color;
                        if r.clicked() {
                            run.open = !run.open;
                        }
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let t = clock::now();
                        ui.label(egui::RichText::new(format!("{:02}:{:02}", t.hour, t.minute)).size(15.0));
                        let finished = self.runs.iter().filter(|r| !r.running()).count();
                        if finished > 0 && ui.small_button(format!("clear {finished} finished")).clicked() {
                            self.runs.retain(|r| r.running());
                        }
                    });
                });
            });
    }

    fn desktop(&mut self, ui: &mut egui::Ui, actions: &mut Vec<Action>) {
        let frame = egui::Frame::new().fill(Color32::from_rgb(30, 52, 74));
        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            let area = ui.max_rect();
            // Clicking empty desktop clears the selection.
            let bg = ui.interact(area, ui.scope_id().with("desktop-bg"), Sense::click());
            if bg.clicked() {
                self.selected = None;
            }
            bg.context_menu(|ui| {
                if ui.button("Import files…").clicked() {
                    if let Some(picked) = rfd::FileDialog::new().pick_files() {
                        actions.push(Action::Import(picked));
                    }
                    ui.close();
                }
                if ui.button("Refresh").clicked() {
                    self.files = files::list(&self.paths);
                    ui.close();
                }
                if ui.button("Open desktop folder").clicked() {
                    files::open_external(&self.paths.desktop);
                    ui.close();
                }
            });

            let painter = ui.painter_at(area);
            painter.text(
                area.right_bottom() - Vec2::new(14.0, 10.0),
                Align2::RIGHT_BOTTOM,
                "SecureSandbox",
                FontId::proportional(22.0),
                Color32::from_rgba_unmultiplied(255, 255, 255, 28),
            );
            if self.files.is_empty() {
                painter.text(
                    area.center(),
                    Align2::CENTER_CENTER,
                    "Drag files here, or use 🖥 Sandbox → Import files…\nDouble-click a file to run it in the sandbox.",
                    FontId::proportional(16.0),
                    Color32::from_gray(170),
                );
            }

            let cell = Vec2::new(96.0, 100.0);
            let cols = ((area.width() - 16.0) / cell.x).floor().max(1.0) as usize;
            let files = self.files.clone();
            for (i, file) in files.iter().enumerate() {
                let pos = area.min + Vec2::new(16.0 + (i % cols) as f32 * cell.x, 16.0 + (i / cols) as f32 * cell.y);
                let rect = Rect::from_min_size(pos, cell - Vec2::splat(6.0));
                let resp = ui.interact(rect, ui.scope_id().with(("icon", file)), Sense::click());
                let selected = self.selected.as_ref() == Some(file);
                draw_icon(ui, rect, file, selected, resp.hovered());

                if resp.clicked() {
                    self.selected = Some(file.clone());
                }
                if resp.double_clicked() {
                    actions.push(self.quick_run(file, false));
                }
                let resp = resp.on_hover_text(file.display().to_string());
                resp.context_menu(|ui| {
                    self.selected = Some(file.clone());
                    let runnable = Kind::of(file).runnable();
                    if ui.add_enabled(runnable, egui::Button::new("▶  Run")).clicked() {
                        actions.push(self.quick_run(file, false));
                        ui.close();
                    }
                    if ui.add_enabled(runnable, egui::Button::new("⏸  Run paused (inspect from the start)")).clicked() {
                        actions.push(self.quick_run(file, true));
                        ui.close();
                    }
                    if ui.add_enabled(runnable, egui::Button::new("⚙  Run with options…")).clicked() {
                        actions.push(Action::ConfigureRun(file.clone(), false));
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("Show in folder").clicked() {
                        files::show_in_folder(file);
                        ui.close();
                    }
                    if ui.button("Remove from desktop…").clicked() {
                        actions.push(Action::Remove(file.clone()));
                        ui.close();
                    }
                });
            }

            // Drag & drop: highlight while hovering, import on drop.
            let (hovering, dropped) =
                ui.ctx().input(|i| (!i.raw.hovered_files.is_empty(), i.raw.dropped_files.clone()));
            if hovering {
                painter.rect_filled(area, 0.0, Color32::from_rgba_unmultiplied(80, 160, 255, 40));
                painter.text(area.center(), Align2::CENTER_CENTER, "Drop to import", FontId::proportional(28.0), Color32::WHITE);
            }
            if !dropped.is_empty() {
                actions.push(Action::Import(dropped.iter().map(|f| f.path().to_path_buf()).collect()));
            }

            // Keyboard: Enter runs the selection, Delete removes it.
            if let Some(sel) = self.selected.clone() {
                if ui.ctx().input(|i| i.key_pressed(egui::Key::Enter)) && self.launch.is_none() {
                    actions.push(self.quick_run(&sel, false));
                }
                if ui.ctx().input(|i| i.key_pressed(egui::Key::Delete)) {
                    actions.push(Action::Remove(sel));
                }
            }
        });
    }

    fn dialogs(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        if let Some(dlg) = &mut self.launch {
            let mut open = true;
            let mut go = false;
            let kind = Kind::of(&dlg.file);
            egui::Window::new(format!("Run {}", dlg.file.file_name().unwrap_or_default().to_string_lossy()))
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(if kind == Kind::Dll { "Export:" } else { "Arguments:" });
                        ui.add(egui::TextEdit::singleline(&mut dlg.options.args).hint_text(kind.args_hint()).desired_width(320.0));
                    });
                    ui.separator();
                    options_editor(ui, &mut dlg.options);
                    ui.separator();
                    if let Some(cmd) = files::command_for(&dlg.file, &dlg.options.args) {
                        ui.label(egui::RichText::new(cmd.join(" ")).monospace().small().weak());
                    }
                    ui.horizontal(|ui| {
                        if ui.button(egui::RichText::new("▶  Run in sandbox").strong()).clicked() {
                            go = true;
                        }
                    });
                });
            if go {
                actions.push(Action::Run(dlg.file.clone(), dlg.options.clone()));
                self.launch = None;
            } else if !open {
                self.launch = None;
            }
        }

        if self.editing_defaults {
            let mut open = true;
            egui::Window::new("Default run options")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label("Used for double-click and Run. Scripts always get child processes allowed.");
                    ui.separator();
                    options_editor(ui, &mut self.defaults);
                });
            self.editing_defaults = open;
        }

        if let Some(file) = self.confirm_remove.clone() {
            let mut close = false;
            egui::Modal::new(egui::Id::unique("confirm-remove")).show(ctx, |ui| {
                ui.heading("Remove from desktop?");
                ui.label(format!(
                    "This permanently deletes the imported copy:\n{}\n\nThe original file you imported from is not touched.",
                    file.display()
                ));
                ui.horizontal(|ui| {
                    if ui.button("Delete copy").clicked() {
                        match std::fs::remove_file(&file) {
                            Ok(()) => actions.push(Action::Toast(format!("removed {}", file.display()))),
                            Err(e) => actions.push(Action::Toast(format!("couldn't remove: {e}"))),
                        }
                        self.selected = None;
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
            if close {
                self.confirm_remove = None;
                self.files = files::list(&self.paths);
            }
        }
    }

    fn toasts(&mut self, ctx: &egui::Context) {
        self.toasts.retain(|(_, t)| t.elapsed() < Duration::from_secs(6));
        if self.toasts.is_empty() {
            return;
        }
        egui::Area::new(egui::Id::unique("toasts")).anchor(Align2::RIGHT_BOTTOM, Vec2::new(-12.0, -52.0)).show(ctx, |ui| {
            for (msg, _) in &self.toasts {
                egui::Frame::popup(ui.style()).show(ui, |ui| {
                    ui.set_max_width(380.0);
                    ui.label(msg);
                });
            }
        });
        ctx.request_repaint_after(Duration::from_millis(500));
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let mut actions = Vec::new();

        for run in &mut self.runs {
            run.poll();
        }
        // Pick up files added to the desktop folder from outside.
        if self.files_checked.elapsed() > Duration::from_secs(2) {
            self.files = files::list(&self.paths);
            self.files_checked = Instant::now();
        }
        // Right-clicks in Explorer while this window is open.
        if self.inbox_checked.elapsed() > Duration::from_millis(300) {
            self.pending.extend(shell::take_requests(&self.paths.inbox));
            self.inbox_checked = Instant::now();
        }
        actions.extend(self.pending.drain(..).map(Action::FromShell));
        if !self.sandbox.exists() {
            egui::Panel::top("missing").show(ui, |ui| {
                ui.colored_label(
                    Color32::from_rgb(240, 120, 100),
                    format!("sandbox.exe not found next to this program ({}). Build the whole workspace.", self.sandbox.display()),
                );
            });
        }

        self.taskbar(ui, &mut actions);
        self.desktop(ui, &mut actions);
        for run in &mut self.runs {
            runwin::show(&ctx, run);
            screenwin::show(&ctx, run);
        }
        self.dialogs(&ctx, &mut actions);
        self.selftest_tick(&ctx, &mut actions);
        self.toasts(&ctx);

        for a in actions {
            self.apply(a, &ctx);
        }
        // Keep clocks and elapsed times moving while something runs.
        let busy = self.runs.iter().any(|r| r.running());
        ctx.request_repaint_after(Duration::from_millis(if busy { 250 } else { 1000 }));
    }
}

fn options_editor(ui: &mut egui::Ui, o: &mut RunOptions) {
    egui::Grid::new("opts").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
        ui.label("Isolation");
        egui::ComboBox::from_id_salt("iso").selected_text(o.isolation.label()).width(240.0).show_ui(ui, |ui| {
            for iso in run::Isolation::ALL {
                ui.selectable_value(&mut o.isolation, iso, iso.label());
            }
        });
        ui.end_row();

        ui.label("Time limit");
        ui.horizontal(|ui| {
            ui.add(egui::DragValue::new(&mut o.timeout_s).range(0..=86_400).suffix(" s"));
            ui.label(egui::RichText::new("0 = none").weak());
        });
        ui.end_row();

        ui.label("Memory limit");
        ui.add(egui::DragValue::new(&mut o.memory_mb).range(0..=65_536).suffix(" MB"));
        ui.end_row();

        ui.label("Processes");
        ui.checkbox(&mut o.allow_children, "allow child processes");
        ui.end_row();

        ui.label("Hardening");
        ui.checkbox(&mut o.hardening, "extra lockdown (recommended)").on_hover_text(
            "No fonts from outside the Windows Fonts folder, no legacy extension DLLs,
             no DLLs from network shares, no child processes unless allowed above,
             and no access to windows or global atoms outside the sandbox.
             Turn off only for a program that won't run with it.",
        );
        ui.end_row();

        ui.label("Monitoring");
        ui.vertical(|ui| {
            ui.checkbox(&mut o.hooks, "API hooks (DNS, connects, file writes, timing)");
            ui.add_enabled(o.hooks, egui::Checkbox::new(&mut o.accelerate_sleeps, "skip long sleeps"));
            ui.checkbox(&mut o.memory_scan, "scan memory for URLs and IPs");
        });
        ui.end_row();

        ui.label("Start");
        ui.checkbox(&mut o.pause_at_start, "paused at the first instruction");
        ui.end_row();

        ui.label("Windows");
        ui.checkbox(&mut o.own_desktop, "on a hidden desktop, shown here")
            .on_hover_text("The program can't see, screenshot or type into your real desktop.\nOff: its windows open on your desktop like a normal program.");
        ui.end_row();
    });
    if o.isolation == run::Isolation::Normal {
        ui.colored_label(Color32::from_rgb(240, 150, 80), "⚠ Normal rights: the program can read and change your files.");
    }
}

fn draw_icon(ui: &egui::Ui, rect: Rect, file: &std::path::Path, selected: bool, hovered: bool) {
    let painter = ui.painter();
    if selected || hovered {
        let fill = if selected { Color32::from_rgba_unmultiplied(120, 170, 255, 70) } else { Color32::from_rgba_unmultiplied(255, 255, 255, 22) };
        painter.rect(rect, CornerRadius::same(6), fill, Stroke::NONE, StrokeKind::Inside);
    }
    let kind = Kind::of(file);
    let doc = Rect::from_center_size(Pos2::new(rect.center().x, rect.top() + 32.0), Vec2::new(40.0, 48.0));
    painter.rect(doc, CornerRadius::same(4), Color32::from_gray(238), Stroke::new(1.0, Color32::from_gray(90)), StrokeKind::Inside);
    let band = Rect::from_min_max(Pos2::new(doc.left(), doc.bottom() - 18.0), doc.right_bottom());
    painter.rect_filled(band, CornerRadius { nw: 0, ne: 0, sw: 4, se: 4 }, kind.color());
    let ext = file.extension().map(|e| e.to_string_lossy().to_uppercase()).unwrap_or_else(|| "FILE".into());
    painter.text(band.center(), Align2::CENTER_CENTER, short(&ext, 4), FontId::monospace(11.0), Color32::WHITE);
    if kind.runnable() {
        painter.text(doc.center() - Vec2::new(0.0, 8.0), Align2::CENTER_CENTER, "▶", FontId::proportional(14.0), kind.color());
    }

    let name = file.file_name().unwrap_or_default().to_string_lossy();
    let galley = painter.layout(
        short(&name, 30),
        FontId::proportional(12.0),
        Color32::WHITE,
        rect.width() - 4.0,
    );
    let pos = Pos2::new(rect.center().x - galley.size().x / 2.0, doc.bottom() + 6.0);
    painter.galley(pos, galley, Color32::WHITE);
}

fn short(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(max - 1).collect::<String>())
    }
}
