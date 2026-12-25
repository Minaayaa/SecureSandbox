//! The window each run gets: status and controls on top, then tabs for the
//! live activity log, the memory analysis, the program's own output and an
//! inspection console.

use eframe::egui::{self, Color32, RichText};

use crate::files;
use crate::run::{LogEntry, Run, Status, Tab};

/// Tag colors, matching the HTML report's lanes where they overlap.
fn tag_color(tag: &str) -> Color32 {
    match tag {
        "START" | "EXIT" | "SUM" | "REPORT" => Color32::from_rgb(91, 141, 239),
        "KILL" | "ERROR" => Color32::from_rgb(214, 69, 69),
        "PROC" => Color32::from_rgb(63, 143, 214),
        "NET" => Color32::from_rgb(54, 179, 126),
        "DNS" => Color32::from_rgb(47, 166, 160),
        "CONN" => Color32::from_rgb(31, 158, 88),
        "FILE" => Color32::from_rgb(224, 148, 42),
        "SELF" => Color32::from_rgb(182, 57, 122),
        "MEM" => Color32::from_rgb(142, 91, 214),
        "INSP" => Color32::from_rgb(200, 170, 60),
        "TIME" => Color32::from_rgb(120, 120, 130),
        _ => Color32::from_rgb(110, 110, 120),
    }
}

fn tag_help(tag: &str) -> &'static str {
    match tag {
        "NET" => "network connections seen in the system's connection table",
        "DNS" => "host names the program looked up",
        "CONN" => "connections and data sent/received, seen by the API hooks",
        "FILE" => "files the program opened for writing",
        "SELF" => "the program checking whether it is sandboxed (answers were faked)",
        "MEM" => "URLs/IPs and suspicious memory found by scanning the program's memory",
        "TIME" => "sleeps and timer calls",
        "PROC" => "child processes",
        "INSP" => "inspection commands",
        "OWN" => "memory the sandbox itself put into the program",
        _ => "",
    }
}

pub fn show(ctx: &egui::Context, run: &mut Run) {
    if !run.open {
        return;
    }
    let mut open = true;
    let title = format!("{} — {}", run.name, status_text(run));
    egui::Window::new(title)
        .id(egui::Id::unique(("run", run.id)))
        .open(&mut open)
        .default_size([720.0, 460.0])
        .min_size([420.0, 240.0])
        .default_pos(egui::Pos2::new(60.0 + (run.id % 8) as f32 * 30.0, 40.0 + (run.id % 8) as f32 * 30.0))
        .show(ctx, |ui| {
            controls(ui, run);
            ui.separator();
            ui.horizontal(|ui| {
                for (tab, label) in [(Tab::Activity, "Activity"), (Tab::Memory, "Memory"), (Tab::Output, "Program output"), (Tab::Inspect, "Inspect")] {
                    ui.selectable_value(&mut run.tab, tab, label);
                }
            });
            ui.separator();
            match run.tab {
                Tab::Activity => activity(ui, run),
                Tab::Memory => memory(ui, run),
                Tab::Output => output(ui, run),
                Tab::Inspect => inspect(ui, run),
            }
        });
    run.open = open;
}

fn status_text(run: &Run) -> String {
    let t = run.elapsed().as_secs_f32();
    match run.status {
        Status::Running if run.paused => format!("paused, {t:.0}s"),
        Status::Running => format!("running, {t:.0}s"),
        Status::Finished(c) => format!("exited {c} after {t:.1}s"),
    }
}

fn controls(ui: &mut egui::Ui, run: &mut Run) {
    ui.horizontal_wrapped(|ui| {
        let running = run.running();
        if run.paused {
            if ui.add_enabled(running, egui::Button::new("▶ Resume")).clicked() {
                run.send("resume");
            }
        } else if ui.add_enabled(running, egui::Button::new("⏸ Pause")).clicked() {
            run.send("pause");
        }
        if ui.add_enabled(running, egui::Button::new("⏹ Kill")).clicked() {
            run.kill();
        }
        ui.separator();
        let report = run.report();
        if ui.add_enabled(report.is_some(), egui::Button::new("Open report")).on_disabled_hover_text("written when the run ends").clicked() {
            if let Some(r) = report {
                files::open_report(&r);
            }
        }
        if ui.button("Open run folder").clicked() {
            files::open_external(&run.dir);
        }
        if run.screen.is_some() && ui.selectable_label(run.screen_open, "🖥 Windows").on_hover_text("the program's own windows").clicked() {
            run.screen_open = !run.screen_open;
        }
        ui.separator();
        let o = &run.options;
        ui.label(
            RichText::new(format!(
                "{} · children {} · hooks {} · limit {}",
                o.isolation.label(),
                if o.allow_children { "on" } else { "off" },
                if o.hooks { "on" } else { "off" },
                if o.timeout_s > 0 { format!("{}s", o.timeout_s) } else { "none".into() }
            ))
            .small()
            .weak(),
        );
    });
}

fn entry_row(ui: &mut egui::Ui, e: &LogEntry, show_extra: bool) {
    ui.horizontal_top(|ui| {
        ui.label(RichText::new(format!("{:>8}", e.time)).monospace().weak());
        let tag = egui::Frame::new().fill(tag_color(&e.tag)).corner_radius(3).inner_margin(egui::Margin::symmetric(4, 0));
        tag.show(ui, |ui| ui.label(RichText::new(format!("{:<5}", e.tag)).monospace().color(Color32::WHITE)));
        ui.add(egui::Label::new(RichText::new(&e.text).monospace()).wrap());
    });
    if show_extra && !e.extra.is_empty() {
        ui.indent(("extra", e.time.as_str(), e.text.len()), |ui| {
            ui.add(egui::Label::new(RichText::new(e.extra.join("\n")).monospace()).wrap());
        });
    }
}

fn activity(ui: &mut egui::Ui, run: &mut Run) {
    let shared = run.shared.clone();
    let shared = shared.lock().unwrap();
    let mut tags: Vec<&str> = shared.log.iter().map(|e| e.tag.as_str()).collect();
    tags.sort_unstable();
    tags.dedup();
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("show:").weak());
        for tag in tags {
            let mut on = !run.hidden_tags.iter().any(|t| t == tag);
            let text = RichText::new(tag).color(if on { tag_color(tag) } else { Color32::GRAY });
            let r = ui.toggle_value(&mut on, text);
            let r = if tag_help(tag).is_empty() { r } else { r.on_hover_text(tag_help(tag)) };
            if r.changed() {
                if on {
                    run.hidden_tags.retain(|t| t != tag);
                } else {
                    run.hidden_tags.push(tag.to_string());
                }
            }
        }
    });
    ui.separator();
    egui::ScrollArea::vertical().stick_to_bottom(true).id_salt(("activity", run.id)).auto_shrink(false).show(ui, |ui| {
        for e in shared.log.iter().filter(|e| !run.hidden_tags.contains(&e.tag)) {
            // Inspection output belongs to the Inspect tab; the summary stays here.
            entry_row(ui, e, e.tag != "INSP");
        }
        if shared.log.is_empty() {
            ui.label(RichText::new("starting…").weak());
        }
    });
}

fn memory(ui: &mut egui::Ui, run: &mut Run) {
    let shared = run.shared.clone();
    let shared = shared.lock().unwrap();
    egui::ScrollArea::vertical().stick_to_bottom(run.memory_summary.is_none()).id_salt(("memory", run.id)).auto_shrink(false).show(ui, |ui| {
        if let Some(summary) = &run.memory_summary {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(summary.trim()).monospace()).wrap());
            });
            ui.add_space(8.0);
            ui.label(RichText::new("Findings as they came in:").strong());
        } else if run.running() {
            ui.label(RichText::new("Live findings. A full summary appears here when the run ends.").weak());
        } else if !run.options.memory_scan {
            ui.label(RichText::new("Memory scanning was turned off for this run.").weak());
        }
        let mut any = false;
        for e in shared.log.iter().filter(|e| e.tag == "MEM") {
            entry_row(ui, e, true);
            any = true;
        }
        if !any {
            ui.label(RichText::new("No memory findings yet.").weak());
        }
    });
}

fn output(ui: &mut egui::Ui, run: &mut Run) {
    let shared = run.shared.clone();
    let shared = shared.lock().unwrap();
    egui::ScrollArea::both().stick_to_bottom(true).id_salt(("output", run.id)).auto_shrink(false).show(ui, |ui| {
        if shared.output.is_empty() {
            ui.label(RichText::new("The program hasn't written anything to its console. (Windowed programs show their own windows.)").weak());
        } else {
            ui.label(RichText::new(shared.output.as_str()).monospace());
        }
    });
}

fn inspect(ui: &mut egui::Ui, run: &mut Run) {
    let running = run.running();
    ui.horizontal_wrapped(|ui| {
        for (cmd, help) in [
            ("ps", "processes in the sandbox"),
            ("threads", "threads and where they started"),
            ("modules", "loaded DLLs, including hidden ones"),
            ("maps exec", "executable memory not backed by a file"),
            ("regs", "registers of every thread"),
            ("help", "all commands"),
        ] {
            if ui.add_enabled(running, egui::Button::new(RichText::new(cmd).monospace())).on_hover_text(help).clicked() {
                run.send(cmd);
            }
        }
    });
    let mut submit = false;
    ui.horizontal(|ui| {
        let r = ui.add_enabled(
            running,
            egui::TextEdit::singleline(&mut run.command_input)
                .hint_text("command, e.g. dump probe.exe+0 256   or   find http")
                .font(egui::TextStyle::Monospace)
                .desired_width(ui.available_width() - 60.0),
        );
        if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            submit = true;
            r.request_focus();
        }
        if ui.add_enabled(running, egui::Button::new("Send")).clicked() {
            submit = true;
        }
    });
    if submit && !run.command_input.trim().is_empty() {
        let cmd = std::mem::take(&mut run.command_input);
        run.send(cmd.trim());
    }
    if !running {
        ui.label(RichText::new("The run has ended; inspection needs a running program.").weak());
    }
    ui.separator();
    let shared = run.shared.clone();
    let shared = shared.lock().unwrap();
    egui::ScrollArea::vertical().stick_to_bottom(true).id_salt(("inspect", run.id)).auto_shrink(false).show(ui, |ui| {
        for e in shared.log.iter().filter(|e| e.tag == "INSP") {
            ui.label(RichText::new(&e.text).monospace().strong().color(tag_color("INSP")));
            if !e.extra.is_empty() {
                ui.add(egui::Label::new(RichText::new(e.extra.join("\n")).monospace()).extend());
            }
            ui.add_space(4.0);
        }
    });
}
