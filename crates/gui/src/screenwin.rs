//! The "screen" window of a run: the sandboxed program's own windows, drawn
//! inside the GUI desktop, with clicks and typing passed on to them.

use eframe::egui::{self, Color32, Event, Key, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Vec2};

use crate::run::Run;
use crate::screen::{Button, Input};

/// Windows virtual-key code for keys that don't arrive as text.
fn vk(key: Key) -> Option<u16> {
    Some(match key {
        Key::Enter => 0x0D,
        Key::Tab => 0x09,
        Key::Backspace => 0x08,
        Key::Escape => 0x1B,
        Key::Delete => 0x2E,
        Key::Insert => 0x2D,
        Key::Home => 0x24,
        Key::End => 0x23,
        Key::PageUp => 0x21,
        Key::PageDown => 0x22,
        Key::ArrowLeft => 0x25,
        Key::ArrowUp => 0x26,
        Key::ArrowRight => 0x27,
        Key::ArrowDown => 0x28,
        Key::F1 => 0x70,
        Key::F2 => 0x71,
        Key::F3 => 0x72,
        Key::F4 => 0x73,
        Key::F5 => 0x74,
        Key::F10 => 0x79,
        _ => return None,
    })
}

pub fn show(ctx: &egui::Context, run: &mut Run) {
    let Some(screen) = run.screen.clone() else { return };

    // New capture? Upload it.
    let generation = screen.generation.load(std::sync::atomic::Ordering::Relaxed);
    let mut window_count = 0;
    let mut origin = (0, 0);
    let mut size = [0usize; 2];
    let mut titles: Vec<(isize, String, bool)> = Vec::new();
    if let Some(frame) = screen.frame.lock().unwrap().as_ref() {
        window_count = frame.windows.len();
        origin = frame.origin;
        size = frame.size;
        titles = frame.windows.iter().map(|w| (w.hwnd, w.title.clone(), w.minimized)).collect();
        if generation != run.screen_generation && size[0] > 0 {
            let image = egui::ColorImage::from_rgba_unmultiplied(size, &frame.rgba);
            match &mut run.screen_texture {
                Some(t) => t.set(image, egui::TextureOptions::LINEAR),
                None => run.screen_texture = Some(ctx.load_texture(format!("screen-{}", run.id), image, egui::TextureOptions::LINEAR)),
            }
        }
    }
    run.screen_generation = generation;

    // Pop up by itself the first time the program shows a window.
    if window_count > 0 && size[0] > 0 && !run.screen_shown_once {
        run.screen_shown_once = true;
        run.screen_open = true;
    }
    if !run.screen_open {
        return;
    }

    let mut open = true;
    let default = Vec2::new((size[0] as f32 + 24.0).clamp(360.0, 1000.0), (size[1] as f32 + 90.0).clamp(220.0, 760.0));
    egui::Window::new(format!("🖥 {} — windows", run.name))
        .id(egui::Id::unique(("screen", run.id)))
        .open(&mut open)
        .default_size(default)
        .default_pos(Pos2::new(140.0 + (run.id % 6) as f32 * 30.0, 70.0 + (run.id % 6) as f32 * 30.0))
        .show(ctx, |ui| {
            // Window list: what the program has open, with close/restore.
            ui.horizontal_wrapped(|ui| {
                if titles.is_empty() {
                    ui.label(RichText::new(if run.running() { "no windows open" } else { "the program has ended" }).weak());
                }
                for (hwnd, title, minimized) in &titles {
                    let name = if title.is_empty() { "(untitled)".to_string() } else { short(title, 28) };
                    ui.label(RichText::new(name).color(if *minimized { Color32::GRAY } else { Color32::WHITE }));
                    if *minimized && ui.small_button("restore").clicked() {
                        screen.send(Input::Restore(*hwnd));
                    }
                    if ui.small_button("✕").on_hover_text("ask this window to close").clicked() {
                        screen.send(Input::Close(*hwnd));
                    }
                    ui.separator();
                }
            });
            if let Some(err) = screen.error.lock().unwrap().as_ref() {
                ui.colored_label(Color32::from_rgb(240, 120, 100), err);
            }
            ui.separator();

            let Some(texture_id) = run.screen_texture.as_ref().filter(|_| size[0] > 0).map(|t| t.id()) else {
                if run.running() {
                    ui.label(RichText::new("Waiting for the program to show a window…").weak());
                }
                return;
            };
            let scale = (ui.available_width() / size[0] as f32).min(1.0).max(0.1);
            let shown = Vec2::new(size[0] as f32, size[1] as f32) * scale;
            egui::ScrollArea::both().id_salt(("screen-scroll", run.id)).max_height(760.0).show(ui, |ui| {
                let (rect, response) = ui.allocate_exact_size(shown, Sense::click_and_drag());
                ui.painter().image(texture_id, rect, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), Color32::WHITE);
                if run.screen_focus {
                    ui.painter().rect_stroke(rect, 0.0, Stroke::new(2.0, Color32::from_rgb(90, 160, 255)), StrokeKind::Outside);
                }
                forward_input(ui, run, &screen, rect, &response, origin, scale);
            });
            ui.label(
                RichText::new(if run.screen_focus {
                    "Typing goes to the sandboxed program. Click outside the picture to stop."
                } else {
                    "Click into the picture to use the program. Windows run on a hidden desktop: they can't see or touch yours."
                })
                .small()
                .weak(),
            );
        });
    run.screen_open = open;
    if !open {
        run.screen_focus = false;
    }
}

fn forward_input(
    ui: &mut egui::Ui,
    run: &mut Run,
    screen: &crate::screen::Screen,
    rect: Rect,
    response: &egui::Response,
    origin: (i32, i32),
    scale: f32,
) {
    let to_desktop = |p: Pos2| -> (i32, i32) {
        (origin.0 + ((p.x - rect.min.x) / scale).round() as i32, origin.1 + ((p.y - rect.min.y) / scale).round() as i32)
    };
    // While typing into the program, keep Tab/arrows/Escape away from egui.
    if run.screen_focus {
        response.request_focus();
        ui.memory_mut(|m| {
            m.set_focus_lock_filter(
                response.id,
                egui::EventFilter { tab: true, horizontal_arrows: true, vertical_arrows: true, escape: true },
            )
        });
    }
    if response.double_clicked() {
        if let Some(p) = response.interact_pointer_pos() {
            let (x, y) = to_desktop(p);
            screen.send(Input::DoubleClick(x, y));
        }
    }

    let events = ui.input(|i| i.events.clone());
    for ev in events {
        match ev {
            Event::PointerMoved(p) if rect.contains(p) || run.screen_pressed => {
                let (x, y) = to_desktop(p);
                screen.send(Input::Move(x, y));
            }
            Event::PointerButton { pos, button, pressed, .. } => {
                let b = match button {
                    egui::PointerButton::Primary => Button::Left,
                    egui::PointerButton::Secondary => Button::Right,
                    _ => continue,
                };
                let (x, y) = to_desktop(pos);
                if pressed {
                    if rect.contains(pos) && ui.ctx().layer_id_at(pos) == Some(ui.layer_id()) {
                        run.screen_focus = true;
                        run.screen_pressed = true;
                        screen.send(Input::Press(x, y, b));
                    } else {
                        run.screen_focus = false;
                    }
                } else if run.screen_pressed {
                    run.screen_pressed = false;
                    screen.send(Input::Release(x, y, b));
                }
            }
            Event::MouseWheel { delta, .. } if response.hovered() => {
                if let Some(p) = response.hover_pos() {
                    let (x, y) = to_desktop(p);
                    screen.send(Input::Wheel(x, y, (delta.y.signum() * 120.0) as i32));
                }
            }
            Event::Text(t) if run.screen_focus => screen.send(Input::Text(t)),
            Event::Key { key, pressed, .. } if run.screen_focus => {
                if let Some(code) = vk(key) {
                    screen.send(Input::Key(code, pressed));
                }
            }
            _ => {}
        }
    }
}

fn short(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { format!("{}…", s.chars().take(max - 1).collect::<String>()) }
}
