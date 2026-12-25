//! Shows the windows of a program running on its own hidden desktop (see
//! the sandbox's `--desktop`) and passes the user's clicks and typing on.
//!
//! A background thread joins that desktop (window handles, capture and
//! hit-testing are all per-desktop), captures every visible top-level
//! window with PrintWindow a few times a second and composes them into one
//! image, bottom to top. Input from the GUI arrives as `Input` events and
//! is delivered as posted window messages, since real input (SendInput)
//! only ever goes to the desktop you're looking at.
//!
//! Limits: windows drawn with the GPU (games, Chromium, some WinUI apps)
//! may capture as black, and programs that read raw input or poll the
//! keyboard state won't notice posted messages.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui;
use windows::Win32::Foundation::{HWND, LPARAM, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DWMWA_EXTENDED_FRAME_BOUNDS, DwmGetWindowAttribute};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS, DeleteDC,
    DeleteObject, GetDC, HBITMAP, HDC, ReleaseDC, SRCCOPY, ScreenToClient, SelectObject,
};
use windows::Win32::Storage::Xps::{PRINT_WINDOW_FLAGS, PrintWindow};
use windows::Win32::System::StationsAndDesktops::{CloseDesktop, OpenDesktopW, SetThreadDesktop};
use windows::Win32::UI::Input::KeyboardAndMouse::{MAPVK_VK_TO_VSC, MapVirtualKeyW};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GUITHREADINFO, GetGUIThreadInfo, GetWindowRect, GetWindowTextW, GetWindowThreadProcessId, HTCAPTION,
    HTCLIENT, HTCLOSE, HTMAXBUTTON, HTMINBUTTON, IsIconic, IsWindowVisible, IsZoomed, PostMessageW, SC_CLOSE,
    SC_MAXIMIZE, SC_MINIMIZE, SC_RESTORE, SMTO_ABORTIFHUNG, SWP_NOACTIVATE, SWP_NOSIZE, SWP_NOZORDER, SendMessageTimeoutW,
    SetWindowPos, WM_CHAR, WM_CLOSE, WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_NCHITTEST, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SYSCOMMAND, WindowFromPoint,
};
use windows::core::{BOOL, HSTRING};

/// PW_RENDERFULLCONTENT: also capture DirectComposition content where possible.
const PW_RENDERFULLCONTENT: u32 = 2;
const MAX_SIDE: i32 = 4096;
const FRAME_EVERY: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Button {
    Left,
    Right,
}

/// Input for the hidden desktop, in its screen coordinates.
pub enum Input {
    Move(i32, i32),
    Press(i32, i32, Button),
    Release(i32, i32, Button),
    DoubleClick(i32, i32),
    Wheel(i32, i32, i32),
    /// Typed text (one WM_CHAR per UTF-16 unit).
    Text(String),
    /// A non-text key: virtual-key code; also sends the matching WM_CHAR for
    /// Enter, Tab, Backspace and Escape.
    Key(u16, bool),
    Close(isize),
    Restore(isize),
}

pub struct WindowInfo {
    pub hwnd: isize,
    pub title: String,
    pub minimized: bool,
}

pub struct Frame {
    /// Hidden-desktop coordinates of the image's top-left pixel.
    pub origin: (i32, i32),
    pub size: [usize; 2],
    pub rgba: Vec<u8>,
    pub windows: Vec<WindowInfo>,
}

pub struct Screen {
    pub name: String,
    pub frame: Mutex<Option<Frame>>,
    pub generation: AtomicU64,
    pub error: Mutex<Option<String>>,
    input: Mutex<Sender<Input>>,
    stop: AtomicBool,
}

impl Screen {
    pub fn start(name: String, ctx: egui::Context) -> Arc<Screen> {
        let (tx, rx) = channel();
        let screen = Arc::new(Screen {
            name,
            frame: Mutex::new(None),
            generation: AtomicU64::new(0),
            error: Mutex::new(None),
            input: Mutex::new(tx),
            stop: AtomicBool::new(false),
        });
        let s = screen.clone();
        std::thread::Builder::new()
            .name("hidden-desktop-viewer".into())
            .spawn(move || viewer(&s, rx, &ctx))
            .ok();
        screen
    }

    pub fn send(&self, input: Input) {
        let _ = self.input.lock().unwrap().send(input);
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        self.stop();
    }
}

fn viewer(screen: &Screen, rx: Receiver<Input>, ctx: &egui::Context) {
    // The sandbox creates the desktop just before starting the program.
    let started = Instant::now();
    let desk = loop {
        if screen.stop.load(Ordering::Relaxed) {
            return;
        }
        // GENERIC_ALL: read, enumerate, create (for capture DCs) and journal-free input via messages.
        match unsafe { OpenDesktopW(&HSTRING::from(screen.name.as_str()), Default::default(), false, 0x01FF) } {
            Ok(d) => break d,
            Err(e) if started.elapsed() > Duration::from_secs(10) => {
                *screen.error.lock().unwrap() = Some(format!("couldn't open the program's desktop: {e}"));
                ctx.request_repaint();
                return;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    if let Err(e) = unsafe { SetThreadDesktop(desk) } {
        *screen.error.lock().unwrap() = Some(format!("couldn't join the program's desktop: {e}"));
        unsafe {
            let _ = CloseDesktop(desk);
        }
        return;
    }

    let mut state = InputState::default();
    while !screen.stop.load(Ordering::Relaxed) {
        let tick = Instant::now();
        while let Ok(ev) = rx.try_recv() {
            state.deliver(ev);
        }
        let frame = capture();
        *screen.frame.lock().unwrap() = Some(frame);
        screen.generation.fetch_add(1, Ordering::Relaxed);
        ctx.request_repaint();
        // Input arriving mid-wait is handled promptly; frames stay at ~10/s.
        while tick.elapsed() < FRAME_EVERY {
            match rx.recv_timeout(FRAME_EVERY.saturating_sub(tick.elapsed())) {
                Ok(ev) => state.deliver(ev),
                Err(_) => break,
            }
        }
    }
    unsafe {
        let _ = CloseDesktop(desk);
    }
}

/// Visible top-level windows of this thread's desktop, topmost first.
fn top_level_windows() -> Vec<HWND> {
    unsafe extern "system" fn collect(hwnd: HWND, l: LPARAM) -> BOOL {
        let v = unsafe { &mut *(l.0 as *mut Vec<HWND>) };
        v.push(hwnd);
        true.into()
    }
    let mut all: Vec<HWND> = Vec::new();
    unsafe {
        let _ = EnumWindows(Some(collect), LPARAM(&mut all as *mut _ as isize));
    }
    all.into_iter().filter(|&h| unsafe { IsWindowVisible(h) }.as_bool()).collect()
}

fn window_rect(h: HWND) -> Option<RECT> {
    let mut r = RECT::default();
    unsafe { GetWindowRect(h, &mut r).ok()? };
    (r.right > r.left && r.bottom > r.top).then_some(r)
}

/// The part of the window that is actually drawn, inside `full`.
fn visible_rect(h: HWND, full: RECT) -> RECT {
    let mut v = RECT::default();
    let ok = unsafe {
        DwmGetWindowAttribute(h, DWMWA_EXTENDED_FRAME_BOUNDS, &mut v as *mut RECT as *mut _, size_of::<RECT>() as u32)
    };
    let inside = v.left >= full.left && v.top >= full.top && v.right <= full.right && v.bottom <= full.bottom;
    if ok.is_ok() && inside && v.right > v.left && v.bottom > v.top { v } else { full }
}

fn title(h: HWND) -> String {
    let mut buf = [0u16; 256];
    let n = unsafe { GetWindowTextW(h, &mut buf) };
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

fn capture() -> Frame {
    let wins = top_level_windows();
    let mut infos = Vec::new();
    // (window, full rect, visible part): Windows counts invisible resize
    // borders as part of the window; they'd capture as black edges.
    let mut shown: Vec<(HWND, RECT, RECT)> = Vec::new();
    for &h in &wins {
        let minimized = unsafe { IsIconic(h) }.as_bool();
        let t = title(h);
        if !t.is_empty() {
            infos.push(WindowInfo { hwnd: h.0 as isize, title: t, minimized });
        }
        if !minimized {
            if let Some(r) = window_rect(h) {
                shown.push((h, r, visible_rect(h, r)));
            }
        }
    }
    if shown.is_empty() {
        return Frame { origin: (0, 0), size: [0, 0], rgba: Vec::new(), windows: infos };
    }
    let left = shown.iter().map(|(_, _, v)| v.left).min().unwrap();
    let top = shown.iter().map(|(_, _, v)| v.top).min().unwrap();
    let right = shown.iter().map(|(_, _, v)| v.right).max().unwrap().min(left + MAX_SIDE);
    let bottom = shown.iter().map(|(_, _, v)| v.bottom).max().unwrap().min(top + MAX_SIDE);
    let (w, h) = (right - left, bottom - top);

    unsafe {
        let screen_dc = GetDC(None);
        let (canvas, bits, canvas_bmp, old) = dib(screen_dc, w, h);
        // Bottom-most first, so higher windows paint over lower ones.
        for &(hwnd, r, v) in shown.iter().rev() {
            let (ww, wh) = ((r.right - r.left).min(MAX_SIDE), (r.bottom - r.top).min(MAX_SIDE));
            let (wdc, _, wbmp, wold) = dib(screen_dc, ww, wh);
            let _ = PrintWindow(hwnd, wdc, PRINT_WINDOW_FLAGS(PW_RENDERFULLCONTENT));
            let _ = BitBlt(
                canvas,
                v.left - left,
                v.top - top,
                v.right - v.left,
                v.bottom - v.top,
                Some(wdc),
                v.left - r.left,
                v.top - r.top,
                SRCCOPY,
            );
            SelectObject(wdc, wold);
            let _ = DeleteObject(wbmp.into());
            let _ = DeleteDC(wdc);
        }
        let n = (w * h) as usize;
        let src = std::slice::from_raw_parts(bits as *const u8, n * 4);
        let mut rgba = Vec::with_capacity(n * 4);
        for px in src.chunks_exact(4) {
            rgba.extend_from_slice(&[px[2], px[1], px[0], 255]);
        }
        SelectObject(canvas, old);
        let _ = DeleteObject(canvas_bmp.into());
        let _ = DeleteDC(canvas);
        ReleaseDC(None, screen_dc);
        Frame { origin: (left, top), size: [w as usize, h as usize], rgba, windows: infos }
    }
}

/// A memory DC with a top-down 32-bit DIB selected, filled with a dark background.
unsafe fn dib(screen: HDC, w: i32, h: i32) -> (HDC, *mut std::ffi::c_void, HBITMAP, windows::Win32::Graphics::Gdi::HGDIOBJ) {
    unsafe {
        let dc = CreateCompatibleDC(Some(screen));
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits = std::ptr::null_mut();
        let bmp = CreateDIBSection(Some(dc), &info, DIB_RGB_COLORS, &mut bits, None, 0).unwrap_or_default();
        if !bits.is_null() {
            // 0x1E1E1E: the gaps between windows.
            std::slice::from_raw_parts_mut(bits as *mut u32, (w * h) as usize).fill(0x001E_1E1E);
        }
        let old = SelectObject(dc, bmp.into());
        (dc, bits, bmp, old)
    }
}

fn lparam_xy(x: i32, y: i32) -> LPARAM {
    LPARAM(((y as u16 as u32) << 16 | (x as u16 as u32)) as i32 as isize)
}

#[derive(Default)]
struct InputState {
    /// Top-level window that gets the keyboard (the last one clicked).
    keyboard_target: Option<HWND>,
    /// Dragging a window by its title bar: (window, last x, last y).
    dragging: Option<(HWND, i32, i32)>,
    left_down: bool,
    /// The control last clicked. Keyboard input goes here when the program
    /// hasn't processed the click yet (so Windows reports no focus).
    last_clicked: Option<HWND>,
}

impl InputState {
    fn deliver(&mut self, ev: Input) {
        unsafe {
            match ev {
                Input::Move(x, y) => {
                    if let Some((h, lx, ly)) = self.dragging {
                        if let Some(r) = window_rect(h) {
                            let _ = SetWindowPos(h, None, r.left + x - lx, r.top + y - ly, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
                        }
                        self.dragging = Some((h, x, y));
                    } else {
                        let (target, cx, cy) = self.client_target(x, y);
                        if let Some(t) = target {
                            let flags = if self.left_down { 1 } else { 0 }; // MK_LBUTTON
                            let _ = PostMessageW(Some(t), WM_MOUSEMOVE, WPARAM(flags), lparam_xy(cx, cy));
                        }
                    }
                }
                Input::Press(x, y, button) => {
                    let Some(hit_window) = window_at(x, y) else { return };
                    let top = top_level_of(hit_window);
                    self.keyboard_target = Some(top);
                    let hit = hit_test(hit_window, x, y);
                    if button == Button::Left && hit != HTCLIENT {
                        match hit {
                            HTCAPTION => self.dragging = Some((top, x, y)),
                            HTCLOSE => {
                                let _ = PostMessageW(Some(top), WM_SYSCOMMAND, WPARAM(SC_CLOSE as usize), LPARAM(0));
                            }
                            HTMINBUTTON => {
                                let _ = PostMessageW(Some(top), WM_SYSCOMMAND, WPARAM(SC_MINIMIZE as usize), LPARAM(0));
                            }
                            HTMAXBUTTON => {
                                let cmd = if IsZoomed(top).as_bool() { SC_RESTORE } else { SC_MAXIMIZE };
                                let _ = PostMessageW(Some(top), WM_SYSCOMMAND, WPARAM(cmd as usize), LPARAM(0));
                            }
                            _ => {}
                        }
                        return;
                    }
                    if button == Button::Left {
                        self.left_down = true;
                    }
                    let (target, cx, cy) = self.client_target(x, y);
                    self.last_clicked = target;
                    if let Some(t) = target {
                        let (msg, flags) = match button {
                            Button::Left => (WM_LBUTTONDOWN, 1),
                            Button::Right => (WM_RBUTTONDOWN, 2),
                        };
                        let _ = PostMessageW(Some(t), WM_MOUSEMOVE, WPARAM(0), lparam_xy(cx, cy));
                        let _ = PostMessageW(Some(t), msg, WPARAM(flags), lparam_xy(cx, cy));
                    }
                }
                Input::Release(x, y, button) => {
                    if button == Button::Left {
                        self.left_down = false;
                        if self.dragging.take().is_some() {
                            return;
                        }
                    }
                    let (target, cx, cy) = self.client_target(x, y);
                    if let Some(t) = target {
                        let msg = match button {
                            Button::Left => WM_LBUTTONUP,
                            Button::Right => WM_RBUTTONUP,
                        };
                        let _ = PostMessageW(Some(t), msg, WPARAM(0), lparam_xy(cx, cy));
                    }
                }
                Input::DoubleClick(x, y) => {
                    let (target, cx, cy) = self.client_target(x, y);
                    if let Some(t) = target {
                        let _ = PostMessageW(Some(t), WM_LBUTTONDBLCLK, WPARAM(1), lparam_xy(cx, cy));
                        let _ = PostMessageW(Some(t), WM_LBUTTONUP, WPARAM(0), lparam_xy(cx, cy));
                    }
                }
                Input::Wheel(x, y, delta) => {
                    if let Some(t) = window_at(x, y) {
                        let w = ((delta as i16 as u16 as usize) << 16) as usize;
                        let _ = PostMessageW(Some(t), WM_MOUSEWHEEL, WPARAM(w), lparam_xy(x, y));
                    }
                }
                Input::Text(text) => {
                    if let Some(t) = self.focus() {
                        for unit in text.encode_utf16() {
                            let _ = PostMessageW(Some(t), WM_CHAR, WPARAM(unit as usize), LPARAM(1));
                        }
                    }
                }
                Input::Key(vk, down) => {
                    let Some(t) = self.focus() else { return };
                    let scan = MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) as isize;
                    let l = if down { 1 | (scan << 16) } else { 1 | (scan << 16) | (0xC000_0000u32 as i32 as isize) };
                    let _ = PostMessageW(Some(t), if down { WM_KEYDOWN } else { WM_KEYUP }, WPARAM(vk as usize), LPARAM(l));
                    if down {
                        let ch = match vk {
                            0x0D => Some(0x0D),
                            0x09 => Some(0x09),
                            0x08 => Some(0x08),
                            0x1B => Some(0x1B),
                            _ => None,
                        };
                        if let Some(c) = ch {
                            let _ = PostMessageW(Some(t), WM_CHAR, WPARAM(c), LPARAM(l));
                        }
                    }
                }
                Input::Close(h) => {
                    let _ = PostMessageW(Some(HWND(h as *mut _)), WM_CLOSE, WPARAM(0), LPARAM(0));
                }
                Input::Restore(h) => {
                    let _ = PostMessageW(Some(HWND(h as *mut _)), WM_SYSCOMMAND, WPARAM(SC_RESTORE as usize), LPARAM(0));
                }
            }
        }
    }

    /// The window that should get a mouse message at (x, y), honouring a
    /// mouse capture the program set (e.g. a button being pressed), and the
    /// point in its client coordinates.
    fn client_target(&self, x: i32, y: i32) -> (Option<HWND>, i32, i32) {
        let under = window_at(x, y);
        let target = under.and_then(|w| gui_info(w).map(|g| g.hwndCapture).filter(|c| !c.is_invalid())).or(under);
        match target {
            Some(t) => {
                let mut p = POINT { x, y };
                unsafe {
                    let _ = ScreenToClient(t, &mut p);
                }
                (Some(t), p.x, p.y)
            }
            None => (None, x, y),
        }
    }

    /// The control with keyboard focus in the window last clicked.
    fn focus(&self) -> Option<HWND> {
        let top = self.keyboard_target.or_else(|| top_level_windows().first().copied())?;
        // Focus on a control inside the window wins; focus on the window
        // itself (or none yet, before the program has handled the click)
        // means the control last clicked.
        let focused = gui_info(top).map(|g| g.hwndFocus).filter(|f| !f.is_invalid() && *f != top);
        focused.or(self.last_clicked.filter(|&c| top_level_of(c) == top)).or(Some(top))
    }
}

fn window_at(x: i32, y: i32) -> Option<HWND> {
    let h = unsafe { WindowFromPoint(POINT { x, y }) };
    (!h.is_invalid()).then_some(h)
}

fn top_level_of(h: HWND) -> HWND {
    use windows::Win32::UI::WindowsAndMessaging::{GA_ROOT, GetAncestor};
    let root = unsafe { GetAncestor(h, GA_ROOT) };
    if root.is_invalid() { h } else { root }
}

fn gui_info(h: HWND) -> Option<GUITHREADINFO> {
    unsafe {
        let tid = GetWindowThreadProcessId(h, None);
        let mut info = GUITHREADINFO { cbSize: size_of::<GUITHREADINFO>() as u32, ..Default::default() };
        GetGUIThreadInfo(tid, &mut info).ok()?;
        Some(info)
    }
}

/// WM_NCHITTEST, with a short timeout so a hung program can't hang the viewer.
fn hit_test(h: HWND, x: i32, y: i32) -> u32 {
    let mut result = 0usize;
    let ok = unsafe { SendMessageTimeoutW(h, WM_NCHITTEST, WPARAM(0), lparam_xy(x, y), SMTO_ABORTIFHUNG, 200, Some(&mut result)) };
    if ok.0 == 0 { HTCLIENT } else { result as u32 }
}
