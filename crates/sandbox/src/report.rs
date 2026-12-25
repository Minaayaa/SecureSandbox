//! Turns the run's event log into a single self-contained HTML file: a
//! timeline chart (one lane per kind of event), summary stat cards, and the
//! full tagged event list underneath.
//!
//! The page is pure inline HTML/CSS/SVG with no external resources (no CDN
//! script, no font, no image fetch) — deliberately, since this report is
//! meant to be opened to review what a potentially malicious program did,
//! and the report itself shouldn't make any network request when viewed.

use std::fmt::Write as _;
use std::path::Path;

#[derive(Clone)]
pub struct Event {
    pub t: f64,
    pub tag: String,
    pub text: String,
}

#[derive(Default)]
pub struct Timeline {
    pub events: Vec<Event>,
}

impl Timeline {
    pub fn push(&mut self, t: f64, tag: &str, text: impl Into<String>) {
        self.events.push(Event { t, tag: tag.to_string(), text: text.into() });
    }
}

pub struct Summary {
    pub command: String,
    pub pid: u32,
    pub exit_code: u32,
    pub duration_s: f64,
    pub integrity: String,
    pub hooks: String,
    pub children: usize,
    pub dns_count: usize,
    pub endpoint_count: usize,
    pub file_writes: usize,
    pub self_checks: usize,
    pub memory_hits: usize,
    /// Readable memory analysis (see `memanalysis::MemAnalysis::summary`); empty to leave out.
    pub memory_text: String,
}

/// (tag, lane key, lane display label, color)
const LANES: &[(&str, &str, &str, &str)] = &[
    ("START", "life", "Lifecycle", "#5b8def"),
    ("EXIT", "life", "Lifecycle", "#5b8def"),
    ("KILL", "life", "Lifecycle", "#d64545"),
    ("ERROR", "life", "Lifecycle", "#d64545"),
    ("ALERT", "life", "Lifecycle", "#d64545"),
    ("SUM", "life", "Lifecycle", "#5b8def"),
    ("PROC", "proc", "Process", "#3f8fd6"),
    ("NET", "net", "Socket", "#36b37e"),
    ("DNS", "dns", "DNS", "#2fa6a0"),
    ("CONN", "conn", "Connect", "#1f9e58"),
    ("SEND", "data", "Data sent/received", "#4f9d69"),
    ("RECV", "data", "Data sent/received", "#4f9d69"),
    ("TLS", "data", "Data sent/received", "#2b7a4b"),
    ("FILE", "file", "File write", "#e0942a"),
    ("SELF", "self", "Self-check spoof", "#b6397a"),
    ("MEM", "mem", "Memory indicator", "#8e5bd6"),
];
const LANE_ORDER: &[(&str, &str)] =
    &[("life", "Lifecycle"), ("proc", "Process"), ("net", "Socket"), ("dns", "DNS"), ("conn", "Connect"), ("data", "Data sent/received"), ("file", "File write"), ("self", "Self-check spoof"), ("mem", "Memory indicator")];

fn lane_and_color(tag: &str) -> (&'static str, &'static str) {
    LANES
        .iter()
        .find(|(t, ..)| *t == tag)
        .map(|(_, lane, _, color)| (*lane, *color))
        .unwrap_or(("other", "#888888"))
}

fn html_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            _ => c.to_string(),
        })
        .collect()
}

fn render_chart(timeline: &Timeline) -> String {
    let max_t = timeline.events.iter().map(|e| e.t).fold(0.0_f64, f64::max).max(0.001);
    let margin_left = 150.0;
    let margin_right = 30.0;
    let margin_top = 20.0;
    let lane_h = 34.0;
    let chart_w = 1000.0_f64;
    let plot_w = chart_w - margin_left - margin_right;
    let chart_h = margin_top + LANE_ORDER.len() as f64 * lane_h + 40.0;

    let mut svg = String::new();
    let _ = write!(svg, r#"<svg viewBox="0 0 {chart_w} {chart_h}" width="100%" xmlns="http://www.w3.org/2000/svg" font-family="monospace" font-size="11">"#);

    // lane rows: alternating background + label + baseline
    for (i, (key, label)) in LANE_ORDER.iter().enumerate() {
        let y = margin_top + i as f64 * lane_h;
        let bg = if i % 2 == 0 { "#f6f7f9" } else { "#ffffff" };
        let _ = write!(
            svg,
            r#"<rect x="0" y="{y}" width="{chart_w}" height="{lane_h}" fill="{bg}"/>"#,
        );
        let _ = write!(
            svg,
            r##"<text x="8" y="{}" fill="#555">{}</text>"##,
            y + lane_h / 2.0 + 4.0,
            html_escape(label)
        );
        let _ = key; // key only used for matching below
    }

    // time axis ticks
    let ticks = 5;
    for i in 0..=ticks {
        let frac = i as f64 / ticks as f64;
        let x = margin_left + frac * plot_w;
        let t = frac * max_t;
        let y_bottom = margin_top + LANE_ORDER.len() as f64 * lane_h;
        let _ = write!(
            svg,
            r##"<line x1="{x}" y1="{margin_top}" x2="{x}" y2="{y_bottom}" stroke="#ddd" stroke-width="1"/>"##
        );
        let _ = write!(svg, r##"<text x="{x}" y="{}" fill="#777" text-anchor="middle">{:.1}s</text>"##, y_bottom + 16.0, t);
    }

    // dots
    for e in &timeline.events {
        let (lane, color) = lane_and_color(&e.tag);
        let Some(i) = LANE_ORDER.iter().position(|(k, _)| *k == lane) else { continue };
        let y = margin_top + i as f64 * lane_h + lane_h / 2.0;
        let x = margin_left + (e.t / max_t) * plot_w;
        let tooltip = format!("[{:.3}s] {} {}", e.t, e.tag, e.text);
        let _ = write!(
            svg,
            r##"<circle cx="{x:.1}" cy="{y:.1}" r="4.5" fill="{color}" fill-opacity="0.85" stroke="#000" stroke-opacity="0.15"><title>{}</title></circle>"##,
            html_escape(&tooltip)
        );
    }

    svg.push_str("</svg>");
    svg
}

fn render_rows(timeline: &Timeline) -> String {
    let mut rows = String::new();
    for e in &timeline.events {
        let (_, color) = lane_and_color(&e.tag);
        let _ = write!(
            rows,
            r#"<div class="row"><span class="t">{:>7.3}s</span><span class="tag" style="background:{color}">{}</span><span class="text">{}</span></div>"#,
            e.t,
            html_escape(&e.tag),
            html_escape(&e.text)
        );
    }
    rows
}

fn stat_card(label: &str, value: String) -> String {
    format!(r#"<div class="card"><div class="v">{}</div><div class="l">{}</div></div>"#, html_escape(&value), html_escape(label))
}

pub fn write_html(path: &Path, timeline: &Timeline, summary: &Summary) -> std::io::Result<()> {
    let cards = [
        stat_card("exit code", format!("0x{:08X}", summary.exit_code)),
        stat_card("duration", format!("{:.2}s", summary.duration_s)),
        stat_card("integrity", summary.integrity.clone()),
        stat_card("hooks", summary.hooks.clone()),
        stat_card("child procs", summary.children.to_string()),
        stat_card("DNS lookups", summary.dns_count.to_string()),
        stat_card("remote endpoints", summary.endpoint_count.to_string()),
        stat_card("file writes", summary.file_writes.to_string()),
        stat_card("self-checks spoofed", summary.self_checks.to_string()),
        stat_card("memory indicators", summary.memory_hits.to_string()),
    ]
    .join("\n");

    let legend = LANE_ORDER
        .iter()
        .map(|(key, label)| {
            let color = LANES.iter().find(|(_, lane, ..)| lane == key).map(|(_, _, _, c)| *c).unwrap_or("#888");
            format!(r#"<span class="legend-item"><span class="dot" style="background:{color}"></span>{}</span>"#, html_escape(label))
        })
        .collect::<Vec<_>>()
        .join("");

    let html = format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SecureSandbox report — pid {pid}</title>
<style>
  :root {{ color-scheme: light; }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; margin: 0; padding: 24px 32px 48px; background: #fafafa; color: #1a1a1a; }}
  h1 {{ font-size: 18px; margin: 0 0 4px; }}
  .cmd {{ font-family: monospace; font-size: 13px; color: #444; background: #eee; padding: 4px 8px; border-radius: 4px; display: inline-block; margin-bottom: 18px; word-break: break-all; }}
  .cards {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 24px; }}
  .card {{ background: #fff; border: 1px solid #e3e3e3; border-radius: 8px; padding: 10px 14px; min-width: 110px; }}
  .card .v {{ font-size: 18px; font-weight: 600; }}
  .card .l {{ font-size: 11px; color: #777; text-transform: uppercase; letter-spacing: 0.04em; }}
  .chart-wrap {{ background: #fff; border: 1px solid #e3e3e3; border-radius: 8px; padding: 12px; margin-bottom: 24px; overflow-x: auto; }}
  .legend {{ display: flex; flex-wrap: wrap; gap: 14px; margin: 6px 0 16px; font-size: 12px; color: #555; }}
  .legend-item {{ display: inline-flex; align-items: center; gap: 5px; }}
  .dot {{ width: 9px; height: 9px; border-radius: 50%; display: inline-block; }}
  .log {{ background: #fff; border: 1px solid #e3e3e3; border-radius: 8px; max-height: 480px; overflow-y: auto; }}
  .row {{ display: flex; gap: 10px; align-items: baseline; padding: 3px 10px; font-family: monospace; font-size: 12px; border-bottom: 1px solid #f0f0f0; }}
  .row:hover {{ background: #f7f9fc; }}
  .t {{ color: #999; flex: 0 0 64px; }}
  .tag {{ color: #fff; border-radius: 4px; padding: 0 6px; flex: 0 0 auto; font-weight: 600; }}
  .text {{ color: #222; word-break: break-all; }}
  .memtext {{ background: #fff; border: 1px solid #e3e3e3; border-radius: 8px; padding: 12px 16px; margin-bottom: 24px; font-size: 12px; white-space: pre-wrap; word-break: break-all; }}
  footer {{ margin-top: 20px; font-size: 11px; color: #999; }}
</style>
</head>
<body>
<h1>SecureSandbox report</h1>
<div class="cmd">pid {pid} &nbsp;·&nbsp; {command}</div>
<div class="cards">{cards}</div>
<div class="chart-wrap">
  <div class="legend">{legend}</div>
  {chart}
</div>
{memory}<div class="log">{rows}</div>
<footer>Generated locally and offline by SecureSandbox. This file loads nothing from the network.</footer>
</body>
</html>
"#,
        pid = summary.pid,
        command = html_escape(&summary.command),
        cards = cards,
        legend = legend,
        chart = render_chart(timeline),
        rows = render_rows(timeline),
        memory = if summary.memory_text.is_empty() {
            String::new()
        } else {
            format!(r#"<pre class="memtext">{}</pre>"#, html_escape(&summary.memory_text))
        },
    );

    std::fs::write(path, html)
}
