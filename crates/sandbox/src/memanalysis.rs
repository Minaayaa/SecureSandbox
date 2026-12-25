//! Turns what the memory scanner finds into readable findings while the
//! program runs: groups URLs and IPs by host, explains what's unusual about
//! each one, sets aside the usual noise (certificate and XML-schema URLs,
//! version numbers), ties hosts to the DNS lookups and connections the
//! program actually made, and watches for executable memory that isn't
//! backed by a file and for sharp growth in memory use.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use windows::Win32::System::Memory::{MEM_COMMIT, MEM_IMAGE};

use crate::inspect;
use crate::memory::{Indicator, Kind};
use crate::process;

/// Domains whose URLs show up in almost every Windows binary or runtime
/// (certificate chains, XML namespaces, OS vendor links).
const NOISE_DOMAINS: &[&str] = &[
    "microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "w3.org", "xmlsoap.org",
    "openxmlformats.org", "digicert.com", "verisign.com", "symantec.com", "symcb.com", "symcd.com",
    "thawte.com", "geotrust.com", "globalsign.com", "globalsign.net", "sectigo.com", "usertrust.com",
    "comodoca.com", "comodo.com", "letsencrypt.org", "lencr.org", "entrust.net", "godaddy.com",
    "identrust.com", "quovadisglobal.com", "certum.pl", "openssl.org", "apache.org", "ietf.org",
    "purl.org", "adobe.com", "oasis-open.org", "unicode.org", "iana.org",
];

/// Services that legitimate software rarely hard-codes but malware often
/// uses to fetch payloads, tunnel out, or send stolen data.
const ABUSED_SERVICES: &[&str] = &[
    "pastebin.com", "paste.ee", "hastebin.com", "ghostbin.co", "rentry.co", "transfer.sh",
    "cdn.discordapp.com", "discord.com/api/webhooks", "discordapp.com/api/webhooks", "api.telegram.org",
    "raw.githubusercontent.com", "gist.githubusercontent.com", "ngrok.io", "ngrok-free.app",
    "trycloudflare.com", "duckdns.org", "ddns.net", "no-ip.com", "hopto.org", "webhook.site",
    "pipedream.net", "requestbin", "anonfiles", "mega.nz", "file.io", "gofile.io", "0x0.st",
];

const RISKY_EXTENSIONS: &[&str] = &[
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".jar", ".msi", ".bin", ".zip", ".rar", ".7z",
];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Class {
    Notable,
    Local,
    Noise,
    Version,
    /// A half-written copy of a longer URL found elsewhere.
    Fragment,
}

struct Host {
    class: Class,
    is_ip: bool,
    values: BTreeSet<String>,
    notes: BTreeSet<String>,
    pids: BTreeSet<u32>,
    first_t: f64,
    /// (pid, address) where it was first found, for `dump` with --inspect.
    first_at: (u32, usize),
    in_image: bool,
    at_runtime: bool,
}

struct ExecRegion {
    pid: u32,
    base: usize,
    size: usize,
    prot: String,
    t: f64,
}

#[derive(Default)]
struct Usage {
    start: usize,
    peak: usize,
    last: usize,
    reported: usize,
}

/// What the program did on the network, to tie memory findings to.
pub struct Activity<'a> {
    pub looked_up: &'a BTreeSet<String>,
    pub contacted: &'a BTreeSet<String>,
}

#[derive(Default)]
pub struct MemAnalysis {
    hosts: BTreeMap<String, Host>,
    exec: Vec<ExecRegion>,
    usage: BTreeMap<u32, Usage>,
    changed: bool,
}

impl MemAnalysis {
    /// Takes one new indicator; returns a readable line if it's worth
    /// showing right away (noise and version numbers are only counted).
    pub fn ingest(&mut self, t: f64, ind: &Indicator, act: &Activity) -> Option<String> {
        // A URL that is just the start of one already found is a partial
        // copy (a string still being built, or a truncated buffer).
        if ind.kind == Kind::Url
            && self.hosts.values().any(|h| h.values.iter().any(|v| v.len() > ind.value.len() && v.starts_with(&ind.value)))
        {
            return None;
        }
        // ...and the other way round: this one extends an earlier fragment.
        if ind.kind == Kind::Url {
            for h in self.hosts.values_mut() {
                if h.class <= Class::Local
                    && !h.values.is_empty()
                    && h.values.iter().all(|v| ind.value.len() > v.len() && ind.value.starts_with(v.as_str()))
                {
                    h.class = Class::Fragment;
                }
            }
        }
        let (host, port, notes) = describe(ind);
        let host_key = host.clone();
        let is_ip = host.parse::<Ipv4Addr>().is_ok();
        let class = classify(&host, port, ind);

        let entry = self.hosts.entry(host_key.clone());
        let is_new = matches!(entry, std::collections::btree_map::Entry::Vacant(_));
        let h = entry.or_insert_with(|| Host {
            class,
            is_ip,
            values: BTreeSet::new(),
            notes: BTreeSet::new(),
            pids: BTreeSet::new(),
            first_t: t,
            first_at: (ind.pid, ind.address),
            in_image: false,
            at_runtime: false,
        });
        // A value that looked like a version number but later shows up with
        // a port or at runtime is a real address after all.
        if h.class == Class::Version && class != Class::Version {
            h.class = class;
        }
        let new_value = h.values.insert(ind.value.clone());
        let newly_runtime = !ind.in_image && !h.at_runtime && !is_new;
        h.in_image |= ind.in_image;
        h.at_runtime |= !ind.in_image;
        h.pids.insert(ind.pid);
        h.notes.extend(notes.iter().cloned());
        let class_now = h.class;

        if matches!(class_now, Class::Noise | Class::Version | Class::Fragment) {
            return None;
        }
        self.changed = true;
        let notes_text = if notes.is_empty() { String::new() } else { format!(" — {}", notes.join(", ")) };
        let used = activity_text(&host_key, is_ip, act).map(|a| format!(" — {a}")).unwrap_or_default();

        if is_new {
            let what = match (class_now, is_ip) {
                (Class::Local, _) => "local-network address",
                (_, true) => "IP address",
                (_, false) => "host",
            };
            let place = if ind.in_image {
                "hard-coded in the exe file"
            } else {
                "only in memory while running (built, decrypted or downloaded at runtime)"
            };
            Some(format!("pid {} new {what} {host_key}, {place}: {}{notes_text}{used}", ind.pid, ind.value))
        } else if newly_runtime {
            Some(format!("pid {} {host_key} now also appears in runtime memory: {}{notes_text}", ind.pid, ind.value))
        } else if new_value {
            Some(format!("pid {} another address on {host_key}: {}{notes_text}", ind.pid, ind.value))
        } else {
            None
        }
    }

    /// Looks for executable memory that isn't backed by a file and wasn't
    /// put there by the sandbox; returns a line per new region.
    pub fn scan_exec(&mut self, t: f64, pids: &[u32]) -> Vec<String> {
        let mut out = Vec::new();
        for &pid in pids {
            let Ok(h) = process::open_for_reading(pid) else { continue };
            for r in inspect::regions(h.raw()) {
                let base = r.BaseAddress as usize;
                if r.State != MEM_COMMIT
                    || r.Protect.0 & 0xF0 == 0
                    || r.Type == MEM_IMAGE
                    || inspect::sandbox_label(pid, base, r.RegionSize).is_some()
                    || self.exec.iter().any(|e| e.pid == pid && e.base == base)
                {
                    continue;
                }
                let prot = inspect::protection(r.Protect.0);
                out.push(format!(
                    "pid {pid} created {} of executable memory not backed by any file at 0x{base:X} ({prot}, {}) — \
                     normal programs rarely do this; unpackers, JIT engines and injected code do",
                    size_text(r.RegionSize),
                    inspect::region_type(&r)
                ));
                self.exec.push(ExecRegion { pid, base, size: r.RegionSize, prot, t });
                self.changed = true;
            }
        }
        out
    }

    /// Samples private memory use; returns a line when it has at least
    /// doubled since the last report (and is past 32 MB).
    pub fn sample_usage(&mut self, pids: &[u32]) -> Vec<String> {
        let mut out = Vec::new();
        for &pid in pids {
            let Some((_, private)) = inspect::memory_counters(pid) else { continue };
            let u = self.usage.entry(pid).or_insert_with(|| Usage {
                start: private,
                reported: private,
                ..Default::default()
            });
            u.last = private;
            u.peak = u.peak.max(private);
            if private >= 32 << 20 && private >= u.reported * 2 {
                out.push(format!(
                    "pid {pid} memory use grew to {} (was {} at the last report, {} at start)",
                    size_text(private),
                    size_text(u.reported),
                    size_text(u.start)
                ));
                u.reported = private;
                self.changed = true;
            }
        }
        out
    }

    /// A short grouped overview, only if something changed since the last one.
    pub fn digest(&mut self, t: f64, act: &Activity) -> Vec<String> {
        if !self.changed {
            return Vec::new();
        }
        self.changed = false;
        let mut out = vec![format!("memory overview at {t:.1}s:")];
        out.extend(self.host_table(act, false));
        let (noise, versions) = self.counts();
        if noise + versions > 0 {
            out.push(format!("  (left out: {noise} certificate/schema/vendor URL(s), {versions} version number(s) or partial copies)"));
        }
        if !self.exec.is_empty() {
            out.push(format!("  executable memory not from a file: {} region(s)", self.exec.len()));
        }
        out
    }

    /// The full readable summary for the end of the run.
    pub fn summary(&self, act: &Activity) -> Vec<String> {
        let mut out = vec!["MEMORY ANALYSIS".to_string(), "===============".to_string(), String::new()];

        let notable: Vec<_> = self.ranked().into_iter().filter(|(_, h)| h.class <= Class::Local).collect();
        out.push("Hosts and addresses found in memory:".into());
        if notable.is_empty() {
            out.push("  none (apart from the noise below)".into());
        } else {
            out.extend(self.host_table(act, true));
        }
        out.push(String::new());

        let (noise, versions) = self.counts();
        if noise + versions > 0 {
            out.push("Left out as noise:".into());
            if noise > 0 {
                let names: Vec<&str> =
                    self.hosts.iter().filter(|(_, h)| h.class == Class::Noise).map(|(k, _)| k.as_str()).take(8).collect();
                out.push(format!(
                    "  {noise} certificate, XML-schema or OS-vendor host(s): {}{}",
                    names.join(", "),
                    if noise > names.len() { ", ..." } else { "" }
                ));
            }
            if versions > 0 {
                let names: Vec<&str> =
                    self.hosts.iter().filter(|(_, h)| h.class == Class::Version).map(|(k, _)| k.as_str()).take(8).collect();
                if !names.is_empty() {
                    out.push(format!("  {} value(s) that look like version numbers, not addresses: {}", names.len(), names.join(", ")));
                }
                let frags: Vec<&str> =
                    self.hosts.values().filter(|h| h.class == Class::Fragment).flat_map(|h| h.values.iter().map(String::as_str)).collect();
                if !frags.is_empty() {
                    out.push(format!("  {} partial copies of longer URLs: {}", frags.len(), frags.join(", ")));
                }
            }
            out.push(String::new());
        }

        out.push("Executable memory not backed by a file:".into());
        if self.exec.is_empty() {
            out.push("  none — all code ran from the exe and DLL files on disk".into());
        }
        for e in &self.exec {
            out.push(format!("  pid {} at 0x{:X}: {} {} (appeared at {:.1}s)", e.pid, e.base, size_text(e.size), e.prot, e.t));
        }
        out.push(String::new());

        if !self.usage.is_empty() {
            out.push("Memory use (private bytes):".into());
            for (pid, u) in &self.usage {
                out.push(format!(
                    "  pid {pid}: started at {}, peaked at {}, last seen {}",
                    size_text(u.start),
                    size_text(u.peak),
                    size_text(u.last)
                ));
            }
            out.push(String::new());
        }

        out.push("What this suggests:".into());
        out.extend(self.conclusions(act).into_iter().map(|c| format!("  - {c}")));
        out
    }

    fn conclusions(&self, act: &Activity) -> Vec<String> {
        let notable: Vec<_> = self.ranked().into_iter().filter(|(_, h)| h.class == Class::Notable).collect();
        let mut out = Vec::new();
        if notable.is_empty() {
            out.push("No notable network addresses were found in the program's memory.".into());
        }
        let runtime_only: Vec<&str> =
            notable.iter().filter(|(_, h)| h.at_runtime && !h.in_image).map(|(k, _)| k.as_str()).collect();
        if !runtime_only.is_empty() {
            out.push(format!(
                "{} only appeared while the program ran, not in its file, so {} assembled, decrypted or \
                 downloaded at runtime, which hides {} from a plain look at the file: {}.",
                plural(runtime_only.len(), "address", "addresses"),
                if runtime_only.len() == 1 { "it was" } else { "they were" },
                if runtime_only.len() == 1 { "it" } else { "them" },
                runtime_only.join(", ")
            ));
        }
        let used: Vec<&str> =
            notable.iter().filter(|(k, h)| activity_text(k, h.is_ip, act).is_some()).map(|(k, _)| k.as_str()).collect();
        if !used.is_empty() {
            out.push(format!("The program actually looked up or connected to: {}.", used.join(", ")));
        }
        let unused: Vec<&str> =
            notable.iter().filter(|(k, h)| activity_text(k, h.is_ip, act).is_none()).map(|(k, _)| k.as_str()).collect();
        if !unused.is_empty() {
            out.push(format!(
                "Found but never contacted during this run (fallback servers, later stages, or unused strings): {}.",
                unused.join(", ")
            ));
        }
        let abused: Vec<&str> = notable
            .iter()
            .filter(|(_, h)| h.notes.iter().any(|n| n.contains("often abused")))
            .map(|(k, _)| k.as_str())
            .collect();
        if !abused.is_empty() {
            out.push(format!(
                "Uses services often abused for payload hosting, tunnels or sending data out: {}.",
                abused.join(", ")
            ));
        }
        let downloads: Vec<&str> = notable
            .iter()
            .filter(|(_, h)| h.notes.iter().any(|n| n.starts_with("points to a")))
            .map(|(k, _)| k.as_str())
            .collect();
        if !downloads.is_empty() {
            out.push(format!("Has URLs to executable or archive files, i.e. possible downloads: {}.", downloads.join(", ")));
        }
        if !self.exec.is_empty() {
            out.push(format!(
                "Created {} of executable memory not backed by a file — common in packed programs and injected code. \
                 Use --inspect and `dump`/`save` on {} to look at it.",
                plural(self.exec.len(), "region", "regions"),
                if self.exec.len() == 1 { "it" } else { "them" }
            ));
        }
        out
    }

    fn host_table(&self, act: &Activity, full: bool) -> Vec<String> {
        let mut out = Vec::new();
        for (name, h) in self.ranked() {
            if h.class > Class::Local {
                continue;
            }
            let place = match (h.in_image, h.at_runtime) {
                (true, true) => "exe file + runtime",
                (true, false) => "exe file",
                _ => "runtime only",
            };
            let mut status = vec![place.to_string()];
            if h.class == Class::Local {
                status.push("local network".into());
            }
            if let Some(a) = activity_text(name, h.is_ip, act) {
                status.push(a);
            }
            out.push(format!("  {name:<32} {}", status.join(", ")));
            let shown = if full { usize::MAX } else { 3 };
            for v in h.values.iter().take(shown) {
                if v != name {
                    out.push(format!("      {v}"));
                }
            }
            if h.values.len() > shown {
                out.push(format!("      ... {} more", h.values.len() - shown));
            }
            if full {
                out.push(format!(
                    "      first found at {:.1}s in pid {} at 0x{:X}",
                    h.first_t, h.first_at.0, h.first_at.1
                ));
            }
            if full && !h.notes.is_empty() {
                out.push(format!("      note: {}", h.notes.iter().cloned().collect::<Vec<_>>().join("; ")));
            }
        }
        out
    }

    /// Notable before local; within each, runtime-only first, then by time.
    fn ranked(&self) -> Vec<(&String, &Host)> {
        let mut v: Vec<_> = self.hosts.iter().collect();
        v.sort_by(|(_, a), (_, b)| {
            a.class
                .cmp(&b.class)
                .then(a.in_image.cmp(&b.in_image))
                .then(a.first_t.total_cmp(&b.first_t))
        });
        v
    }

    fn counts(&self) -> (usize, usize) {
        let noise = self.hosts.values().filter(|h| h.class == Class::Noise).count();
        let versions = self.hosts.values().filter(|h| h.class == Class::Version).count();
        let fragments = self.hosts.values().filter(|h| h.class == Class::Fragment).count();
        (noise, versions + fragments)
    }
}

/// (host, port, notes) for one indicator.
fn describe(ind: &Indicator) -> (String, Option<u16>, Vec<String>) {
    let mut notes = Vec::new();
    match ind.kind {
        Kind::Ip => {
            let (host, port) = match ind.value.split_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().ok()),
                None => (ind.value.clone(), None),
            };
            if let Some(p) = port {
                notes.push(format!("with port {p}"));
            }
            (host, port, notes)
        }
        Kind::Url => {
            let (scheme, rest) = ind.value.split_once("://").unwrap_or(("", &ind.value));
            let scheme = scheme.to_ascii_lowercase();
            let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
            let authority = authority.rsplit('@').next().unwrap_or(authority);
            let (host, port) = match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_ascii_lowercase(), p.parse::<u16>().ok()),
                None => (authority.to_ascii_lowercase(), None),
            };
            let path = &rest[rest.find(['/', '?', '#']).unwrap_or(rest.len())..];
            let path_only = path.split(['?', '#']).next().unwrap_or("").to_ascii_lowercase();

            match scheme.as_str() {
                "http" => notes.push("plain HTTP (unencrypted)".into()),
                "ftp" => notes.push("FTP".into()),
                "ws" => notes.push("unencrypted WebSocket".into()),
                _ => {}
            }
            let default_port = match scheme.as_str() {
                "http" | "ws" => 80,
                "https" | "wss" => 443,
                "ftp" => 21,
                _ => 0,
            };
            if let Some(p) = port.filter(|&p| p != default_port) {
                notes.push(format!("unusual port {p}"));
            }
            if host.parse::<Ipv4Addr>().is_ok() {
                notes.push("uses a raw IP instead of a domain name".into());
            }
            if let Some(ext) = RISKY_EXTENSIONS.iter().find(|e| path_only.ends_with(**e)) {
                notes.push(format!("points to a {ext} file"));
            }
            let full = format!("{host}{path_only}");
            if ABUSED_SERVICES.iter().any(|s| full.contains(s)) {
                notes.push("service often abused for payloads, tunnels or data theft".into());
            }
            (host, port, notes)
        }
    }
}

fn classify(host: &str, port: Option<u16>, ind: &Indicator) -> Class {
    if host == "localhost" {
        return Class::Local;
    }
    // "https://0", "http://x": no dot means no real internet host; these
    // are leftovers of a string being built or overwritten in the heap.
    if ind.kind == Kind::Url && !host.contains('.') {
        return Class::Fragment;
    }
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        if ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast() {
            return Class::Local;
        }
        let o = ip.octets();
        if ind.kind == Kind::Ip && port.is_none() && ind.in_image && (o[2] == 0 && o[3] == 0 || o[0] <= 20 && o[3] == 0) {
            return Class::Version;
        }
        return Class::Notable;
    }
    let is_noise = NOISE_DOMAINS.iter().any(|d| host == *d || host.ends_with(&format!(".{d}")));
    if is_noise || host.starts_with("schemas.") || host.starts_with("ns.") {
        Class::Noise
    } else {
        Class::Notable
    }
}

/// "looked it up" / "connected to it" if the program did either.
fn activity_text(host: &str, is_ip: bool, act: &Activity) -> Option<String> {
    let looked_up = act.looked_up.iter().any(|n| n.eq_ignore_ascii_case(host));
    let contacted = is_ip && act.contacted.iter().any(|c| c.split(':').next() == Some(host));
    match (looked_up, contacted) {
        (true, true) => Some("looked it up and connected to it".into()),
        (true, false) => Some("the program looked it up".into()),
        (false, true) => Some("the program connected to it".into()),
        _ => None,
    }
}

fn size_text(bytes: usize) -> String {
    match bytes {
        b if b >= 1 << 20 => format!("{:.1} MB", b as f64 / (1u64 << 20) as f64),
        b => format!("{} KB", b.div_ceil(1024)),
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
