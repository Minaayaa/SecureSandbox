//! Reads the sandboxed program's memory and pulls out network indicators
//! (URLs and IP addresses), including strings the program builds at runtime.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::hash::{BuildHasher, RandomState};

use regex::Regex;
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_PROTECTION_FLAGS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQueryEx,
};
use windows::Win32::System::ProcessStatus::GetMappedFileNameW;

use crate::process;

/// Bytes read from another process at a time. Regions of any size are
/// scanned (a size cutoff would let a program hide strings just by putting
/// them in a big enough allocation), but never more than this is held at once.
pub(crate) const CHUNK: usize = 4 << 20;
/// Each chunk also reads this far into the next one, so a string that
/// crosses a chunk boundary is still seen whole (up to this length).
pub(crate) const CHUNK_OVERLAP: usize = 4096;
/// Shortest string worth looking at.
const MIN_STRING: usize = 7;

/// Reads `base..base + size` of another process in `CHUNK`-sized pieces,
/// calling `f(chunk_base, bytes, own_len)` for each readable one. `bytes`
/// runs up to `CHUNK_OVERLAP` past the chunk's own `own_len` bytes; a match
/// starting in that overlap is seen again by the next chunk. Stops early if
/// `f` returns false.
pub(crate) fn for_each_chunk(
    h: windows::Win32::Foundation::HANDLE,
    base: usize,
    size: usize,
    mut f: impl FnMut(usize, &[u8], usize) -> bool,
) {
    let end = base.saturating_add(size);
    let mut buf = vec![0u8; CHUNK.min(size) + CHUNK_OVERLAP];
    let mut pos = base;
    while pos < end {
        let own_len = CHUNK.min(end - pos);
        let want = (own_len + CHUNK_OVERLAP).min(end - pos);
        let mut read = 0usize;
        let _ = unsafe {
            ReadProcessMemory(h, pos as *const c_void, buf.as_mut_ptr() as *mut c_void, want, Some(&mut read))
        };
        if read > 0 && !f(pos, &buf[..read], own_len.min(read)) {
            return;
        }
        pos += own_len;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Url,
    Ip,
}

#[derive(Debug, Clone)]
pub struct Indicator {
    pub pid: u32,
    pub kind: Kind,
    pub value: String,
    pub address: usize,
    /// Whether it was found in the program's own image (static) or in
    /// heap/stack memory (built or downloaded at runtime).
    pub in_image: bool,
}

pub struct MemoryScanner {
    url_re: Regex,
    ip_re: Regex,
    seen: HashSet<(Kind, String)>,
    /// Lowercased file name of each process's main executable.
    exe_names: HashMap<u32, Option<String>>,
    /// Per process: a hash of each chunk's contents at the last scan, by address.
    chunk_hashes: HashMap<u32, HashMap<usize, u64>>,
    /// Randomly keyed, per run.
    hasher: RandomState,
}

impl MemoryScanner {
    pub fn new() -> Self {
        Self {
            url_re: Regex::new(
                r"(?i)\b(?:https?|ftp|wss?)://[a-z0-9\-._~%]+(?::\d{1,5})?(?:[/?#][A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]*)?",
            )
            .unwrap(),
            ip_re: Regex::new(
                r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?::\d{1,5})?\b",
            )
            .unwrap(),
            seen: HashSet::new(),
            exe_names: HashMap::new(),
            chunk_hashes: HashMap::new(),
            hasher: RandomState::new(),
        }
    }

    pub fn total_found(&self) -> usize {
        self.seen.len()
    }

    /// Scans one process and returns indicators not reported before.
    pub fn scan(&mut self, pid: u32) -> Vec<Indicator> {
        let Ok(handle) = process::open_for_reading(pid) else {
            return Vec::new();
        };
        let h = handle.raw();
        let exe_name = self
            .exe_names
            .entry(pid)
            .or_insert_with(|| process::image_path(pid).map(|p| file_name_lower(&p)))
            .clone();

        let mut found = Vec::new();
        let previous = self.chunk_hashes.remove(&pid).unwrap_or_default();
        let mut hashes = HashMap::new();
        let mut image_cache: HashMap<usize, bool> = HashMap::new();
        let mut addr = 0usize;
        loop {
            let mut mbi = MEMORY_BASIC_INFORMATION::default();
            let n = unsafe {
                VirtualQueryEx(h, Some(addr as *const c_void), &mut mbi, size_of_val(&mbi))
            };
            if n == 0 {
                break;
            }
            let base = mbi.BaseAddress as usize;
            let size = mbi.RegionSize;
            addr = base.wrapping_add(size);
            if addr <= base {
                break;
            }

            if mbi.State != MEM_COMMIT || !is_readable(mbi.Protect) {
                continue;
            }
            // Private memory = heap, stacks, VirtualAlloc'd buffers. Image
            // memory is only scanned for the main exe, so the strings inside
            // Windows DLLs don't drown everything out.
            let in_image = if mbi.Type == MEM_PRIVATE {
                false
            } else if mbi.Type == MEM_IMAGE {
                let alloc = mbi.AllocationBase as usize;
                let is_main = *image_cache.entry(alloc).or_insert_with(|| {
                    let mut buf = [0u16; 1024];
                    let len = unsafe { GetMappedFileNameW(h, alloc as *const c_void, &mut buf) };
                    let name = String::from_utf16_lossy(&buf[..len as usize]);
                    exe_name.as_deref() == Some(file_name_lower(&name).as_str())
                });
                if !is_main {
                    continue;
                }
                true
            } else {
                continue; // MEM_MAPPED: shared sections, fonts, locale data, ...
            };

            for_each_chunk(h, base, size, |chunk_base, bytes, _| {
                // Most memory doesn't change between scans; reading it is
                // cheap next to pulling strings out of it, so only chunks
                // whose contents changed since the last scan are searched.
                // (Keyed hash: the program can't steer its memory into a
                // collision to have new strings skipped.)
                let digest = self.hasher.hash_one(bytes);
                hashes.insert(chunk_base, digest);
                if previous.get(&chunk_base) == Some(&digest) {
                    return true;
                }
                self.find_in(bytes, chunk_base, pid, in_image, &mut found);
                true
            });
        }
        self.chunk_hashes.insert(pid, hashes);
        found
    }

    /// Indicators in `bytes` (read from `pid` at `at`) not reported before.
    fn find_in(&mut self, bytes: &[u8], at: usize, pid: u32, in_image: bool, found: &mut Vec<Indicator>) {
        for (offset, s) in extract_strings(bytes) {
            for (kind, re) in [(Kind::Url, &self.url_re), (Kind::Ip, &self.ip_re)] {
                let matches: Vec<&str> = re
                    .find_iter(&s)
                    .flat_map(|m| match kind {
                        Kind::Url => split_glued_urls(m.as_str())
                            .into_iter()
                            .filter_map(|piece| re.find(piece).filter(|p| p.start() == 0).map(|p| p.as_str()))
                            .collect(),
                        Kind::Ip => vec![m.as_str()],
                    })
                    .collect();
                for m in matches {
                    let value: String = m.chars().take(300).collect();
                    if kind == Kind::Ip && boring_ip(&value) {
                        continue;
                    }
                    if self.seen.insert((kind, value.clone())) {
                        found.push(Indicator { pid, kind, value, address: at + offset, in_image });
                    }
                }
            }
        }
    }
}

/// Compilers store string constants back to back, so one regex match can
/// run several URLs together ("https://a/xhttp://b"). Splits at every
/// later place where a new scheme starts.
fn split_glued_urls(s: &str) -> Vec<&str> {
    let lower = s.to_ascii_lowercase();
    let mut cuts = vec![0];
    for scheme in ["http://", "https://", "ftp://", "ws://", "wss://"] {
        cuts.extend(lower.match_indices(scheme).map(|(i, _)| i).filter(|&i| i > 0));
    }
    cuts.sort_unstable();
    cuts.dedup();
    cuts.iter()
        .enumerate()
        .map(|(i, &start)| &s[start..cuts.get(i + 1).copied().unwrap_or(s.len())])
        .collect()
}

fn is_readable(protect: PAGE_PROTECTION_FLAGS) -> bool {
    if protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0) != 0 {
        return false;
    }
    let readable = PAGE_READONLY.0
        | PAGE_READWRITE.0
        | PAGE_WRITECOPY.0
        | PAGE_EXECUTE_READ.0
        | PAGE_EXECUTE_READWRITE.0
        | PAGE_EXECUTE_WRITECOPY.0;
    protect.0 & readable != 0
}

fn file_name_lower(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_lowercase()
}

/// Version-number-looking or non-routable addresses that are almost never interesting.
fn boring_ip(ip: &str) -> bool {
    let host = ip.split(':').next().unwrap_or(ip);
    host.starts_with("0.") || host == "255.255.255.255" || host.starts_with("127.")
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b)
}

/// Finds printable ASCII and UTF-16LE strings, returning (offset, text).
fn extract_strings(buf: &[u8]) -> Vec<(usize, String)> {
    let mut out = Vec::new();

    // ASCII / UTF-8 (ASCII subset)
    let mut start = None;
    for (i, &b) in buf.iter().enumerate() {
        if printable(b) {
            start.get_or_insert(i);
        } else if let Some(s) = start.take() {
            if i - s >= MIN_STRING {
                out.push((s, String::from_utf8_lossy(&buf[s..i]).into_owned()));
            }
        }
    }
    if let Some(s) = start {
        if buf.len() - s >= MIN_STRING {
            out.push((s, String::from_utf8_lossy(&buf[s..]).into_owned()));
        }
    }

    // UTF-16LE with ASCII-range characters, at both byte alignments.
    for align in 0..2 {
        let mut chars = String::new();
        let mut s_off = 0;
        let mut i = align;
        while i + 1 < buf.len() {
            let (lo, hi) = (buf[i], buf[i + 1]);
            if hi == 0 && printable(lo) {
                if chars.is_empty() {
                    s_off = i;
                }
                chars.push(lo as char);
            } else {
                if chars.len() >= MIN_STRING {
                    out.push((s_off, std::mem::take(&mut chars)));
                }
                chars.clear();
            }
            i += 2;
        }
        if chars.len() >= MIN_STRING {
            out.push((s_off, chars));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan_self(scanner: &mut MemoryScanner) -> Vec<String> {
        scanner.scan(std::process::id()).into_iter().map(|i| i.value).collect()
    }

    /// A region far over the old 64 MB cutoff, with a URL straddling a
    /// chunk boundary: found, and a later change to the region is found
    /// too even though the unchanged chunks are skipped.
    #[test]
    fn big_regions_are_scanned_across_chunk_boundaries() {
        // Stored reversed, so the URLs only exist in this allocation, not
        // in the test binary's image (which the scanner reads too).
        let runtime = |reversed: &str| reversed.bytes().rev().collect::<Vec<u8>>();
        let mut big = vec![0u8; 80 << 20];
        let first = runtime("x/dilavni.elpmaxe.eno-elddarts//:sptth");
        let first = first.as_slice();
        let at = 9 * CHUNK - 10;
        big[at..at + first.len()].copy_from_slice(first);
        let mut scanner = MemoryScanner::new();
        let found = scan_self(&mut scanner);
        assert!(found.iter().any(|v| v.as_bytes() == first), "first URL not found");

        let second = runtime("y/dilavni.elpmaxe.owt-retal//:sptth");
        let second = second.as_slice();
        let at2 = 15 * CHUNK + 100;
        big[at2..at2 + second.len()].copy_from_slice(second);
        let found = scan_self(&mut scanner);
        assert!(found.iter().any(|v| v.as_bytes() == second), "URL written after the first scan not found");
        std::hint::black_box(&big);
    }

    #[test]
    fn chunks_cover_a_range_exactly_once_plus_overlap() {
        let data = vec![7u8; 2 * CHUNK + 5];
        let h = unsafe { windows::Win32::System::Threading::GetCurrentProcess() };
        let mut pieces = Vec::new();
        for_each_chunk(h, data.as_ptr() as usize, data.len(), |base, bytes, own| {
            pieces.push((base - data.as_ptr() as usize, bytes.len(), own));
            true
        });
        assert_eq!(pieces, [(0, CHUNK + CHUNK_OVERLAP, CHUNK), (CHUNK, CHUNK + 5, CHUNK), (2 * CHUNK, 5, 5)]);
    }
}
