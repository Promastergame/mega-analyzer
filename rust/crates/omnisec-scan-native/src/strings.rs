//! Heuristic string-level scanning: URLs, IPs, anti-emulator paths,
//! embedded ELFs, high-entropy blobs.
//!
//! All probes operate on the raw on-disk bytes — we cannot trust section
//! boundaries on a malformed / packed ELF and the cost of a single linear
//! pass is negligible for typical `.so` sizes (≤ 50 MB).

use omnisec_loader::LoadedBinary;

use crate::{Category, Confidence, Finding, Severity};

/// Minimum length of an extracted ASCII string. Shorter strings are too
/// noisy (every random integer that happens to be printable is a hit).
const MIN_STR_LEN: usize = 6;

/// Maximum number of findings produced per category, to keep reports
/// from being dominated by hundreds of identical hits.
const MAX_PER_CATEGORY: usize = 32;

/// Substrings that strongly indicate emulator / sandbox detection logic.
/// Hits inside the binary's strings = the binary *checks* for these,
/// not that it *runs in* one.
const EMULATOR_MARKERS: &[&str] = &[
    "/system/bin/qemu",
    "/system/lib/libdroid4x",
    "/system/lib/libnoxd",
    "/system/lib/libgenymotion",
    "qemu-props",
    "goldfish",
    "ranchu",
    "vbox86",
    "/dev/socket/qemud",
    "ro.kernel.qemu",
    "ro.hardware.goldfish",
    "/sys/qemu_trace",
    "/dev/qemu_pipe",
];

/// Substrings that indicate root-detection logic (often paired with
/// anti-emulator on tamper-protected apps OR with persistence on malware).
const ROOT_MARKERS: &[&str] = &[
    "/system/bin/su",
    "/system/xbin/su",
    "/sbin/su",
    "/su/bin/",
    "magisk",
    "supersu",
    "Superuser.apk",
    "busybox",
];

/// Suspicious filesystem locations frequently abused by Android malware
/// for dropping, persistence, or staging.
const SUSPICIOUS_PATHS: &[&str] = &[
    "/data/local/tmp/",
    "/sdcard/Download/",
    "/data/data/",
    "/system/etc/init.d/",
    "/system/bin/",
    "/system/xbin/",
    "/dev/shm/",
];

const ANTI_TAMPER_MARKERS: &[&str] = &[
    "/proc/self/status",
    "/proc/self/maps",
    "/proc/self/mem",
    "/proc/self/task/",
    "TracerPid",
    "frida",
    "Frida",
    "frida-agent",
    "frida-server",
    "frida-gadget",
    "libfrida",
    "gum-js-loop",
    "xposed",
    "Xposed",
    "substrate",
    "Substrate",
    "zygisk",
    "Zygisk",
];

const ANDROID_DYNAMIC_CODE_MARKERS: &[&str] = &[
    "DexClassLoader",
    "InMemoryDexClassLoader",
    "BaseDexClassLoader",
    "PathClassLoader",
    "dalvik/system/DexClassLoader",
    "loadDex",
    "System.loadLibrary",
    "System.load(",
];

const ANDROID_PACKER_MARKERS: &[&str] = &[
    "libjiagu",
    "jiagu",
    "Jiagu",
    "Bangcle",
    "bangcle",
    "SecNeo",
    "secneo",
    "ijiami",
    "Ijiami",
    "DexHelper",
    "protectClass",
    "libshell",
];

/// Marker match with token boundaries for single-word markers.
///
/// Bare substring matching fires on ordinary words that merely contain a
/// marker as a substring: the MSVC CRT weekday table puts "Friday" in
/// every statically linked binary, and "Frida" is a substring of it.
/// Single-word alphabetic markers therefore require a non-identifier
/// boundary on both sides (regex `\b` semantics), or a CamelCase token
/// boundary (`detectFrida`, `isXposedDetected` are real probes). Compound
/// markers (`frida-agent`, `/proc/self/maps`, `TracerPid`) keep plain
/// substring matching.
fn marker_matches(s: &str, marker: &str) -> bool {
    if marker.starts_with("frida-") {
        return bounded_token(s.to_ascii_lowercase().as_bytes(), marker.as_bytes());
    }
    if !marker.bytes().all(|b| b.is_ascii_alphabetic()) {
        return s.contains(marker);
    }
    bounded_token(s.as_bytes(), marker.as_bytes())
        || camel_token_equals(s, &marker.to_ascii_lowercase())
}

/// True if `hay` contains `needle` delimited on both sides by a
/// non-identifier byte (or the string edges). Identifier bytes are
/// alphanumerics and `_`.
fn bounded_token(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut from = 0usize;
    while from + needle.len() <= hay.len() {
        match hay[from..].windows(needle.len()).position(|w| w == needle) {
            None => return false,
            Some(rel) => {
                let start = from + rel;
                let end = start + needle.len();
                let left_ok = start == 0 || !is_ident(hay[start - 1]);
                let right_ok = end >= hay.len() || !is_ident(hay[end]);
                if left_ok && right_ok {
                    return true;
                }
                from = end;
            }
        }
    }
    false
}

/// CamelCase/separator tokenization: true if any token of `raw` equals
/// `needle_lower` case-insensitively. Mirrors the Go crackpoint engine
/// (`detectFrida` -> detect|Frida, `VFXExposed` -> VFX|Exposed) while
/// "Friday" stays a single token that is not equal to "frida".
fn camel_token_equals(raw: &str, needle_lower: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut tok: Vec<u8> = Vec::new();
    let mut prev_class = 0u8; // 0 separator, 1 lower/digit, 2 upper
    let flush = |tok: &mut Vec<u8>| -> bool {
        let ok = tok
            .iter()
            .map(|b| b.to_ascii_lowercase())
            .collect::<Vec<u8>>()
            == needle_lower.as_bytes();
        tok.clear();
        ok
    };
    for i in 0..bytes.len() {
        let c = bytes[i];
        let class = match c {
            b'a'..=b'z' | b'0'..=b'9' => 1,
            b'A'..=b'Z' => 2,
            _ => 0,
        };
        let boundary = class == 0
            || (class == 2 && prev_class == 1)
            || (class == 2
                && prev_class == 2
                && i + 1 < bytes.len()
                && bytes[i + 1].is_ascii_lowercase());
        if boundary && flush(&mut tok) {
            return true;
        }
        if class != 0 {
            tok.push(c);
        }
        prev_class = class;
    }
    flush(&mut tok)
}

/// Run every string-level probe.
pub(crate) fn scan(bin: &LoadedBinary, bytes: &[u8], findings: &mut Vec<Finding>) {
    if bytes.is_empty() {
        return;
    }

    // A hostile input can be arbitrarily large. Every whole-file probe
    // below is linear, so we bound the window we walk. The interesting
    // stubs/headers/payloads live near the front; scanning a capped prefix
    // keeps every reported offset valid while bounding worst-case CPU and
    // memory regardless of how big the attacker made the file.
    let bytes = if bytes.len() > crate::limits::MAX_CONTENT_SCAN_BYTES {
        &bytes[..crate::limits::MAX_CONTENT_SCAN_BYTES]
    } else {
        bytes
    };

    detect_embedded_elf(bytes, findings);
    detect_high_entropy_blobs(bytes, &bin.sections, findings);
    let noisy_sections = if bytes.starts_with(b"MZ") {
        pe_numeric_noise_ranges(bytes, &bin.sections)
    } else {
        Vec::new()
    };
    scan_numeric_candidates(bytes, &noisy_sections, findings);

    // Single linear scan over extracted ASCII strings.
    let strings = extract_ascii_strings(bytes, MIN_STR_LEN);

    let mut url_count = 0;
    let mut ip_count = 0;
    let mut onion_count = 0;
    let mut emulator_count = 0;
    let mut root_count = 0;
    let mut path_count = 0;
    let mut anti_tamper_count = 0;
    let mut android_dyn_count = 0;
    let mut packer_count = 0;

    for (offset, s) in &strings {
        if url_count < MAX_PER_CATEGORY
            && let Some(url) = extract_url(s)
        {
            findings.push(
                Finding::new(
                    "embedded-url",
                    Category::NetworkIndicator,
                    Severity::Low,
                    Confidence::High,
                    "Embedded URL",
                    "A URL is hard-coded in the binary. Map to a known C2 \
                     list before drawing conclusions.",
                    url,
                )
                .with_offset(*offset as u64),
            );
            url_count += 1;
        }
        if onion_count < MAX_PER_CATEGORY && is_onion(s) {
            findings.push(
                Finding::new(
                    "onion-address",
                    Category::NetworkIndicator,
                    Severity::High,
                    Confidence::High,
                    "Tor .onion address",
                    "A Tor hidden-service address is hard-coded in the \
                     binary. Almost always malicious or anonymity-tooling \
                     in an Android-app context.",
                    s.clone(),
                )
                .with_offset(*offset as u64),
            );
            onion_count += 1;
        }
        if ip_count < MAX_PER_CATEGORY
            && let Some(ip) = extract_ipv4(s)
        {
            findings.push(
                Finding::new(
                    "embedded-ipv4",
                    Category::NetworkIndicator,
                    Severity::Low,
                    Confidence::Medium,
                    "Embedded IPv4 address",
                    "An IPv4 literal is hard-coded. Could be a C2 \
                         endpoint or a perfectly innocent CDN.",
                    ip,
                )
                .with_offset(*offset as u64),
            );
            ip_count += 1;
        }
        if emulator_count < MAX_PER_CATEGORY
            && let Some(m) = EMULATOR_MARKERS.iter().find(|m| s.contains(*m))
        {
            findings.push(
                Finding::new(
                    "anti-emulator-string",
                    Category::AntiAnalysis,
                    Severity::Medium,
                    Confidence::High,
                    "Anti-emulator fingerprint string",
                    "The binary contains a string that targets emulator/QEMU \
                     fingerprinting. The library probably refuses to run \
                     under sandboxed analysis, which slows automated \
                     reverse-engineering.",
                    format!("matched marker `{m}` in string `{s}`"),
                )
                .with_offset(*offset as u64),
            );
            emulator_count += 1;
        }
        if root_count < MAX_PER_CATEGORY
            && let Some(m) = ROOT_MARKERS.iter().find(|m| s.contains(*m))
        {
            findings.push(
                Finding::new(
                    "root-detection-string",
                    Category::AntiAnalysis,
                    Severity::Low,
                    Confidence::Medium,
                    "Root / Magisk fingerprint string",
                    "The binary references known root-detection / Magisk \
                     paths. Common in legitimate banking apps as well as \
                     in malware that uses root for persistence.",
                    format!("matched marker `{m}`"),
                )
                .with_offset(*offset as u64),
            );
            root_count += 1;
        }
        if path_count < MAX_PER_CATEGORY
            && let Some(m) = SUSPICIOUS_PATHS.iter().find(|m| s.contains(*m))
        {
            findings.push(
                Finding::new(
                    "suspicious-path",
                    Category::SuspiciousBehavior,
                    Severity::Low,
                    Confidence::Medium,
                    "Suspicious filesystem path",
                    "A path frequently abused by Android droppers / \
                     persistence routines is hard-coded. Consider \
                     whether the app legitimately needs that location.",
                    format!("`{m}` in string `{s}`"),
                )
                .with_offset(*offset as u64),
            );
            path_count += 1;
        }
        if anti_tamper_count < MAX_PER_CATEGORY
            && let Some(m) = ANTI_TAMPER_MARKERS.iter().find(|m| marker_matches(s, m))
        {
            findings.push(
                Finding::new(
                    "anti-tamper-string",
                    Category::AntiAnalysis,
                    Severity::Medium,
                    Confidence::Medium,
                    "Anti-tamper / hook-detection string",
                    "The binary references strings commonly used to detect \
                     debuggers, Frida/Xposed/Substrate hooks, or process-map \
                     tampering.",
                    format!("matched marker `{m}` in string `{s}`"),
                )
                .with_offset(*offset as u64),
            );
            anti_tamper_count += 1;
        }
        if android_dyn_count < MAX_PER_CATEGORY
            && let Some(m) = ANDROID_DYNAMIC_CODE_MARKERS.iter().find(|m| s.contains(*m))
        {
            findings.push(
                Finding::new(
                    "android-dynamic-code-string",
                    Category::DynamicCode,
                    Severity::Medium,
                    Confidence::Medium,
                    "Android dynamic-code loading string",
                    "The native library contains Java/Android dynamic loader \
                     names. Correlate with DEX payloads, encrypted strings, \
                     or dlopen before treating this as malicious.",
                    format!("matched marker `{m}` in string `{s}`"),
                )
                .with_offset(*offset as u64),
            );
            android_dyn_count += 1;
        }
        if packer_count < MAX_PER_CATEGORY
            && let Some(m) = ANDROID_PACKER_MARKERS.iter().find(|m| s.contains(*m))
        {
            findings.push(
                Finding::new(
                    "android-packer-string",
                    Category::EmbeddedPayload,
                    Severity::Medium,
                    Confidence::Medium,
                    "Android packer / shell marker",
                    "The binary contains a string associated with Android \
                     packers or shell loaders. This is a strong hint to \
                     inspect unpacking and JNI_OnLoad code paths.",
                    format!("matched marker `{m}` in string `{s}`"),
                )
                .with_offset(*offset as u64),
            );
            packer_count += 1;
        }
    }
}

/// Look for ELF magic at non-zero offsets — strong indicator of an
/// embedded native payload that will be dropped at runtime.
fn detect_embedded_elf(bytes: &[u8], findings: &mut Vec<Finding>) {
    // Skip the first byte: byte 0 is the host ELF magic itself.
    let mut count = 0usize;
    let mut first_offset = None;
    for (i, w) in bytes.windows(4).enumerate().skip(1) {
        if w == [0x7F, b'E', b'L', b'F'] {
            count += 1;
            if first_offset.is_none() {
                first_offset = Some(i);
            }
        }
    }
    if count > 0 {
        findings.push(
            Finding::new(
                "embedded-elf",
                Category::EmbeddedPayload,
                Severity::High,
                Confidence::High,
                "Embedded ELF payload",
                "Found ELF magic at non-zero offset(s). The library carries \
                 another native binary inside it — either a legitimate \
                 architecture-fat archive or a stage-2 dropper payload.",
                format!(
                    "{count} occurrence(s); first at 0x{:x}",
                    first_offset.unwrap_or(0)
                ),
            )
            .with_offset(first_offset.unwrap_or(0) as u64),
        );
    }
}

/// Sliding-window Shannon entropy detector. Reports adjacent
/// high-entropy windows as a *single* finding describing the full range
/// (start..end + average entropy), capped at [`MAX_REGIONS`] regions.
/// Threshold is ~7.4 bits/byte (close to the theoretical 8 max) over a
/// 1 KiB window — strongly suggests encrypted or compressed embedded data.
fn detect_high_entropy_blobs(
    bytes: &[u8],
    sections: &[omnisec_loader::Section],
    findings: &mut Vec<Finding>,
) {
    const WIN: usize = 1024;
    const THRESHOLD: f64 = 7.4;
    /// Maximum number of *distinct* high-entropy regions to surface.
    /// Adjacent hits are merged into a single region, so a 100 KiB
    /// packed blob still counts as one.
    const MAX_REGIONS: usize = 3;

    if bytes.len() < WIN {
        return;
    }

    let mut regions: Vec<(usize, usize, f64, u32)> = Vec::new(); // (start, end, sum_h, count)
    let mut i = 0usize;
    while i + WIN <= bytes.len() {
        let h = shannon_entropy(&bytes[i..i + WIN]);
        if h >= THRESHOLD {
            // Extend the previous region if this window is contiguous with it.
            if let Some(last) = regions.last_mut()
                && last.1 == i
            {
                last.1 = i + WIN;
                last.2 += h;
                last.3 += 1;
            } else {
                regions.push((i, i + WIN, h, 1));
            }
            i += WIN;
        } else {
            i += WIN;
        }
    }

    for (start, end, sum_h, n) in regions.into_iter().take(MAX_REGIONS) {
        let avg = sum_h / f64::from(n);
        let kib = (end - start) / 1024;
        // A region lying entirely inside the PE resource section is
        // routinely compressed icons/manifests (a 462 KiB .rsrc holding
        // one HD icon reads exactly like this) — inventory, not a payload
        // signal. Regions crossing out of .rsrc keep the original verdict.
        let in_rsrc = sections.iter().any(|sec| {
            sec.name.eq_ignore_ascii_case(".rsrc")
                && (start as u64) >= sec.file_offset
                && (end as u64) <= sec.file_offset.saturating_add(sec.file_size)
        });
        let (severity, confidence, description) = if in_rsrc {
            (
                Severity::Info,
                Confidence::Low,
                "A region of the binary has Shannon entropy near the \
                 maximum possible (8 bits/byte). The region lies entirely \
                 inside the .rsrc resource section, where compressed \
                 icons and manifests legitimately reach this entropy; \
                 recorded as inventory unless corroborated elsewhere.",
            )
        } else {
            (
                Severity::Low,
                Confidence::Medium,
                "A region of the binary has Shannon entropy near the \
                 maximum possible (8 bits/byte), strongly suggesting \
                 encrypted or compressed data. May be a legitimate \
                 compressed resource OR a packed payload.",
            )
        };
        findings.push(
            Finding::new(
                "high-entropy-blob",
                Category::EmbeddedPayload,
                severity,
                confidence,
                "High-entropy data region",
                description,
                format!("{kib} KiB starting at 0x{start:x}, avg entropy {avg:.2}"),
            )
            .with_offset(start as u64),
        );
    }
}

/// Shannon entropy in bits/byte. Used both as a probe and as a public
/// utility (re-exported via the test module).
fn shannon_entropy(window: &[u8]) -> f64 {
    // Single canonical implementation lives in `crate::entropy`; keeping a
    // thin wrapper here removes a third hand-rolled copy of the same loop.
    crate::entropy::shannon(window)
}

// ─────────────────────────────────────────────────────────────────────────
// Short numeric literals — PIN / password candidates below MIN_STR_LEN
// ─────────────────────────────────────────────────────────────────────────
//
// `extract_ascii_strings` only reports runs >= MIN_STR_LEN (6), so a 4-digit
// hardcoded password like `"1234"` never surfaces as its own finding. Two
// independent problems are handled here:
//
// 1. Standalone short digit runs (3-8 chars) bounded by non-identifier
//    bytes on both sides — trivially missed by the general extractor.
// 2. Digit runs merged into a longer sequential lookup table (e.g. the
//    "0123456789ABCDEF" hex-digit table `core::fmt` / libc emit). Linkers
//    that merge identical string *suffixes* (`SHF_MERGE|SHF_STRINGS`
//    sections) can graft a short literal into such a table as a
//    byte-identical substring with no storage of its own — invisible to
//    any purely length-based string scan. We can't prove which substring
//    is "the" real literal without following the actual code reference
//    (disassembly-based recovery, out of scope here), so we surface every
//    plausible substring for manual triage instead of guessing.

/// Digit-run lengths treated as standalone PIN/password candidates.
const NUMERIC_CANDIDATE_MIN_LEN: usize = 3;
const NUMERIC_CANDIDATE_MAX_LEN: usize = 8;

/// Hard cap on emitted numeric-candidate findings (standalone + table),
/// so a binary dense with digit runs cannot blow up the report.
const MAX_NUMERIC_FINDINGS: usize = 16;

/// Hard cap on substrings listed inside a single sequential-table finding.
const MAX_TABLE_SUBSTRINGS: usize = 24;

/// Keywords that, found within a small byte window around a digit-run
/// candidate, indicate it's more likely a real secret than a version
/// number or port. Matched case-insensitively against ASCII only —
/// non-ASCII (e.g. localized prompts) simply doesn't get the boost.
const SECRET_KEYWORDS: &[&str] = &[
    "pass",
    "pwd",
    "pin",
    "secret",
    "token",
    "apikey",
    "api_key",
    "auth",
    "credential",
    "unlock",
];

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// True if every byte in `run` is exactly one more than its predecessor —
/// the shape of a compiler-emitted digit/hex lookup table ("0123456789…").
fn is_ascending_by_one(run: &[u8]) -> bool {
    run.len() >= 2 && run.windows(2).all(|w| w[1] == w[0].wrapping_add(1))
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Scan a small window around `[start, end)` for password/secret-ish
/// keywords, case-insensitively, to upgrade a low-confidence numeric
/// candidate into a medium-confidence one.
/// Explicit `pin=1234`-style assignment inside the same printable string
/// as the digit run. In ELF string tables a keyword within a few dozen
/// bytes is usually an unrelated neighbouring literal, so ELF candidates
/// require this explicit pair instead of mere proximity.
fn has_explicit_pin_pair(bytes: &[u8], start: usize, len: usize) -> bool {
    let mut s = start;
    while s > 0 && (0x20..=0x7e).contains(&bytes[s - 1]) {
        s -= 1;
    }
    let mut e = start + len;
    while e < bytes.len() && (0x20..=0x7e).contains(&bytes[e]) {
        e += 1;
    }
    let lower: Vec<u8> = bytes[s..e].iter().map(u8::to_ascii_lowercase).collect();
    let digits_at = start - s;
    let mut i = digits_at;
    while i > 0 {
        i -= 1;
        if lower[i] == b':' || lower[i] == b'=' {
            let mut ws = i;
            while ws > 0 && (lower[ws - 1].is_ascii_alphanumeric() || lower[ws - 1] == b'_') {
                ws -= 1;
            }
            return matches!(
                &lower[ws..i],
                b"pin" | b"password" | b"passwd" | b"pwd" | b"passcode" | b"code" | b"secret"
            );
        }
        if lower[i] != b' ' && lower[i] != b'\t' {
            return false;
        }
    }
    false
}

fn has_secret_keyword_nearby(bytes: &[u8], start: usize, end: usize) -> bool {
    const WINDOW: usize = 24;
    let lo = start.saturating_sub(WINDOW);
    let hi = (end + WINDOW).min(bytes.len());
    if lo >= hi {
        return false;
    }
    let lower: Vec<u8> = bytes[lo..hi].iter().map(u8::to_ascii_lowercase).collect();
    SECRET_KEYWORDS
        .iter()
        .any(|k| contains_subslice(&lower, k.as_bytes()))
}

/// Entropy of the window around a digit run. Inside encrypted/packed
/// regions (entropy ≈ 8.0) short ASCII digit runs occur by chance hundreds
/// of times; probing them is pure noise. Real PIN literals sit in
/// ordinary string data with calm surroundings.
fn numeric_window_entropy(bytes: &[u8], start: usize, len: usize) -> f64 {
    // +-512B window: a +-128B sample of uniform data only reaches ~7.2
    // bits/byte by plug-in estimator bias, so the wider window separates
    // encrypted regions (~7.7+) from string data (~4-6) reliably.
    let lo = start.saturating_sub(512);
    let hi = (start + len + 512).min(bytes.len());
    if lo >= hi {
        return 0.0;
    }
    shannon_entropy(&bytes[lo..hi])
}

/// The candidate window can straddle padding at a section boundary. Measure
/// each in-bounds PE section too, capping the total work on overlapping ranges.
fn pe_numeric_noise_ranges(
    bytes: &[u8],
    sections: &[omnisec_loader::Section],
) -> Vec<std::ops::Range<usize>> {
    let mut budget = bytes.len();
    let mut noisy = Vec::new();
    for section in sections {
        let (Ok(start), Ok(size)) = (
            usize::try_from(section.file_offset),
            usize::try_from(section.file_size),
        ) else {
            continue;
        };
        let end = start.saturating_add(size);
        if size < 512 || size > budget || end > bytes.len() {
            continue;
        }
        budget -= size;
        if shannon_entropy(&bytes[start..end]) >= 7.2 {
            noisy.push(start..end);
        }
    }
    noisy
}

/// Run both standalone and table-merge PIN probes outside high-entropy sections.
fn scan_numeric_candidates(
    bytes: &[u8],
    noisy: &[std::ops::Range<usize>],
    findings: &mut Vec<Finding>,
) {
    if bytes.is_empty() {
        return;
    }

    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut emitted = 0usize;
    let mut skipped = 0usize;

    let mut i = 0usize;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }

        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let len = i - start;
        if len < NUMERIC_CANDIDATE_MIN_LEN || noisy.iter().any(|r| r.contains(&start)) {
            continue;
        }

        if (NUMERIC_CANDIDATE_MIN_LEN..=NUMERIC_CANDIDATE_MAX_LEN).contains(&len) {
            // Standalone candidate: must be isolated from a longer
            // identifier on both sides, or "v1234"/"1234x" would false-fire.
            let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
            let after_ok = i >= bytes.len() || !is_ident_byte(bytes[i]);
            if before_ok && after_ok {
                emit_numeric_candidate(
                    bytes,
                    start,
                    len,
                    findings,
                    &mut seen,
                    &mut emitted,
                    &mut skipped,
                );
            }
        } else if len > NUMERIC_CANDIDATE_MAX_LEN {
            // Long run: only interesting if it's a deliberate ascending
            // table. No isolation requirement here — the whole point is to
            // look *inside* a run that continues into hex letters
            // ("0123456789ABCDEF") with no real boundary at position `i`.
            emit_table_merge_candidate(
                bytes,
                start,
                len,
                findings,
                &mut seen,
                &mut emitted,
                &mut skipped,
            );
        }
    }

    if skipped > 0 {
        findings.push(Finding::new(
            "numeric-candidates-truncated",
            Category::Info,
            Severity::Info,
            Confidence::High,
            "Numeric-candidate list truncated",
            format!(
                "{skipped} additional short-digit-run candidate(s) were found but \
                 omitted to keep the report readable (cap: {MAX_NUMERIC_FINDINGS})."
            ),
            format!("{skipped} truncated"),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_numeric_candidate(
    bytes: &[u8],
    start: usize,
    len: usize,
    findings: &mut Vec<Finding>,
    seen: &mut std::collections::HashSet<String>,
    emitted: &mut usize,
    skipped: &mut usize,
) {
    if numeric_window_entropy(bytes, start, len) >= 7.2 {
        return;
    }
    let is_elf = bytes.starts_with(b"\x7fELF");
    if is_elf && !has_explicit_pin_pair(bytes, start, len) {
        return;
    }
    let boosted = has_secret_keyword_nearby(bytes, start, start + len);
    // Unboosted runs must be standalone strings: bounded by non-printable
    // bytes on both sides. Digit fragments inside GUIDs, hex blobs and
    // binary counters have printable neighbours and are pure noise.
    let left_ok = start == 0 || !(0x20..=0x7e).contains(&bytes[start - 1]);
    let after = start + len;
    let right_ok = after >= bytes.len() || !(0x20..=0x7e).contains(&bytes[after]);
    if !boosted && !(left_ok && right_ok) {
        return;
    }
    if !boosted {
        // Dense digit-run neighborhoods are binary tables/indexes, not
        // isolated literals; a real PIN string sits in calm company.
        let lo = start.saturating_sub(512);
        let hi = (start + len + 512).min(bytes.len());
        let mut runs = 0usize;
        let mut j = lo;
        while j < hi {
            if bytes[j].is_ascii_digit() && (j == 0 || !bytes[j - 1].is_ascii_digit()) {
                runs += 1;
                if runs > 8 {
                    return;
                }
            }
            j += 1;
        }
    }
    if !boosted && bytes.starts_with(b"\x7fELF") {
        return;
    }
    if *emitted >= MAX_NUMERIC_FINDINGS {
        *skipped += 1;
        return;
    }
    // SAFETY: the caller only passes ranges it already verified are
    // pure ASCII digits (0x30-0x39), which is always valid UTF-8.
    let Ok(value) = std::str::from_utf8(&bytes[start..start + len]) else {
        return;
    };
    if !seen.insert(format!("pin@{value}@{start:x}")) {
        return;
    }

    let (severity, confidence, description) = if boosted {
        (
            Severity::Medium,
            Confidence::Medium,
            "An isolated short digit sequence sits near a password/PIN/secret-\
             related keyword. Short numeric literals are invisible to the \
             general string extractor (which requires longer runs) but are \
             common hardcoded PINs, unlock codes, and debug passwords.",
        )
    } else {
        (
            Severity::Low,
            Confidence::Low,
            "An isolated short digit sequence was found. Could be a hardcoded \
             PIN/password, a version number, or a port — low confidence \
             without further context.",
        )
    };

    findings.push(
        Finding::new(
            "numeric-pin-candidate",
            Category::SuspiciousBehavior,
            severity,
            confidence,
            "Short numeric literal (PIN/password candidate)",
            description,
            format!("\"{value}\""),
        )
        .with_offset(start as u64),
    );
    *emitted += 1;
}

/// True if the ascending digit run at `[start, start+len)` is a canonical
/// compiler lookup table rather than a suspicious graft host:
///
/// - the run is a standalone printable string (`"0123456789"` alone), or
/// - the containing printable span is exactly the canonical hex-digit
///   table (`0123456789ABCDEF` / lowercase), or
/// - the containing span is a full ascending-by-one ASCII table (the
///   MSVC CRT character-class table `" !"#$...0123456789:;<=>?@ABC..."`).
///
/// A canonical table glued into surrounding text (no separator before
/// unrelated words) stays reportable — that graft shape is the finding's
/// actual signal.
fn is_canonical_digit_table(bytes: &[u8], start: usize, len: usize) -> bool {
    let printable = |b: u8| (0x20..=0x7e).contains(&b);
    let mut lo = start;
    while lo > 0 && printable(bytes[lo - 1]) {
        lo -= 1;
    }
    let mut hi = start + len;
    while hi < bytes.len() && printable(bytes[hi]) {
        hi += 1;
    }
    let span = &bytes[lo..hi];
    let run = &bytes[start..start + len];
    if span == run {
        return true;
    }
    // The MSVC CRT character-class table embeds the digit run inside the
    // full printable range: "...-./0123456789:;<=>?@..." — the digits are
    // flanked by the ascending neighbours '/' and ':'. (The whole span is
    // not ascending-by-one: it breaks at the case transitions.)
    if run == b"0123456789" {
        let prev_ok = start > 0 && bytes[start - 1].wrapping_add(1) == run[0];
        let next_ok = hi > start + len && bytes[start + len] == run[len - 1].wrapping_add(1);
        // hi == start+len means the next byte is not printable; the flank
        // check needs the actual next byte regardless of printability.
        let next_byte_ok = bytes
            .get(start + len)
            .is_some_and(|&b| b == run[len - 1].wrapping_add(1));
        if prev_ok && (next_ok || next_byte_ok) {
            return true;
        }
    }
    if span == b"0123456789ABCDEF" || span == b"0123456789abcdef" {
        return true;
    }
    span.len() >= 16 && span.windows(2).all(|w| w[1] == w[0].wrapping_add(1))
}

#[allow(clippy::too_many_arguments)]
fn emit_table_merge_candidate(
    bytes: &[u8],
    start: usize,
    len: usize,
    findings: &mut Vec<Finding>,
    seen: &mut std::collections::HashSet<String>,
    emitted: &mut usize,
    skipped: &mut usize,
) {
    let run = &bytes[start..start + len];
    if !is_ascending_by_one(run) {
        return;
    }
    if is_canonical_digit_table(bytes, start, len) {
        return;
    }
    if numeric_window_entropy(bytes, start, len) >= 7.2 {
        return;
    }
    if *emitted >= MAX_NUMERIC_FINDINGS {
        *skipped += 1;
        return;
    }
    // SAFETY: `run` was already verified to be pure ASCII digits.
    let Ok(table) = std::str::from_utf8(run) else {
        return;
    };
    if !seen.insert(format!("table@{start:x}")) {
        return;
    }

    let max_wlen = NUMERIC_CANDIDATE_MAX_LEN.min(len.saturating_sub(1));
    let mut substrings: Vec<&str> = Vec::new();
    'outer: for wlen in NUMERIC_CANDIDATE_MIN_LEN..=max_wlen {
        for w in run.windows(wlen) {
            let s = std::str::from_utf8(w).unwrap_or_default();
            if !substrings.contains(&s) {
                substrings.push(s);
            }
            if substrings.len() >= MAX_TABLE_SUBSTRINGS {
                break 'outer;
            }
        }
    }

    // The merge mechanism differs by format: SHF_MERGE string sections are
    // an ELF concept, PE linkers pool strings differently — don't cite ELF
    // section flags for a Windows image.
    let merge_note = if bytes.starts_with(b"MZ") {
        "MSVC-style linker string pooling can graft"
    } else if bytes.starts_with(b"\x7fELF") {
        "linkers that merge identical string suffixes \
         (SHF_MERGE|SHF_STRINGS sections) can graft"
    } else {
        "linker string-tail merging can graft"
    };
    findings.push(
        Finding::new(
            "digit-sequence-table-merge-risk",
            Category::SuspiciousBehavior,
            Severity::Low,
            Confidence::Low,
            "Sequential digit table (possible linker string-merge host)",
            format!(
                "A monotonically-ascending digit/hex table (the shape of a \
                 fmt/printf-style digit lookup constant) was found glued into \
                 surrounding text. {merge_note} an unrelated short \
                 literal — e.g. a 4-digit password — into this table as a \
                 byte-identical substring with no storage of its own, making it \
                 invisible to a normal string scan. Review the listed substrings \
                 manually; cross-referencing disassembly for the code that \
                 actually loads a (pointer, length) pair into this range will \
                 confirm which one, if any, is load-bearing."
            ),
            format!(
                "table=\"{table}\" candidate substrings: {}",
                substrings.join(", ")
            ),
        )
        .with_offset(start as u64),
    );
    *emitted += 1;
}

/// Extract all printable-ASCII runs of length ≥ `min` from `bytes`,
/// returning `(file_offset, string)` pairs.
fn extract_ascii_strings(bytes: &[u8], min: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if (0x20..0x7F).contains(&b) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take()
            && i - s >= min
        {
            // SAFETY: every byte in [s..i) was already checked to be in 0x20..0x7F (ASCII).
            // Use lossy as a defensive belt-and-braces.
            out.push((s, String::from_utf8_lossy(&bytes[s..i]).into_owned()));
            if out.len() >= crate::limits::MAX_EXTRACTED_STRINGS {
                return out;
            }
        }
    }
    if let Some(s) = start
        && bytes.len() - s >= min
    {
        out.push((s, String::from_utf8_lossy(&bytes[s..]).into_owned()));
    }
    out
}

/// Quick `http://` / `https://` / `ws://` / `wss://` / `ftp://` URL test.
fn is_url(s: &str) -> bool {
    extract_url(s).is_some()
}

/// Extract a URL starting exactly at its scheme. Printable-string runs
/// glue ASN.1/DER neighbours onto URLs embedded in certificates (the
/// length byte before, the 0x30 SEQUENCE tag '0' after); starting at the
/// scheme drops the leading byte, and a trailing '0' after a certificate
/// file extension is trimmed. Enigma taggant CRL URLs are protector
/// metadata, not C2 indicators - the packer signature covers them.
fn extract_url(s: &str) -> Option<String> {
    const SCHEMES: &[&str] = &[
        "http://", "https://", "ws://", "wss://", "ftp://", "ftps://",
    ];
    let start = SCHEMES.iter().filter_map(|p| s.find(p)).min()?;
    let rest = &s[start..];
    let end = rest
        .find(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '"' | '\''
                        | '<'
                        | '>'
                        | '('
                        | ')'
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '|'
                        | '\\'
                        | '^'
                        | '`'
                )
        })
        .unwrap_or(rest.len());
    let mut url = &rest[..end];
    if url.len() > 1 && url.ends_with('0') {
        for ext in [".crl", ".crt", ".cer", ".pem", ".der", ".p12", ".key"] {
            if url[..url.len() - 1].ends_with(ext) {
                url = &url[..url.len() - 1];
                break;
            }
        }
    }
    let host = url
        .split("://")
        .nth(1)
        .map(|after| after.split('/').next().unwrap_or(""))
        .unwrap_or("");
    if host.is_empty() {
        return None;
    }
    let host_lower = host.to_ascii_lowercase();
    if host_lower == "enigmaprotector.com" || host_lower.ends_with(".enigmaprotector.com") {
        return None;
    }
    // XML namespace identifiers, not endpoints: the Windows manifest DPI
    // declaration carries http://schemas.microsoft.com/SMI/2016/WindowsSettings
    // in every MSVC binary, and schema/XSD hosts are documentation
    // references in the Go networkrefs model as well.
    let host_no_port = host_lower.split(':').next().unwrap_or("");
    if matches!(
        host_no_port,
        "schemas.microsoft.com"
            | "www.w3.org"
            | "w3.org"
            | "schemas.android.com"
            | "developer.android.com"
            | "source.android.com"
    ) {
        return None;
    }
    Some(url.to_string())
}

fn is_version_quad_context(s: &str, start: usize) -> bool {
    let prefix = s[..start].to_ascii_lowercase();
    let tail = &prefix[prefix.len().saturating_sub(16)..];
    tail.contains("version=") || tail.contains("version =")
}

/// `.onion` Tor hidden-service test.
fn is_onion(s: &str) -> bool {
    // Quick filter; full check is expensive base32 validation.
    s.contains(".onion")
}

/// Very simple IPv4 dotted-quad extractor. Rejects 0.0.0.0 / 127.0.0.1 /
/// 255.255.255.255 / private RFC1918 ranges to cut false-positive noise.
fn extract_ipv4(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        if let Some((octets, _end)) = parse_dotted_quad(bytes, i)
            && is_interesting_ipv4(&octets)
            && !is_version_quad_context(s, i)
        {
            return Some(format!(
                "{}.{}.{}.{}",
                octets[0], octets[1], octets[2], octets[3]
            ));
        }
        // Advance past this digit run regardless of success.
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
    }
    None
}

/// Parse exactly 4 dot-separated 1-3-digit octets starting at `start`.
/// Returns the parsed octets and the byte index just past the last digit.
fn parse_dotted_quad(bytes: &[u8], start: usize) -> Option<([u32; 4], usize)> {
    let mut octets = [0u32; 4];
    let mut idx = start;
    for (i, o) in octets.iter_mut().enumerate() {
        let digits_start = idx;
        while idx < bytes.len() && idx - digits_start < 3 && bytes[idx].is_ascii_digit() {
            *o = *o * 10 + u32::from(bytes[idx] - b'0');
            idx += 1;
        }
        if idx == digits_start || *o > 255 {
            return None;
        }
        // Need a dot after octets 0..2, nothing after octet 3.
        if i < 3 {
            if idx >= bytes.len() || bytes[idx] != b'.' {
                return None;
            }
            idx += 1;
        }
    }
    Some((octets, idx))
}

fn is_interesting_ipv4(o: &[u32; 4]) -> bool {
    // Reject obvious non-routable / placeholder values.
    if o[0] == 0 || o[0] >= 224 {
        return false;
    }
    // X.0.0.0 is a version quad shape (assemblyIdentity version="6.0.0.0"),
    // never a usable host literal.
    if o[1] == 0 && o[2] == 0 && o[3] == 0 {
        return false;
    }
    // Loopback.
    if o[0] == 127 {
        return false;
    }
    // RFC1918 private ranges.
    if o[0] == 10 {
        return false;
    }
    if o[0] == 192 && o[1] == 168 {
        return false;
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return false;
    }
    // Link-local.
    if o[0] == 169 && o[1] == 254 {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_ascii_strings_finds_runs() {
        let blob = b"\x00\x00hello world\x00\x00short";
        let s = extract_ascii_strings(blob, 5);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].1, "hello world");
        assert_eq!(s[1].1, "short");
    }

    #[test]
    fn ipv4_extracts_routable_only() {
        assert_eq!(
            extract_ipv4("connect to 8.8.8.8 now").as_deref(),
            Some("8.8.8.8")
        );
        assert_eq!(extract_ipv4("server 192.168.1.1").as_deref(), None);
        assert_eq!(extract_ipv4("loopback 127.0.0.1").as_deref(), None);
        assert_eq!(extract_ipv4("nope 999.0.0.1").as_deref(), None);
    }

    #[test]
    fn ipv4_skips_manifest_versions() {
        // assemblyIdentity version quads are not endpoints.
        assert_eq!(
            extract_ipv4(
                "<assemblyIdentity version=\"6.0.0.0\" publicKeyToken=\"6595b64144ccf1df\"/>"
            )
            .as_deref(),
            None
        );
        assert_eq!(extract_ipv4("version = \"1.2.3.4\"").as_deref(), None);
        assert_eq!(extract_ipv4("cache 8.0.0.0 flush").as_deref(), None);
        assert_eq!(
            extract_ipv4("connect 8.8.4.4 now").as_deref(),
            Some("8.8.4.4")
        );
    }

    #[test]
    fn url_extraction_trims_der_neighbors_and_skips_taggant() {
        // DER length byte glues a leading printable char; the SEQUENCE tag
        // 0x30 ('0') glues after .crl.
        assert_eq!(
            extract_url(",https://enigmaprotector.com/taggant/user.crl0").as_deref(),
            None
        );
        assert_eq!(
            extract_url("+https://example.com/path/file.crl0").as_deref(),
            Some("https://example.com/path/file.crl")
        );
        assert_eq!(
            extract_url("prefix https://example.com/a?b=1 suffix").as_deref(),
            Some("https://example.com/a?b=1")
        );
    }

    #[test]
    fn numeric_candidates_skip_encrypted_regions() {
        // Deterministic splitmix64 fill: uniform bytes, entropy ~8.0, makes
        // isolated digit runs pure chance - they must not be probed.
        let mut blob: Vec<u8> = (0..4096u64)
            .map(|i| {
                let mut z = i.wrapping_add(0x9E37_79B9_7F4A_7C15);
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                ((z ^ (z >> 31)) >> 56) as u8
            })
            .collect();
        blob[2048..2052].copy_from_slice(b"1234");
        blob[2047] = 0;
        blob[2052] = 0;
        let mut findings = Vec::new();
        scan_numeric_candidates(&blob, &[], &mut findings);
        assert!(
            !findings.iter().any(|f| f.id == "numeric-pin-candidate"),
            "digit runs inside encrypted data must not be PIN candidates: {findings:?}"
        );

        // Control: the same run in calm string data still fires.
        let mut calm = vec![0u8; 4096];
        calm[2048..2052].copy_from_slice(b"1234");
        let mut findings = Vec::new();
        scan_numeric_candidates(&calm, &[], &mut findings);
        assert!(
            findings.iter().any(|f| f.id == "numeric-pin-candidate"),
            "calm isolated digit run must still be probed: {findings:?}"
        );
    }

    #[test]
    fn url_and_onion_detection() {
        assert!(is_url("Visit https://example.com/api"));
        assert!(!is_url("just text"));
        assert!(is_onion("foo.onion/bar"));
        assert!(!is_onion("normal.com"));
    }

    #[test]
    fn entropy_zero_for_constant_window() {
        let zeros = vec![0u8; 256];
        let h = shannon_entropy(&zeros);
        assert!(h.abs() < 0.01);
    }

    #[test]
    fn entropy_high_for_random_window() {
        // Cycle 0..=255 → uniform distribution → H = 8 bits/byte.
        let win: Vec<u8> = (0..=255u8).collect();
        let h = shannon_entropy(&win);
        assert!((h - 8.0).abs() < 0.01);
    }

    #[test]
    fn embedded_elf_detected_at_offset() {
        let mut blob = vec![0u8; 256];
        blob.extend_from_slice(&[0x7F, b'E', b'L', b'F']);
        blob.extend_from_slice(&[0u8; 64]);
        let mut f = vec![];
        detect_embedded_elf(&blob, &mut f);
        assert!(f.iter().any(|x| x.id == "embedded-elf"));
    }

    #[test]
    fn android_native_markers_are_detected() {
        let bin = omnisec_loader::LoadedBinary::new(
            omnisec_core::Format::Elf,
            omnisec_core::Arch::Arm64,
            omnisec_core::Endian::Little,
            0,
        );
        let bytes = b"abc /proc/self/maps xyz DexClassLoader xyz libjiagu.so xyz";
        let mut f = vec![];
        scan(&bin, bytes, &mut f);

        assert!(f.iter().any(|x| x.id == "anti-tamper-string"));
        assert!(f.iter().any(|x| x.id == "android-dynamic-code-string"));
        assert!(f.iter().any(|x| x.id == "android-packer-string"));
    }

    #[test]
    fn no_findings_for_empty_input() {
        let bin = omnisec_loader::LoadedBinary::new(
            omnisec_core::Format::Elf,
            omnisec_core::Arch::Arm64,
            omnisec_core::Endian::Little,
            0,
        );
        let mut f = vec![];
        scan(&bin, &[], &mut f);
        assert!(f.is_empty());
    }

    fn fake_bin() -> omnisec_loader::LoadedBinary {
        omnisec_loader::LoadedBinary::new(
            omnisec_core::Format::Elf,
            omnisec_core::Arch::Arm64,
            omnisec_core::Endian::Little,
            0,
        )
    }

    #[test]
    fn standalone_short_pin_is_detected_below_general_min_str_len() {
        // "1234" alone is 4 bytes — below MIN_STR_LEN (6) — so the general
        // extractor would never surface it as its own string.
        let mut bytes = vec![0u8; 8];
        bytes.extend_from_slice(b"1234");
        bytes.extend_from_slice(&[0u8; 8]);
        let mut f = vec![];
        scan(&fake_bin(), &bytes, &mut f);
        assert!(
            f.iter()
                .any(|x| x.id == "numeric-pin-candidate" && x.evidence.contains("1234")),
            "expected a numeric-pin-candidate for isolated \"1234\": {f:?}"
        );
    }

    #[test]
    fn digit_run_inside_identifier_is_not_flagged() {
        // Digits that are part of a longer identifier ("v1234x") must not
        // be treated as a standalone PIN candidate.
        let mut bytes = vec![0u8; 8];
        bytes.extend_from_slice(b"v1234x");
        bytes.extend_from_slice(&[0u8; 8]);
        let mut f = vec![];
        scan(&fake_bin(), &bytes, &mut f);
        assert!(!f.iter().any(|x| x.id == "numeric-pin-candidate"));
    }

    #[test]
    fn elf_standalone_pin_requires_credential_context() {
        let mut bytes = b"\x7fELF\0".to_vec();
        bytes.extend_from_slice(b"1234");
        bytes.extend_from_slice(&[0; 128]);
        bytes.extend_from_slice(b"password=5689\0");
        let mut findings = vec![];
        scan_numeric_candidates(&bytes, &[], &mut findings);
        let pins: Vec<_> = findings
            .iter()
            .filter(|finding| finding.id == "numeric-pin-candidate")
            .collect();
        assert_eq!(pins.len(), 1);
        assert!(pins[0].evidence.contains("5689"));
    }

    #[test]
    fn nearby_password_keyword_boosts_confidence() {
        let bytes = b"\x00\x00password=1234\x00\x00".to_vec();
        let mut f = vec![];
        scan(&fake_bin(), &bytes, &mut f);
        let cand = f
            .iter()
            .find(|x| x.id == "numeric-pin-candidate")
            .expect("candidate must be found");
        assert_eq!(cand.confidence, Confidence::Medium);
        assert_eq!(cand.severity, Severity::Medium);
    }

    #[test]
    fn non_ascending_long_digit_run_is_not_flagged_as_table() {
        // Long but NOT strictly ascending-by-one — a phone number / build
        // id / timestamp, not a compiler-emitted lookup table.
        let mut bytes = vec![0u8; 8];
        bytes.extend_from_slice(b"948271605948");
        bytes.extend_from_slice(&[0u8; 8]);
        let mut f = vec![];
        scan(&fake_bin(), &bytes, &mut f);
        assert!(!f.iter().any(|x| x.id == "digit-sequence-table-merge-risk"));
    }

    #[test]
    fn digit_table_merge_recovers_short_literal_substring() {
        // Reproduces the real byte pattern found in the `parol2` fixture
        // binary: the Rust core::fmt hex-digit lookup table
        // "0123456789ABCDEF" sits immediately next to unrelated text with
        // no separator, and — via linker string-tail-merging — can host an
        // unrelated short literal ("1234", the app's hardcoded password)
        // as a byte-identical substring with no storage of its own.
        let mut bytes = vec![0u8; 8];
        bytes.extend_from_slice(b"0123456789ABCDEFconnection reset");
        let mut f = vec![];
        scan(&fake_bin(), &bytes, &mut f);
        let table = f
            .iter()
            .find(|x| x.id == "digit-sequence-table-merge-risk")
            .expect("table-merge finding must be produced");
        assert!(
            table.evidence.contains("1234"),
            "evidence must list the embedded \"1234\" substring: {}",
            table.evidence
        );
    }

    #[test]
    fn friday_weekday_table_is_not_frida() {
        // Every statically linked MSVC binary carries the CRT weekday
        // names; "Friday" must not trip the Frida marker.
        let mut bytes = vec![0u8; 8];
        bytes.extend_from_slice(
            b"Sunday\x00Monday\x00Tuesday\x00Wednesday\x00Thursday\x00Friday\x00Saturday\x00",
        );
        bytes.extend_from_slice(&[0u8; 8]);
        let mut f = vec![];
        scan(&fake_bin(), &bytes, &mut f);
        assert!(
            !f.iter().any(|x| x.id == "anti-tamper-string"),
            "Friday must not be reported as Frida: {f:?}"
        );
        assert!(!marker_matches("Friday", "frida"));
        assert!(!marker_matches("Friday", "Frida"));
        assert!(!marker_matches("notfrida-agent", "frida-agent"));
        assert!(!marker_matches("frida-agentic", "frida-agent"));
        assert!(!marker_matches("Exposed", "xposed"));
    }

    #[test]
    fn real_frida_tokens_still_match() {
        assert!(marker_matches("detectFrida", "Frida"));
        assert!(marker_matches("frida-agent-16", "frida"));
        assert!(marker_matches("/usr/lib/libfrida-gum.so", "libfrida"));
        assert!(marker_matches("gum-js-loop", "gum-js-loop"));
        assert!(marker_matches("isXposedDetected", "Xposed"));

        let mut bytes = vec![0u8; 8];
        bytes.extend_from_slice(b"frida-agent-main\x00");
        bytes.extend_from_slice(&[0u8; 8]);
        let mut f = vec![];
        scan(&fake_bin(), &bytes, &mut f);
        assert!(
            f.iter().any(|x| x.id == "anti-tamper-string"),
            "frida-agent must still be reported: {f:?}"
        );
    }

    #[test]
    fn canonical_crt_digit_tables_are_not_merge_risks() {
        // Standalone decimal table and the full CRT character-class table
        // (the whole printable range 32..=126 as raw bytes, as linked by
        // MSVC) are in every MSVC binary and must not be flagged.
        let mut full_range = vec![0u8, 0];
        full_range.extend(32u8..=126);
        full_range.extend_from_slice(&[0u8, 0]);
        for data in [&b"\x00\x000123456789\x00\x00"[..], &full_range[..]] {
            let mut f = vec![];
            scan(&fake_bin(), data, &mut f);
            assert!(
                !f.iter().any(|x| x.id == "digit-sequence-table-merge-risk"),
                "canonical CRT table must not be flagged: {f:?}"
            );
        }
    }

    #[test]
    fn microsoft_schema_namespace_url_is_not_embedded_url() {
        assert!(!is_url(
            "http://schemas.microsoft.com/SMI/2016/WindowsSettings"
        ));
        assert!(is_url("https://cdn.example.com/update"));
    }

    #[test]
    fn high_entropy_region_inside_rsrc_is_info_only() {
        // One full-alphabet 4 KiB blob placed at a section offset.
        let blob: Vec<u8> = (0..4096u32).map(|i| (i % 256) as u8).collect();
        let mut bytes = vec![0u8; 0x1000];
        bytes.extend_from_slice(&blob);
        let mut bin = fake_bin();
        bin.sections.push(omnisec_loader::Section {
            name: ".rsrc".into(),
            virtual_address: 0x5000,
            virtual_size: 0x1000,
            file_offset: 0x1000,
            file_size: 0x1000,
            flags: omnisec_loader::SectionFlags::READ | omnisec_loader::SectionFlags::INITIALIZED,
        });
        let mut f = vec![];
        scan(&bin, &bytes, &mut f);
        let hit = f
            .iter()
            .find(|x| x.id == "high-entropy-blob")
            .expect("entropy region must still be inventoried");
        assert_eq!(hit.severity, Severity::Info);

        // The same blob outside any resource section keeps the Low verdict.
        let mut bin2 = fake_bin();
        bin2.sections.push(omnisec_loader::Section {
            name: ".text".into(),
            virtual_address: 0x5000,
            virtual_size: 0x1000,
            file_offset: 0x1000,
            file_size: 0x1000,
            flags: omnisec_loader::SectionFlags::READ | omnisec_loader::SectionFlags::EXECUTE,
        });
        let mut f2 = vec![];
        scan(&bin2, &bytes, &mut f2);
        let hit2 = f2
            .iter()
            .find(|x| x.id == "high-entropy-blob")
            .expect("entropy region must be reported");
        assert_eq!(hit2.severity, Severity::Low);
    }
}
