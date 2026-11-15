//! Windows 11 readiness: TPM 2.0, Secure Boot, the processor on Microsoft's list, the
//! instructions 24H2 needs (SSE4.2, POPCNT), 4 GB of memory, a 64 GB system disk, 64-bit.
//!
//! Microsoft publishes its processor lists by series (25H2), not by model. The model token is
//! pulled from the brand string ("i5-8250U", "Ryzen 5 3600", "N100", "Xeon W-2245", "Snapdragon
//! X Elite X1E-78-100"), trademark marks removed, compared case-insensitively; the code derives
//! the series keys it may belong to (`candidates`) and `assets/win11-cpus.txt` says which
//! series are listed. No token at all is "unknown", never "not supported".

use crate::say::Ymd;

pub const FILE: &str = include_str!("../assets/win11-cpus.txt");

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuList {
    pub date: Option<Ymd>,
    /// (key, Microsoft's series name).
    pub series: Vec<(String, String)>,
}

pub fn parse_list(text: &str) -> CpuList {
    let mut date = None;
    let mut series = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(d) = line.strip_prefix("date:") {
            date = date.or(Ymd::parse(d));
            continue;
        }
        if let Some((k, n)) = line.split_once('|') {
            series.push((k.trim().to_ascii_lowercase(), n.trim().to_string()));
        }
    }
    CpuList { date, series }
}

pub fn cpu_list() -> CpuList {
    parse_list(FILE)
}

/// What the list says about a processor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CpuMatch {
    /// On the list: the model token and Microsoft's series name.
    Listed(String, String),
    /// A model was found, but no listed series has it.
    NotListed(String),
    /// No model in the name: unknown, never "not supported".
    Unknown,
}

/// The brand string cleaned for matching: trademark marks gone, odd dashes and spaces plain,
/// the clock speed, "CPU", "Processor" and the graphics tail cut off, lower case.
pub fn normalize(brand: &str) -> String {
    let mut s = brand.to_string();
    for m in ["(R)", "(r)", "(TM)", "(tm)", "(Tm)", "®", "™", "©"] {
        s = s.replace(m, " ");
    }
    let s: String = s.chars().map(|c| if matches!(c, '\u{2010}'..='\u{2015}' | '\u{2212}') { '-' } else if c.is_whitespace() || c.is_control() { ' ' } else { c }).collect();
    let mut s = s.to_lowercase();
    for cut in [" @", " with radeon", " w/ radeon", " with amd radeon", "  radeon", " - qualcomm"] {
        if let Some(i) = s.find(cut) {
            s.truncate(i);
        }
    }
    let words: Vec<&str> = s.split_whitespace().filter(|w| !matches!(*w, "cpu" | "processor" | "apu") && !w.ends_with("-core") && !w.ends_with("-cores")).collect();
    words.join(" ")
}

fn digits(s: &str) -> String {
    s.chars().take_while(char::is_ascii_digit).collect()
}

/// The word after `w` in `words`.
fn after<'a>(words: &'a [&'a str], w: &str) -> Option<&'a str> {
    words.iter().position(|x| *x == w).and_then(|i| words.get(i + 1)).copied()
}

/// The model token and the series keys it may belong to. None: no model in the name.
pub fn candidates(brand: &str) -> Option<(String, Vec<String>)> {
    let n = normalize(brand);
    let w: Vec<&str> = n.split(' ').collect();
    let has = |x: &str| w.contains(&x);
    let mut keys = Vec::new();
    // ---- Qualcomm ----
    if n.contains("snapdragon") || n.contains("qualcomm") || n.contains("microsoft sq") {
        let compact: String = n.chars().filter(|c| c.is_ascii_alphanumeric() || *c == ' ').collect();
        // The model code: "X1E78100", "X1E-78-100" (the dashes went with the compaction),
        // "X126100", "X2E88100": x, the generation digit, maybe a tier letter, then the number.
        // The series words before it ("X2 Elite", "X Plus") are no model; the key is the code's
        // series part ("x2e", or "x1" without a letter), and the list says whether it is listed.
        for t in compact.split(' ') {
            let b = t.as_bytes();
            if b.len() >= 5 && b[0] == b'x' && b[1].is_ascii_digit() && b.iter().filter(|c| c.is_ascii_digit()).count() >= 4 {
                let series = if b.get(2).is_some_and(u8::is_ascii_alphabetic) { &t[..3] } else { &t[..2] };
                keys.push(format!("qualcomm:{series}"));
                return Some((format!("Snapdragon {}", t.to_ascii_uppercase()), keys));
            }
        }
        // "8cx Gen 3", "7c+ Gen 3", "SQ1": a model, of a series not on the list.
        let tail = n.split("snapdragon").nth(1).unwrap_or(&n).trim().trim_start_matches('-').trim();
        let tok = if n.contains("microsoft sq") { n.split("microsoft").nth(1).unwrap_or("").trim().to_string() } else { tail.to_string() };
        return (!tok.is_empty() && tok.chars().any(|c| c.is_ascii_digit())).then(|| (tok.to_uppercase(), keys));
    }
    // ---- AMD ----
    if has("ryzen") {
        if n.contains("threadripper") {
            let pro = has("pro");
            if let Some(m) = w.iter().rev().find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit())) {
                let d = digits(m);
                if d.len() == 4 {
                    let lead = &d[..1];
                    keys.push(if pro { format!("amd:threadripper-pro-{lead}000wx") } else { format!("amd:threadripper-{lead}000") });
                }
                return Some((format!("Threadripper{} {}", if pro { " PRO" } else { "" }, m.to_uppercase()), keys));
            }
            return None;
        }
        if n.contains("ryzen ai max") {
            let m = w.iter().rev().find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()))?;
            let d = digits(m);
            if d.len() == 3 {
                keys.push(format!("amd:ryzen-ai-max-{}00", &d[..1]));
            }
            return Some((format!("Ryzen AI Max+ {}", m.to_uppercase()), keys));
        }
        if let Some(z) = w.iter().find(|t| t.len() == 2 && t.starts_with('z') && t.as_bytes()[1].is_ascii_digit()) {
            let extreme = has("extreme");
            if has("ai") && extreme {
                keys.push(format!("amd:ryzen-ai-{z}-extreme"));
            }
            keys.push(format!("amd:ryzen-{z}"));
            return Some((format!("Ryzen {}{}", z.to_uppercase(), if extreme { " Extreme" } else { "" }), keys));
        }
        if has("ai") {
            // "Ryzen AI 9 HX 370", "Ryzen AI 7 350".
            let m = w.iter().rev().find(|t| t.len() == 3 && t.chars().all(|c| c.is_ascii_digit()))?;
            keys.push(format!("amd:ryzen-ai-{}00", &m[..1]));
            return Some((format!("Ryzen AI {m}"), keys));
        }
        // "Ryzen 5 3600", "Ryzen 7 PRO 4750U", "Ryzen 5 3400G", "Ryzen 7 260".
        let i = w.iter().position(|t| *t == "ryzen")?;
        let rest = &w[i + 1..];
        let pro = rest.contains(&"pro");
        let m = rest.iter().filter(|t| **t != "pro").nth(1).or_else(|| rest.iter().find(|t| digits(t).len() >= 2))?;
        let d = digits(m);
        let suffix = &m[d.len()..];
        let tier = rest.first().filter(|t| t.len() == 1).copied().unwrap_or("");
        let p = if pro { "pro-" } else { "" };
        match d.len() {
            4 => {
                let lead = &d[..1];
                if lead == "3" && (suffix == "g" || suffix == "ge") {
                    keys.push(format!("amd:ryzen-{p}3000-g"));
                } else {
                    keys.push(format!("amd:ryzen-{p}{lead}000"));
                }
            }
            3 => keys.push(format!("amd:ryzen-{}00", &d[..1])),
            2 => keys.push("amd:ryzen-10".into()),
            _ => {}
        }
        if d.is_empty() {
            return None;
        }
        return Some((format!("Ryzen {tier}{}{}", if pro { " PRO " } else { " " }, m.to_uppercase()).replace("  ", " "), keys));
    }
    if has("athlon") {
        let m = w.iter().rev().find(|t| digits(t).len() >= 3)?;
        let d = digits(m);
        if d.len() == 4 && m.ends_with('u') {
            keys.push(format!("amd:athlon-{}000u", &d[..1]));
        }
        return Some((format!("Athlon {}", m.to_uppercase()), keys));
    }
    if has("epyc") {
        let m = after(&w, "epyc")?;
        let d = digits(m);
        if d.len() == 4 {
            keys.push(format!("amd:epyc-{}00{}", &d[..1], &d[3..4]));
        }
        return (!d.is_empty()).then(|| (format!("EPYC {}", m.to_uppercase()), keys));
    }
    if n.starts_with("amd") {
        // A-series, FX, Phenom, Sempron: a model, never on the list.
        let m = w.iter().find(|t| t.chars().any(|c| c.is_ascii_digit()))?;
        return Some((m.to_uppercase(), keys));
    }
    // ---- Intel ----
    if has("ultra") && has("core") {
        // "Core Ultra 7 155H": the series is the model number's first digit.
        let m = w.iter().rev().find(|t| digits(t).len() == 3)?;
        keys.push(format!("intel:core-ultra-s{}", &m[..1]));
        let tier = after(&w, "ultra").unwrap_or("");
        return Some((format!("Core Ultra {tier} {}", m.to_uppercase()), keys));
    }
    if let Some(t) = w.iter().find(|t| t.len() > 3 && t.starts_with('i') && t.as_bytes()[1].is_ascii_digit() && t.as_bytes()[2] == b'-') {
        // "i5-8250U", "i7-1185G7", "i9-12900K", "i3-N305".
        let tier = &t[1..2];
        let model = &t[3..];
        if let Some(nm) = model.strip_prefix('n') {
            if digits(nm).starts_with('3') {
                keys.push("intel:core-n300".into());
            }
            return Some((t.to_uppercase().replacen('I', "i", 1), keys));
        }
        let d = digits(model);
        // Four or five digits: "8250", "1185", "12900". Three ("i7-920") are first-generation parts.
        let generation = match d.len() {
            4.. if d.starts_with('1') => d.get(..2),
            4.. => d.get(..1),
            _ => None,
        };
        if let Some(g) = generation {
            keys.push(format!("intel:core-i{tier}-gen{g}"));
        }
        return Some((format!("i{}", t[1..].to_uppercase()), keys));
    }
    if has("core") {
        // "Core m3-8100Y", "Core M-5Y10": the generation is the first digit of the model.
        if let Some(t) = w.iter().find(|t| t.starts_with('m') && t.len() > 2 && (t.as_bytes()[1].is_ascii_digit() || t.as_bytes()[1] == b'-')) {
            let model = t.split('-').nth(1).unwrap_or("");
            if let Some(g) = model.chars().next().filter(char::is_ascii_digit) {
                keys.push(format!("intel:core-m-gen{g}"));
            }
            return Some((format!("Core {}", t.to_uppercase().replacen('M', "m", 1)), keys));
        }
        // "Core 5 120U" (Core Series 1, 2).
        if let Some(i) = w.iter().position(|t| *t == "core")
            && let (Some(tier), Some(m)) = (w.get(i + 1), w.get(i + 2))
            && tier.len() == 1
            && digits(m).len() == 3
        {
            keys.push(format!("intel:core-s{}", &m[..1]));
            return Some((format!("Core {tier} {}", m.to_uppercase()), keys));
        }
        // Core 2 Duo, Core Solo…: a model, never on the list.
        let m = w.iter().rev().find(|t| t.chars().any(|c| c.is_ascii_digit()) && t.len() > 2)?;
        return Some((m.to_uppercase(), keys));
    }
    for fam in ["celeron", "pentium", "atom", "xeon"] {
        if !has(fam) {
            continue;
        }
        let i = w.iter().position(|t| *t == fam)?;
        let rest: Vec<&str> = w[i + 1..].to_vec();
        let tier = rest.first().filter(|t| matches!(**t, "gold" | "silver" | "bronze" | "platinum")).copied();
        let m = rest.iter().find(|t| t.chars().any(|c| c.is_ascii_digit()))?;
        let token = format!("{}{} {}", cap(fam), tier.map(|t| format!(" {}", cap(t))).unwrap_or_default(), m.to_uppercase());
        match fam {
            "celeron" | "pentium" => {
                // "N4020" → n4000; "G5400" → g5000; "4425Y" → 4000y and 4000; "6805" → 6800.
                let letter: String = m.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
                let d = digits(&m[letter.len()..]);
                let suffix = m[letter.len() + d.len()..].chars().next().map(|c| c.to_string()).unwrap_or_default();
                if d.len() >= 3 {
                    let t = tier.map(|t| format!("{t}-")).unwrap_or_default();
                    let base1 = format!("{letter}{}000", &d[..1]);
                    let base2 = format!("{letter}{}00", &d[..2]);
                    for b in [&base1, &base2] {
                        if !suffix.is_empty() {
                            keys.push(format!("intel:{fam}-{t}{b}{suffix}"));
                        }
                        keys.push(format!("intel:{fam}-{t}{b}"));
                    }
                }
            }
            "atom" => {
                // "x7425E" → atom-x7000; "x5-Z8350" is another series.
                let b = m.as_bytes();
                if b.len() >= 5 && b[0] == b'x' && b[1].is_ascii_digit() && b[2].is_ascii_digit() {
                    keys.push(format!("intel:atom-x{}000", b[1] as char));
                }
            }
            _ => {
                // Xeon: W-, E-, D-; Bronze/Silver/Gold/Platinum (Scalable, generation in the
                // second digit); 6xx (Xeon 600 for workstations).
                if let Some((kind, num)) = m.split_once('-') {
                    // "w5-2455X", "w9-3495X": the W-2400/3400/2500/3500 parts carry their tier.
                    let kind = if kind.len() == 2 && kind.starts_with('w') && kind.as_bytes()[1].is_ascii_digit() { "w" } else { kind };
                    let d = digits(num);
                    let suffix = num[d.len()..].chars().next().filter(|c| *c == 'm').map(|c| c.to_string()).unwrap_or_default();
                    if matches!(kind, "w" | "e" | "d") && d.len() >= 4 {
                        if d.len() == 5 {
                            keys.push(format!("intel:xeon-{kind}-{}000{suffix}", &d[..2]));
                        } else {
                            keys.push(format!("intel:xeon-{kind}-{}00", &d[..2]));
                        }
                    }
                } else if tier.is_some() {
                    let d = digits(m);
                    if d.len() == 4 {
                        keys.push(format!("intel:xeon-scalable-gen{}", &d[1..2]));
                    }
                } else if digits(m).len() == 3 && m.starts_with('6') {
                    keys.push("intel:xeon-600".into());
                }
            }
        }
        return Some((token, keys));
    }
    if n.starts_with("intel") {
        // "Intel(R) N100", "Intel(R) Processor N200", "Intel(R) Processor U300", "Intel(R) 300".
        let m = w.iter().skip(1).find(|t| *t != &"processor" && t.chars().any(|c| c.is_ascii_digit()))?;
        let letter: String = m.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
        let d = digits(&m[letter.len()..]);
        match (letter.as_str(), d.len()) {
            ("n", 3) => keys.push(format!("intel:processor-n{}00", &d[..1])),
            ("n", 2) => keys.push(format!("intel:processor-n{}0", &d[..1])),
            ("u", 3) => keys.push(format!("intel:processor-u{}00", &d[..1])),
            ("", 3) => keys.push(format!("intel:processor-{}00", &d[..1])),
            _ => {}
        }
        return Some((m.to_uppercase(), keys));
    }
    None
}

fn cap(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().chain(c).collect()).unwrap_or_default()
}

/// A Snapdragon named by its series alone ("Snapdragon X2 Elite", no model code): the list's own
/// Qualcomm name (without the bracket) when the brand, from "Snapdragon" on, is exactly that name.
/// A word more ("Snapdragon X Lite") is another series, not the shorter name it starts with.
fn qualcomm_by_name(brand: &str, list: &CpuList) -> Option<CpuMatch> {
    let n = normalize(brand);
    let from = &n[n.find("snapdragon")?..];
    list.series.iter().filter(|(key, _)| key.starts_with("qualcomm:")).find_map(|(_, name)| {
        let base = name.split(" (").next().unwrap_or(name);
        (base.to_lowercase() == from).then(|| CpuMatch::Listed(base.to_string(), name.clone()))
    })
}

/// The verdict for a brand string against the list.
pub fn match_cpu(brand: &str, list: &CpuList) -> CpuMatch {
    let found = candidates(brand);
    if let Some((token, keys)) = &found {
        for k in keys {
            if let Some((_, name)) = list.series.iter().find(|(key, _)| key == k) {
                return CpuMatch::Listed(token.clone(), name.clone());
            }
        }
    }
    if found.as_ref().is_none_or(|(_, keys)| keys.is_empty())
        && let Some(m) = qualcomm_by_name(brand, list)
    {
        return m;
    }
    match found {
        Some((token, _)) => CpuMatch::NotListed(token),
        None => CpuMatch::Unknown,
    }
}

/// POPCNT, from CPUID leaf 1 (ECX bit 23). None on a processor without CPUID (Arm64).
pub fn popcnt() -> Option<bool> {
    #[cfg(target_arch = "x86_64")]
    {
        // CPUID leaf 1 exists on every x86-64 processor.
        let r = std::arch::x86_64::__cpuid(1);
        Some(r.ecx & (1 << 23) != 0)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}

// ---------- the section ----------

use crate::say::{Txt, int, raw, t, tf};
use crate::section::{Finding, Fix, Group, Level, Sec, Section};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Win11Read {
    /// The TPM's version (1 is 1.2, 2 is 2.0); Ok(None): no TPM visible.
    pub tpm: Result<Option<u32>, u32>,
    /// `UEFISecureBootEnabled`; Ok(None): the value is not there.
    pub secure_boot: Result<Option<bool>, u32>,
    /// GetFirmwareType: 1 BIOS, 2 UEFI.
    pub firmware: Option<u32>,
    pub sse42: Option<bool>,
    pub popcnt: Option<bool>,
}

#[cfg(windows)]
pub fn read() -> Win11Read {
    use crate::win::Root::Lm as HKEY_LOCAL_MACHINE;
    use windows_sys::Win32::System::SystemInformation::GetFirmwareType;
    use windows_sys::Win32::System::Threading::IsProcessorFeaturePresent;
    type DeviceInfo = unsafe extern "system" fn(u32, *mut [u32; 4]) -> u32;
    let tpm = match crate::win::Library::system32("tbs.dll") {
        None => Ok(None),
        Some(lib) => match lib.proc("Tbsi_GetDeviceInfo") {
            None => Ok(None),
            Some(p) => {
                // SAFETY: the documented signature; TPM_DEVICE_INFO is four u32s.
                let f: DeviceInfo = unsafe { std::mem::transmute(p) };
                let mut info = [1u32, 0, 0, 0];
                match unsafe { f(16, &mut info) } {
                    0 => Ok(Some(info[1])),
                    0x8028_400F => Ok(None), // TBS_E_TPM_NOT_FOUND
                    e => Err(e),
                }
            }
        },
    };
    let secure_boot = crate::win::reg_u32(HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled").map(|v| v.map(|x| x != 0));
    let firmware = {
        let mut f = 0i32;
        // SAFETY: one out value.
        (unsafe { GetFirmwareType(&mut f) } != 0).then_some(f as u32)
    };
    // SAFETY: a feature number (PF_SSE4_2_INSTRUCTIONS_AVAILABLE).
    let sse42 = cfg!(target_arch = "x86_64").then(|| unsafe { IsProcessorFeaturePresent(38) } != 0);
    Win11Read { tpm, secure_boot, firmware, sse42, popcnt: popcnt() }
}

/// What the other sections read that readiness needs.
pub struct Facts<'a> {
    pub cpu: Option<&'a str>,
    /// IMAGE_FILE_MACHINE of the processor.
    pub machine: Option<u16>,
    pub memory: Option<u64>,
    /// The size of the disk Windows is on.
    pub system_disk: Option<u64>,
    pub build: Option<u32>,
}

pub fn eval(r: &Win11Read, f: &Facts, list: &CpuList) -> Section {
    let mut g = Group::new(t("Windows 11 checks"));
    let mut fails: Vec<Finding> = Vec::new();
    let mut unknowns: Vec<Finding> = Vec::new();
    // TPM 2.0.
    match &r.tpm {
        Ok(Some(2)) => {
            g.add(t("TPM"), t("2.0"));
        }
        Ok(Some(v)) => {
            // The version as read, in the finding as in the row (FEC6).
            let version = if *v == 1 { "1.2".to_string() } else { v.to_string() };
            g.add(t("TPM"), tf("version {0}: 2.0 needed", vec![raw(version.clone())]));
            fails.push(Finding::new(Level::Warn, tf("The TPM is version {0}; Windows 11 needs 2.0.", vec![raw(version)])));
        }
        Ok(None) => {
            g.add(t("TPM"), t("none visible"));
            fails.push(Finding::new(Level::Warn, t("No TPM visible. It may be switched off in the BIOS (Intel PTT or AMD fTPM).")).fix(Fix::EnableTpm));
        }
        Err(e) => {
            g.add(t("TPM"), tf("could not be asked (0x{0})", vec![raw(format!("{e:08X}"))]));
            unknowns.push(Finding::new(Level::Unknown, t("Whether the PC has a TPM could not be read.")));
        }
    }
    // Secure Boot.
    let uefi = r.firmware == Some(2);
    match (&r.secure_boot, uefi) {
        (Ok(Some(true)), _) => {
            g.add(t("Secure Boot"), t("on"));
        }
        (_, false) if r.firmware == Some(1) => {
            g.add(t("Secure Boot"), t("not possible: the PC starts in legacy BIOS mode"));
            fails.push(Finding::new(Level::Warn, t("Secure Boot is not possible: the PC starts in legacy BIOS mode (the disk would need converting to GPT first).")));
        }
        (Ok(_), true) => {
            g.add(t("Secure Boot"), t("off, but possible (UEFI)"));
            fails.push(Finding::new(Level::Warn, t("Secure Boot is off. The PC supports it: it can be turned on in the BIOS.")).fix(Fix::SecureBoot));
        }
        _ => {
            g.add(t("Secure Boot"), t("unknown"));
            unknowns.push(Finding::new(Level::Unknown, t("Whether Secure Boot is on could not be read.")));
        }
    }
    // The processor on Microsoft's list.
    let date = list.date.map(Txt::Date).unwrap_or_else(|| t("unknown date"));
    match f.cpu.map(|c| match_cpu(c, list)) {
        Some(CpuMatch::Listed(tok, series)) => {
            g.add(t("Processor on Microsoft's list"), tf("yes: {0} ({1})", vec![raw(tok), raw(series)]));
        }
        Some(CpuMatch::NotListed(tok)) => {
            g.add(t("Processor on Microsoft's list"), tf("no: {0} is not on Microsoft's list of {1}", vec![raw(tok), date.clone()]));
            fails.push(Finding::new(Level::Warn, tf("Microsoft does not support Windows 11 on this processor ({0}).", vec![raw(crate::hardware::cpu_name(f.cpu.unwrap_or("")))])));
        }
        Some(CpuMatch::Unknown) | None => {
            g.add(t("Processor on Microsoft's list"), tf("unknown: no model found in the name (list of {0})", vec![date.clone()]));
            unknowns.push(Finding::new(Level::Unknown, t("Whether Microsoft supports this processor could not be told from its name.")));
        }
    }
    // The instructions 24H2 needs.
    let arm = f.machine == Some(0xAA64);
    if arm {
        g.add(t("SSE4.2 and POPCNT"), t("not an x86 processor: they do not apply"));
    } else {
        let yes = |b: Option<bool>| match b {
            Some(true) => t("yes"),
            Some(false) => t("no"),
            None => t("unknown"),
        };
        g.mono(t("SSE4.2"), yes(r.sse42));
        g.mono(t("POPCNT"), yes(r.popcnt));
        if r.sse42 == Some(false) || r.popcnt == Some(false) {
            fails.push(Finding::new(Level::Warn, t("The processor lacks instructions Windows 11 24H2 and later need (SSE4.2, POPCNT).")));
        }
    }
    // Memory, disk, 64-bit. One that could not be read is unknown, as above: never passed
    // (FEC6).
    const GIB4: u64 = 4 * 1024 * 1024 * 1024;
    match f.memory {
        Some(m) => {
            g.mono(t("Memory (4 GB needed)"), Txt::Mem(m));
            if m < GIB4 - 256 * 1024 * 1024 {
                fails.push(Finding::new(Level::Warn, t("Windows 11 needs at least 4 GB of memory.")));
            }
        }
        None => {
            g.add(t("Memory (4 GB needed)"), t("unknown"));
            unknowns.push(Finding::new(Level::Unknown, t("How much memory the PC has could not be read.")));
        }
    }
    match f.system_disk {
        Some(z) => {
            g.mono(t("System disk (64 GB needed)"), Txt::Bytes(z));
            if z < 64_000_000_000 {
                fails.push(Finding::new(Level::Warn, t("Windows 11 needs a system disk of at least 64 GB.")));
            }
        }
        None => {
            g.add(t("System disk (64 GB needed)"), t("unknown"));
            unknowns.push(Finding::new(Level::Unknown, t("How large the system disk is could not be read.")));
        }
    }
    match f.machine {
        Some(0x8664) | Some(0xAA64) => {
            g.add(t("64-bit"), t("yes"));
        }
        Some(_) => {
            g.add(t("64-bit"), t("no"));
            fails.push(Finding::new(Level::Warn, t("Windows 11 needs a 64-bit processor.")));
        }
        None => {
            g.add(t("64-bit"), t("unknown"));
            unknowns.push(Finding::new(Level::Unknown, t("Whether the processor is 64-bit could not be read.")));
        }
    }
    g.mono(t("Processor list"), date);
    // Already Windows 11: one line; the checks stay in the details.
    let on11 = f.build.is_some_and(|b| b >= 22000);
    let mut s = Section::new(Sec::Win11, if on11 { t("Already Windows 11.") } else { t("This PC can run Windows 11.") });
    s.value = if on11 { t("already") } else if fails.is_empty() && unknowns.is_empty() { t("ready") } else if fails.is_empty() { t("unknown") } else { tf("{0} to fix", vec![int(fails.len() as u32)]) };
    if !on11 {
        s.findings = fails;
        s.findings.extend(unknowns);
    }
    s.groups.push(g);
    s
}
