//! The Hardware section: the processor (registry brand string, cores and threads, architecture),
//! memory (installed, usable, and every slot from SMBIOS), graphics (DXGI, no device created;
//! the driver from the display class) and the board and BIOS (SMBIOS, firmware type).

use crate::say::{Txt, int, raw, t, tf};
use crate::section::{Finding, Fix, Group, Level, Sec, Section};
use crate::smbios::{self, Smbios};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gpu {
    pub name: String,
    pub vendor: u32,
    pub device: u32,
    pub dedicated: u64,
    pub shared: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DisplayDriver {
    pub name: String,
    pub hardware_ids: Vec<String>,
    pub version: Option<String>,
    pub date: Option<String>,
    pub service: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareRead {
    pub cpu: Result<String, u32>,
    /// Cores per efficiency class (highest class first: performance cores) and logical
    /// processors.
    pub cores: Option<(Vec<u32>, u32)>,
    /// IMAGE_FILE_MACHINE of the processor: 0x8664 x64, 0xAA64 Arm64, 0x014C x86.
    pub machine: Option<u16>,
    pub installed: Option<u64>,
    pub usable: Option<u64>,
    pub smbios: Result<Vec<u8>, u32>,
    /// GetFirmwareType: 1 BIOS, 2 UEFI.
    pub firmware: Option<u32>,
    pub gpus: Result<Vec<Gpu>, String>,
    pub displays: Vec<DisplayDriver>,
}

/// SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX records of RelationProcessorCore: cores by efficiency
/// class (highest first) and logical processors (the bits of each core's group masks).
pub fn parse_cores(b: &[u8]) -> Option<(Vec<u32>, u32)> {
    let r = crate::win::Bytes(b);
    let mut o = 0usize;
    let mut classes: Vec<(u8, u32)> = Vec::new();
    let mut logical = 0u32;
    while o + 8 <= b.len() {
        let rel = r.u32(o)?;
        let size = r.u32(o + 4)? as usize;
        if size < 8 || o + size > b.len() {
            return None;
        }
        if rel == 0 {
            // PROCESSOR_RELATIONSHIP at +8: Flags, EfficiencyClass, Reserved[20], GroupCount, masks.
            let class = r.u8(o + 9)?;
            let groups = r.u16(o + 30)? as usize;
            for gi in 0..groups.min(64) {
                let mask = r.u64(o + 32 + 16 * gi)?;
                logical += mask.count_ones();
            }
            match classes.iter_mut().find(|c| c.0 == class) {
                Some(c) => c.1 += 1,
                None => classes.push((class, 1)),
            }
        }
        o += size;
    }
    classes.sort_by_key(|c| std::cmp::Reverse(c.0));
    (!classes.is_empty()).then(|| (classes.into_iter().map(|c| c.1).collect(), logical))
}

/// A brand string (processor, graphics) tidied for people: marks and runs of spaces gone ("Intel(R) Core(TM)
/// i5-8250U CPU @ 1.60GHz" stays readable; the matcher has its own normalisation).
pub fn cpu_name(s: &str) -> String {
    let mut x = s.to_string();
    for m in ["(R)", "(TM)", "(tm)", "®", "™"] {
        x = x.replace(m, "");
    }
    x.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn vendor_name(id: u32) -> Option<&'static str> {
    Some(match id {
        0x10DE => "NVIDIA",
        0x1002 | 0x1022 => "AMD",
        0x8086 => "Intel",
        0x5143 | 0x4D4F4351 => "Qualcomm",
        0x1414 => "Microsoft",
        0x15AD => "VMware",
        0x80EE => "VirtualBox",
        0x1AF4 => "Red Hat (virtio)",
        _ => return None,
    })
}

/// "PCI\VEN_10DE&DEV_2206&SUBSYS…" → (0x10DE, 0x2206).
pub fn pci_ids(hwid: &str) -> Option<(u32, u32)> {
    let u = hwid.to_ascii_uppercase();
    let v = u.find("VEN_")?;
    let d = u.find("DEV_")?;
    let ven = u32::from_str_radix(u.get(v + 4..v + 8)?, 16).ok()?;
    let dev = u32::from_str_radix(u.get(d + 4..d + 8)?, 16).ok()?;
    Some((ven, dev))
}

/// The Microsoft Basic Display Adapter: Windows' stand-in when no graphics driver is installed.
pub fn basic_display(d: &DisplayDriver) -> bool {
    d.service.eq_ignore_ascii_case("BasicDisplay") || d.name.to_ascii_lowercase().contains("basic display")
}

pub fn eval(r: &HardwareRead) -> Section {
    let parsed: Option<Smbios> = r.smbios.as_ref().ok().and_then(|b| smbios::parse(b));
    let mut summary_parts: Vec<Txt> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    let mut groups: Vec<Group> = Vec::new();
    // ---- processor ----
    let mut g = Group::new(t("Processor"));
    match &r.cpu {
        Ok(name) => {
            let n = cpu_name(name);
            g.add(t("Name"), raw(n.clone()));
            summary_parts.push(raw(n));
        }
        Err(e) => {
            g.add(t("Name"), tf("could not be read (error {0})", vec![int(*e)]));
            findings.push(Finding::new(Level::Unknown, t("The processor's name could not be read.")));
        }
    }
    if let Some((classes, logical)) = &r.cores {
        let total: u32 = classes.iter().sum();
        let cores = if classes.len() == 2 {
            tf("{0} ({1} performance, {2} efficient)", vec![int(total), int(classes[0]), int(classes[1])])
        } else {
            int(total)
        };
        g.mono(t("Cores"), cores);
        g.mono(t("Threads"), int(*logical));
    }
    g.mono(t("Architecture"), match r.machine {
        Some(0x8664) => raw("x64"),
        Some(0xAA64) => raw("Arm64"),
        Some(0x014C) => raw("x86"),
        Some(m) => raw(format!("0x{m:04X}")),
        None => t("unknown"),
    });
    groups.push(g);
    // ---- memory ----
    let mut g = Group::new(t("Memory"));
    let devices = parsed.as_ref().map(Smbios::memory_devices).unwrap_or_default();
    let slots = parsed.as_ref().and_then(Smbios::memory_slots);
    let memory = r.installed.or_else(|| {
        let sum: u64 = devices.iter().filter_map(|d| d.size).sum();
        (sum > 0).then_some(sum)
    });
    match memory {
        Some(m) => {
            g.mono(t("Installed"), Txt::Mem(m));
            summary_parts.push(tf("{0} memory", vec![Txt::Mem(m)]));
        }
        None => {
            g.add(t("Installed"), t("unknown"));
        }
    }
    if let Some(u) = r.usable {
        g.mono(t("Usable"), Txt::Mem(u));
    }
    let used = devices.iter().filter(|d| d.size.is_some_and(|s| s > 0)).count();
    if let Some(n) = slots {
        g.mono(t("Slots"), tf("{0} of {1} in use", vec![int(used as u32), int(n)]));
    }
    let sized: Vec<&smbios::MemDevice> = devices.iter().filter(|d| d.size.is_some_and(|s| s > 0)).collect();
    let soldered = !sized.is_empty() && sized.iter().all(|d| d.soldered());
    if soldered {
        g.add(t("Upgrade"), t("soldered: cannot be upgraded"));
    }
    groups.push(g);
    for d in &devices {
        let title = d.locator.clone().or_else(|| d.bank.clone()).map(raw).unwrap_or_else(|| t("Memory slot"));
        let mut s = Group::new(title);
        match d.size {
            Some(0) => {
                s.add(t("Size"), t("empty"));
            }
            Some(z) => {
                s.mono(t("Size"), Txt::Mem(z));
                if let Some(k) = d.kind.and_then(smbios::memory_type) {
                    s.add(t("Type"), raw(k));
                }
                if let Some(f) = d.form.and_then(smbios::form_factor) {
                    s.add(t("Form"), t(f));
                }
                if let Some(sp) = d.speed {
                    s.mono(t("Speed"), tf("{0} MT/s", vec![int(sp)]));
                }
                if let Some(sp) = d.configured {
                    s.mono(t("Configured speed"), tf("{0} MT/s", vec![int(sp)]));
                }
                if let Some(m) = d.maker.clone().filter(|m| !smbios::placeholder(m) && !m.eq_ignore_ascii_case("unknown")) {
                    s.add(t("Maker"), raw(m));
                }
                if let Some(p) = d.part.clone().filter(|p| !smbios::placeholder(p)) {
                    s.mono(t("Part number"), raw(p));
                }
            }
            None => {
                s.add(t("Size"), t("unknown"));
            }
        }
        groups.push(s);
    }
    if memory.is_some_and(|m| m < 8 * 1024 * 1024 * 1024 - 512 * 1024 * 1024) {
        let f = Finding::new(Level::Info, if soldered {
            t("Less than 8 GB of memory is tight for Windows 11 with a full browser, and this memory is soldered: it cannot be upgraded.")
        } else {
            t("Less than 8 GB of memory is tight for Windows 11 with a full browser.")
        });
        findings.push(if soldered { f } else { f.fix(Fix::MoreMemory) });
    }
    // ---- graphics ----
    let mut gpu_names: Vec<Txt> = Vec::new();
    match &r.gpus {
        Ok(list) => {
            for gpu in list {
                let mut s = Group::new(raw(cpu_name(&gpu.name)));
                if let Some(v) = vendor_name(gpu.vendor) {
                    s.add(t("Maker"), raw(v));
                }
                s.mono(t("PCI id"), raw(format!("{:04X}:{:04X}", gpu.vendor, gpu.device)));
                if gpu.dedicated > 0 {
                    s.mono(t("Graphics memory"), Txt::Mem(gpu.dedicated));
                } else {
                    s.add(t("Graphics memory"), tf("shared with the system ({0})", vec![Txt::Mem(gpu.shared)]));
                }
                let drv = r.displays.iter().find(|d| d.hardware_ids.iter().filter_map(|h| pci_ids(h)).any(|(v, dv)| v == gpu.vendor && dv == gpu.device));
                if let Some(d) = drv {
                    if let Some(v) = &d.version {
                        s.mono(t("Driver version"), raw(v.clone()));
                    }
                    if let Some(dt) = &d.date {
                        s.mono(t("Driver date"), raw(dt.clone()));
                    }
                }
                gpu_names.push(raw(cpu_name(&gpu.name)));
                groups.push(s);
            }
        }
        Err(e) => {
            let mut s = Group::new(t("Graphics"));
            s.add(t("Graphics"), tf("could not be read ({0})", vec![raw(e.clone())]));
            groups.push(s);
            findings.push(Finding::new(Level::Unknown, t("The graphics adapters could not be read.")));
        }
    }
    let real_displays: Vec<&DisplayDriver> = r.displays.iter().collect();
    if !real_displays.is_empty() && real_displays.iter().all(|d| basic_display(d)) {
        findings.push(Finding::new(Level::Warn, t("No graphics driver is installed: Windows uses its basic display adapter.")).fix(Fix::GraphicsDriver));
    }
    if let Some(first) = gpu_names.into_iter().find(|n| !n.say().to_ascii_lowercase().contains("basic")) {
        summary_parts.push(first);
    }
    // ---- board and BIOS ----
    let mut g = Group::new(t("Board and BIOS"));
    if let Some(b) = parsed.as_ref().and_then(Smbios::board) {
        g.add(t("Board maker"), crate::summary::maker_text(&b.maker));
        g.add(t("Board"), crate::summary::maker_text(&b.product));
        if let Some(v) = b.version.filter(|v| !smbios::placeholder(v)) {
            g.add(t("Board version"), raw(v));
        }
    }
    if let Some(b) = parsed.as_ref().and_then(Smbios::bios) {
        g.add(t("BIOS maker"), crate::summary::maker_text(&b.vendor));
        g.mono(t("BIOS version"), crate::summary::maker_text(&b.version));
        g.mono(t("BIOS date"), match (b.date, b.date_raw) {
            (Some(d), _) => Txt::Date(d),
            (None, Some(raw_)) => raw(raw_),
            (None, None) => t("unknown"),
        });
    }
    g.add(t("Firmware"), match r.firmware {
        Some(2) => t("UEFI"),
        Some(1) => t("legacy BIOS"),
        _ => t("unknown"),
    });
    groups.push(g);
    let mut s = Section::new(Sec::Hardware, if summary_parts.is_empty() { t("The hardware could not be read.") } else { Txt::Join(summary_parts, ", ") });
    s.value = match (&r.cores, memory) {
        (Some((c, _)), Some(m)) => tf("{0} cores · {1}", vec![int(c.iter().sum::<u32>()), Txt::Mem(m)]),
        (None, Some(m)) => Txt::Mem(m),
        _ => raw(""),
    };
    s.findings = findings;
    s.groups = groups;
    s
}

// ---------- reading (Windows) ----------

#[cfg(windows)]
pub fn read() -> HardwareRead {
    use crate::win::Root::Lm as HKEY_LOCAL_MACHINE;
    use windows_sys::Win32::System::SystemInformation::*;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, IsWow64Process2};
    let cpu = crate::win::reg_str(HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString").and_then(|v| v.ok_or(2));
    let cores = {
        let mut need = 0u32;
        // SAFETY: a size query.
        unsafe { GetLogicalProcessorInformationEx(RelationProcessorCore, std::ptr::null_mut(), &mut need) };
        if need > 0 && need < 1 << 20 {
            let mut buf = vec![0u64; (need as usize).div_ceil(8)];
            // SAFETY: a buffer of `need` bytes.
            if unsafe { GetLogicalProcessorInformationEx(RelationProcessorCore, buf.as_mut_ptr().cast(), &mut need) } != 0 {
                // SAFETY: `need` bytes were written.
                parse_cores(unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), need as usize) })
            } else {
                None
            }
        } else {
            None
        }
    };
    let machine = {
        let (mut p, mut n) = (0u16, 0u16);
        // SAFETY: our own process and two out values.
        (unsafe { IsWow64Process2(GetCurrentProcess(), &mut p, &mut n) } != 0).then_some(n)
    };
    let installed = {
        let mut kb = 0u64;
        // SAFETY: one out value.
        (unsafe { GetPhysicallyInstalledSystemMemory(&mut kb) } != 0 && kb > 0).then(|| kb * 1024)
    };
    let usable = {
        let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
        m.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        // SAFETY: a struct with its length set.
        (unsafe { GlobalMemoryStatusEx(&mut m) } != 0).then_some(m.ullTotalPhys)
    };
    let firmware = {
        let mut f = 0i32;
        // SAFETY: one out value.
        (unsafe { GetFirmwareType(&mut f) } != 0).then_some(f as u32)
    };
    HardwareRead { cpu, cores, machine, installed, usable, smbios: smbios::read(), firmware, gpus: dxgi_adapters(), displays: display_drivers() }
}

/// The display class: {4d36e968-e325-11ce-bfc1-08002be10318}.
#[cfg(windows)]
const DISPLAY_CLASS: windows_sys::core::GUID = windows_sys::core::GUID::from_u128(0x4d36e968_e325_11ce_bfc1_08002be10318);

#[cfg(windows)]
fn display_drivers() -> Vec<DisplayDriver> {
    use crate::win::Root::Lm as HKEY_LOCAL_MACHINE;
    let Ok(list) = crate::devices::list(Some(&DISPLAY_CLASS)) else { return Vec::new() };
    list.into_iter()
        .map(|d| {
            let key = format!(r"SYSTEM\CurrentControlSet\Control\Class\{}", d.driver_key);
            let (version, date) = if d.driver_key.is_empty() {
                (None, None)
            } else {
                (crate::win::reg_str(HKEY_LOCAL_MACHINE, &key, "DriverVersion").ok().flatten(), crate::win::reg_str(HKEY_LOCAL_MACHINE, &key, "DriverDate").ok().flatten())
            };
            DisplayDriver { name: d.name, hardware_ids: d.hardware_ids, version, date, service: d.service }
        })
        .collect()
}

/// Every hardware adapter DXGI lists (the software rasterizer skipped). No device is created;
/// dxgi.dll is loaded from System32 for this and freed after.
#[cfg(windows)]
fn dxgi_adapters() -> Result<Vec<Gpu>, String> {
    use std::ffi::c_void;
    type Create = unsafe extern "system" fn(*const windows_sys::core::GUID, *mut *mut c_void) -> i32;
    type Release = unsafe extern "system" fn(*mut c_void) -> u32;
    type EnumAdapters1 = unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> i32;
    type GetDesc1 = unsafe extern "system" fn(*mut c_void, *mut u8) -> i32;
    const IID_IDXGI_FACTORY1: windows_sys::core::GUID = windows_sys::core::GUID::from_u128(0x770aae78_f26f_4dba_a829_253c83d1b387);
    let lib = crate::win::Library::system32("dxgi.dll").ok_or("dxgi.dll did not load")?;
    let create: Create = unsafe { std::mem::transmute(lib.proc("CreateDXGIFactory1").ok_or("no CreateDXGIFactory1")?) };
    let mut factory: *mut c_void = std::ptr::null_mut();
    // SAFETY: the documented signature; a COM pointer out.
    let hr = unsafe { create(&IID_IDXGI_FACTORY1, &mut factory) };
    if hr < 0 || factory.is_null() {
        return Err(format!("DXGI did not start (0x{:08X})", hr as u32));
    }
    // SAFETY: a COM object: its vtable is the first pointer.
    let vt = |obj: *mut c_void, i: usize| unsafe { *(*(obj as *const *const usize)).add(i) };
    let mut out = Vec::new();
    for i in 0..16u32 {
        let mut adapter: *mut c_void = std::ptr::null_mut();
        // SAFETY: IDXGIFactory1::EnumAdapters1 is vtable slot 12.
        let enum1: EnumAdapters1 = unsafe { std::mem::transmute(vt(factory, 12)) };
        let hr = unsafe { enum1(factory, i, &mut adapter) };
        if hr < 0 || adapter.is_null() {
            break; // DXGI_ERROR_NOT_FOUND: no more
        }
        // DXGI_ADAPTER_DESC1: Description[128] u16, VendorId, DeviceId, SubSysId, Revision,
        // three SIZE_Ts of memory, the LUID, Flags (312 bytes on x64).
        let mut d = [0u8; 320];
        // SAFETY: IDXGIAdapter1::GetDesc1 is slot 10; the buffer is larger than the struct.
        let get: GetDesc1 = unsafe { std::mem::transmute(vt(adapter, 10)) };
        let ok = unsafe { get(adapter, d.as_mut_ptr()) } >= 0;
        let release: Release = unsafe { std::mem::transmute(vt(adapter, 2)) };
        unsafe { release(adapter) };
        if !ok {
            continue;
        }
        let b = crate::win::Bytes(&d);
        let units: Vec<u16> = d[..256].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        let flags = b.u32(304).unwrap_or(0);
        if flags & 2 != 0 {
            continue; // DXGI_ADAPTER_FLAG_SOFTWARE
        }
        out.push(Gpu {
            name: crate::win::from_wide(&units),
            vendor: b.u32(256).unwrap_or(0),
            device: b.u32(260).unwrap_or(0),
            dedicated: b.u64(272).unwrap_or(0),
            shared: b.u64(288).unwrap_or(0),
        });
    }
    let release: Release = unsafe { std::mem::transmute(vt(factory, 2)) };
    // SAFETY: the factory made above, released once.
    unsafe { release(factory) };
    drop(lib);
    Ok(out)
}
