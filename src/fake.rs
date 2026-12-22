//! A scripted PC for the window tests and the report's design review: every section's read as
//! data, and the admin check's events as a script. Built the way Windows hands things over
//! (SMBIOS bytes, NVMe pages, SMART pages), so the real parsers and verdicts run.

use crate::backup::{BackupRead, FileHistory, OneDrive};
use crate::battery::{BatteriesRead, BatteryRead, Info, Status};
use crate::bitlocker::VolumeLock;
use crate::devices::{Device, DevicesRead};
use crate::disks::{Descriptor, DiskRead, StorageRead, VolumeRead, bus};
use crate::hardware::{DisplayDriver, Gpu, HardwareRead};
use crate::helper::{DiskRaw, Event, Item, what};
use crate::hints::{Place, StartupRead};
use crate::lifecycle::Os;
use crate::pc::Pc;
use crate::protection::{Antivirus, ProtectionRead};
use crate::summary::SummaryRead;
use crate::updates::{Event as WuEvent, UpdatesRead};
use crate::win11::Win11Read;
use crate::windows::{Activation, WindowsRead};
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

/// Every section's read.
#[derive(Clone, Debug)]
pub struct Script {
    pub summary: SummaryRead,
    pub hardware: HardwareRead,
    pub storage: StorageRead,
    pub battery: BatteriesRead,
    pub windows: WindowsRead,
    pub devices: DevicesRead,
    pub protection: ProtectionRead,
    pub win11: Win11Read,
}

pub struct Fake {
    pub script: Mutex<Script>,
    /// What the admin check says, in order.
    pub admin: Mutex<Vec<Event>>,
}

impl Script {
    /// The hardware section reads the same SMBIOS table as the summary.
    pub fn done(mut self) -> Script {
        self.hardware.smbios = self.summary.smbios.clone();
        self
    }
}

impl Fake {
    pub fn new(script: Script) -> Fake {
        let script = script.done();
        Fake { script: Mutex::new(script), admin: Mutex::new(vec![Event::Asking, Event::Declined]) }
    }
    fn s(&self) -> Script {
        self.script.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Pc for Fake {
    fn summary(&self) -> SummaryRead {
        self.s().summary
    }
    fn hardware(&self) -> HardwareRead {
        self.s().hardware
    }
    fn storage(&self) -> StorageRead {
        self.s().storage
    }
    fn battery(&self) -> BatteriesRead {
        self.s().battery
    }
    fn windows(&self) -> WindowsRead {
        self.s().windows
    }
    fn devices(&self) -> DevicesRead {
        self.s().devices
    }
    fn protection(&self) -> ProtectionRead {
        self.s().protection
    }
    fn win11(&self) -> Win11Read {
        self.s().win11
    }
    fn disk_health(&self, _hwnd: isize, _stop: &AtomicBool, emit: &dyn Fn(Event)) {
        let events = self.admin.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for e in events {
            emit(e);
        }
    }
}

// ---------- building blocks, as Windows hands them over ----------

/// One SMBIOS structure.
fn st(ty: u8, handle: u16, fields: &[u8], strings: &[&str]) -> Vec<u8> {
    let mut b = vec![ty, (4 + fields.len()) as u8];
    b.extend_from_slice(&handle.to_le_bytes());
    b.extend_from_slice(fields);
    let set: Vec<&&str> = strings.iter().filter(|s| !s.is_empty()).collect();
    if set.is_empty() {
        b.extend_from_slice(&[0, 0]);
    } else {
        for s in set {
            b.extend_from_slice(s.as_bytes());
            b.push(0);
        }
        b.push(0);
    }
    b
}

/// An SMBIOS table: system (maker, product, version, serial, SKU), board, BIOS, chassis type,
/// and memory modules (locator, GiB, type, form, speed, part).
pub fn smbios(sys: [&str; 5], board: [&str; 2], bios: [&str; 3], chassis: u8, slots: u16, mem: &[(&str, u32, u8, u8, u16, &str)]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend(st(0, 0, &[1, 2, 0, 0xF0, 3, 0xFF, 0x80, 0x98, 0x0B, 0, 0, 0, 0, 0, 0x0D, 0x01, 0x05, 0x01, 0xFF, 0xFF], &bios));
    // String numbers as SMBIOS gives them: an empty string has none (0), the rest count up.
    let mut n = 0u8;
    let idx: Vec<u8> = sys.iter().map(|x| if x.is_empty() { 0 } else { n += 1; n }).collect();
    let mut f = vec![idx[0], idx[1], idx[2], idx[3]];
    f.extend_from_slice(&[0x5A; 16]);
    f.extend_from_slice(&[6, idx[4], 0]);
    t.extend(st(1, 1, &f, &[sys[0], sys[1], sys[2], sys[3], sys[4]]));
    let b = [if board[0].is_empty() { 0 } else { 1 }, if board[1].is_empty() { 0 } else if board[0].is_empty() { 1 } else { 2 }];
    t.extend(st(2, 2, &[b[0], b[1], 0, 0, 0, 0x09, 0, 0x03, 0, 0x0A, 0], &[board[0], board[1]]));
    t.extend(st(3, 3, &[0, chassis, 0, 0, 0, 3, 3, 3, 2], &[]));
    let mut a = vec![0u8; 0x17 - 4];
    a[0] = 3;
    a[1] = 3;
    a[2] = 3;
    a[9..11].copy_from_slice(&slots.to_le_bytes());
    t.extend(st(16, 0x10, &a, &[]));
    for (i, (loc, gib, kind, form, speed, part)) in mem.iter().enumerate() {
        let mut d = vec![0u8; 0x5C - 4];
        let put16 = |d: &mut Vec<u8>, o: usize, v: u16| d[o - 4..o - 2].copy_from_slice(&v.to_le_bytes());
        put16(&mut d, 0x04, 0x10);
        put16(&mut d, 0x0C, if *gib == 0 { 0 } else { 0x7FFF });
        put16(&mut d, 0x15, *speed);
        put16(&mut d, 0x20, *speed);
        d[0x0E - 4] = *form;
        d[0x12 - 4] = *kind;
        d[0x1C - 4..0x20 - 4].copy_from_slice(&(gib * 1024).to_le_bytes());
        let mut strings = vec![*loc];
        d[0x10 - 4] = 1;
        if !part.is_empty() {
            strings.push(part);
            d[0x1A - 4] = 2;
        }
        t.extend(st(17, 0x11 + i as u16, &d, &strings));
    }
    t.extend(st(127, 0xFEFF, &[], &[]));
    let mut raw = vec![0, 3, 4, 0];
    raw.extend_from_slice(&(t.len() as u32).to_le_bytes());
    raw.extend(t);
    raw
}

/// An NVMe health page: critical warning, temperature (°C), spare and threshold, % used, media
/// errors, power-on hours, TB written.
pub fn nvme_page(critical: u8, temp_c: u16, spare: u8, used: u8, media: u64, hours: u64, tb_written: u64) -> Vec<u8> {
    let mut p = vec![0u8; 512];
    p[0] = critical;
    p[1..3].copy_from_slice(&(temp_c + 273).to_le_bytes());
    p[3] = spare;
    p[4] = 10;
    p[5] = used;
    let units = tb_written * 1_000_000_000_000 / 512_000;
    p[32..40].copy_from_slice(&(units * 2).to_le_bytes());
    p[48..56].copy_from_slice(&units.to_le_bytes());
    p[112..120].copy_from_slice(&1520u64.to_le_bytes());
    p[128..136].copy_from_slice(&hours.to_le_bytes());
    p[144..152].copy_from_slice(&41u64.to_le_bytes());
    p[160..168].copy_from_slice(&media.to_le_bytes());
    p
}

/// An ATA SMART page with (id, current, worst, raw) entries and a right checksum.
pub fn smart_page(attrs: &[(u8, u8, u8, u64)]) -> Vec<u8> {
    let mut p = vec![0u8; 512];
    p[0] = 0x10;
    for (i, (id, cur, worst, raw)) in attrs.iter().enumerate() {
        let o = 2 + 12 * i;
        p[o] = *id;
        p[o + 1] = 0x33;
        p[o + 3] = *cur;
        p[o + 4] = *worst;
        p[o + 5..o + 11].copy_from_slice(&raw.to_le_bytes()[..6]);
    }
    let sum = p[..511].iter().fold(0u8, |a, b| a.wrapping_add(*b));
    p[511] = sum.wrapping_neg();
    p
}

fn path(n: u32, product: &str) -> Vec<u16> {
    format!(r"\\?\scsi#disk&ven_&prod_{}#4&{n}#{{53f56307-b6bf-11d0-94f2-00a0c91efb8b}}", product.to_ascii_lowercase().replace(' ', "_")).encode_utf16().collect()
}

pub fn disk(n: u32, product: &str, b: u8, hdd: bool, size: u64, nvme: Option<Vec<u8>>) -> DiskRead {
    DiskRead {
        path: path(n, product),
        number: Some(n),
        desc: Ok(Descriptor { vendor: String::new(), product: product.into(), revision: "2B2QEXM7".into(), serial: format!("S4EWNX0R{n:06}"), bus: b, removable: false }),
        seek_penalty: Ok(hdd),
        size: Ok(size),
        nvme: nvme.map(Ok),
        predict: (b != bus::NVME).then_some(Ok(false)),
    }
}

pub fn volume(root: &str, label: &str, disk: u32, free: u64, size: u64, system: bool) -> VolumeRead {
    VolumeRead { root: root.into(), label: label.into(), fs: Ok("NTFS".into()), size: Some(size), free: Some(free), disks: Ok(vec![disk]), system }
}

const GB: u64 = 1_000_000_000;
const GIB: u64 = 1 << 30;
/// 2026-10-22 14:02 UTC: what the scripted clock says.
pub const NOW: i64 = 1_792_677_720;

fn windows(id: &str, dv: &str, build: u32, ubr: u32, last_update_days: i64) -> WindowsRead {
    WindowsRead {
        os: Os { edition_id: Some(id.into()), display_version: Some(dv.into()), release_id: None, build: Some(build) },
        product_name: Some("Windows 10 Pro".into()),
        ubr: Some(ubr),
        install_date: Some(NOW - 300 * 86_400),
        activation: Activation::Activated,
        reboot_required: Ok(false),
        reboot_pending: Ok(false),
        rename_ops: Some(0),
        updates: UpdatesRead {
            events: Ok(vec![
                WuEvent { id: 19, time: NOW - last_update_days * 86_400, title: "2026-10 Cumulative Update for Windows (KB5066835)".into(), code: None },
                WuEvent { id: 19, time: NOW - 86_400, title: "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.461.139.0)".into(), code: None },
            ]),
            oldest: Some(NOW - 200 * 86_400),
            partial: None,
        },
        startup: StartupRead { entries: (0..6).map(|i| (Place::UserRun, format!("App{i}"))).collect(), approved: vec![], unreadable: 0, refused: vec![] },
    }
}

/// A healthy desktop: Windows 11 25H2 Pro, NVMe, no battery, everything fine.
pub fn desktop() -> Script {
    Script {
        summary: SummaryRead {
            name: Ok("DESKTOP-OLA".into()),
            smbios: Ok(smbios(
                ["Dell Inc.", "OptiPlex 7090", "", "7XQ4ZK3", "0A6C"],
                ["Dell Inc.", "0K6CP9"],
                ["Dell Inc.", "1.21.0", "06/12/2024"],
                3,
                4,
                &[("DIMM1", 8, 0x1A, 0x09, 3200, "HMA81GU6DJR8N-XN"), ("DIMM2", 8, 0x1A, 0x09, 3200, "HMA81GU6DJR8N-XN"), ("DIMM3", 0, 2, 2, 0, ""), ("DIMM4", 0, 2, 2, 0, "")],
            )),
            uptime_ms: 2 * 3_600_000,
        },
        hardware: HardwareRead {
            cpu: Ok("11th Gen Intel(R) Core(TM) i7-11700 @ 2.50GHz".into()),
            cores: Some((vec![8], 16)),
            machine: Some(0x8664),
            installed: Some(16 * GIB),
            usable: Some(16 * GIB - 400 * 1024 * 1024),
            smbios: Ok(Vec::new()),
            firmware: Some(2),
            gpus: Ok(vec![Gpu { name: "Intel(R) UHD Graphics 750".into(), vendor: 0x8086, device: 0x4C8A, dedicated: 128 << 20, shared: 8 * GIB }]),
            displays: vec![DisplayDriver { name: "Intel(R) UHD Graphics 750".into(), hardware_ids: vec!["PCI\\VEN_8086&DEV_4C8A&SUBSYS_0A6C1028".into()], version: Some("31.0.101.5186".into()), date: Some("1-16-2024".into()), service: "igfx".into() }],
        },
        storage: StorageRead {
            disks: Ok(vec![disk(0, "Samsung SSD 980 PRO 1TB", bus::NVME, false, 1_000_204_886_016, Some(nvme_page(0, 38, 100, 4, 0, 6120, 18)))]),
            volumes: Ok(vec![volume("C:\\", "", 0, 612 * GB, 999 * GB, true)]),
        },
        battery: BatteriesRead { batteries: Ok(vec![]) },
        windows: windows("Professional", "25H2", 26200, 6899, 9),
        devices: DevicesRead { devices: Ok((0..180).map(|i| Device { name: format!("Device {i}"), class: "System".into(), ..Device::default() }).collect()) },
        protection: ProtectionRead {
            bitlocker: Ok(Some(vec![VolumeLock { root: "C:\\".into(), value: Ok(Some(1)) }])),
            backup: BackupRead {
                onedrive: Ok(vec![OneDrive { account: "Personal".into(), email: "ola@example.no".into(), folder: "C:\\Users\\Ola\\OneDrive".into(), desktop: true, documents: true, pictures: true }]),
                file_history: FileHistory { configured: false, unknown: false, turned_off: false, target: None, service_running: Some(false), refused: None },
                windows7: Ok(false),
            },
            antivirus: Antivirus::Good,
        },
        win11: Win11Read { tpm: Ok(Some(2)), secure_boot: Ok(Some(true)), firmware: Some(2), sse42: Some(true), popcnt: Some(true) },
    }
}

/// A laptop in trouble: Windows 10 Home after the ESU year, a spinning system disk with
/// pending sectors (after the admin check), little free space, a worn battery, a device with a
/// problem, no backup, an old processor, a restart waiting.
pub fn laptop() -> Script {
    let mut s = desktop();
    s.summary.name = Ok("LAPTOP-KARI".into());
    s.summary.smbios = Ok(smbios(
        ["LENOVO", "20HD000BMX", "ThinkPad T470", "PF0ZK3QW", "LENOVO_MT_20HD_BU_Think_FM_ThinkPad T470"],
        ["LENOVO", "20HD000BMX"],
        ["LENOVO", "N1QET98W (1.73 )", "09/14/2022"],
        10,
        2,
        &[("ChannelA-DIMM0", 4, 0x1A, 0x0D, 2133, "M471A5143EB0-CPB"), ("ChannelB-DIMM0", 0, 2, 2, 0, "")],
    ));
    s.summary.uptime_ms = 23 * 86_400_000;
    s.hardware.cpu = Ok("Intel(R) Core(TM) i5-7200U CPU @ 2.50GHz".into());
    s.hardware.cores = Some((vec![2], 4));
    s.hardware.installed = Some(4 * GIB);
    s.hardware.usable = Some(4 * GIB - 200 * 1024 * 1024);
    s.hardware.gpus = Ok(vec![Gpu { name: "Intel(R) HD Graphics 620".into(), vendor: 0x8086, device: 0x5916, dedicated: 128 << 20, shared: 2 * GIB }]);
    s.hardware.displays = vec![DisplayDriver { name: "Intel(R) HD Graphics 620".into(), hardware_ids: vec!["PCI\\VEN_8086&DEV_5916".into()], version: Some("26.20.100.7262".into()), date: Some("8-9-2019".into()), service: "igfx".into() }];
    s.storage = StorageRead {
        disks: Ok(vec![disk(0, "ST500LM030-2E717D", bus::SATA, true, 500_107_862_016, None)]),
        volumes: Ok(vec![volume("C:\\", "Windows", 0, 9 * GB, 499 * GB, true)]),
    };
    s.battery = BatteriesRead {
        batteries: Ok(vec![BatteryRead {
            name: "01AV489".into(),
            maker: "SMP".into(),
            info: Ok(Info { capabilities: 0x8000_0000, chemistry: "LiP".into(), designed: 24_048, full: 12_870, cycles: 612 }),
            status: Ok(Status { power_state: 1 | 4, capacity: 9_400 }),
        }]),
    };
    let mut w = windows("Core", "22H2", 19045, 6456, 70);
    w.product_name = Some("Windows 10 Home".into());
    w.reboot_required = Ok(true);
    w.updates.events.as_mut().unwrap().push(WuEvent { id: 20, time: NOW - 3 * 86_400, title: "2026-10 Cumulative Update for Windows 10 Version 22H2 for x64-based Systems (KB5066791)".into(), code: Some(0x800F0922) });
    w.startup.entries = (0..19).map(|i| (Place::UserRun, format!("App{i}"))).collect();
    s.windows = w;
    s.devices = DevicesRead {
        devices: Ok(vec![
            Device { name: "Integrated Camera".into(), class: "Camera".into(), hardware_ids: vec!["USB\\VID_5986&PID_2113&REV_5427".into()], problem: Some(43), ..Device::default() },
            Device { name: String::new(), class: String::new(), hardware_ids: vec!["ACPI\\LEN0071".into()], problem: Some(28), ..Device::default() },
            Device { name: "Keyboard".into(), class: "Keyboard".into(), ..Device::default() },
        ]),
    };
    s.protection = ProtectionRead {
        bitlocker: Ok(Some(vec![VolumeLock { root: "C:\\".into(), value: Ok(Some(2)) }])),
        backup: BackupRead { onedrive: Ok(vec![]), file_history: FileHistory { configured: false, unknown: false, turned_off: false, target: None, service_running: Some(false), refused: None }, windows7: Ok(false) },
        antivirus: Antivirus::Good,
    };
    s.win11 = Win11Read { tpm: Ok(Some(2)), secure_boot: Ok(Some(false)), firmware: Some(2), sse42: Some(true), popcnt: Some(true) };
    s
}

/// The admin check's answer for `laptop()`: SMART data with 8 pending sectors.
pub fn laptop_admin() -> Vec<Event> {
    let regs = vec![0, 0, 0, 0x4F, 0xC2, 0xA0, 0x50, 0];
    let page = smart_page(&[(1, 100, 99, 0), (5, 100, 100, 0), (9, 72, 72, 24_617), (12, 95, 95, 4_810), (187, 100, 100, 0), (194, 64, 41, 36), (197, 100, 100, 8), (198, 100, 100, 0)]);
    vec![
        Event::Asking,
        Event::Connected,
        Event::Disk(DiskRaw {
            path: path(0, "ST500LM030-2E717D"),
            bus: bus::SATA,
            items: vec![Item { what: what::ATA_SMART, code: 0, bytes: [regs.clone(), page].concat() }, Item { what: what::ATA_STATUS, code: 0, bytes: regs }],
        }),
        Event::Done,
    ]
}

/// `laptop_admin()` as the disk-health job itself sends it (`disks::helper_job`'s messages: the
/// command line's in-process route in an elevated shell), for `disks::collect_pages`.
pub fn laptop_pages() -> Vec<crate::helper::Msg> {
    laptop_admin()
        .into_iter()
        .filter_map(|e| match e {
            Event::Disk(d) => Some(crate::helper::Msg::Disk(d)),
            Event::Done => Some(crate::helper::Msg::Done),
            _ => None,
        })
        .collect()
}

/// `laptop_pages` with every disk the job came to not opened (`code`: the Win32 error of the open,
/// as the job sends it when Windows refuses the disk).
pub fn laptop_pages_not_opened(code: u32) -> Vec<crate::helper::Msg> {
    laptop_pages()
        .into_iter()
        .map(|m| match m {
            crate::helper::Msg::Disk(d) => crate::helper::Msg::Disk(DiskRaw { items: vec![Item { what: what::OPEN, code, bytes: Vec::new() }], ..d }),
            other => other,
        })
        .collect()
}

/// The disk-health job's answer when the disks cannot be listed (`code`: a Win32 error).
pub fn list_error(code: u32) -> crate::helper::Msg {
    crate::helper::Msg::Error { stage: crate::helper::stage::LIST, code }
}

/// A virtual machine: placeholders, no TPM, a virtual disk without health, no battery.
pub fn vm() -> Script {
    let mut s = desktop();
    s.summary.name = Ok("WIN-VM01".into());
    s.summary.smbios = Ok(smbios(["To Be Filled By O.E.M.", "To Be Filled By O.E.M.", "", "0123456789", "Default string"], ["", ""], ["Default string", "Default string", "Default string"], 1, 1, &[("DIMM 0", 8, 0x07, 0x09, 0, "")]));
    s.hardware.cpu = Ok("QEMU Virtual CPU version 2.5+".into());
    s.hardware.gpus = Ok(vec![Gpu { name: "Microsoft Basic Display Adapter".into(), vendor: 0x1414, device: 0x8C, dedicated: 0, shared: 4 * GIB }]);
    s.hardware.displays = vec![DisplayDriver { name: "Microsoft Basic Display Adapter".into(), service: "BasicDisplay".into(), ..DisplayDriver::default() }];
    s.storage = StorageRead { disks: Ok(vec![disk(0, "QEMU HARDDISK", bus::VIRTUAL, false, 64 * GB, None)]), volumes: Ok(vec![volume("C:\\", "", 0, 30 * GB, 63 * GB, true)]) };
    s.win11 = Win11Read { tpm: Ok(None), secure_boot: Ok(None), firmware: Some(2), sse42: Some(true), popcnt: Some(true) };
    s.protection.bitlocker = Ok(Some(vec![VolumeLock { root: "C:\\".into(), value: Ok(Some(2)) }]));
    s
}

/// Long content for layout checks: a long model name, four disks, long labels, a bidi override.
pub fn long() -> Script {
    let mut s = laptop();
    s.summary.smbios = Ok(smbios(
        ["Hewlett-Packard Development Company, L.P.", "HP EliteBook 840 G8 Notebook PC with an extraordinarily long marketing name", "", "5CG1234XYZ", "3C8D7EA#UUW"],
        ["HP", "880D"],
        ["HP", "T76 Ver. 01.15.00", "02/14/2024"],
        10,
        2,
        &[("Bottom-Slot 1(left)", 16, 0x1A, 0x0D, 3200, "M471A2K43EB1-CWE"), ("Bottom-Slot 2(right)", 16, 0x1A, 0x0D, 3200, "M471A2K43EB1-CWE")],
    ));
    s.storage = StorageRead {
        disks: Ok(vec![
            disk(0, "SAMSUNG MZVLB512HBJQ-000H1", bus::NVME, false, 512_110_190_592, Some(nvme_page(0, 41, 100, 12, 0, 9120, 31))),
            disk(1, "WDC WD40EFRX-68N32N0 with a very long product string", bus::SATA, true, 4_000_787_030_016, None),
            disk(2, "Samsung Portable SSD T7", bus::USB, false, 1_000_204_886_016, None),
            disk(3, "Kingston DataTraveler 3.0\u{202E}evil", bus::USB, false, 64 * GB, None),
        ]),
        volumes: Ok(vec![
            volume("C:\\", "Windows", 0, 210 * GB, 511 * GB, true),
            volume("D:\\", "Archive of very long label names", 1, 3_100 * GB, 4_000 * GB, false),
            volume("E:\\", "T7", 2, 40 * GB, 1_000 * GB, false),
            volume("F:\\", "STICK", 3, 60 * GB, 64 * GB, false),
        ]),
    };
    s.devices.devices.as_mut().unwrap().push(Device { name: "Realtek PCIe GbE Family Controller with a long name \u{202E}gpj.exe".into(), class: "Net".into(), hardware_ids: vec!["PCI\\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15".into()], problem: Some(10), ..Device::default() });
    s
}
