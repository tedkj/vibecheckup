//! The Battery section (when one exists; several are listed each): SetupAPI
//! `GUID_DEVICE_BATTERY`, then the battery IOCTLs: its tag, information (designed and
//! full-charge capacity, cycle count, chemistry), names, and status (on AC, charge now).
//! Wear is full-charge over designed; relative capacities, zero cycles and new batteries that
//! hold more than designed are said as they are.

use crate::say::{Txt, int, raw, t, tf};
use crate::section::{Finding, Fix, Group, Level, Sec, Section};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Info {
    pub capabilities: u32,
    pub chemistry: String,
    pub designed: u32,
    pub full: u32,
    pub cycles: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Status {
    pub power_state: u32,
    pub capacity: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatteryRead {
    pub name: String,
    pub maker: String,
    pub info: Result<Info, u32>,
    pub status: Result<Status, u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatteriesRead {
    pub batteries: Result<Vec<BatteryRead>, u32>,
}

/// Capacities are percentages, not mWh.
pub const RELATIVE: u32 = 0x4000_0000;
pub const ON_LINE: u32 = 1;
pub const CHARGING: u32 = 4;
const UNKNOWN_CAPACITY: u32 = u32::MAX;

/// BATTERY_INFORMATION (36 bytes).
pub fn parse_info(b: &[u8]) -> Option<Info> {
    let r = crate::win::Bytes(b);
    let chem = r.slice(8, 4)?;
    Some(Info {
        capabilities: r.u32(0)?,
        chemistry: String::from_utf8_lossy(chem).trim_end_matches(['\0', ' ']).to_string(),
        designed: r.u32(12)?,
        full: r.u32(16)?,
        cycles: r.u32(32)?,
    })
}

/// BATTERY_STATUS (16 bytes): power state and remaining capacity.
pub fn parse_status(b: &[u8]) -> Option<Status> {
    let r = crate::win::Bytes(b);
    Some(Status { power_state: r.u32(0)?, capacity: r.u32(4)? })
}

/// Wear: the share of the designed capacity the battery holds now, in percent (capped at 100:
/// a new battery may hold more than designed). None when not reported (relative capacities,
/// zero or unknown numbers).
pub fn health(i: &Info) -> Option<u32> {
    if i.capabilities & RELATIVE != 0 || i.designed == 0 || i.full == 0 || i.designed == UNKNOWN_CAPACITY || i.full == UNKNOWN_CAPACITY {
        return None;
    }
    Some(((u64::from(i.full) * 100 + u64::from(i.designed) / 2) / u64::from(i.designed)).min(100) as u32)
}

/// IOCTL_BATTERY_QUERY_TAG's answer: the tag; None for the documented "no battery" answers only
/// (a tag of 0, BATTERY_TAG_INVALID, or STATUS_NO_SUCH_DEVICE, which reaches Win32 as
/// ERROR_FILE_NOT_FOUND); any other error as it is: that battery is unknown, not absent.
pub fn tag_of(r: Result<Vec<u8>, u32>) -> Result<Option<u32>, u32> {
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    const ERROR_INVALID_DATA: u32 = 13;
    match r {
        Ok(b) => crate::win::Bytes(&b).u32(0).map(|t| (t != 0).then_some(t)).ok_or(ERROR_INVALID_DATA),
        Err(ERROR_FILE_NOT_FOUND) => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn eval(r: &BatteriesRead) -> Section {
    let list = match &r.batteries {
        Ok(l) => l,
        Err(e) => {
            let mut s = Section::new(Sec::Battery, t("The batteries could not be listed."));
            s.find(Finding::new(Level::Unknown, tf("The batteries could not be listed (error {0}).", vec![int(*e)])));
            return s;
        }
    };
    if list.is_empty() {
        let mut s = Section::new(Sec::Battery, t("No battery."));
        s.value = t("none");
        return s;
    }
    let mut lines: Vec<Txt> = Vec::new();
    let mut findings = Vec::new();
    let mut groups = Vec::new();
    let several = list.len() > 1;
    let mut value = raw("");
    for (i, b) in list.iter().enumerate() {
        let title = if b.name.is_empty() { tf("Battery {0}", vec![int(i as u32 + 1)]) } else { raw(b.name.clone()) };
        let mut g = Group::new(title.clone());
        if !b.maker.is_empty() {
            g.add(t("Maker"), raw(b.maker.clone()));
        }
        match &b.info {
            Ok(info) => {
                let rel = info.capabilities & RELATIVE != 0;
                let unit = |v: u32| match v {
                    UNKNOWN_CAPACITY => t("not reported"),
                    _ if rel => tf("{0} (relative)", vec![int(v)]),
                    _ => tf("{0} mWh", vec![int(v)]),
                };
                g.mono(t("Designed capacity"), unit(info.designed));
                g.mono(t("Full charge capacity"), unit(info.full));
                g.mono(t("Cycle count"), if info.cycles == 0 { t("not reported") } else { int(info.cycles) });
                if !info.chemistry.is_empty() {
                    g.mono(t("Chemistry"), raw(info.chemistry.clone()));
                }
                let h = health(info);
                g.mono(t("Health"), match h {
                    Some(p) => tf("{0} %", vec![int(p)]),
                    None => t("not reported"),
                });
                let who = if several { tf("{0}: ", vec![title.clone()]) } else { raw("") };
                match h {
                    Some(p) => {
                        let sentence = if info.cycles > 0 {
                            tf("{0}The battery holds {1} % of what it held new (cycle count {2}).", vec![who, int(p), int(info.cycles)])
                        } else {
                            tf("{0}The battery holds {1} % of what it held new.", vec![who, int(p)])
                        };
                        let level = if p < 60 {
                            Level::Warn
                        } else if p < 80 {
                            Level::Info
                        } else {
                            Level::Ok
                        };
                        let f = Finding::new(level, sentence.clone());
                        findings.push(if level == Level::Warn { f.fix(Fix::Battery) } else { f });
                        lines.push(sentence);
                        if i == 0 {
                            value = tf("{0} %", vec![int(p)]);
                        }
                    }
                    None => {
                        let sentence = tf("{0}The battery does not report how much it holds compared with new.", vec![who]);
                        findings.push(Finding::new(Level::Info, sentence.clone()));
                        lines.push(sentence);
                    }
                }
                if let Ok(st) = &b.status {
                    g.add(t("Power"), if st.power_state & ON_LINE != 0 { if st.power_state & CHARGING != 0 { t("on AC, charging") } else { t("on AC") } } else { t("on battery") });
                    if st.capacity == UNKNOWN_CAPACITY || (!rel && matches!(info.full, 0 | UNKNOWN_CAPACITY)) {
                        g.mono(t("Charge now"), t("not reported"));
                    } else if rel {
                        g.mono(t("Charge now"), tf("{0} %", vec![int(st.capacity.min(100))]));
                    } else {
                        g.mono(t("Charge now"), tf("{0} %", vec![int(((u64::from(st.capacity) * 100) / u64::from(info.full)).min(100) as u32)]));
                    }
                }
            }
            Err(e) => {
                g.add(t("Information"), tf("could not be read (error {0})", vec![int(*e)]));
                findings.push(Finding::new(Level::Unknown, tf("{0} could not be read.", vec![title.clone()])));
            }
        }
        groups.push(g);
    }
    let summary = if lines.len() == 1 { lines[0].clone() } else { tf("{0} batteries.", vec![int(list.len() as u32)]) };
    let mut s = Section::new(Sec::Battery, summary);
    s.value = value;
    // The plain line is the summary; only findings beyond "fine" are listed as findings.
    s.findings = findings.into_iter().filter(|f| f.level != Level::Ok || several).collect();
    s.groups = groups;
    s
}

// ---------- reading (Windows) ----------

#[cfg(windows)]
pub fn read() -> BatteriesRead {
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::System::Power::*;
    let paths = match crate::win::interfaces(&GUID_DEVICE_BATTERY, 8) {
        Ok(p) => p,
        Err(e) => return BatteriesRead { batteries: Err(e) },
    };
    let mut out = Vec::new();
    for p in paths {
        let h = match crate::win::open_device(&p, GENERIC_READ | GENERIC_WRITE) {
            Ok(h) => h,
            Err(e) => {
                out.push(BatteryRead { name: String::new(), maker: String::new(), info: Err(e), status: Err(e) });
                continue;
            }
        };
        let wait = 0u32.to_le_bytes();
        let tag = match tag_of(crate::win::ioctl(&h, IOCTL_BATTERY_QUERY_TAG, &wait, 4)) {
            Ok(Some(t)) => t,
            Ok(None) => continue, // no battery in this slot
            Err(e) => {
                out.push(BatteryRead { name: String::new(), maker: String::new(), info: Err(e), status: Err(e) });
                continue;
            }
        };
        // BATTERY_QUERY_INFORMATION: tag, level, AtRate.
        let q = |level: i32| -> Vec<u8> { [tag.to_le_bytes(), (level as u32).to_le_bytes(), 0u32.to_le_bytes()].concat() };
        let text = |level: i32| -> String {
            crate::win::ioctl(&h, IOCTL_BATTERY_QUERY_INFORMATION, &q(level), 512)
                .ok()
                .map(|b| crate::win::from_wide(&b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()))
                .map(|s| crate::text::clean_max(&s, 64))
                .unwrap_or_default()
        };
        let info = crate::win::ioctl(&h, IOCTL_BATTERY_QUERY_INFORMATION, &q(BatteryInformation), 36).and_then(|b| parse_info(&b).ok_or(13));
        // BATTERY_WAIT_STATUS: tag, timeout 0, power state, low, high.
        let ws: Vec<u8> = [tag, 0, 0, 0, 0].iter().flat_map(|v| v.to_le_bytes()).collect();
        let status = crate::win::ioctl(&h, IOCTL_BATTERY_QUERY_STATUS, &ws, 16).and_then(|b| parse_status(&b).ok_or(13));
        out.push(BatteryRead { name: text(BatteryDeviceName), maker: text(BatteryManufactureName), info, status });
    }
    BatteriesRead { batteries: Ok(out) }
}
