//! SMBIOS, as Windows hands it over (`GetSystemFirmwareTable('RSMB')`: a RawSMBIOSData header,
//! then the structure table), parsed by the DMTF SMBIOS reference (DSP0134 3.x): every structure
//! is a formatted area (type, length, handle, fields) and a string set ended by a double NUL.
//!
//! Firmware tables are written by many makers and some are wrong: a structure shorter than a
//! field has no such field, a string index past its set is no string, an unterminated table
//! stops where it stops, and no read ever goes past the end (fuzzed).

use crate::win::Bytes;

/// One structure: its type and handle, the formatted area (header included, so offsets are the
/// spec's), and its strings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Struct {
    pub ty: u8,
    pub handle: u16,
    pub area: Vec<u8>,
    pub strings: Vec<String>,
}

impl Struct {
    pub fn u8(&self, o: usize) -> Option<u8> {
        Bytes(&self.area).u8(o)
    }
    pub fn u16(&self, o: usize) -> Option<u16> {
        Bytes(&self.area).u16(o)
    }
    pub fn u32(&self, o: usize) -> Option<u32> {
        Bytes(&self.area).u32(o)
    }
    /// The string whose 1-based number is at offset `o` (0 or past the set: none), trimmed.
    pub fn str(&self, o: usize) -> Option<String> {
        let n = self.u8(o)? as usize;
        let s = self.strings.get(n.checked_sub(1)?)?.trim();
        (!s.is_empty()).then(|| s.to_string())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Smbios {
    pub major: u8,
    pub minor: u8,
    pub structs: Vec<Struct>,
    /// The table ended in the middle of a structure (or without its end-of-table marker).
    pub truncated: bool,
}

/// At most this many structures (a table loops or lies past it).
const MAX_STRUCTS: usize = 4096;

/// RawSMBIOSData: Used20CallingMethod, major, minor, DMI revision, Length (u32), then the table.
pub fn parse(raw: &[u8]) -> Option<Smbios> {
    let r = Bytes(raw);
    let len = r.u32(4)? as usize;
    let table = raw.get(8..)?;
    let table = &table[..len.min(table.len())];
    let (structs, truncated) = parse_table(table);
    Some(Smbios { major: r.u8(1)?, minor: r.u8(2)?, structs, truncated: truncated || len > raw.len() - 8 })
}

/// The structure table: structures until type 127 or the end.
pub fn parse_table(t: &[u8]) -> (Vec<Struct>, bool) {
    let mut out = Vec::new();
    let mut o = 0usize;
    while o < t.len() && out.len() < MAX_STRUCTS {
        let r = Bytes(t);
        let (Some(ty), Some(len), Some(handle)) = (r.u8(o), r.u8(o + 1), r.u16(o + 2)) else { return (out, true) };
        let len = len as usize;
        if len < 4 || o + len > t.len() {
            return (out, true);
        }
        let area = t[o..o + len].to_vec();
        // The string set: NUL-terminated strings, ended by one more NUL (two NULs when empty).
        let mut p = o + len;
        let mut strings = Vec::new();
        let ended = loop {
            let Some(rest) = t.get(p..) else { break false };
            let Some(n) = rest.iter().position(|&b| b == 0) else { break false };
            if n == 0 {
                // An empty string: the set's end (after at least one string), or the first of
                // the two NULs of an empty set.
                if strings.is_empty() && t.get(p + 1) == Some(&0) {
                    p += 2;
                } else {
                    p += 1;
                }
                break true;
            }
            strings.push(String::from_utf8_lossy(&rest[..n]).into_owned());
            p += n + 1;
            if strings.len() > 255 {
                break false;
            }
        };
        if !ended {
            // Unterminated: keep the formatted area and what strings were whole.
            out.push(Struct { ty, handle, area, strings });
            return (out, true);
        }
        out.push(Struct { ty, handle, area, strings });
        o = p;
        if ty == 127 {
            return (out, false);
        }
    }
    let truncated = out.len() >= MAX_STRUCTS || o < t.len() || out.last().is_none_or(|s| s.ty != 127);
    (out, truncated)
}

impl Smbios {
    pub fn of_type(&self, ty: u8) -> impl Iterator<Item = &Struct> {
        self.structs.iter().filter(move |s| s.ty == ty)
    }
    pub fn first(&self, ty: u8) -> Option<&Struct> {
        self.of_type(ty).next()
    }

    pub fn bios(&self) -> Option<Bios> {
        let s = self.first(0)?;
        Some(Bios { vendor: s.str(4), version: s.str(5), date_raw: s.str(8), date: s.str(8).as_deref().and_then(bios_date) })
    }

    pub fn system(&self) -> Option<System> {
        let s = self.first(1)?;
        let uuid = s.area.get(8..24).map(|b| <[u8; 16]>::try_from(b).unwrap());
        Some(System { maker: s.str(4), product: s.str(5), version: s.str(6), serial: s.str(7), uuid, sku: s.str(0x19), family: s.str(0x1A) })
    }

    pub fn board(&self) -> Option<Board> {
        let s = self.first(2)?;
        Some(Board { maker: s.str(4), product: s.str(5), version: s.str(6) })
    }

    pub fn chassis(&self) -> Option<u8> {
        self.first(3)?.u8(5).map(|t| t & 0x7F)
    }

    /// Type 16 arrays used for system memory (use 03h): their slot counts.
    pub fn memory_slots(&self) -> Option<u32> {
        let arrays: Vec<&Struct> = self.of_type(16).filter(|s| s.u8(5) == Some(3)).collect();
        if arrays.is_empty() {
            return None;
        }
        Some(arrays.iter().filter_map(|s| s.u16(0x0D)).map(u32::from).sum())
    }

    /// Every type 17 memory device of a system-memory array (or of no known array).
    pub fn memory_devices(&self) -> Vec<MemDevice> {
        let system_arrays: Vec<u16> = self.of_type(16).filter(|s| s.u8(5) == Some(3)).map(|s| s.handle).collect();
        let other_arrays: Vec<u16> = self.of_type(16).filter(|s| s.u8(5) != Some(3)).map(|s| s.handle).collect();
        self.of_type(17)
            .filter(|s| s.u16(4).is_none_or(|h| system_arrays.contains(&h) || !other_arrays.contains(&h)))
            .map(MemDevice::from)
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bios {
    pub vendor: Option<String>,
    pub version: Option<String>,
    pub date_raw: Option<String>,
    pub date: Option<crate::say::Ymd>,
}

/// The BIOS release date: "mm/dd/yyyy" (the spec), or "mm/dd/yy" (older: 19yy before 2.3).
pub fn bios_date(s: &str) -> Option<crate::say::Ymd> {
    let mut it = s.trim().split('/');
    let (m, d, y) = (it.next()?.trim().parse::<u32>().ok()?, it.next()?.trim().parse::<u32>().ok()?, it.next()?.trim());
    if it.next().is_some() {
        return None;
    }
    let y: i32 = match y.len() {
        4 => y.parse().ok()?,
        2 => 1900 + y.parse::<i32>().ok()?,
        _ => return None,
    };
    let v = crate::say::Ymd::new(y, m, d);
    v.valid().then_some(v)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct System {
    pub maker: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub serial: Option<String>,
    pub uuid: Option<[u8; 16]>,
    pub sku: Option<String>,
    pub family: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Board {
    pub maker: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
}

/// One memory slot (type 17).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemDevice {
    pub locator: Option<String>,
    pub bank: Option<String>,
    /// Bytes: Some(0) is an empty slot, None unknown.
    pub size: Option<u64>,
    pub kind: Option<u8>,
    pub form: Option<u8>,
    /// MT/s.
    pub speed: Option<u32>,
    pub configured: Option<u32>,
    pub maker: Option<String>,
    pub part: Option<String>,
}

impl From<&Struct> for MemDevice {
    fn from(s: &Struct) -> MemDevice {
        // Size: 0 empty, FFFFh unknown, 7FFFh "see the extended size" (MB, 2.7+); bit 15 set:
        // the rest is in KB.
        let size = match s.u16(0x0C) {
            None | Some(0xFFFF) => None,
            Some(0) => Some(0),
            Some(0x7FFF) => s.u32(0x1C).map(|mb| u64::from(mb & 0x7FFF_FFFF) * 1024 * 1024),
            Some(v) if v & 0x8000 != 0 => Some(u64::from(v & 0x7FFF) * 1024),
            Some(v) => Some(u64::from(v) * 1024 * 1024),
        };
        // Speeds: 0 unknown; FFFFh: the 32-bit extended field (3.3+).
        let speed = |o: usize, ext: usize| match s.u16(o) {
            None | Some(0) => None,
            Some(0xFFFF) => s.u32(ext).filter(|v| *v > 0),
            Some(v) => Some(u32::from(v)),
        };
        MemDevice {
            locator: s.str(0x10),
            bank: s.str(0x11),
            size,
            kind: s.u8(0x12),
            form: s.u8(0x0E),
            speed: speed(0x15, 0x54),
            configured: speed(0x20, 0x58),
            maker: s.str(0x17),
            part: s.str(0x1A),
        }
    }
}

impl MemDevice {
    /// Soldered to the board: an LPDDR type, or the form factor "row of chips" (0Bh) or "die"
    /// (10h). Such memory cannot be upgraded.
    pub fn soldered(&self) -> bool {
        matches!(self.kind, Some(0x1B..=0x1E) | Some(0x23)) || matches!(self.form, Some(0x0B) | Some(0x10))
    }
}

/// Memory types (SMBIOS 7.18.2), the ones a PC has.
pub fn memory_type(t: u8) -> Option<&'static str> {
    Some(match t {
        0x03 => "DRAM",
        0x0F => "SDRAM",
        0x12 => "DDR",
        0x13 => "DDR2",
        0x14 => "DDR2 FB-DIMM",
        0x18 => "DDR3",
        0x1A => "DDR4",
        0x1B => "LPDDR",
        0x1C => "LPDDR2",
        0x1D => "LPDDR3",
        0x1E => "LPDDR4",
        0x22 => "DDR5",
        0x23 => "LPDDR5",
        _ => return None,
    })
}

/// Form factors (SMBIOS 7.18.1), the ones a PC has.
pub fn form_factor(f: u8) -> Option<&'static str> {
    Some(match f {
        0x09 => "DIMM",
        0x0B => "row of chips",
        0x0D => "SODIMM",
        0x0F => "FB-DIMM",
        0x10 => "die",
        0x11 => "CAMM",
        _ => return None,
    })
}

/// What the chassis type (SMBIOS 7.4.1) means for a customer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chassis {
    Laptop,
    Desktop,
    AllInOne,
    Tablet,
    Server,
    Other,
}

pub fn chassis_kind(t: u8) -> Chassis {
    match t {
        8 | 9 | 10 | 14 | 31 | 32 => Chassis::Laptop,
        3 | 4 | 5 | 6 | 7 | 15 | 16 | 24 | 35 | 36 => Chassis::Desktop,
        13 => Chassis::AllInOne,
        11 | 30 => Chassis::Tablet,
        17 | 23 | 25 | 28 => Chassis::Server,
        _ => Chassis::Other,
    }
}

/// A maker's string that only fills the field ("To Be Filled By O.E.M.", "Default string",
/// "System Serial Number", "0123456789", zeros or blanks): "not set by the maker".
pub fn placeholder(s: &str) -> bool {
    let t = s.trim();
    let l = t.to_ascii_lowercase();
    const PLACEHOLDERS: [&str; 22] = [
        "to be filled by o.e.m.",
        "to be filled by oem",
        "default string",
        "system serial number",
        "system product name",
        "system manufacturer",
        "system version",
        "system sku",
        "chassis serial number",
        "base board serial number",
        "type1productconfigid",
        "type2 - board serial number",
        "0123456789",
        "123456789",
        "not specified",
        "not applicable",
        "none",
        "n/a",
        "na",
        "default",
        "sku",
        "invalid",
    ];
    t.is_empty() || PLACEHOLDERS.contains(&l.as_str()) || t.chars().all(|c| c == '0' || c == ' ') || t.chars().all(|c| c == 'F' || c == 'f' || c == ' ') && t.len() >= 4
}

/// An all-0 or all-FF UUID is not set.
pub fn uuid_set(u: &[u8; 16]) -> bool {
    !(u.iter().all(|&b| b == 0) || u.iter().all(|&b| b == 0xFF))
}

/// The UUID as SMBIOS 2.6+ prints it (the first three fields little-endian).
pub fn uuid_text(u: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
    )
}

/// This PC's table (None when Windows does not hand it over).
#[cfg(windows)]
pub fn read() -> Result<Vec<u8>, u32> {
    use windows_sys::Win32::System::SystemInformation::GetSystemFirmwareTable;
    const RSMB: u32 = u32::from_be_bytes(*b"RSMB");
    // SAFETY: a size query.
    let need = unsafe { GetSystemFirmwareTable(RSMB, 0, std::ptr::null_mut(), 0) };
    if need == 0 || need > 4 * 1024 * 1024 {
        return Err(crate::win::last_error());
    }
    let mut buf = vec![0u8; need as usize];
    // SAFETY: a buffer of `need` bytes.
    let got = unsafe { GetSystemFirmwareTable(RSMB, 0, buf.as_mut_ptr().cast(), need) };
    if got == 0 || got > need {
        return Err(crate::win::last_error());
    }
    buf.truncate(got as usize);
    Ok(buf)
}
