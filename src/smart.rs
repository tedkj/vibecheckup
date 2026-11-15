//! ATA SMART: the 512-byte SMART READ DATA page (attribute table as SFF-8035i and every ACS
//! since lay it out), SMART RETURN STATUS from the ATA registers, and the same through a USB
//! bridge (SAT: the registers come back in the sense data). Parsed from what the helper sent,
//! never trusted: a page whose checksum does not add up, or a command the disk aborted, is
//! "unknown", never "healthy" and never an alarm. An answer counts only when the driver
//! demonstrably filled it: the bytes came back (the helper sends only what the driver said it
//! returned), the status register is a finished command's (not the command byte that went in),
//! and the page is not the zeros that went in and holds attributes under a right checksum.
//! Verdicts are conservative.

use crate::win::Bytes;

/// One attribute of the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attr {
    pub id: u8,
    pub flags: u16,
    pub current: u8,
    pub worst: u8,
    pub raw: [u8; 6],
}

impl Attr {
    pub fn raw48(&self) -> u64 {
        let mut b = [0u8; 8];
        b[..6].copy_from_slice(&self.raw);
        u64::from_le_bytes(b)
    }
    /// The low 16 bits: what the counting attributes (5, 187, 197, 198) are read by, since some
    /// makers pack other numbers into the high bytes.
    pub fn raw16(&self) -> u16 {
        u16::from_le_bytes([self.raw[0], self.raw[1]])
    }
    pub fn raw32(&self) -> u32 {
        u32::from_le_bytes([self.raw[0], self.raw[1], self.raw[2], self.raw[3]])
    }
}

/// Why a page or answer is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Shorter than its parts.
    Short,
    /// The page's bytes do not sum to 0 (mod 256).
    Checksum,
    /// The disk aborted the command (SMART off, or not supported).
    Aborted,
    /// A USB bridge answered with an error: it does not pass ATA commands through.
    Bridge,
    /// No answer: the registers or the page as they went in (a driver that said "done" without
    /// filling them), a page without a single attribute, or one that names an attribute twice
    /// (a constant fill).
    Empty,
}

/// The attribute table: 30 entries of 12 bytes from offset 2; id 0 is an empty slot. The
/// checksum (byte 511) makes the page sum to 0.
pub fn parse_page(p: &[u8]) -> Result<Vec<Attr>, Refused> {
    if p.len() < 512 {
        return Err(Refused::Short);
    }
    if p[..512].iter().fold(0u8, |a, b| a.wrapping_add(*b)) != 0 {
        return Err(Refused::Checksum);
    }
    let r = Bytes(p);
    let mut out = Vec::new();
    for i in 0..30 {
        let o = 2 + 12 * i;
        let id = r.u8(o).ok_or(Refused::Short)?;
        if id == 0 {
            continue;
        }
        let mut raw = [0u8; 6];
        raw.copy_from_slice(r.slice(o + 5, 6).ok_or(Refused::Short)?);
        out.push(Attr { id, flags: r.u16(o + 1).ok_or(Refused::Short)?, current: r.u8(o + 3).ok_or(Refused::Short)?, worst: r.u8(o + 4).ok_or(Refused::Short)?, raw });
    }
    // Not one attribute (the zeros that went in among them): no answer. Nor is a table that
    // names an attribute twice: no disk does, and a block of one repeated byte (a bridge's fill
    // pattern, whose checksum always holds) is exactly that.
    if out.is_empty() || out.iter().enumerate().any(|(i, a)| out[..i].iter().any(|x| x.id == a.id)) {
        return Err(Refused::Empty);
    }
    Ok(out)
}

/// ATA status register bits.
const ERR: u8 = 0x01;
const DRDY: u8 = 0x40;
const BSY: u8 = 0x80;

/// A status register a finished command leaves: BSY clear, DRDY set. The byte that went in is
/// the command (SMART, 0xB0: BSY set, DRDY clear), so registers the driver never wrote back fail.
fn finished(status_reg: u8) -> bool {
    status_reg & BSY == 0 && status_reg & DRDY != 0
}

/// The helper's ATA_SMART item: the 8 registers after the command, then the page.
pub fn ata_data(item: &[u8]) -> Result<Vec<Attr>, Refused> {
    if item.len() < 8 + 512 {
        return Err(Refused::Short);
    }
    if item[6] & ERR != 0 {
        return Err(Refused::Aborted);
    }
    if !finished(item[6]) {
        return Err(Refused::Empty);
    }
    parse_page(&item[8..8 + 512])
}

/// SMART's own verdict (RETURN STATUS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// LBA mid/high 4Fh/C2h: no threshold exceeded.
    Good,
    /// F4h/2Ch: a threshold was exceeded (the disk itself predicts failure).
    Exceeded,
    /// Anything else: not answered, aborted or unreadable.
    Unknown,
}

fn status_of(mid: u8, high: u8, status_reg: u8) -> Status {
    if status_reg & ERR != 0 || !finished(status_reg) {
        return Status::Unknown;
    }
    match (mid, high) {
        (0x4F, 0xC2) => Status::Good,
        (0xF4, 0x2C) => Status::Exceeded,
        _ => Status::Unknown,
    }
}

/// The helper's ATA_STATUS item: the registers [error, count, LBA low, mid, high, device,
/// status, reserved].
pub fn ata_status(regs: &[u8]) -> Status {
    if regs.len() < 8 {
        return Status::Unknown;
    }
    status_of(regs[3], regs[4], regs[6])
}

/// SCSI status GOOD and CHECK CONDITION.
const SCSI_GOOD: u8 = 0;

/// The helper's SAT_SMART item: the SCSI status, 32 bytes of sense, then the page. A bridge
/// that answers with anything but GOOD does not pass the command through.
pub fn sat_data(item: &[u8]) -> Result<Vec<Attr>, Refused> {
    if item.len() < 1 + 32 + 512 {
        return Err(Refused::Short);
    }
    if item[0] != SCSI_GOOD {
        // A CHECK CONDITION with the ATA registers (00h/1Dh) and ERR set: the disk aborted it;
        // anything else is the bridge's refusal.
        return Err(match ata_registers(&item[1..33]) {
            Some((_, _, st)) if st & ERR != 0 => Refused::Aborted,
            _ => Refused::Bridge,
        });
    }
    parse_page(&item[33..33 + 512])
}

/// The ATA registers a SAT bridge returns in its sense data (CK_COND): (LBA mid, LBA high,
/// status), from the ATA Status Return descriptor (09h) of descriptor-format sense, or the
/// fixed-format fields with ASC/ASCQ 00h/1Dh. None when the sense holds no registers.
pub fn ata_registers(sense: &[u8]) -> Option<(u8, u8, u8)> {
    let r = Bytes(sense);
    match r.u8(0)? & 0x7F {
        0x72 | 0x73 => {
            let total = 8 + r.u8(7)? as usize;
            let mut o = 8;
            while o + 1 < total.min(sense.len()) {
                let code = r.u8(o)?;
                let len = r.u8(o + 1)? as usize;
                if code == 0x09 && len >= 0x0C {
                    return Some((r.u8(o + 9)?, r.u8(o + 11)?, r.u8(o + 13)?));
                }
                o += 2 + len;
            }
            None
        }
        0x70 | 0x71 => {
            // ASC/ASCQ 00h/1Dh: ATA PASS THROUGH INFORMATION AVAILABLE.
            if r.u8(12)? == 0x00 && r.u8(13)? == 0x1D {
                Some((r.u8(10)?, r.u8(11)?, r.u8(4)?))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The helper's SAT_STATUS item: the SCSI status and the sense data.
pub fn sat_status(item: &[u8]) -> Status {
    if item.len() < 1 + 18 {
        return Status::Unknown;
    }
    match ata_registers(&item[1..]) {
        Some((mid, high, st)) => status_of(mid, high, st),
        None => Status::Unknown,
    }
}

/// Attribute names for the ones VibeCheckup reads or shows.
pub fn attr_name(id: u8) -> Option<&'static str> {
    Some(match id {
        5 => "Reallocated sectors",
        9 => "Power-on hours",
        12 => "Power cycles",
        177 => "Wear leveling count",
        187 => "Reported uncorrectable",
        188 => "Command timeouts",
        194 => "Temperature",
        197 => "Current pending sectors",
        198 => "Offline uncorrectable",
        231 => "SSD life left",
        233 => "Media wearout indicator",
        _ => return None,
    })
}

/// The attributes shown, in this order.
pub const SHOWN: [u8; 11] = [5, 9, 12, 187, 188, 194, 197, 198, 177, 231, 233];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Good,
    Warn,
    Danger,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// RETURN STATUS: a threshold was exceeded.
    Exceeded,
    /// 197 above 0.
    Pending(u16),
    /// 198 above 0.
    Uncorrectable(u16),
    /// 5 above 0.
    Reallocated(u16),
    /// 187 above 0.
    Reported(u16),
}

/// The conservative rule: danger when RETURN STATUS says a threshold was exceeded or 197 or 198
/// are above 0; a warning when 5 or 187 are above 0 (raw low 16 bits each); otherwise good.
pub fn verdict(attrs: &[Attr], status: Status) -> (Verdict, Vec<Reason>) {
    let raw = |id: u8| attrs.iter().find(|a| a.id == id).map_or(0, Attr::raw16);
    let mut why = Vec::new();
    if status == Status::Exceeded {
        why.push(Reason::Exceeded);
    }
    if raw(197) > 0 {
        why.push(Reason::Pending(raw(197)));
    }
    if raw(198) > 0 {
        why.push(Reason::Uncorrectable(raw(198)));
    }
    let danger = !why.is_empty();
    if raw(5) > 0 {
        why.push(Reason::Reallocated(raw(5)));
    }
    if raw(187) > 0 {
        why.push(Reason::Reported(raw(187)));
    }
    let v = if danger {
        Verdict::Danger
    } else if why.is_empty() {
        Verdict::Good
    } else {
        Verdict::Warn
    };
    (v, why)
}
