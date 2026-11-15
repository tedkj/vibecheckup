//! The NVMe SMART / Health Information log page (log identifier 0x02, NVM Express Base
//! Specification 2.0, "SMART / Health Information"), parsed from its 512 bytes, and the
//! conservative verdict (a false alarm in front of a customer costs trust).

use crate::win::Bytes;

/// The fields VibeCheckup shows (all from the page as the drive wrote it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Health {
    /// Byte 0: bit 0 spare below threshold, 1 temperature, 2 reliability degraded, 3 read-only,
    /// 4 volatile memory backup failed, 5 persistent memory region read-only.
    pub critical: u8,
    /// Composite temperature in kelvin (0: not reported).
    pub temp_k: u16,
    pub spare: u8,
    pub spare_threshold: u8,
    /// Percentage of the rated life used: may go past 100 (255 at most).
    pub used: u8,
    /// In units of 1000 × 512 bytes.
    pub units_read: u128,
    pub units_written: u128,
    pub power_cycles: u128,
    pub power_on_hours: u128,
    pub unsafe_shutdowns: u128,
    pub media_errors: u128,
    pub error_log_entries: u128,
    /// Minutes above the warning and critical composite temperature.
    pub warn_temp_minutes: u32,
    pub crit_temp_minutes: u32,
}

pub const PAGE: usize = 512;

/// The page, read at the spec's offsets. Shorter than 512 bytes: None.
pub fn parse(b: &[u8]) -> Option<Health> {
    if b.len() < PAGE {
        return None;
    }
    let r = Bytes(b);
    Some(Health {
        critical: r.u8(0)?,
        temp_k: r.u16(1)?,
        spare: r.u8(3)?,
        spare_threshold: r.u8(4)?,
        used: r.u8(5)?,
        units_read: r.u128(32)?,
        units_written: r.u128(48)?,
        power_cycles: r.u128(112)?,
        power_on_hours: r.u128(128)?,
        unsafe_shutdowns: r.u128(144)?,
        media_errors: r.u128(160)?,
        error_log_entries: r.u128(176)?,
        warn_temp_minutes: r.u32(192)?,
        crit_temp_minutes: r.u32(196)?,
    })
}

/// What the page says, as one verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Good,
    /// Worth a look: media errors, the rated life used up, too hot, the backup memory failed.
    Warn,
    /// Important: the spare is below its threshold, reliability degraded, or read-only.
    Danger,
}

/// Why, in the order the spec reads them (each also a sentence for the window and report).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    SpareLow,
    Degraded,
    ReadOnly,
    MediaErrors,
    WornOut,
    TooHot,
    BackupFailed,
}

impl Health {
    /// The conservative rule: danger on critical-warning bits 0, 2 or 3, or the spare under its
    /// threshold; a warning on media errors, 100 % or more of the rated life used, bit 1
    /// (temperature) or bit 4 (the volatile memory backup failed); otherwise good.
    pub fn verdict(&self) -> (Verdict, Vec<Reason>) {
        let mut why = Vec::new();
        if self.critical & 0x01 != 0 || self.spare < self.spare_threshold {
            why.push(Reason::SpareLow);
        }
        if self.critical & 0x04 != 0 {
            why.push(Reason::Degraded);
        }
        if self.critical & 0x08 != 0 {
            why.push(Reason::ReadOnly);
        }
        let danger = !why.is_empty();
        if self.media_errors > 0 {
            why.push(Reason::MediaErrors);
        }
        if self.used >= 100 {
            why.push(Reason::WornOut);
        }
        if self.critical & 0x02 != 0 {
            why.push(Reason::TooHot);
        }
        if self.critical & 0x10 != 0 {
            why.push(Reason::BackupFailed);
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

    /// Composite temperature in °C, None when not reported (0 K).
    pub fn temp_c(&self) -> Option<i32> {
        (self.temp_k > 0).then(|| self.temp_k as i32 - 273)
    }

    /// Bytes from data units (each 1000 × 512 bytes), saturating.
    pub fn bytes(units: u128) -> u128 {
        units.saturating_mul(512_000)
    }
}
