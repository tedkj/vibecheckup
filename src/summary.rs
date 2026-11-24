//! The Summary section: the computer's name, maker, model, serial, SKU and chassis from SMBIOS
//! (types 1, 2 and 3), and how long it has run. Placeholder strings show as "not set by the
//! maker".

use crate::say::{Personal, Txt, int, private, raw, t, tf};
use crate::section::{Finding, Group, Level, Sec, Section};
use crate::smbios::{self, Chassis, Smbios};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SummaryRead {
    pub name: Result<String, u32>,
    pub smbios: Result<Vec<u8>, u32>,
    pub uptime_ms: u64,
}

#[cfg(windows)]
pub fn read() -> SummaryRead {
    use windows_sys::Win32::System::SystemInformation::{ComputerNamePhysicalDnsHostname, GetComputerNameExW, GetTickCount64};
    let mut buf = [0u16; 256];
    let mut n = buf.len() as u32;
    // SAFETY: a buffer and its length in units.
    let name = if unsafe { GetComputerNameExW(ComputerNamePhysicalDnsHostname, buf.as_mut_ptr(), &mut n) } != 0 {
        Ok(String::from_utf16_lossy(&buf[..n as usize]))
    } else {
        Err(crate::win::last_error())
    };
    // SAFETY: no arguments.
    SummaryRead { name, smbios: smbios::read(), uptime_ms: unsafe { GetTickCount64() } }
}

/// A maker's string, or "not set by the maker".
pub fn maker_text(s: &Option<String>) -> Txt {
    match s {
        Some(v) if !smbios::placeholder(v) => raw(v.clone()),
        _ => t("not set by the maker"),
    }
}

fn real(s: &Option<String>) -> Option<String> {
    s.clone().filter(|v| !smbios::placeholder(v))
}

/// The PC's serial number, marked as personal data (`Txt::Private`) when the maker set one; "not
/// set by the maker" otherwise.
pub fn serial_text(sys: &smbios::System) -> Txt {
    match real(&sys.serial) {
        Some(_) => private(Personal::Serial, maker_text(&sys.serial)),
        None => maker_text(&sys.serial),
    }
}

/// The serial number in a report's header (the same marked text as the section's field), or
/// "unknown" when the firmware tables say nothing about the PC.
pub fn report_serial(r: &SummaryRead) -> Txt {
    let parsed = r.smbios.as_ref().ok().and_then(|b| smbios::parse(b));
    parsed.as_ref().and_then(Smbios::system).map(|x| serial_text(&x)).unwrap_or_else(|| t("unknown"))
}

pub fn chassis_word(c: Chassis) -> Txt {
    t(match c {
        Chassis::Laptop => "laptop",
        Chassis::Desktop => "desktop",
        Chassis::AllInOne => "all-in-one",
        Chassis::Tablet => "tablet",
        Chassis::Server => "server",
        Chassis::Other => "other",
    })
}

/// "LENOVO ThinkPad T14 Gen 3": Lenovo keeps the readable name in the system version.
pub fn model_name(sys: &smbios::System) -> Option<String> {
    let maker = real(&sys.maker)?;
    let product = real(&sys.product);
    let version = real(&sys.version).filter(|v| v.chars().any(|c| c.is_alphabetic()) && v.len() > 3);
    let model = if maker.eq_ignore_ascii_case("lenovo") { version.or(product) } else { product }?;
    Some(if model.to_ascii_lowercase().starts_with(&maker.to_ascii_lowercase()) { model } else { format!("{maker} {model}") })
}

/// "4 days, 3 hours".
pub fn uptime_text(ms: u64) -> Txt {
    let h = ms / 3_600_000;
    let (d, h) = (h / 24, h % 24);
    match d {
        0 => tf("{0} hours", vec![int(h)]),
        1 => tf("1 day, {0} hours", vec![int(h)]),
        _ => tf("{0} days, {1} hours", vec![int(d), int(h)]),
    }
}

pub fn eval(r: &SummaryRead) -> Section {
    let parsed: Option<Smbios> = r.smbios.as_ref().ok().and_then(|b| smbios::parse(b));
    let sys = parsed.as_ref().and_then(Smbios::system);
    let board = parsed.as_ref().and_then(Smbios::board);
    let chassis = parsed.as_ref().and_then(Smbios::chassis);
    let kind = chassis.map(smbios::chassis_kind);
    let name = r.name.clone().map(|n| crate::text::clean_max(&n, 64)).unwrap_or_default();
    let summary = match (sys.as_ref().and_then(model_name), board.as_ref().and_then(|b| Some(format!("{} {}", real(&b.maker)?, real(&b.product)?)))) {
        (Some(m), _) => match kind {
            Some(k) if k != Chassis::Other => tf("{0}, {1}", vec![raw(m), chassis_word(k)]),
            _ => raw(m),
        },
        (None, Some(b)) => match kind {
            Some(k) if k != Chassis::Other => tf("Mainboard {0} ({1})", vec![raw(b), chassis_word(k)]),
            _ => tf("Mainboard {0}", vec![raw(b)]),
        },
        (None, None) => t("A PC whose maker left its name unset"),
    };
    let mut s = Section::new(Sec::Summary, summary);
    s.value = raw(name.clone());
    let mut g = Group::new(t("This PC"));
    match &r.name {
        Ok(_) => g.mono(t("Computer name"), raw(name)),
        Err(e) => g.add(t("Computer name"), tf("could not be read (error {0})", vec![int(*e)])),
    };
    match (&r.smbios, &sys) {
        (Err(e), _) => {
            g.add(t("Firmware tables"), tf("could not be read (error {0})", vec![int(*e)]));
            s.find(Finding::new(Level::Unknown, t("The firmware's description of this PC (SMBIOS) could not be read.")));
        }
        (Ok(_), None) => {
            g.add(t("Firmware tables"), t("no system information in them"));
        }
        (Ok(_), Some(sys)) => {
            g.add(t("Maker"), maker_text(&sys.maker));
            g.add(t("Model"), maker_text(&sys.product));
            if real(&sys.version).is_some() {
                g.add(t("Version"), raw(sys.version.clone().unwrap_or_default()));
            }
            g.mono(t("Serial number"), serial_text(sys));
            g.mono(t("SKU"), maker_text(&sys.sku));
            if real(&sys.family).is_some() {
                g.add(t("Family"), raw(sys.family.clone().unwrap_or_default()));
            }
            g.mono(t("UUID"), match &sys.uuid {
                Some(u) if smbios::uuid_set(u) => private(Personal::Uuid, raw(smbios::uuid_text(u))),
                _ => t("not set by the maker"),
            });
        }
    }
    if let Some(c) = chassis {
        g.add(t("Chassis"), tf("{0} (type {1})", vec![chassis_word(smbios::chassis_kind(c)), int(c)]));
    }
    if let Some(p) = &parsed {
        g.mono(t("SMBIOS version"), raw(format!("{}.{}", p.major, p.minor)));
        if p.truncated {
            g.add(t("SMBIOS table"), t("ends early or is damaged: what could be read is shown"));
        }
    }
    g.mono(t("Running for"), uptime_text(r.uptime_ms));
    s.groups.push(g);
    if r.uptime_ms > 7 * 86_400_000 {
        s.find(Finding::new(
            Level::Info,
            tf("Windows has run for {0} days without a restart. Shut down does not reset this while Fast Startup is on; Restart does.", vec![int(r.uptime_ms / 86_400_000)]),
        ));
    }
    s
}
