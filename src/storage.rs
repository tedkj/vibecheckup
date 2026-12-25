//! The Storage section: every disk with its health, every lettered volume with its free space,
//! and what the admin check (the helper) added. Conservative verdicts with the raw values
//! beside them; a health that could not be read is unknown, never "healthy".

use crate::disks::{BITLOCKER_LOCKED, DiskRead, StorageRead, VolumeRead, bus, bus_name};
use crate::helper::{DiskRaw, what};
use crate::nvme;
use crate::say::{Personal, Txt, int, private, raw, t, tf};
use crate::section::{Finding, Fix, Group, Level, Sec, Section};
use crate::smart;

/// Where the admin check stands (the app's own state of the helper job).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Admin {
    #[default]
    NotRun,
    /// The UAC prompt is up, or the helper is reading.
    Running,
    Declined,
    Failed(String),
    /// What the helper sent; `whole` is false when it ended before saying it was done.
    Done { disks: Vec<DiskRaw>, whole: bool },
    /// Still running, with what the helper sent so far (the Storage section's view of Running:
    /// the disks not in it yet are "running", not "ended early").
    Partial(Vec<DiskRaw>),
    /// The command line's view (companion.rs; the window never builds it): there is no admin
    /// check to run there, so a disk that needs it says so as a fact, with no button's name, and
    /// the "Admin check" group is left out (the JSON's `disk_health` carries it as data).
    NotAvailable,
}

const GB: u64 = 1_000_000_000;

/// The health a disk gets from what was read, as a finding (None: nothing to say: no medium).
struct Health {
    level: Level,
    say: Txt,
    fixes: Vec<Fix>,
    fields: Vec<(Txt, Txt)>,
}

/// Two device paths are one (ASCII case-blind), as the window matches the admin job's disks to
/// its own (also the command line's `disk_health`).
pub(crate) fn same_path(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| (*x < 128 && *y < 128 && (*x as u8).eq_ignore_ascii_case(&(*y as u8))) || x == y)
}

/// Whether the admin job opened this disk at all: false when it says it could not (the window's
/// "the admin check could not open this disk"). The command line's `disk_health` counts a disk as
/// read by the admin check only when it was opened.
pub(crate) fn opened(d: &DiskRaw) -> bool {
    !d.items.iter().any(|i| i.what == what::OPEN)
}

fn nvme_health(model: &Txt, page: &[u8]) -> Health {
    let Some(h) = nvme::parse(page) else {
        return Health { level: Level::Unknown, say: tf("{0}: the disk's health page was too short.", vec![model.clone()]), fixes: vec![], fields: vec![] };
    };
    let (v, why) = h.verdict();
    let mut fields = vec![
        (t("Critical warning"), raw(format!("0x{:02X}", h.critical))),
        (t("Temperature"), h.temp_c().map_or(t("not reported"), |c| tf("{0} °C", vec![raw(c.to_string())]))),
        (t("Available spare"), tf("{0} % (threshold {1} %)", vec![int(h.spare), int(h.spare_threshold)])),
        (t("Life used"), tf("{0} %", vec![int(h.used)])),
        (t("Data read"), Txt::Bytes(nvme::Health::bytes(h.units_read).min(u64::MAX as u128) as u64)),
        (t("Data written"), Txt::Bytes(nvme::Health::bytes(h.units_written).min(u64::MAX as u128) as u64)),
        (t("Power-on hours"), int(h.power_on_hours)),
        (t("Power cycles"), int(h.power_cycles)),
        (t("Unsafe shutdowns"), int(h.unsafe_shutdowns)),
        (t("Media and data integrity errors"), int(h.media_errors)),
        (t("Error log entries"), int(h.error_log_entries)),
    ];
    if h.warn_temp_minutes > 0 || h.crit_temp_minutes > 0 {
        fields.push((t("Minutes too hot (warning, critical)"), tf("{0}, {1}", vec![int(h.warn_temp_minutes), int(h.crit_temp_minutes)])));
    }
    let (level, say, fixes) = match v {
        nvme::Verdict::Danger => (Level::Bad, tf("{0}: this disk is wearing out: copy your files off soon.", vec![model.clone()]), vec![Fix::BackupNow, Fix::ReplaceDisk]),
        nvme::Verdict::Warn => {
            let s = match why[0] {
                nvme::Reason::MediaErrors => tf("{0}: this disk reports read errors. Back up now.", vec![model.clone()]),
                nvme::Reason::WornOut => tf("{0}: this disk has used up its rated life ({1} %). It may work for a while yet: keep a backup.", vec![model.clone(), int(h.used)]),
                nvme::Reason::TooHot => tf("{0}: this disk reports that it got too hot.", vec![model.clone()]),
                _ => tf("{0}: this disk reports a fault of its backup memory.", vec![model.clone()]),
            };
            (Level::Warn, s, vec![Fix::BackupNow])
        }
        nvme::Verdict::Good => (Level::Ok, tf("{0}: this disk looks healthy.", vec![model.clone()]), vec![]),
    };
    Health { level, say, fixes, fields }
}

fn smart_health(model: &Txt, attrs: &[smart::Attr], status: smart::Status, via_usb: bool) -> Health {
    let (v, why) = smart::verdict(attrs, status);
    let mut fields = vec![(
        t("SMART status"),
        match status {
            smart::Status::Good => t("no threshold exceeded"),
            smart::Status::Exceeded => t("a threshold is exceeded"),
            smart::Status::Unknown => t("not answered"),
        },
    )];
    for id in smart::SHOWN {
        if let Some(a) = attrs.iter().find(|a| a.id == id) {
            let name = smart::attr_name(id).map(t).unwrap_or_else(|| raw(id.to_string()));
            let value = match id {
                194 => tf("{0} °C (raw {1})", vec![int(a.raw[0]), raw(format!("0x{:012X}", a.raw48()))]),
                9 | 12 => int(a.raw32()),
                5 | 187 | 197 | 198 => int(a.raw16()),
                _ => tf("raw {0}, value {1}", vec![raw(format!("0x{:012X}", a.raw48())), int(a.current)]),
            };
            fields.push((tf("{0} ({1})", vec![name, int(id)]), value));
        }
    }
    let _ = via_usb;
    let (level, say, fixes) = match v {
        smart::Verdict::Danger => {
            let s = if why.contains(&smart::Reason::Exceeded) && !why.iter().any(|w| matches!(w, smart::Reason::Pending(_) | smart::Reason::Uncorrectable(_))) {
                tf("{0}: this disk is wearing out: copy your files off soon.", vec![model.clone()])
            } else {
                tf("{0}: this disk reports read errors. Back up now.", vec![model.clone()])
            };
            (Level::Bad, s, vec![Fix::BackupNow, Fix::ReplaceDisk])
        }
        smart::Verdict::Warn => (Level::Warn, tf("{0}: this disk has had to replace damaged spots. Keep a backup and check it again.", vec![model.clone()]), vec![Fix::BackupNow]),
        smart::Verdict::Good => (Level::Ok, tf("{0}: this disk looks healthy.", vec![model.clone()]), vec![]),
    };
    Health { level, say, fixes, fields }
}

fn unknown(say: Txt) -> Health {
    Health { level: Level::Unknown, say, fixes: vec![], fields: vec![] }
}

/// The admin check's words for a disk it has not (yet) answered for.
fn admin_pending(model: &Txt, admin: &Admin) -> Txt {
    match admin {
        Admin::NotRun => tf("{0}: health needs the admin check (Check disk health).", vec![model.clone()]),
        Admin::NotAvailable => tf("{0}: health needs the administrator check.", vec![model.clone()]),
        Admin::Running | Admin::Partial(_) => tf("{0}: health: the admin check is running.", vec![model.clone()]),
        Admin::Declined => tf("{0}: health not checked: administrator rights were declined.", vec![model.clone()]),
        Admin::Failed(e) => tf("{0}: health not checked: the admin check failed ({1}).", vec![model.clone(), raw(e.clone())]),
        Admin::Done { whole: false, .. } => tf("{0}: health not checked: the admin check ended early.", vec![model.clone()]),
        Admin::Done { .. } => tf("{0}: the admin check did not find this disk.", vec![model.clone()]),
    }
}

fn disk_health(d: &DiskRead, model: &Txt, admin: &Admin) -> Option<Health> {
    let b = d.desc.as_ref().map(|x| x.bus).unwrap_or(0);
    let removable = d.desc.as_ref().is_ok_and(|x| x.removable);
    if matches!(b, bus::VIRTUAL | bus::FILE_VIRTUAL | bus::SPACES) {
        return Some(Health { level: Level::Info, say: tf("{0}: a virtual disk reports no health.", vec![model.clone()]), fixes: vec![], fields: vec![] });
    }
    if b == bus::RAID {
        return Some(unknown(tf("{0}: health unknown: the disk sits behind Intel RST (RAID), which does not pass the question on.", vec![model.clone()])));
    }
    if removable && matches!(b, bus::USB | bus::SD | bus::MMC) {
        // A card reader or stick: no SMART to ask; said in the details only.
        return None;
    }
    let from_helper = match admin {
        Admin::Done { disks, .. } | Admin::Partial(disks) => disks.iter().find(|x| same_path(&x.path, &d.path)),
        _ => None,
    };
    // NVMe: our own read first, the helper's where ours was refused.
    if let Some(r) = &d.nvme {
        if let Ok(p) = r {
            return Some(nvme_health(model, p));
        }
        if let Some(h) = from_helper
            && let Some(it) = h.items.iter().find(|i| i.what == what::NVME_HEALTH) {
                return Some(if it.code == 0 { nvme_health(model, &it.bytes) } else { unknown(tf("{0}: the disk refused the health question (error {1}).", vec![model.clone(), int(it.code)])) });
            }
        if let Some(h) = from_helper.and_then(|h| h.items.iter().find(|i| i.what == what::OPEN)) {
            return Some(unknown(tf("{0}: the admin check could not open this disk (error {1}).", vec![model.clone(), int(h.code)])));
        }
        return Some(unknown(admin_pending(model, admin)));
    }
    // SATA, ATA, USB: SMART's own verdict unelevated says only "failing" for sure.
    let predicted_fail = matches!(d.predict, Some(Ok(true)));
    // A failure the disk predicts (unelevated, or RETURN STATUS through the helper) is said
    // whatever else came of the read: a refused, failed, short or empty attribute page only adds
    // a note, it never turns the prediction into "unknown".
    let failing = |note: Option<Txt>| Health {
        level: Level::Bad,
        say: tf("{0}: this disk is wearing out: copy your files off soon.", vec![model.clone()]),
        fixes: vec![Fix::BackupNow, Fix::ReplaceDisk],
        fields: [vec![(t("SMART status"), t("a threshold is exceeded"))], note.map(|n| vec![(t("Health data"), n)]).unwrap_or_default()].concat(),
    };
    if let Some(h) = from_helper {
        let item = |w: u8| h.items.iter().find(|i| i.what == w);
        let status = item(what::ATA_STATUS).map(|s| if s.code == 0 { smart::ata_status(&s.bytes) } else { smart::Status::Unknown }).or_else(|| item(what::SAT_STATUS).map(|s| if s.code == 0 { smart::sat_status(&s.bytes) } else { smart::Status::Unknown })).unwrap_or(smart::Status::Unknown);
        let predicted = predicted_fail || status == smart::Status::Exceeded;
        let or_failing = |u: Health| if predicted { failing(Some(u.say)) } else { u };
        if let Some(o) = item(what::OPEN) {
            return Some(or_failing(unknown(tf("{0}: the admin check could not open this disk (error {1}).", vec![model.clone(), int(o.code)]))));
        }
        let usb = item(what::SAT_SMART).is_some();
        let data = item(what::ATA_SMART).or(item(what::SAT_SMART));
        if let Some(it) = data {
            if it.code != 0 {
                return Some(or_failing(if usb {
                    unknown(tf("{0}: the USB adapter does not pass health data through.", vec![model.clone()]))
                } else {
                    unknown(tf("{0}: the disk refused the health question (error {1}).", vec![model.clone(), int(it.code)]))
                }));
            }
            let parsed = if usb { smart::sat_data(&it.bytes) } else { smart::ata_data(&it.bytes) };
            return Some(match parsed {
                Ok(attrs) => {
                    let mut hl = smart_health(model, &attrs, if predicted { smart::Status::Exceeded } else { status }, usb);
                    // Clean read-error counters alone are not "looks healthy": the disk's own
                    // threshold verdict (RETURN STATUS here, or its prediction asked unelevated)
                    // must have said so too, for the attributes this app does not judge.
                    if hl.level == Level::Ok && status == smart::Status::Unknown && !matches!(d.predict, Some(Ok(false))) {
                        hl.level = Level::Unknown;
                        hl.say = tf("{0}: no read errors reported, but the disk did not say whether its own health check passed.", vec![model.clone()]);
                    }
                    hl
                }
                Err(e) => or_failing(unknown(match e {
                    smart::Refused::Bridge => tf("{0}: the USB adapter does not pass health data through.", vec![model.clone()]),
                    smart::Refused::Aborted => tf("{0}: SMART is switched off on this disk, or it does not answer.", vec![model.clone()]),
                    smart::Refused::Checksum => tf("{0}: the disk's health data did not add up (checksum): not used.", vec![model.clone()]),
                    // Fewer bytes than asked, or what went in came back: never "looks healthy".
                    smart::Refused::Short | smart::Refused::Empty => tf("{0}: the disk did not answer the health check.", vec![model.clone()]),
                })),
            });
        }
        if b == bus::USB || b == bus::SATA || b == bus::ATA {
            return Some(or_failing(unknown(tf("{0}: the admin check got no health data from this disk.", vec![model.clone()]))));
        }
        if predicted {
            return Some(failing(None));
        }
    }
    if predicted_fail {
        return Some(failing(None));
    }
    if matches!(b, bus::SATA | bus::ATA | bus::USB) {
        return Some(unknown(admin_pending(model, admin)));
    }
    if behind_scsi(d) {
        return Some(unknown(tf("{0}: health unknown: the disk sits behind a SCSI or SAS controller, which the admin check does not ask.", vec![model.clone()])));
    }
    Some(unknown(tf("{0}: health unknown for a disk on this bus ({1}).", vec![model.clone(), raw(bus_name(b))])))
}

/// Whether this disk could use the admin check (NVMe refused, SATA, USB not removable).
pub fn needs_admin(d: &DiskRead) -> bool {
    let b = d.desc.as_ref().map(|x| x.bus).unwrap_or(0);
    let removable = d.desc.as_ref().is_ok_and(|x| x.removable);
    match &d.nvme {
        Some(r) => r.is_err(),
        None => matches!(b, bus::SATA | bus::ATA) || (b == bus::USB && !removable),
    }
}

/// A disk behind a SCSI or SAS controller: the helper asks it nothing (no ATA pass-through is
/// sent there), so the admin check cannot help it.
pub fn behind_scsi(d: &DiskRead) -> bool {
    d.nvme.is_none() && d.desc.as_ref().is_ok_and(|x| matches!(x.bus, bus::SCSI | bus::SAS))
}

fn model_of(d: &DiskRead, i: usize) -> Txt {
    match &d.desc {
        Ok(x) if !x.model().is_empty() => raw(x.model()),
        _ => tf("Disk {0}", vec![int(d.number.unwrap_or(i as u32))]),
    }
}

fn volume_line(v: &VolumeRead) -> Txt {
    let mut parts = vec![];
    if !v.label.is_empty() {
        parts.push(raw(v.label.clone()));
    }
    parts.push(match &v.fs {
        Ok(fs) => raw(fs.clone()),
        Err(BITLOCKER_LOCKED) => t("locked by BitLocker"),
        Err(e) => tf("could not be read (error {0})", vec![raw(e.to_string())]),
    });
    if let (Some(free), Some(size)) = (v.free, v.size) {
        parts.push(tf("{0} free of {1}", vec![Txt::Bytes(free), Txt::Bytes(size)]));
    }
    Txt::Join(parts, " · ")
}

pub fn eval(r: &StorageRead, admin: &Admin) -> Section {
    let mut s = Section::new(Sec::Storage, t("Storage"));
    let disks: &[DiskRead] = match &r.disks {
        Ok(d) => d,
        Err(e) => {
            s.find(Finding::new(Level::Unknown, tf("The disks could not be listed (error {0}).", vec![int(*e)])));
            &[]
        }
    };
    let volumes: &[VolumeRead] = match &r.volumes {
        Ok(v) => v,
        Err(e) => {
            s.find(Finding::new(Level::Unknown, tf("The drives could not be listed (error {0}).", vec![int(*e)])));
            &[]
        }
    };
    let system = volumes.iter().find(|v| v.system);
    let system_disks: Vec<u32> = system.and_then(|v| v.disks.clone().ok()).unwrap_or_default();
    let mut healthy = 0;
    let mut summary_disks: Vec<Txt> = Vec::new();
    for (i, d) in disks.iter().enumerate() {
        let model = model_of(d, i);
        let mut g = Group::new(model.clone());
        let no_medium = matches!(d.size, Err(21));
        match &d.desc {
            Ok(x) => {
                g.add(t("Bus"), raw(bus_name(x.bus)));
                if !x.serial.is_empty() {
                    g.mono(t("Serial number"), private(Personal::Serial, raw(x.serial.clone())));
                }
                if !x.revision.is_empty() {
                    g.mono(t("Firmware"), raw(x.revision.clone()));
                }
            }
            Err(e) => {
                g.add(t("Device"), tf("could not be read (error {0})", vec![int(*e)]));
            }
        }
        let kind = match (&d.seek_penalty, d.desc.as_ref().map(|x| x.bus)) {
            (_, Ok(bus::NVME)) => t("SSD (NVMe)"),
            (Ok(true), _) => t("hard disk (spinning)"),
            (Ok(false), _) => t("SSD"),
            _ => t("unknown"),
        };
        g.add(t("Type"), kind.clone());
        match &d.size {
            Ok(z) => g.mono(t("Size"), Txt::Bytes(*z)),
            Err(21) => g.add(t("Size"), t("no medium")),
            Err(e) => g.add(t("Size"), tf("could not be read (error {0})", vec![int(*e)])),
        };
        if let Some(n) = d.number {
            g.mono(t("Disk number"), int(n));
            let on: Vec<Txt> = volumes.iter().filter(|v| v.disks.as_ref().is_ok_and(|x| x.contains(&n))).map(|v| raw(v.root.clone())).collect();
            if !on.is_empty() {
                g.mono(t("Drives on it"), Txt::Join(on, ", "));
            }
        }
        if !no_medium && let Some(h) = disk_health(d, &model, admin) {
            g.add(t("Health"), match h.level {
                Level::Ok => t("good"),
                Level::Warn => t("worth a look"),
                Level::Bad => t("important"),
                Level::Info => t("not reported"),
                Level::Unknown => t("unknown"),
            });
            for (k, v) in h.fields {
                g.mono(k, v);
            }
            if h.level == Level::Ok {
                healthy += 1;
            } else {
                s.find(Finding { level: h.level, say: h.say, fixes: h.fixes });
            }
        } else if no_medium {
            g.add(t("Health"), t("no medium"));
        } else {
            g.add(t("Health"), t("not reported (removable media)"));
        }
        if !no_medium && d.desc.as_ref().is_ok_and(|x| !x.removable) {
            summary_disks.push(match &d.size {
                Ok(z) => tf("{0} {1}", vec![Txt::Bytes(*z), kind]),
                Err(_) => kind,
            });
        }
        // Windows on a spinning disk: the most common reason a PC is slow.
        if d.number.is_some_and(|n| system_disks.contains(&n)) && matches!(d.seek_penalty, Ok(true)) && d.desc.as_ref().is_ok_and(|x| x.bus != bus::NVME) {
            s.find(Finding::new(Level::Warn, t("Windows runs from a spinning hard disk. That is the most common reason a PC is slow; an SSD fixes it.")).fix(Fix::Ssd));
        }
        s.groups.push(g);
    }
    // Free space.
    let mut vg = Group::new(t("Drives"));
    for v in volumes {
        let key = if v.system { tf("{0} (Windows)", vec![raw(v.root.clone())]) } else { raw(v.root.clone()) };
        vg.mono(key, volume_line(v));
        // A locked drive is as its owner left it: the row says so, and Protection says the rest.
        if let Err(e) = v.fs && e != BITLOCKER_LOCKED {
            s.find(Finding::new(Level::Unknown, tf("Drive {0} could not be read (error {1}).", vec![raw(v.root.clone()), raw(e.to_string())])));
        }
        let (Some(free), Some(size)) = (v.free, v.size) else {
            // The filesystem and free space are separate Windows queries.
            if v.system && v.fs.is_ok() {
                s.find(Finding::new(Level::Unknown, tf("The free space on the Windows drive ({0}) could not be read.", vec![raw(v.root.clone())])));
            }
            continue;
        };
        let low = free < 20 * GB || free * 10 < size;
        if v.system && low {
            s.find(Finding::new(Level::Warn, tf("Only {0} free on the Windows drive ({1}). Windows needs about 20 GB free to update.", vec![Txt::Bytes(free), raw(v.root.clone())])).fix(Fix::FreeSpace));
        } else if !v.system && size > 0 && free * 10 < size {
            s.find(Finding::new(Level::Info, tf("Drive {0} is nearly full ({1} free).", vec![raw(v.root.clone()), Txt::Bytes(free)])));
        }
    }
    s.groups.push(vg);
    // The command line has no admin check, so no row about one (NotAvailable).
    if disks.iter().any(needs_admin) && *admin != Admin::NotAvailable {
        let mut ag = Group::new(t("Admin check"));
        ag.add(t("Disk health (admin)"), match admin {
            Admin::NotRun | Admin::NotAvailable => t("not run: press Check disk health"),
            Admin::Running | Admin::Partial(_) => t("running"),
            Admin::Declined => t("not done: administrator rights were declined"),
            Admin::Failed(e) => tf("failed: {0}", vec![raw(e.clone())]),
            Admin::Done { whole: true, .. } => t("done"),
            Admin::Done { whole: false, .. } => t("ended early: what arrived is shown"),
        });
        s.groups.push(ag);
    }
    s.summary = if summary_disks.is_empty() {
        t("No disk found.")
    } else if healthy > 0 && healthy == disks.iter().filter(|d| disk_health(d, &raw(""), admin).is_some_and(|h| h.level != Level::Info)).count() {
        tf("{0}: healthy.", vec![Txt::Join(summary_disks.clone(), ", ")])
    } else {
        Txt::Join(summary_disks.clone(), ", ")
    };
    s.value = match system {
        Some(v) => match v.free {
            Some(f) => tf("{0} free", vec![Txt::Bytes(f)]),
            None => raw(""),
        },
        None => raw(""),
    };
    s
}
