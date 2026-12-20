//! The Windows section: edition (from `EditionID`, never `ProductName`), version and build,
//! support status (`lifecycle`), activation (`SLIsGenuineLocal`), the last updates (`updates`),
//! a restart waiting to finish updates, and how many programs start with Windows (`hints`).

use crate::lifecycle::{self, Os};
use crate::say::{Stamp, Txt, Ymd, int, raw, t, tf};
use crate::section::{Finding, Fix, Group, Level, Sec, Section};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Activation {
    Activated,
    NotActivated,
    Tampered,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WindowsRead {
    pub os: Os,
    pub product_name: Option<String>,
    pub ubr: Option<u32>,
    /// The last feature update (Unix seconds).
    pub install_date: Option<i64>,
    pub activation: Activation,
    /// RebootRequired / RebootPending keys (Err: could not be asked).
    pub reboot_required: Result<bool, u32>,
    pub reboot_pending: Result<bool, u32>,
    /// Entries in PendingFileRenameOperations (details only).
    pub rename_ops: Option<usize>,
    pub updates: crate::updates::UpdatesRead,
    pub startup: crate::hints::StartupRead,
}

#[cfg(windows)]
pub fn read() -> WindowsRead {
    read_with(false)
}

/// `read`, for the window (`judged` false) or for the command line (`judged` true: the startup
/// folders are judged by the path guard before they are listed, `hints::read_with`).
#[cfg(windows)]
pub fn read_with(judged: bool) -> WindowsRead {
    use crate::win::{reg_key_exists, reg_raw, reg_str, reg_u32};
    use crate::win::Root::Lm as LM;
    let cv = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let s = |v: &str| reg_str(LM, cv, v).ok().flatten().map(|x| crate::text::clean_max(&x, 80));
    let os = Os { edition_id: s("EditionID"), display_version: s("DisplayVersion"), release_id: s("ReleaseId"), build: s("CurrentBuildNumber").and_then(|b| b.parse().ok()) };
    let rename_ops = reg_raw(LM, r"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations")
        .ok()
        .flatten()
        .map(|(_, b)| rename_ops(&b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()));
    WindowsRead {
        os,
        product_name: s("ProductName"),
        ubr: reg_u32(LM, cv, "UBR").ok().flatten(),
        install_date: reg_u32(LM, cv, "InstallDate").ok().flatten().map(i64::from),
        activation: activation(),
        reboot_required: reg_key_exists(LM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"),
        reboot_pending: reg_key_exists(LM, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"),
        rename_ops,
        updates: crate::updates::read(),
        startup: crate::hints::read_with(judged),
    }
}

/// How many operations PendingFileRenameOperations holds: source and destination pairs, where a
/// delete's destination is empty, so the empty strings count; the list ends at an empty source.
pub fn rename_ops(units: &[u16]) -> usize {
    let parts: Vec<&[u16]> = units.split(|&c| c == 0).collect();
    parts.chunks(2).take_while(|p| !p[0].is_empty()).count()
}

/// `SLIsGenuineLocal` for Windows' application id (slwga.dll from System32: its home, not slc.dll).
#[cfg(windows)]
fn activation() -> Activation {
    match activation_raw() {
        Some((hr, state)) if hr >= 0 => match state {
            0 => Activation::Activated,
            1 => Activation::NotActivated,
            2 => Activation::Tampered,
            _ => Activation::Unknown, // 3: offline, or anything newer
        },
        _ => Activation::Unknown,
    }
}

/// SLIsGenuineLocal's HRESULT and state (None: slwga.dll or the export is missing).
#[cfg(windows)]
pub fn activation_raw() -> Option<(i32, i32)> {
    type IsGenuine = unsafe extern "system" fn(*const windows_sys::core::GUID, *mut i32, *mut std::ffi::c_void) -> i32;
    const WINDOWS_SLID: windows_sys::core::GUID = windows_sys::core::GUID::from_u128(0x55c92734_d682_4d71_983e_d6ec3f16059f);
    let lib = crate::win::Library::system32("slwga.dll")?;
    let p = lib.proc("SLIsGenuineLocal")?;
    // SAFETY: the documented signature.
    let f: IsGenuine = unsafe { std::mem::transmute(p) };
    let mut state = -1i32;
    // SAFETY: the id, an out value, no UI options.
    let hr = unsafe { f(&WINDOWS_SLID, &mut state, std::ptr::null_mut()) };
    Some((hr, state))
}

pub fn eval(r: &WindowsRead, today: Ymd, now: i64, local: &dyn Fn(i64) -> Stamp) -> Section {
    let table = lifecycle::table();
    let edition = r.os.edition_id.as_deref().map(|id| lifecycle::edition(id).map(|e| e.0.to_string()).unwrap_or_else(|| id.to_string()));
    let windows = r.os.windows();
    let name = match (windows, &edition, r.os.version_key()) {
        (Some(w), Some(e), Some(v)) if !v.starts_with("lts") => tf("Windows {0} {1} {2}", vec![raw(w.to_string()), raw(e.clone()), raw(v)]),
        (Some(w), Some(e), _) => tf("Windows {0} {1}", vec![raw(w.to_string()), raw(e.clone())]),
        (Some(w), None, _) => tf("Windows {0}", vec![raw(w.to_string())]),
        _ => t("Windows (version unknown)"),
    };
    let mut s = Section::new(Sec::Windows, name.clone());
    s.value = match (r.os.build, r.ubr) {
        (Some(b), Some(u)) => raw(format!("{b}.{u}")),
        (Some(b), None) => raw(b.to_string()),
        _ => raw(""),
    };
    let mut g = Group::new(t("Windows"));
    g.add(t("Edition"), edition.clone().map(raw).unwrap_or_else(|| t("unknown")));
    if let Some(id) = &r.os.edition_id {
        g.mono(t("EditionID"), raw(id.clone()));
    }
    g.mono(t("Version"), r.os.display_version.clone().or(r.os.release_id.clone()).map(raw).unwrap_or_else(|| t("unknown")));
    g.mono(t("Build"), s.value.clone());
    if let Some(p) = &r.product_name {
        g.add(t("Product name in the registry"), raw(p.clone()));
    }
    if let Some(d) = r.install_date {
        g.mono(t("Installed (last feature update)"), Txt::Date(local(d).date));
    }
    let support = lifecycle::support(&r.os, &table, today);
    g.add(t("Support"), support.say.clone());
    g.mono(t("Support table checked"), table.checked.map(Txt::Date).unwrap_or_else(|| t("unknown")));
    g.add(t("Activation"), match r.activation {
        Activation::Activated => t("activated"),
        Activation::NotActivated => t("not activated"),
        Activation::Tampered => t("tampered"),
        Activation::Unknown => t("unknown"),
    });
    let restart = matches!(r.reboot_required, Ok(true)) || matches!(r.reboot_pending, Ok(true));
    g.add(t("Restart waiting"), match (&r.reboot_required, &r.reboot_pending) {
        (Ok(a), Ok(b)) => if *a || *b { t("yes") } else { t("no") },
        _ if restart => t("yes"),
        _ => t("unknown"),
    });
    if let Some(n) = r.rename_ops {
        g.mono(t("Files to replace at the next restart"), int(n as u32));
    }
    let startup = crate::hints::count(&r.startup);
    // A place that could not be read makes the count a lower bound, never an exact number.
    g.mono(t("Programs that start with Windows"), if r.startup.unreadable > 0 { tf("at least {0}", vec![int(startup as u32)]) } else { int(startup as u32) });
    s.groups.push(g);
    // Findings, most important first.
    if support.level != Level::Ok {
        s.find(support.clone());
    }
    match r.activation {
        Activation::Activated => {}
        Activation::NotActivated => s.find(Finding::new(Level::Warn, t("Windows is not activated.")).fix(Fix::Activate)),
        Activation::Tampered => s.find(Finding::new(Level::Warn, t("Windows reports that its activation has been tampered with.")).fix(Fix::Activate)),
        Activation::Unknown => s.find(Finding::new(Level::Unknown, t("Whether Windows is activated could not be read."))),
    }
    if restart {
        s.find(Finding::new(Level::Warn, t("A restart is waiting to finish updates.")).fix(Fix::Restart));
    } else if r.reboot_required.is_err() && r.reboot_pending.is_err() {
        s.find(Finding::new(Level::Unknown, t("Whether a restart is waiting could not be read.")));
    }
    let (uf, ug) = crate::updates::eval(&r.updates, now, local);
    for f in uf {
        if f.level != Level::Ok {
            s.find(f);
        }
    }
    s.groups.push(ug);
    if startup > crate::hints::MANY {
        s.find(Finding::new(Level::Info, tf("Many programs start with Windows ({0}). VibeBoot lists them.", vec![int(startup as u32)])).fix(Fix::FewerStartup));
    }
    // The command line's route only (the window's read never fills `refused`): a startup folder
    // the path guard refused was not looked at, said with the guard's word.
    for (p, word) in &r.startup.refused {
        let say = if *p == crate::hints::Place::CommonFolder {
            "The startup folder for all users was not looked at ({0}), so the programs in it are not counted."
        } else {
            "Your startup folder was not looked at ({0}), so the programs in it are not counted."
        };
        s.find(Finding::new(Level::Info, tf(say, vec![raw(*word)])));
    }
    // A place that could not be read (a Run key, or a startup folder the listing failed on; the
    // refused folders are said above): a hint, as they are.
    if r.startup.unreadable as usize > r.startup.refused.len() {
        s.find(Finding::new(Level::Info, t("A place programs start from could not be read, so the programs in it are not counted.")));
    }
    // The plain line when all is well: the name and its support date.
    if support.level == Level::Ok {
        s.summary = support.say;
    }
    s
}
