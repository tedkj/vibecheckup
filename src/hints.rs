//! Hints (not verdicts): how many programs start with Windows. HKCU and HKLM Run (with
//! WOW6432Node) and both startup folders, minus those turned off in Task Manager
//! (`Explorer\StartupApproved`: an odd first byte means disabled). VibeBoot lists them; this
//! only counts.

/// Where an entry comes from, and the StartupApproved list that can switch it off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    UserRun,
    MachineRun,
    MachineRun32,
    UserFolder,
    CommonFolder,
}

/// The entries found: (place, name), and the StartupApproved values: (place, name, first byte).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartupRead {
    pub entries: Vec<(Place, String)>,
    pub approved: Vec<(Place, String, u8)>,
    /// A place that could not be read (counted as unknown, never as none).
    pub unreadable: u32,
}

/// The entries that start, the disabled ones left out.
pub fn count(r: &StartupRead) -> usize {
    r.entries
        .iter()
        .filter(|(p, n)| !r.approved.iter().any(|(ap, an, b)| ap == p && an.eq_ignore_ascii_case(n) && b & 1 == 1))
        .count()
}

/// Over this many: "many programs start with Windows".
pub const MANY: usize = 15;

#[cfg(windows)]
pub fn read() -> StartupRead {
    use crate::win::{Root, reg_values};
    use crate::win::Root::{Cu as HKEY_CURRENT_USER, Lm as HKEY_LOCAL_MACHINE};
    use windows_sys::Win32::UI::Shell::{FOLDERID_CommonStartup, FOLDERID_Startup};
    let mut r = StartupRead::default();
    let run = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    let approved = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";
    let regs: [(Place, Root, String); 3] = [
        (Place::UserRun, HKEY_CURRENT_USER, run.to_string()),
        (Place::MachineRun, HKEY_LOCAL_MACHINE, run.to_string()),
        (Place::MachineRun32, HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run".to_string()),
    ];
    for (p, root, key) in regs {
        match reg_values(root, &key, 500) {
            Ok(v) => r.entries.extend(v.into_iter().filter(|(n, _, _)| !n.is_empty()).map(|(n, _, _)| (p, n))),
            Err(_) => r.unreadable += 1,
        }
    }
    for (p, id) in [(Place::UserFolder, &FOLDERID_Startup), (Place::CommonFolder, &FOLDERID_CommonStartup)] {
        if let Some(dir) = crate::host::known_folder(id) {
            match std::fs::read_dir(&dir) {
                Ok(it) => {
                    for e in it.flatten().take(500) {
                        let n = e.file_name().to_string_lossy().into_owned();
                        if !n.eq_ignore_ascii_case("desktop.ini") {
                            r.entries.push((p, n));
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => r.unreadable += 1,
            }
        }
    }
    let lists: [(Place, Root, &str); 5] = [
        (Place::UserRun, HKEY_CURRENT_USER, "Run"),
        (Place::MachineRun, HKEY_LOCAL_MACHINE, "Run"),
        (Place::MachineRun32, HKEY_LOCAL_MACHINE, "Run32"),
        (Place::UserFolder, HKEY_CURRENT_USER, "StartupFolder"),
        (Place::CommonFolder, HKEY_LOCAL_MACHINE, "StartupFolder"),
    ];
    for (p, root, sub) in lists {
        if let Ok(v) = reg_values(root, &format!(r"{approved}\{sub}"), 500) {
            r.approved.extend(v.into_iter().filter_map(|(n, _, d)| d.first().map(|b| (p, n, *b))));
        }
    }
    r
}
