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
    /// A place that could not be read (never counted as none: the count says "at least", with a
    /// hint, `windows::eval`).
    pub unreadable: u32,
    /// The command line's route only (`read_with(true)`): a startup folder that was not looked at
    /// because the path guard refused it (a share, a symbolic link, a junction onto anything but
    /// a local drive, an odd name), with the guard's word. The window's route never fills it.
    pub refused: Vec<(Place, &'static str)>,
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
    read_with(false)
}

/// `read`, for the window (`judged` false: as it always was) or for the command line (`judged`
/// true: each startup folder judged by the path guard before it is listed, `judged_names`).
#[cfg(windows)]
pub fn read_with(judged: bool) -> StartupRead {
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
    // The command line's fetch opens nothing (KF_FLAG_DONT_VERIFY): a Startup folder redirected to
    // a share is judged by its text, never contacted to find its name.
    let folders = startup_folders(&|id| crate::host::known_folder_as(id, judged), &FOLDERID_Startup, &FOLDERID_CommonStartup);
    if judged {
        list_judged(&mut r, folders);
    } else {
        let named = startup_folders(&crate::host::known_folder_unverified, &FOLDERID_Startup, &FOLDERID_CommonStartup);
        list_folders(&mut r, folders, named);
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

/// The two startup folders' paths, fetched by `fetch` (the seam the tests fill).
fn startup_folders(fetch: &dyn Fn(&windows_sys::core::GUID) -> Option<std::path::PathBuf>, user: &windows_sys::core::GUID, common: &windows_sys::core::GUID) -> [(Place, Option<std::path::PathBuf>); 2] {
    [(Place::UserFolder, fetch(user)), (Place::CommonFolder, fetch(common))]
}

/// Whether a path is on a share (a mapped drive letter too) or on a drive letter that is not there
/// now, told from its text and this PC's own drive table: nothing is opened or contacted.
fn off_this_pc_now(p: &std::path::Path) -> bool {
    use std::path::{Component, Prefix};
    let Some(Component::Prefix(x)) = p.components().next() else { return false };
    match x.kind() {
        Prefix::UNC(..) | Prefix::VerbatimUNC(..) => true,
        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => {
            let root = crate::win::wide(&format!("{}:\\", d as char));
            // SAFETY: a NUL-terminated drive root. 1: no such drive now; 4: a network drive.
            matches!(unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) }, 1 | 4)
        }
        _ => false,
    }
}

/// The window's listing of the startup folders (as it always was: by name, whatever they are).
/// Windows gives no path for a folder it cannot reach, so `named` has the same two folders as the
/// user's settings name them: one that is missing because its share or drive is away is counted
/// unreadable; one missing on a drive that is there has nothing in it.
fn list_folders(r: &mut StartupRead, folders: [(Place, Option<std::path::PathBuf>); 2], named: [(Place, Option<std::path::PathBuf>); 2]) {
    for ((p, dir), (_, named)) in folders.into_iter().zip(named) {
        if let Some(dir) = dir {
            match std::fs::read_dir(&dir) {
                Ok(it) => {
                    for e in it.flatten().take(500) {
                        let n = e.file_name().to_string_lossy().into_owned();
                        if !n.eq_ignore_ascii_case("desktop.ini") {
                            r.entries.push((p, n));
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !off_this_pc_now(&dir) => {}
                Err(_) => r.unreadable += 1,
            }
        } else if named.is_some_and(|d| off_this_pc_now(&d)) {
            r.unreadable += 1;
        }
    }
}

/// The command line's listing of the startup folders (`judged_names`): one the guard refuses is
/// not looked at at all; it is counted unreadable and named in `refused` with the guard's word.
fn list_judged(r: &mut StartupRead, folders: [(Place, Option<std::path::PathBuf>); 2]) {
    for (p, dir) in folders {
        if let Some(dir) = dir {
            match judged_names(&dir, 500) {
                Ok(Some(names)) => r.entries.extend(names.into_iter().filter(|n| !n.eq_ignore_ascii_case("desktop.ini")).map(|n| (p, n))),
                Ok(None) => {}
                Err(word) => {
                    r.unreadable += 1;
                    r.refused.push((p, word));
                }
            }
        }
    }
}

// No server at all, for the command line's judged reads (the startup folders here, File
// History's Config1.xml, its own folders and the technician line): the guard's
// `cli_guard::NoServers`. A path on a share is refused by its text, before anything is opened or
// contacted (a drive letter mapped to a share passes the text and is refused by the guard's walk,
// which asks Windows' drive table, never the share).
use crate::cli_guard::NoServers;

/// The names in a startup folder, for the command line: the path judged by the path rule with no
/// server known (a share is refused by its text, never contacted), then walked from its drive down
/// by the guard (`walk`, nothing followed: a junction onto a folder of a local drive is judged and
/// read at its target; a symbolic link, a junction onto a share or anything else, an odd name, a
/// cloud placeholder or Windows' own error is refused), listed through the folder's handle (at
/// most `cap` names: nothing in it is opened) and let go at once. Ok(None): it is not there. Err:
/// the guard's word, and nothing was listed.
pub fn judged_names(dir: &std::path::Path, cap: usize) -> Result<Option<Vec<String>>, &'static str> {
    use crate::cli_guard as guard;
    let c = guard::check_path(dir, std::path::Path::new(""), &NoServers).map_err(|r| r.word())?;
    let mut walked = match guard::walk(&c, guard::WalkRules { junctions: true, ..guard::WalkRules::default() }) {
        Ok(w) => w,
        Err(guard::WalkRefusal::Missing { .. }) => return Ok(None),
        Err(r) => return Err(r.word()),
    };
    let listing = match walked.folder() {
        Some(held) if walked.is_folder() => guard::list_at(held, cap).map_err(|e| e.word()),
        _ => Err("not_a_folder"),
    };
    walked.release();
    Ok(Some(listing?.entries.into_iter().map(|e| e.name.to_string_lossy().into_owned()).collect()))
}

/// Whether `p` is a FOLDER that is there on this PC (`cli_guard::on_this_pc`, and it exists): the shell's
/// own caches go under the local app data folder, and Windows makes that folder tree when it is
/// missing, so a call that writes there is made only when this holds (`bitlocker::read_judged`).
pub fn folder_on_this_pc(p: &std::path::Path) -> bool {
    use crate::cli_guard as guard;
    let Ok(c) = guard::check_path(p, std::path::Path::new(""), &NoServers) else { return false };
    guard::walk(&c, guard::WalkRules { junctions: true, ..guard::WalkRules::default() }).is_ok_and(|w| w.is_folder())
}

/// Why a judged read (`judged_read`) read nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotRead {
    /// The path guard refused it (its word): a share, a symbolic link, a junction onto anything
    /// but a folder of a local drive, an odd name, a folder or device where the file should be.
    Refused(&'static str),
    /// Windows' own error, or larger than the cap.
    Unread,
}

/// A file read whole for the command line, by the same rule as a startup folder: the path judged
/// by the path rule with no server known, its FOLDER walked from the drive down by the guard
/// (`walk`, junctions judged: nothing followed, a mapped drive or a junction onto a share refused
/// before anything there is opened), the file opened as itself through that folder's handle and
/// read capped (`read_capped_at`: a link at the file is refused), the folder let go at once.
/// Ok(None): the file or a folder on its way is not there.
pub fn judged_read(path: &std::path::Path, cap: u64) -> Result<Option<Vec<u8>>, NotRead> {
    use crate::cli_guard::{self as guard, ReadRefusal as R, WalkRefusal as W};
    let c = guard::check_path(path, std::path::Path::new(""), &NoServers).map_err(|r| NotRead::Refused(r.word()))?;
    let (Some(folder), Some(name)) = (c.parent(), c.as_path().file_name()) else { return Err(NotRead::Refused("not_a_path")) };
    let mut walked = match guard::walk(&folder, guard::WalkRules { junctions: true, ..guard::WalkRules::default() }) {
        Ok(w) => w,
        Err(W::Missing { .. }) => return Ok(None),
        Err(W::Os(_) | W::Changed) => return Err(NotRead::Unread),
        Err(r) => return Err(NotRead::Refused(r.word())),
    };
    let read = match walked.folder() {
        Some(held) if walked.is_folder() => guard::read_capped_at(held, name, cap),
        _ => return Err(NotRead::Refused("not_a_folder")),
    };
    walked.release();
    match read {
        Ok(b) => Ok(Some(b)),
        Err(R::Missing) => Ok(None),
        Err(R::TooBig | R::Io(_)) => Err(NotRead::Unread),
        Err(e @ (R::Link | R::NotAFile | R::Device | R::Elsewhere)) => Err(NotRead::Refused(e.word())),
    }
}
