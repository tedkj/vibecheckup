//! Signs of a backup: OneDrive folder backup (an account with `UserFolder`, and Desktop,
//! Documents or Pictures inside it), File History (its configuration file, its target and the
//! `fhsvc` service), Windows 7's Backup and Restore. Windows 11's Windows Backup app backs up
//! through OneDrive, so the OneDrive check covers it. Other backup software is not detected.

use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OneDrive {
    pub account: String,
    pub email: String,
    pub folder: PathBuf,
    /// Desktop, Documents, Pictures: each inside this account's folder.
    pub desktop: bool,
    pub documents: bool,
    pub pictures: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileHistory {
    pub configured: bool,
    /// Whether it is set up is not known (`configured` is then false): Config1.xml is there but
    /// could not be opened or read in full (RIB-4), it is larger than any File History writes
    /// (over `FH_CONFIG_MAX`), or the local app data folder it lives in is not known (RSA-6).
    pub unknown: bool,
    pub target: Option<String>,
    /// The fhsvc service: Some(running).
    pub service_running: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupRead {
    pub onedrive: Result<Vec<OneDrive>, u32>,
    pub file_history: FileHistory,
    pub windows7: Result<bool, u32>,
}

/// `inner` lies inside `outer` (compared without case, by whole path components).
pub fn inside(inner: &Path, outer: &Path) -> bool {
    if outer.as_os_str().is_empty() {
        return false;
    }
    let lower = |p: &Path| p.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>();
    let (i, o) = (lower(inner), lower(outer));
    i.len() > o.len() && i[..o.len()] == o[..]
}

/// File History's target name out of Config1.xml (`<TargetName>` in its target section), when
/// present.
pub fn fh_target(xml: &str) -> Option<String> {
    let i = xml.find("<TargetName>")?;
    let rest = &xml[i + "<TargetName>".len()..];
    let e = rest.find("</TargetName>")?;
    let v = crate::text::clean_max(&rest[..e], 120);
    (!v.is_empty()).then_some(v)
}

impl BackupRead {
    /// Any sign at all.
    pub fn any(&self) -> bool {
        let od = self.onedrive.as_ref().is_ok_and(|v| v.iter().any(|a| a.desktop || a.documents || a.pictures));
        od || self.file_history.configured || matches!(self.windows7, Ok(true))
    }

    /// The signs could not all be read.
    pub fn partly_unknown(&self) -> bool {
        self.onedrive.is_err() || self.windows7.is_err() || self.file_history.unknown
    }
}

/// The largest Config1.xml read (IN-VibeCheckup-1): File History writes a few KiB.
pub const FH_CONFIG_MAX: u64 = 1024 * 1024;

/// File History's configuration file at `path` (user-writable), read at most FH_CONFIG_MAX
/// bytes and one more: missing (NotFound, the file or its folder) is not set up; any other
/// open or read error (denied, a sharing violation, a failed read) and a larger file are
/// unknown (RIB-4), and so is no path at all (the local app data folder not known: nothing was
/// looked at, RSA-6); else set up with its target. The service state is not read here.
pub fn file_history_at(path: Option<&Path>) -> FileHistory {
    use std::io::Read;
    let unknown = FileHistory { unknown: true, ..FileHistory::default() };
    let Some(path) = path else {
        return unknown;
    };
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return FileHistory::default(),
        Err(_) => return unknown,
    };
    let mut b = Vec::new();
    if f.take(FH_CONFIG_MAX + 1).read_to_end(&mut b).is_err() {
        return unknown;
    }
    if b.len() as u64 > FH_CONFIG_MAX {
        return unknown;
    }
    // Config1.xml is UTF-16 with a byte-order mark, or UTF-8.
    let s = if b.starts_with(&[0xFF, 0xFE]) { String::from_utf16_lossy(&b[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>()) } else { String::from_utf8_lossy(&b).into_owned() };
    FileHistory { configured: true, target: fh_target(&s), ..FileHistory::default() }
}

#[cfg(windows)]
pub fn read() -> BackupRead {
    use crate::win::{reg_key_exists, reg_str, reg_subkeys};
    use crate::win::Root::{Cu as HKEY_CURRENT_USER, Lm as HKEY_LOCAL_MACHINE};
    use windows_sys::Win32::UI::Shell::{FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Pictures};
    let accounts = r"Software\Microsoft\OneDrive\Accounts";
    let onedrive = reg_subkeys(HKEY_CURRENT_USER, accounts, 16).map(|keys| {
        let (desk, docs, pics) = (crate::host::known_folder(&FOLDERID_Desktop), crate::host::known_folder(&FOLDERID_Documents), crate::host::known_folder(&FOLDERID_Pictures));
        keys.into_iter()
            .filter_map(|k| {
                let key = format!(r"{accounts}\{k}");
                let folder = reg_str(HKEY_CURRENT_USER, &key, "UserFolder").ok().flatten().filter(|f| !f.is_empty())?;
                let email = reg_str(HKEY_CURRENT_USER, &key, "UserEmail").ok().flatten().unwrap_or_default();
                let folder = PathBuf::from(folder);
                let has = |p: &Option<PathBuf>| p.as_ref().is_some_and(|p| inside(p, &folder));
                Some(OneDrive { account: k, email: crate::text::clean_max(&email, 80), desktop: has(&desk), documents: has(&docs), pictures: has(&pics), folder })
            })
            .collect()
    });
    let cfg = crate::host::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData).map(|d| d.join(r"Microsoft\Windows\FileHistory\Configuration\Config1.xml"));
    let file_history = FileHistory { service_running: service_running("fhsvc"), ..file_history_at(cfg.as_deref()) };
    BackupRead { onedrive, file_history, windows7: reg_key_exists(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsBackup\ScheduleParams") }
}

/// A service's state, asked with query rights only.
#[cfg(windows)]
pub fn service_running(name: &str) -> Option<bool> {
    use windows_sys::Win32::System::Services::*;
    // SAFETY: connect only; closed below.
    let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
    if scm.is_null() {
        return None;
    }
    let w = crate::win::wide(name);
    // SAFETY: a NUL-terminated name; query rights only; closed below.
    let svc = unsafe { OpenServiceW(scm, w.as_ptr(), SERVICE_QUERY_STATUS) };
    let r = if svc.is_null() {
        None
    } else {
        let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: an out struct.
        let ok = unsafe { QueryServiceStatus(svc, &mut st) } != 0;
        unsafe { CloseServiceHandle(svc) };
        ok.then_some(st.dwCurrentState == SERVICE_RUNNING)
    };
    unsafe { CloseServiceHandle(scm) };
    r
}
