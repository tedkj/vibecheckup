//! The Protection section: BitLocker per fixed volume (`bitlocker`), signs of a backup
//! (`backup`), and Windows Security's own word on the antivirus
//! (`WscGetSecurityProviderHealth`: good, or "needs attention"; no product detection).

use crate::backup::BackupRead;
use crate::bitlocker::{Protection, VolumeLock, protection};
use crate::say::{Personal, Txt, int, private, raw, t, tf};
use crate::section::{Finding, Fix, Group, Level, Sec, Section};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Antivirus {
    Good,
    NeedsAttention,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtectionRead {
    /// Every fixed volume's state; None: Windows does not know the property (no BitLocker here).
    pub bitlocker: Result<Option<Vec<VolumeLock>>, String>,
    pub backup: BackupRead,
    pub antivirus: Antivirus,
}

#[cfg(windows)]
pub fn read() -> ProtectionRead {
    read_with(false)
}

/// `read`, for the window (`judged` false) or for the command line (`judged` true: File History's
/// Config1.xml is judged by the path guard and read through its capped reader, `backup::read_with`;
/// BitLocker through the shell only with the local app data folder on this PC).
#[cfg(windows)]
pub fn read_with(judged: bool) -> ProtectionRead {
    // The command line asks the shell for BitLocker only when the local app data folder (where
    // the shell keeps, and makes, its caches) is a folder on this PC (`bitlocker::read_judged`).
    let bitlocker = if judged { crate::bitlocker::read_judged() } else { crate::bitlocker::read() };
    ProtectionRead { bitlocker, backup: crate::backup::read_with(judged), antivirus: antivirus() }
}

#[cfg(windows)]
fn antivirus() -> Antivirus {
    use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
    type Health = unsafe extern "system" fn(u32, *mut i32) -> i32;
    let Some(lib) = crate::win::Library::system32("wscapi.dll") else { return Antivirus::Unknown };
    let Some(p) = lib.proc("WscGetSecurityProviderHealth") else { return Antivirus::Unknown };
    // SAFETY: the documented signature.
    let f: Health = unsafe { std::mem::transmute(p) };
    // SAFETY: COM on this thread for the call, undone below.
    let co = unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) } >= 0;
    let mut h = -1i32;
    // SAFETY: WSC_SECURITY_PROVIDER_ANTIVIRUS (4) and an out value.
    let hr = unsafe { f(4, &mut h) };
    if co {
        unsafe { CoUninitialize() };
    }
    match (hr >= 0, h) {
        (true, 0) => Antivirus::Good,
        (true, 1..=3) => Antivirus::NeedsAttention,
        _ => Antivirus::Unknown,
    }
}

pub fn eval(r: &ProtectionRead) -> Section {
    let mut s = Section::new(Sec::Protection, t("Protection"));
    let mut lines: Vec<Txt> = Vec::new();
    // ---- BitLocker ----
    let mut g = Group::new(t("BitLocker"));
    let mut encrypted: Vec<String> = Vec::new();
    let mut waiting = false;
    // A volume (or BitLocker as a whole) that could not be read: never "not encrypted".
    let mut unread = false;
    match &r.bitlocker {
        Ok(None) => {
            g.add(t("BitLocker"), t("this Windows cannot encrypt"));
        }
        Ok(Some(vols)) => {
            for v in vols {
                let words = match &v.value {
                    Err(e) => {
                        unread = true;
                        s.find(Finding::new(Level::Unknown, tf("Whether {0} is encrypted could not be read.", vec![raw(v.root.clone())])));
                        tf("could not be read ({0})", vec![raw(e.clone())])
                    }
                    Ok(None) => t("no BitLocker state"),
                    Ok(Some(n)) => {
                        let p = protection(*n);
                        // Waiting for activation holds encrypted data but no key protector yet,
                        // so there is no recovery key to keep: its own warning below instead.
                        if p.encrypted() && p != Protection::WaitingForActivation {
                            encrypted.push(v.root.clone());
                        }
                        match p {
                            Protection::None => t("no BitLocker state"),
                            Protection::On => t("on"),
                            Protection::Off => t("off"),
                            Protection::Encrypting => t("encrypting"),
                            Protection::Decrypting => t("decrypting"),
                            Protection::Suspended => {
                                s.find(Finding::new(Level::Info, tf("BitLocker is paused on {0}: the disk is encrypted, but the key is not protected until it resumes.", vec![raw(v.root.clone())])));
                                t("on, paused")
                            }
                            Protection::Locked => t("locked"),
                            Protection::NotEncryptable => t("not encryptable (BitLocker cannot encrypt this volume)"),
                            Protection::WaitingForActivation => {
                                // VibeKey's words for the same state (its head line and note).
                                waiting = true;
                                s.find(Finding::new(Level::Warn, tf("{0} is encrypted, but not protected yet: Windows is waiting to finish setting it up (anyone with the disk can read it). Signing in with a Microsoft account backs the key up and turns protection on.", vec![raw(v.root.clone())])));
                                t("waiting for activation (encrypted, key not protected yet)")
                            }
                            Protection::Other(n) => {
                                unread = true;
                                s.find(Finding::new(Level::Unknown, tf("BitLocker on {0} says something VibeCheckup does not know (value {1}).", vec![raw(v.root.clone()), raw(n.to_string())])));
                                tf("unknown (value {0})", vec![raw(n.to_string())])
                            }
                        }
                    }
                };
                let raw_value = match &v.value {
                    Ok(Some(n)) => tf("{0} (value {1})", vec![words.clone(), raw(n.to_string())]),
                    _ => words,
                };
                g.mono(raw(v.root.clone()), raw_value);
            }
        }
        Err(e) => {
            unread = true;
            g.add(t("BitLocker"), tf("could not be read ({0})", vec![raw(e.clone())]));
            s.find(Finding::new(Level::Unknown, t("Whether the disks are encrypted could not be read.")));
        }
    }
    s.groups.push(g);
    if !encrypted.is_empty() {
        let roots = Txt::Join(encrypted.iter().map(|e| raw(e.clone())).collect(), ", ");
        lines.push(tf("{0} is encrypted.", vec![roots.clone()]));
        s.find(
            Finding::new(
                Level::Info,
                tf("{0} is encrypted. If the PC ever asks for the recovery key, you need it: make sure you know where it is (aka.ms/myrecoverykey).", vec![roots]),
            )
            .fix(Fix::RecoveryKey),
        );
    }
    // ---- backup ----
    let mut g = Group::new(t("Backup"));
    match &r.backup.onedrive {
        Ok(accts) if accts.is_empty() => {
            g.add(t("OneDrive"), t("not signed in"));
        }
        Ok(accts) => {
            for a in accts {
                let kfm: Vec<Txt> = [(a.desktop, t("Desktop")), (a.documents, t("Documents")), (a.pictures, t("Pictures"))].into_iter().filter(|x| x.0).map(|x| x.1).collect();
                let who = if a.email.is_empty() { raw(a.account.clone()) } else { private(Personal::Email, raw(a.email.clone())) };
                g.add(tf("OneDrive ({0})", vec![who]), if kfm.is_empty() { t("signed in; Desktop, Documents and Pictures are not backed up") } else { tf("backs up {0}", vec![Txt::Join(kfm, ", ")]) });
            }
        }
        Err(e) => {
            g.add(t("OneDrive"), tf("could not be read (error {0})", vec![int(*e)]));
        }
    }
    let fh = &r.backup.file_history;
    g.add(t("File History"), if let Some(word) = fh.refused {
        // The command line's route only: Config1.xml was not read (the guard's word).
        tf("not read ({0})", vec![raw(word)])
    } else if fh.unknown {
        t("unknown")
    } else if fh.configured {
        match &fh.target {
            Some(tg) => tf("set up, to {0}", vec![raw(tg.clone())]),
            None => t("set up"),
        }
    } else if fh.turned_off {
        t("set up, but turned off")
    } else {
        t("not set up")
    });
    g.add(t("File History service"), match fh.service_running {
        Some(true) => t("running"),
        Some(false) => t("not running"),
        None => t("unknown"),
    });
    g.add(t("Backup and Restore (Windows 7)"), match &r.backup.windows7 {
        Ok(true) => t("set up"),
        Ok(false) => t("not set up"),
        Err(e) => tf("could not be read (error {0})", vec![int(*e)]),
    });
    g.add(t("Other backup software"), t("not detected by VibeCheckup"));
    s.groups.push(g);
    if r.backup.any() {
        lines.push(t("A backup is set up."));
    } else if r.backup.partly_unknown() {
        s.find(Finding::new(Level::Unknown, t("Whether a backup is set up could not be read in full.")));
    } else {
        s.find(Finding::new(Level::Warn, t("We found no sign of a backup. If this disk dies, the files on it are gone.")).fix(Fix::SetUpBackup));
    }
    // ---- antivirus ----
    let mut g = Group::new(t("Antivirus"));
    g.add(t("Windows Security says"), match r.antivirus {
        Antivirus::Good => t("good"),
        Antivirus::NeedsAttention => t("needs attention"),
        Antivirus::Unknown => t("unknown"),
    });
    s.groups.push(g);
    match r.antivirus {
        Antivirus::Good => lines.push(t("The antivirus is on.")),
        Antivirus::NeedsAttention => s.find(Finding::new(Level::Warn, t("Windows Security says antivirus needs attention.")).fix(Fix::Antivirus)),
        Antivirus::Unknown => s.find(Finding::new(Level::Unknown, t("What Windows Security says about the antivirus could not be read."))),
    }
    s.summary = if lines.is_empty() { t("Protection") } else { Txt::Join(lines, " ") };
    s.value = if !encrypted.is_empty() {
        t("encrypted")
    } else if waiting {
        t("not protected yet")
    } else if unread {
        t("unknown")
    } else {
        t("not encrypted")
    };
    s
}
