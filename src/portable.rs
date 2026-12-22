//! Portable mode (the field-kit stick). Decided once at start, before any prefs are read: the app
//! is portable when a file named `portable` (exactly, any case, no extension; a folder of that
//! name does not count) sits next to the exe, or the exe's volume is removable: `GetDriveTypeW`
//! says `DRIVE_REMOVABLE`, or the volume's disk reports a USB, SD or MMC bus (USB SSD sticks call
//! themselves fixed). The exe's path is its final path (a subst letter or junction resolved).
//! The PC's own disk is never a stick: the volume that holds the Windows folder, or this user's
//! Local AppData folder, is not removable whatever its drive type or bus says (a laptop's
//! built-in eMMC storage, Windows started from a USB disk), so a copy there is portable only
//! with the `portable` file. The window and the command line ask the same function.
//!
//! Portable: settings in `<exe folder>\VibeCheckup-data\config\`, local state in
//! `<exe folder>\VibeCheckup-data\local\`, created on the first write; nothing goes to the
//! profile or the registry. A write-protected volume keeps the settings in memory.

use crate::host::Paths;
use std::path::{Path, PathBuf};

/// The data folder beside the exe.
pub const DATA_DIR: &str = "VibeCheckup-data";

/// Why the app is portable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// A file named `portable` beside the exe.
    Marker,
    /// Windows calls the drive removable.
    Removable,
    /// The drive's disk sits on a USB, SD or MMC bus (its bus type).
    Bus(u8),
}

/// Where the app keeps its things, as decided at start.
#[derive(Clone, Debug)]
pub struct Place {
    pub portable: Option<Why>,
    /// The volume is write-protected, or the data folder is a link: settings stay in memory
    /// (portable only).
    pub read_only: bool,
    pub paths: Paths,
    /// The data folder (portable only): what the Portable chip's tooltip shows.
    pub data_dir: Option<PathBuf>,
}

impl Place {
    /// The installed app's place: the profile's folders.
    pub fn installed() -> Place {
        Place { portable: None, read_only: false, paths: crate::host::paths(), data_dir: None }
    }

    /// The portable place beside `exe_dir`.
    pub fn portable(exe_dir: &Path, why: Why, read_only: bool) -> Place {
        let data = exe_dir.join(DATA_DIR);
        Place { portable: Some(why), read_only, paths: Paths { config: data.join("config"), local_data: data.join("local") }, data_dir: Some(data) }
    }
}

/// Bus types that make a fixed-looking drive a stick (STORAGE_BUS_TYPE).
pub const BUS_USB: u8 = 0x07;
pub const BUS_SD: u8 = 0x0C;
pub const BUS_MMC: u8 = 0x0D;

/// The rule, pure: the marker wins; then the PC's own volume (`pc_own`, `is_pc_volume`) is never
/// a stick, whatever its drive type or bus says; then a removable drive, then the bus.
pub fn decide(marker: bool, pc_own: bool, drive_type: u32, bus: Option<u8>) -> Option<Why> {
    const DRIVE_REMOVABLE: u32 = 2;
    if marker {
        Some(Why::Marker)
    } else if pc_own {
        None
    } else if drive_type == DRIVE_REMOVABLE {
        Some(Why::Removable)
    } else {
        bus.filter(|b| matches!(*b, BUS_USB | BUS_SD | BUS_MMC)).map(Why::Bus)
    }
}

/// A file (not a folder) named `portable` in `dir`, any case, no extension. Looked up by its
/// verbatim name, so `portable.` or `portable ` (other names on disk) do not count.
pub fn has_marker(dir: &Path) -> bool {
    let mut p = std::ffi::OsString::from(r"\\?\");
    let d = dir.as_os_str();
    // A path that is already verbatim, or a UNC path, as it is.
    let s = d.to_string_lossy();
    let full = if s.starts_with(r"\\") {
        dir.join("portable")
    } else {
        p.push(d);
        PathBuf::from(p).join("portable")
    };
    std::fs::symlink_metadata(&full).is_ok_and(|m| m.is_file())
}

/// The place for this process: decided from the exe's final path.
#[cfg(windows)]
pub fn place() -> Place {
    let Some(exe) = crate::helper::launch_path() else { return Place::installed() };
    place_of(&crate::host::path_from_wide(&exe))
}

/// The place for an exe at `exe` (its final path).
#[cfg(windows)]
pub fn place_of(exe: &Path) -> Place {
    place_of_with(exe, crate::host::paths)
}

/// `place_of` with the profile's folders fetched by `profile` when the app is not portable (the
/// window: `host::paths`; the command line: `host::paths_unverified`, which opens nothing).
#[cfg(windows)]
pub fn place_of_with(exe: &Path, profile: fn() -> Paths) -> Place {
    let installed = || Place { portable: None, read_only: false, paths: profile(), data_dir: None };
    let Some(dir) = exe.parent() else { return installed() };
    let (drive_type, bus, read_only, pc_own) = volume_facts(dir);
    match decide(has_marker(dir), pc_own, drive_type, bus) {
        // A data folder that is a link is never written through: read-only, as a locked stick.
        Some(why) => Place::portable(dir, why, read_only || data_root_is_link(dir)),
        None => installed(),
    }
}

/// Whether `<dir>\VibeCheckup-data`, or `config` or `local` right under it, is a link (a junction
/// or a symbolic link; a folder OneDrive keeps is not one). Anyone holding the stick could plant one to send the settings into
/// another folder, so the window then keeps them in memory instead, and the command line reads
/// nothing there (`data_link`). Checked at start only.
pub fn data_root_is_link(dir: &Path) -> bool {
    data_link(dir).is_some()
}

/// The link `data_root_is_link` found: `<dir>\VibeCheckup-data` itself, or `config` or `local`
/// right under it. None when all three are folders or missing.
pub fn data_link(dir: &Path) -> Option<PathBuf> {
    let data = dir.join(DATA_DIR);
    // `is_symlink` is true for symbolic links and junctions alike, and false for a folder that only
    // carries another program's mark, such as one OneDrive keeps.
    [data.clone(), data.join("config"), data.join("local")].into_iter().find(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()))
}

/// The volume's own name (`\\?\Volume{...}\`, without the NUL) for a NUL-terminated root: the
/// same volume has the same name by whatever letter or folder it is reached.
#[cfg(windows)]
fn volume_name(root: &[u16]) -> Option<Vec<u16>> {
    let mut name = vec![0u16; 64];
    // SAFETY: a NUL-terminated root, a 50+ unit buffer as the call asks.
    if unsafe { windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW(root.as_ptr(), name.as_mut_ptr(), name.len() as u32) } == 0 {
        return None;
    }
    let n = name.iter().position(|&c| c == 0)?;
    name.truncate(n);
    (n > 0).then_some(name)
}

/// The volume root (`C:\`, or a folder a volume is mounted in) a path is on, NUL-terminated.
#[cfg(windows)]
fn volume_root(path: &Path) -> Option<Vec<u16>> {
    let w = crate::host::wide_path(path);
    let mut root = vec![0u16; 1024];
    // SAFETY: NUL-terminated input, a buffer and its length in units.
    if unsafe { windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW(w.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
        return None;
    }
    let n = root.iter().position(|&c| c == 0).unwrap_or(0);
    root.truncate(n + 1);
    Some(root)
}

/// The names of the PC's own volumes: the one with the Windows folder and the one with this
/// user's Local AppData folder, read once. A name that cannot be read is None. A Local AppData
/// kept on a server (a share, or a mapped network drive) is not asked about: nothing here
/// contacts a server.
#[cfg(windows)]
fn pc_volumes() -> &'static [Option<Vec<u16>>] {
    static OWN: std::sync::OnceLock<Vec<Option<Vec<u16>>>> = std::sync::OnceLock::new();
    OWN.get_or_init(|| {
        let local = crate::host::known_folder_unverified(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData).filter(|p| on_a_local_letter(p));
        [crate::host::windows_dir(false), local].iter().map(|p| p.as_deref().and_then(volume_root).and_then(|r| volume_name(&r))).collect()
    })
}

/// A path that starts with a drive letter Windows does not call a network drive.
#[cfg(windows)]
fn on_a_local_letter(p: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let u: Vec<u16> = p.as_os_str().encode_wide().take(3).collect();
    if u.len() < 3 || !(u[0] < 128 && (u[0] as u8).is_ascii_alphabetic()) || u[1] != b':' as u16 || u[2] != b'\\' as u16 {
        return false;
    }
    let root = [u[0], u[1], u[2], 0];
    // SAFETY: a NUL-terminated drive root. DRIVE_REMOTE is told from this PC's own table.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) != 4 }
}

/// Whether a volume is one of the PC's own, by name, pure. The PC's own disk is never a stick,
/// whatever its drive type or bus says: a laptop's built-in eMMC storage reports the bus of a
/// card, and Windows started from a USB disk reports USB. A name that could not be read matches
/// nothing.
pub fn is_pc_volume(volume: Option<&[u16]>, pc: &[Option<Vec<u16>>]) -> bool {
    let same = |a: &[u16], b: &[u16]| a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x == y || (*x < 128 && *y < 128 && (*x as u8).eq_ignore_ascii_case(&(*y as u8))));
    volume.is_some_and(|v| !v.is_empty() && pc.iter().flatten().any(|own| same(v, own)))
}

/// The drive type, the bus type of the volume's disk, whether the volume is write-protected, and
/// whether it is one of the PC's own volumes (`is_pc_volume`, asked before the drive type and the
/// bus count), for the volume holding `dir`. Queried with no access rights; anything unknown is
/// "fixed, no bus, writable, not the PC's own" (the installed behaviour).
#[cfg(windows)]
fn volume_facts(dir: &Path) -> (u32, Option<u8>, bool, bool) {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW};
    let Some(root) = volume_root(dir) else { return (0, None, false, false) };
    let name = volume_name(&root);
    let pc_own = is_pc_volume(name.as_deref(), pc_volumes());
    // SAFETY: a NUL-terminated root path.
    let drive_type = unsafe { GetDriveTypeW(root.as_ptr()) };
    let mut flags = 0u32;
    // SAFETY: a root path; only the flags are asked for.
    let read_only = unsafe { GetVolumeInformationW(root.as_ptr(), std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), &mut flags, std::ptr::null_mut(), 0) } != 0
        && flags & 0x0008_0000 /* FILE_READ_ONLY_VOLUME */ != 0;
    // The volume's device: `\\?\Volume{…}` (no trailing backslash) opened with no access. The
    // PC's own volume is not asked: its bus decides nothing.
    let bus = match &name {
        Some(vol) if !pc_own => {
            let dev = vol.strip_suffix(&[b'\\' as u16]).unwrap_or(vol.as_slice());
            crate::win::open_device(dev, 0).ok().and_then(|h| crate::disks::device_descriptor(&h).ok()).map(|d| d.bus)
        }
        _ => None,
    };
    (drive_type, bus, read_only, pc_own)
}

/// The exe's final path: a junction, symbolic link or subst drive on the way resolved (the
/// `\\?\` prefix dropped again). The path as given when it cannot be resolved. About's install
/// check reads the exe and the uninstaller beside it by this path (the template's).
pub fn final_path(exe: &Path) -> PathBuf {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW, OPEN_EXISTING, VOLUME_NAME_DOS};
    let w = crate::host::wide_path(exe);
    // SAFETY: a NUL-terminated path; no access rights asked; closed below.
    let h = unsafe { CreateFileW(w.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return exe.to_path_buf();
    }
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: a buffer of the length given; the handle is open.
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(h) };
    if n == 0 || n >= buf.len() {
        return exe.to_path_buf();
    }
    strip_verbatim(&buf[..n])
}

/// `\\?\C:\x` as `C:\x`, `\\?\UNC\s\x` as `\\s\x`; other forms as they are.
pub fn strip_verbatim(units: &[u16]) -> PathBuf {
    let pre = |p: &str| p.encode_utf16().collect::<Vec<u16>>();
    if units.starts_with(&pre("\\\\?\\UNC\\")) {
        let mut v = pre("\\\\");
        v.extend_from_slice(&units[8..]);
        crate::host::path_from_wide(&v)
    } else if units.starts_with(&pre("\\\\?\\")) && units.get(5) == Some(&(b':' as u16)) {
        crate::host::path_from_wide(&units[4..])
    } else {
        crate::host::path_from_wide(units)
    }
}
