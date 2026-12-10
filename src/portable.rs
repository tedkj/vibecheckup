//! Portable mode (the field-kit stick). Decided once at start, before any prefs are read: the app
//! is portable when a file named `portable` (exactly, any case, no extension; a folder of that
//! name does not count) sits next to the exe, or the exe's volume is removable: `GetDriveTypeW`
//! says `DRIVE_REMOVABLE`, or the volume's disk reports a USB, SD or MMC bus (USB SSD sticks call
//! themselves fixed). The exe's path is its final path (a subst letter or junction resolved).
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

/// The rule, pure: the marker wins, then a removable drive, then the bus.
pub fn decide(marker: bool, drive_type: u32, bus: Option<u8>) -> Option<Why> {
    const DRIVE_REMOVABLE: u32 = 2;
    if marker {
        Some(Why::Marker)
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
    let (drive_type, bus, read_only) = volume_facts(dir);
    match decide(has_marker(dir), drive_type, bus) {
        // A data folder that is a link is never written through: read-only, as a locked stick.
        Some(why) => Place::portable(dir, why, read_only || data_root_is_link(dir)),
        None => installed(),
    }
}

/// Whether `<dir>\VibeCheckup-data` is a link (a junction or a symbolic link). Anyone holding the
/// stick could plant one to send the settings into another folder, so the window then keeps
/// them in memory instead.
pub fn data_root_is_link(dir: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    std::fs::symlink_metadata(dir.join(DATA_DIR)).is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// The drive type, the bus type of the volume's disk, and whether the volume is write-protected,
/// for the volume holding `dir`. Queried with no access rights; anything unknown is "fixed, no
/// bus, writable" (the installed behaviour).
#[cfg(windows)]
fn volume_facts(dir: &Path) -> (u32, Option<u8>, bool) {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumeInformationW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW};
    let w = crate::host::wide_path(dir);
    let mut root = vec![0u16; 1024];
    // SAFETY: NUL-terminated input, a buffer and its length in units.
    if unsafe { GetVolumePathNameW(w.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
        return (0, None, false);
    }
    let root_len = root.iter().position(|&c| c == 0).unwrap_or(0);
    let root = &root[..=root_len];
    // SAFETY: a NUL-terminated root path.
    let drive_type = unsafe { GetDriveTypeW(root.as_ptr()) };
    let mut flags = 0u32;
    // SAFETY: a root path; only the flags are asked for.
    let read_only = unsafe { GetVolumeInformationW(root.as_ptr(), std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), &mut flags, std::ptr::null_mut(), 0) } != 0
        && flags & 0x0008_0000 /* FILE_READ_ONLY_VOLUME */ != 0;
    // The volume's device: `\\?\Volume{…}` (no trailing backslash) opened with no access.
    let mut vol = vec![0u16; 64];
    // SAFETY: a NUL-terminated root, a 50+ unit buffer as the call asks.
    let bus = if unsafe { GetVolumeNameForVolumeMountPointW(root.as_ptr(), vol.as_mut_ptr(), vol.len() as u32) } != 0 {
        let n = vol.iter().position(|&c| c == 0).unwrap_or(0);
        let dev = if n > 0 && vol[n - 1] == b'\\' as u16 { &vol[..n - 1] } else { &vol[..n] };
        crate::win::open_device(dev, 0).ok().and_then(|h| crate::disks::device_descriptor(&h).ok()).map(|d| d.bus)
    } else {
        None
    };
    (drive_type, bus, read_only)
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
