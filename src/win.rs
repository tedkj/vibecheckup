//! Small, safe wrappers over the Win32 calls every reader shares: handles that close
//! themselves, device I/O controls into byte buffers (the parsers work on bytes, so they can be
//! tested on fixtures), device interfaces from SetupAPI, registry values and DLLs loaded from
//! System32 only.

use std::ffi::c_void;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE};

/// `s` as a NUL-terminated UTF-16 string.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// UTF-16 units up to the first NUL (or all), as text (lossy: only for showing).
pub fn from_wide(units: &[u16]) -> String {
    let n = units.iter().position(|&c| c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..n])
}

/// A handle that closes itself.
pub struct Handle(pub HANDLE);

impl Handle {
    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: a handle this wrapper owns, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

// SAFETY: kernel handles may be used from any thread.
unsafe impl Send for Handle {}

/// The last Win32 error.
pub fn last_error() -> u32 {
    // SAFETY: no arguments.
    unsafe { GetLastError() }
}

/// Opens a device (a disk, a volume, a battery) by path. `access` 0 asks for no rights at all:
/// enough for the queries that need none, and possible without admin rights.
pub fn open_device(path: &[u16], access: u32) -> Result<Handle, u32> {
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    let mut p: Vec<u16> = path.iter().copied().take_while(|&c| c != 0).collect();
    p.push(0);
    // SAFETY: a NUL-terminated path; the handle is owned by the returned wrapper.
    let h = unsafe { CreateFileW(p.as_ptr(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE { Err(last_error()) } else { Ok(Handle(h)) }
}

/// One device I/O control: `input` in, at most `out_len` bytes out. Ok(the bytes returned).
pub fn ioctl(h: &Handle, code: u32, input: &[u8], out_len: usize) -> Result<Vec<u8>, u32> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    // u64 words: the structures read out of the buffer need at most 8-byte alignment.
    let mut out = vec![0u64; out_len.div_ceil(8).max(1)];
    let mut got = 0u32;
    let inp: Vec<u64> = {
        let mut v = vec![0u64; input.len().div_ceil(8).max(1)];
        // SAFETY: `v` has room for `input`.
        unsafe { std::ptr::copy_nonoverlapping(input.as_ptr(), v.as_mut_ptr().cast::<u8>(), input.len()) };
        v
    };
    // SAFETY: input and output buffers of the sizes given; synchronous call.
    let ok = unsafe {
        DeviceIoControl(
            h.raw(),
            code,
            if input.is_empty() { std::ptr::null() } else { inp.as_ptr().cast::<c_void>() },
            input.len() as u32,
            if out_len == 0 { std::ptr::null_mut() } else { out.as_mut_ptr().cast::<c_void>() },
            out_len as u32,
            &mut got,
            std::ptr::null_mut(),
        )
    } != 0;
    if !ok {
        return Err(last_error());
    }
    // SAFETY: `out` holds at least `out_len` bytes; `got` is what the driver wrote.
    let bytes = unsafe { std::slice::from_raw_parts(out.as_ptr().cast::<u8>(), (got as usize).min(out_len)) };
    Ok(bytes.to_vec())
}

/// Device I/O in place: the same buffer goes in and comes back (pass-through requests).
pub fn ioctl_inout(h: &Handle, code: u32, buf: &mut [u8]) -> Result<usize, u32> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    let mut aligned = vec![0u64; buf.len().div_ceil(8).max(1)];
    // SAFETY: `aligned` has room for `buf`.
    unsafe { std::ptr::copy_nonoverlapping(buf.as_ptr(), aligned.as_mut_ptr().cast::<u8>(), buf.len()) };
    let mut got = 0u32;
    // SAFETY: one buffer in and out, of the size given; synchronous call.
    let ok = unsafe {
        DeviceIoControl(h.raw(), code, aligned.as_ptr().cast::<c_void>(), buf.len() as u32, aligned.as_mut_ptr().cast::<c_void>(), buf.len() as u32, &mut got, std::ptr::null_mut())
    } != 0;
    // SAFETY: `aligned` holds `buf.len()` bytes.
    unsafe { std::ptr::copy_nonoverlapping(aligned.as_ptr().cast::<u8>(), buf.as_mut_ptr(), buf.len()) };
    if ok { Ok(got as usize) } else { Err(last_error()) }
}

/// The device interface paths of a class (`GUID_DEVINTERFACE_DISK`, `GUID_DEVICE_BATTERY`),
/// present devices only, as UTF-16 units without the NUL. At most `max`.
pub fn interfaces(guid: &windows_sys::core::GUID, max: usize) -> Result<Vec<Vec<u16>>, u32> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;
    // SAFETY: a class GUID; the set is destroyed below.
    let set = unsafe { SetupDiGetClassDevsW(guid, std::ptr::null(), std::ptr::null_mut(), DIGCF_PRESENT | DIGCF_DEVICEINTERFACE) };
    if set == INVALID_HANDLE_VALUE as HDEVINFO {
        return Err(last_error());
    }
    let mut out = Vec::new();
    for i in 0..max as u32 {
        // SAFETY: a zeroed struct with its size set.
        let mut data: SP_DEVICE_INTERFACE_DATA = unsafe { std::mem::zeroed() };
        data.cbSize = size_of::<SP_DEVICE_INTERFACE_DATA>() as u32;
        if unsafe { SetupDiEnumDeviceInterfaces(set, std::ptr::null(), guid, i, &mut data) } == 0 {
            break;
        }
        let mut need = 0u32;
        // SAFETY: a size query.
        unsafe { SetupDiGetDeviceInterfaceDetailW(set, &data, std::ptr::null_mut(), 0, &mut need, std::ptr::null_mut()) };
        if !(8..=64 * 1024).contains(&need) {
            continue;
        }
        let mut buf = vec![0u64; (need as usize).div_ceil(8)];
        let detail = buf.as_mut_ptr() as *mut SP_DEVICE_INTERFACE_DETAIL_DATA_W;
        // SAFETY: the buffer is `need` bytes, aligned; cbSize is the fixed part's size (8 on x64).
        unsafe { (*detail).cbSize = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>() as u32 };
        if unsafe { SetupDiGetDeviceInterfaceDetailW(set, &data, detail, need, std::ptr::null_mut(), std::ptr::null_mut()) } == 0 {
            continue;
        }
        // SAFETY: DevicePath starts at offset 4 and runs to the end of `need` bytes, NUL-terminated.
        let units = unsafe {
            let p = std::ptr::addr_of!((*detail).DevicePath) as *const u16;
            let max_units = (need as usize - 4) / 2;
            let n = (0..max_units).take_while(|&k| *p.add(k) != 0).count();
            std::slice::from_raw_parts(p, n).to_vec()
        };
        out.push(units);
    }
    // SAFETY: the set made above.
    unsafe { SetupDiDestroyDeviceInfoList(set) };
    Ok(out)
}

type Hkey = windows_sys::Win32::System::Registry::HKEY;

/// The registry roots the readers use (a closed set: no raw handles cross this module).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Root {
    /// HKEY_LOCAL_MACHINE
    Lm,
    /// HKEY_CURRENT_USER
    Cu,
}

impl Root {
    fn hkey(self) -> Hkey {
        match self {
            Root::Lm => windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE,
            Root::Cu => windows_sys::Win32::System::Registry::HKEY_CURRENT_USER,
        }
    }
}

/// A registry value as raw bytes and its type, `None` when it is not there; Err(code) when it
/// could not be read for another reason (access denied: unknown, never "not there").
pub fn reg_raw(root: Root, key: &str, value: &str) -> Result<Option<(u32, Vec<u8>)>, u32> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND};
    use windows_sys::Win32::System::Registry::{RRF_NOEXPAND, RRF_RT_ANY, RegGetValueW};
    let (k, v) = (wide(key), wide(value));
    let mut size = 256u32;
    for _ in 0..4 {
        let mut buf = vec![0u8; size as usize];
        let mut ty = 0u32;
        let mut n = size;
        // SAFETY: a buffer of `n` bytes.
        let r = unsafe { RegGetValueW(root.hkey(), k.as_ptr(), v.as_ptr(), RRF_RT_ANY | RRF_NOEXPAND, &mut ty, buf.as_mut_ptr().cast(), &mut n) };
        match r {
            0 => {
                buf.truncate(n as usize);
                return Ok(Some((ty, buf)));
            }
            ERROR_MORE_DATA => size = n.max(size * 2).min(1 << 20),
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(None),
            e => return Err(e),
        }
    }
    Err(ERROR_MORE_DATA)
}

/// A REG_SZ / REG_EXPAND_SZ value as text (to its first NUL).
pub fn reg_str(root: Root, key: &str, value: &str) -> Result<Option<String>, u32> {
    Ok(reg_raw(root, key, value)?.map(|(_, b)| {
        let units: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        from_wide(&units)
    }))
}

/// A REG_DWORD (or a REG_QWORD's low half, or a 4-byte binary) value.
pub fn reg_u32(root: Root, key: &str, value: &str) -> Result<Option<u32>, u32> {
    Ok(reg_raw(root, key, value)?.and_then(|(_, b)| (b.len() >= 4).then(|| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))))
}

/// A REG_QWORD (or REG_DWORD) value.
pub fn reg_u64(root: Root, key: &str, value: &str) -> Result<Option<u64>, u32> {
    Ok(reg_raw(root, key, value)?.and_then(|(_, b)| match b.len() {
        n if n >= 8 => Some(u64::from_le_bytes(b[..8].try_into().unwrap())),
        n if n >= 4 => Some(u32::from_le_bytes(b[..4].try_into().unwrap()) as u64),
        _ => None,
    }))
}

/// Whether a key exists (Err: it could not be asked).
pub fn reg_key_exists(root: Root, key: &str) -> Result<bool, u32> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
    use windows_sys::Win32::System::Registry::{KEY_READ, RegCloseKey, RegOpenKeyExW};
    let k = wide(key);
    let mut h: Hkey = std::ptr::null_mut();
    // SAFETY: a NUL-terminated subkey; closed below.
    match unsafe { RegOpenKeyExW(root.hkey(), k.as_ptr(), 0, KEY_READ, &mut h) } {
        0 => {
            unsafe { RegCloseKey(h) };
            Ok(true)
        }
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(false),
        e => Err(e),
    }
}

/// The names of a key's subkeys (at most `max`); Ok(empty) when the key is not there.
pub fn reg_subkeys(root: Root, key: &str, max: usize) -> Result<Vec<String>, u32> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND};
    use windows_sys::Win32::System::Registry::{KEY_READ, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW};
    let k = wide(key);
    let mut h: Hkey = std::ptr::null_mut();
    // SAFETY: a NUL-terminated subkey; closed below.
    match unsafe { RegOpenKeyExW(root.hkey(), k.as_ptr(), 0, KEY_READ, &mut h) } {
        0 => {}
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(Vec::new()),
        e => return Err(e),
    }
    let mut out = Vec::new();
    for i in 0..max as u32 {
        let mut name = [0u16; 256];
        let mut n = name.len() as u32;
        // SAFETY: a name buffer of `n` units.
        let r = unsafe { RegEnumKeyExW(h, i, name.as_mut_ptr(), &mut n, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        if r == ERROR_NO_MORE_ITEMS || r != 0 {
            break;
        }
        out.push(String::from_utf16_lossy(&name[..n as usize]));
    }
    unsafe { RegCloseKey(h) };
    Ok(out)
}

/// The value names and raw data of a key (at most `max`); Ok(empty) when the key is not there.
pub fn reg_values(root: Root, key: &str, max: usize) -> Result<Vec<(String, u32, Vec<u8>)>, u32> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND};
    use windows_sys::Win32::System::Registry::{KEY_READ, RegCloseKey, RegEnumValueW, RegOpenKeyExW};
    let k = wide(key);
    let mut h: Hkey = std::ptr::null_mut();
    // SAFETY: a NUL-terminated subkey; closed below.
    match unsafe { RegOpenKeyExW(root.hkey(), k.as_ptr(), 0, KEY_READ, &mut h) } {
        0 => {}
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(Vec::new()),
        e => return Err(e),
    }
    let mut out = Vec::new();
    let mut i = 0u32;
    while out.len() < max {
        let mut name = vec![0u16; 16_384];
        let mut n = name.len() as u32;
        let mut data = vec![0u8; 8192];
        let mut dn = data.len() as u32;
        let mut ty = 0u32;
        // SAFETY: buffers of the sizes given.
        let r = unsafe { RegEnumValueW(h, i, name.as_mut_ptr(), &mut n, std::ptr::null(), &mut ty, data.as_mut_ptr(), &mut dn) };
        i += 1;
        match r {
            0 => {
                data.truncate(dn as usize);
                out.push((String::from_utf16_lossy(&name[..n as usize]), ty, data));
            }
            ERROR_MORE_DATA => out.push((String::from_utf16_lossy(&name[..(n as usize).min(name.len())]), ty, Vec::new())),
            ERROR_NO_MORE_ITEMS => break,
            _ => break,
        }
    }
    unsafe { RegCloseKey(h) };
    Ok(out)
}

/// A System32 DLL loaded for one use (never from the exe's folder: LINK-1), freed on drop.
pub struct Library(windows_sys::Win32::Foundation::HMODULE);

impl Library {
    pub fn system32(name: &str) -> Option<Library> {
        use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
        let w = wide(name);
        // SAFETY: a NUL-terminated name, searched in System32 only.
        let h = unsafe { LoadLibraryExW(w.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        (!h.is_null()).then_some(Library(h))
    }

    /// An export by name, as a raw function pointer (the caller transmutes it to its type).
    pub fn proc(&self, name: &str) -> Option<unsafe extern "system" fn() -> isize> {
        use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
        let n: Vec<u8> = name.bytes().chain(std::iter::once(0)).collect();
        // SAFETY: a NUL-terminated ASCII name in a module we hold.
        unsafe { GetProcAddress(self.0, n.as_ptr()) }
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::FreeLibrary;
        // SAFETY: loaded in `system32`, freed once.
        unsafe { FreeLibrary(self.0) };
    }
}

/// A little-endian reader over bytes from outside (firmware tables, drivers, the helper):
/// every read is bounds-checked and answers None past the end, never a panic.
#[derive(Clone, Copy)]
pub struct Bytes<'a>(pub &'a [u8]);

impl<'a> Bytes<'a> {
    pub fn u8(&self, o: usize) -> Option<u8> {
        self.0.get(o).copied()
    }
    pub fn u16(&self, o: usize) -> Option<u16> {
        Some(u16::from_le_bytes(self.0.get(o..o.checked_add(2)?)?.try_into().ok()?))
    }
    pub fn u32(&self, o: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.0.get(o..o.checked_add(4)?)?.try_into().ok()?))
    }
    pub fn u64(&self, o: usize) -> Option<u64> {
        Some(u64::from_le_bytes(self.0.get(o..o.checked_add(8)?)?.try_into().ok()?))
    }
    pub fn u128(&self, o: usize) -> Option<u128> {
        Some(u128::from_le_bytes(self.0.get(o..o.checked_add(16)?)?.try_into().ok()?))
    }
    pub fn slice(&self, o: usize, n: usize) -> Option<&'a [u8]> {
        self.0.get(o..o.checked_add(n)?)
    }
    /// A NUL-terminated ASCII string at `o` (to the end when unterminated), lossy.
    pub fn cstr(&self, o: usize) -> Option<String> {
        let rest = self.0.get(o..)?;
        let n = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        Some(String::from_utf8_lossy(&rest[..n]).into_owned())
    }
}
