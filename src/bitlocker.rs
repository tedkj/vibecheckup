//! BitLocker per fixed volume, without admin rights: the shell property
//! `System.Volume.BitLockerProtection` (its key from `PSGetPropertyKeyFromName` at run time, its
//! value from the volume root's property store; the `IPropertyStore` vtable written by hand).
//! Its values are not documented: the table is VibeKey's (the property's own schema, read on
//! Ted's box, and what his volumes returned), kept identical in both apps;
//! anything else is "unknown (value N)". Key detail is VibeKey's job.

/// What the property says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// 0: no BitLocker state.
    None,
    On,
    Off,
    Encrypting,
    Decrypting,
    Suspended,
    Locked,
    /// 7: the schema's "not encryptable": BitLocker cannot encrypt this volume.
    NotEncryptable,
    WaitingForActivation,
    Other(i64),
}

impl Protection {
    /// The disk holds encrypted data, fully or in part, so its recovery key matters (VibeKey's
    /// `Shell::encrypted`).
    pub fn encrypted(self) -> bool {
        matches!(self, Protection::On | Protection::Suspended | Protection::Locked | Protection::WaitingForActivation | Protection::Encrypting | Protection::Decrypting)
    }
}

/// The value table (VibeKey's, the same in both apps).
pub fn protection(v: i64) -> Protection {
    match v {
        0 => Protection::None,
        1 => Protection::On,
        2 => Protection::Off,
        3 => Protection::Encrypting,
        4 => Protection::Decrypting,
        5 => Protection::Suspended,
        6 => Protection::Locked,
        7 => Protection::NotEncryptable,
        8 => Protection::WaitingForActivation,
        n => Protection::Other(n),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeLock {
    pub root: String,
    /// The raw value, or why it could not be read (None: the property is empty: BitLocker is
    /// not possible on this volume or this Windows).
    pub value: Result<Option<i64>, String>,
}

#[cfg(windows)]
pub fn fixed_roots() -> Vec<String> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    // SAFETY: no arguments.
    let mask = unsafe { GetLogicalDrives() };
    (0..26u32)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| format!("{}:\\", (b'A' + i as u8) as char))
        .filter(|r| {
            let w = crate::win::wide(r);
            // SAFETY: a NUL-terminated root.
            unsafe { GetDriveTypeW(w.as_ptr()) == 3 } // DRIVE_FIXED
        })
        .collect()
}

/// Why the command line did not ask the shell (`read_judged`): this user's local app data folder
/// is not a folder on this PC.
pub const PROFILE_OFF_PC: &str = "profile_off_pc";

/// `read` for the command line. The shell's property store (`SHGetPropertyStoreFromParsingName`)
/// keeps a cache under this user's local app data folder and MAKES that folder tree
/// (`<LocalAppData>\Microsoft\Windows\Caches`, seen by running it with the profile redirected):
/// with that folder redirected to a share, Windows itself would contact the share. So the shell is
/// asked only when the local app data folder, fetched without Windows checking it
/// (`host::known_folder_unverified`), is a folder there on this PC (`hints::folder_on_this_pc`);
/// otherwise BitLocker is not read: Err(`PROFILE_OFF_PC`), said as "could not be read
/// (profile_off_pc)". There is no other way to read the same fact without administrator rights
/// (Win32_EncryptableVolume needs them; VibeKey reads this same shell property).
#[cfg(windows)]
pub fn read_judged() -> Result<Option<Vec<VolumeLock>>, String> {
    if shell_allowed(&crate::host::known_folder_unverified) { read() } else { Err(PROFILE_OFF_PC.to_string()) }
}

/// Whether the shell may be asked: the local app data folder `fetch` names is a folder on this PC.
pub fn shell_allowed(fetch: &dyn Fn(&windows_sys::core::GUID) -> Option<std::path::PathBuf>) -> bool {
    fetch(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData).is_some_and(|p| crate::hints::folder_on_this_pc(&p))
}

/// Every fixed volume's value; Ok(None) when Windows does not know the property at all (this
/// Windows has no BitLocker: "this Windows cannot encrypt", as VibeKey says). COM is started on
/// this (worker) thread for the call.
#[cfg(windows)]
pub fn read() -> Result<Option<Vec<VolumeLock>>, String> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::PROPERTYKEY;
    use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize};
    use windows_sys::Win32::UI::Shell::PropertiesSystem::{PSGetPropertyKeyFromName, SHGetPropertyStoreFromParsingName};
    const IID_IPROPERTYSTORE: windows_sys::core::GUID = windows_sys::core::GUID::from_u128(0x886d8eeb_8cf2_4446_8d02_cdba1dbdcf99);
    type GetValue = unsafe extern "system" fn(*mut c_void, *const PROPERTYKEY, *mut [u64; 3]) -> i32;
    type Release = unsafe extern "system" fn(*mut c_void) -> u32;
    type Clear = unsafe extern "system" fn(*mut [u64; 3]) -> i32;
    // SAFETY: COM on this thread, undone below.
    let co = unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) } >= 0;
    let result = (|| {
        let name = crate::win::wide("System.Volume.BitLockerProtection");
        let mut key: PROPERTYKEY = unsafe { std::mem::zeroed() };
        // SAFETY: a NUL-terminated name and an out key.
        let hr = unsafe { PSGetPropertyKeyFromName(name.as_ptr(), &mut key) };
        if hr < 0 {
            return Ok(None); // the property is unknown to this Windows
        }
        let ole = crate::win::Library::system32("ole32.dll");
        let clear: Option<Clear> = ole.as_ref().and_then(|l| l.proc("PropVariantClear")).map(|p| unsafe { std::mem::transmute(p) });
        let mut out = Vec::new();
        for root in fixed_roots() {
            let w = crate::win::wide(&root);
            let mut store: *mut c_void = std::ptr::null_mut();
            // SAFETY: a NUL-terminated path; a COM pointer out (GPS_DEFAULT).
            let hr = unsafe { SHGetPropertyStoreFromParsingName(w.as_ptr(), std::ptr::null_mut(), 0, &IID_IPROPERTYSTORE, &mut store) };
            if hr < 0 || store.is_null() {
                out.push(VolumeLock { root, value: Err(format!("0x{:08X}", hr as u32)) });
                continue;
            }
            // SAFETY: IPropertyStore: IUnknown (3 slots), GetCount, GetAt, GetValue (slot 5).
            let vt = unsafe { *(store as *const *const usize) };
            let get: GetValue = unsafe { std::mem::transmute(*vt.add(5)) };
            let release: Release = unsafe { std::mem::transmute(*vt.add(2)) };
            let mut pv = [0u64; 3];
            // SAFETY: the key and a PROPVARIANT-sized buffer (24 bytes on x64).
            let hr = unsafe { get(store, &key, &mut pv) };
            let vtype = (pv[0] & 0xFFFF) as u16;
            let value = if hr < 0 {
                Err(format!("0x{:08X}", hr as u32))
            } else {
                match vtype {
                    0 => Ok(None),                                  // VT_EMPTY
                    2 => Ok(Some(pv[1] as i16 as i64)),             // VT_I2
                    3 | 22 => Ok(Some(pv[1] as i32 as i64)),        // VT_I4, VT_INT
                    17 => Ok(Some((pv[1] & 0xFF) as i64)),          // VT_UI1
                    18 => Ok(Some((pv[1] & 0xFFFF) as i64)),        // VT_UI2
                    19 | 23 => Ok(Some((pv[1] & 0xFFFF_FFFF) as i64)), // VT_UI4, VT_UINT
                    other => Err(format!("a value of type {other}")),
                }
            };
            if let Some(c) = clear {
                // SAFETY: the PROPVARIANT GetValue filled.
                unsafe { c(&mut pv) };
            }
            // SAFETY: the store, released once.
            unsafe { release(store) };
            out.push(VolumeLock { root, value });
        }
        Ok(Some(out))
    })();
    if co {
        // SAFETY: paired with the successful CoInitializeEx above.
        unsafe { CoUninitialize() };
    }
    result
}
