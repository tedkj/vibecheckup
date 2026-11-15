//! Devices with problems: SetupAPI over present devices (`DIGCF_PRESENT | DIGCF_ALLCLASSES`),
//! `CM_Get_DevNode_Status` for each, its name, class and hardware ids. The same listing gives
//! the display adapters' drivers to the Hardware section.

use crate::devprob;
use crate::say::{Txt, int, raw, t, tf};
use crate::section::{Finding, Fix, Group, Level, Sec, Section};

/// One present device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Device {
    pub name: String,
    pub class: String,
    pub hardware_ids: Vec<String>,
    /// The driver's key under Control\Class ("{4d36e968-…}\0001").
    pub driver_key: String,
    pub service: String,
    /// The problem code when `DN_HAS_PROBLEM` is set.
    pub problem: Option<u32>,
    /// The status could not be asked.
    pub status_unknown: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DevicesRead {
    pub devices: Result<Vec<Device>, u32>,
}

/// At most this many devices are read (a PC has a few hundred).
pub const MAX_DEVICES: usize = 4000;

/// A REG_MULTI_SZ as strings.
pub fn multi_sz(units: &[u16]) -> Vec<String> {
    units.split(|&c| c == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
}

#[cfg(windows)]
pub fn list(class: Option<&windows_sys::core::GUID>) -> Result<Vec<Device>, u32> {
    use windows_sys::Win32::Devices::DeviceAndDriverInstallation::*;
    let flags = if class.is_some() { DIGCF_PRESENT } else { DIGCF_PRESENT | DIGCF_ALLCLASSES };
    // SAFETY: an optional class GUID; the set is destroyed below.
    let set = unsafe { SetupDiGetClassDevsW(class.map_or(std::ptr::null(), |g| g as *const _), std::ptr::null(), std::ptr::null_mut(), flags) };
    if set == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE as HDEVINFO {
        return Err(crate::win::last_error());
    }
    let prop = |dev: &SP_DEVINFO_DATA, p: u32| -> Vec<u16> {
        let mut buf = vec![0u16; 2048];
        let mut need = 0u32;
        let mut ty = 0u32;
        // SAFETY: a buffer of the size given in bytes.
        let ok = unsafe { SetupDiGetDeviceRegistryPropertyW(set, dev, p, &mut ty, buf.as_mut_ptr().cast(), (buf.len() * 2) as u32, &mut need) } != 0;
        if ok {
            buf.truncate((need as usize / 2).min(buf.len()));
            buf
        } else {
            Vec::new()
        }
    };
    let mut out = Vec::new();
    for i in 0..MAX_DEVICES as u32 {
        // SAFETY: a zeroed struct with its size.
        let mut dev: SP_DEVINFO_DATA = unsafe { std::mem::zeroed() };
        dev.cbSize = size_of::<SP_DEVINFO_DATA>() as u32;
        if unsafe { SetupDiEnumDeviceInfo(set, i, &mut dev) } == 0 {
            break;
        }
        let friendly = crate::win::from_wide(&prop(&dev, SPDRP_FRIENDLYNAME));
        let desc = crate::win::from_wide(&prop(&dev, SPDRP_DEVICEDESC));
        let (mut status, mut problem) = (0u32, 0u32);
        // SAFETY: two out values and the device instance.
        let asked = unsafe { CM_Get_DevNode_Status(&mut status, &mut problem, dev.DevInst, 0) } == CR_SUCCESS;
        out.push(Device {
            name: if friendly.is_empty() { desc } else { friendly },
            class: crate::win::from_wide(&prop(&dev, SPDRP_CLASS)),
            hardware_ids: multi_sz(&prop(&dev, SPDRP_HARDWAREID)),
            driver_key: crate::win::from_wide(&prop(&dev, SPDRP_DRIVER)),
            service: crate::win::from_wide(&prop(&dev, SPDRP_SERVICE)),
            problem: (asked && status & DN_HAS_PROBLEM != 0).then_some(problem),
            status_unknown: !asked,
        });
    }
    // SAFETY: the set made above.
    unsafe { SetupDiDestroyDeviceInfoList(set) };
    Ok(out)
}

#[cfg(windows)]
pub fn read() -> DevicesRead {
    DevicesRead { devices: list(None) }
}

/// A device's name for the window and report (cleaned; never empty).
fn name_of(d: &Device) -> Txt {
    if d.name.trim().is_empty() { d.hardware_ids.first().map(|h| raw(h.clone())).unwrap_or_else(|| t("unnamed device")) } else { raw(d.name.clone()) }
}

pub fn eval(r: &DevicesRead) -> Section {
    let devices = match &r.devices {
        Ok(d) => d,
        Err(e) => {
            let mut s = Section::new(Sec::Devices, t("The device list could not be read."));
            s.find(Finding::new(Level::Unknown, tf("The device list could not be read (error {0}).", vec![int(*e)])));
            return s;
        }
    };
    let broken: Vec<&Device> = devices.iter().filter(|d| d.problem.is_some_and(|p| p != devprob::DISABLED)).collect();
    let disabled: Vec<&Device> = devices.iter().filter(|d| d.problem == Some(devprob::DISABLED)).collect();
    let unknown = devices.iter().filter(|d| d.status_unknown).count();
    let mut s = Section::new(Sec::Devices, tf("All {0} devices work.", vec![int(devices.len() as u32)]));
    s.value = if broken.is_empty() { t("none broken") } else { tf("{0} broken", vec![int(broken.len() as u32)]) };
    let words = |d: &Device| {
        let unknown_class = d.class.is_empty() || d.class.eq_ignore_ascii_case("unknown");
        devprob::describe(d.problem.unwrap_or(0), unknown_class)
    };
    match broken.len() {
        0 => {}
        1 => s.find(Finding::new(Level::Warn, tf("{0} {1}.", vec![name_of(broken[0]), words(broken[0])])).fix(Fix::FixDevices)),
        n => {
            s.find(Finding::new(Level::Warn, tf("{0} devices have a problem: {1}.", vec![int(n as u32), Txt::Join(broken.iter().take(4).map(|d| name_of(d)).collect(), ", ")])).fix(Fix::FixDevices));
        }
    }
    match disabled.len() {
        0 => {}
        1 => s.find(Finding::new(Level::Info, tf("{0} is turned off in Device Manager.", vec![name_of(disabled[0])]))),
        n => s.find(Finding::new(Level::Info, tf("{0} devices are turned off in Device Manager.", vec![int(n as u32)]))),
    }
    match unknown {
        0 => {}
        1 => s.find(Finding::new(Level::Unknown, t("The state of 1 device could not be read."))),
        n => s.find(Finding::new(Level::Unknown, tf("The state of {0} devices could not be read.", vec![int(n as u32)]))),
    }
    for d in broken.iter().chain(disabled.iter()) {
        let mut g = Group::new(name_of(d));
        g.add(t("Problem"), if d.problem == Some(devprob::DISABLED) { t("turned off (code 22)") } else { words(d) });
        g.add(t("Class"), if d.class.is_empty() { t("unknown") } else { raw(d.class.clone()) });
        for h in d.hardware_ids.iter().take(4) {
            g.mono(t("Hardware id"), raw(h.clone()));
        }
        s.groups.push(g);
    }
    let mut all = Group::new(t("All devices"));
    all.mono(t("Present devices"), int(devices.len() as u32));
    all.mono(t("With a problem"), int(broken.len() as u32));
    all.mono(t("Turned off"), int(disabled.len() as u32));
    s.groups.push(all);
    s
}
