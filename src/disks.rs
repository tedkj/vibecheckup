//! Disks and volumes, read without admin rights: every disk from SetupAPI
//! (`GUID_DEVINTERFACE_DISK`) opened with **no access rights**, then `IOCTL_STORAGE_QUERY_PROPERTY`
//! (device, seek penalty, NVMe health log), the size, the disk number and, for the rest,
//! `IOCTL_STORAGE_PREDICT_FAILURE`. Volumes map to disks by their extents.
//!
//! The helper's `disk-health` job lives here too: the same enumeration with a read-write handle
//! (admin), the NVMe health log, ATA SMART data and status (`IOCTL_ATA_PASS_THROUGH`), and the
//! same through a USB bridge (`IOCTL_SCSI_PASS_THROUGH`, ATA PASS-THROUGH(16)). It sends raw
//! bytes; the app parses them (`nvme`, `smart`).
//!
//! Every structure is built and read as bytes at fixed offsets (x64 layouts, checked against
//! windows-sys in the tests), so the parsers run on fixtures.

use crate::win::Bytes;

/// STORAGE_BUS_TYPE values.
pub mod bus {
    pub const SCSI: u8 = 0x01;
    pub const ATAPI: u8 = 0x02;
    pub const ATA: u8 = 0x03;
    pub const USB: u8 = 0x07;
    pub const RAID: u8 = 0x08;
    pub const ISCSI: u8 = 0x09;
    pub const SAS: u8 = 0x0A;
    pub const SATA: u8 = 0x0B;
    pub const SD: u8 = 0x0C;
    pub const MMC: u8 = 0x0D;
    pub const VIRTUAL: u8 = 0x0E;
    pub const FILE_VIRTUAL: u8 = 0x0F;
    pub const SPACES: u8 = 0x10;
    pub const NVME: u8 = 0x11;
    pub const UFS: u8 = 0x13;
}

/// A bus type in words (raw for the rest).
pub fn bus_name(b: u8) -> String {
    match b {
        bus::SCSI => "SCSI".into(),
        bus::ATAPI => "ATAPI".into(),
        bus::ATA => "ATA".into(),
        0x04 => "1394".into(),
        bus::USB => "USB".into(),
        bus::RAID => "RAID".into(),
        bus::ISCSI => "iSCSI".into(),
        bus::SAS => "SAS".into(),
        bus::SATA => "SATA".into(),
        bus::SD => "SD".into(),
        bus::MMC => "MMC".into(),
        bus::VIRTUAL => "virtual".into(),
        bus::FILE_VIRTUAL => "virtual (file)".into(),
        bus::SPACES => "Storage Spaces".into(),
        bus::NVME => "NVMe".into(),
        bus::UFS => "UFS".into(),
        n => format!("bus type {n}"),
    }
}

// ---------- STORAGE_DEVICE_DESCRIPTOR ----------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Descriptor {
    pub vendor: String,
    pub product: String,
    pub revision: String,
    pub serial: String,
    pub bus: u8,
    pub removable: bool,
}

impl Descriptor {
    /// "Samsung SSD 980 PRO 1TB": vendor and product, without a vendor that only says "NVMe" or
    /// "ATA" (the drivers fill it so) and without repeating it.
    pub fn model(&self) -> String {
        let v = self.vendor.trim();
        let p = self.product.trim();
        let generic = v.is_empty() || ["nvme", "ata", "scsi", "usb", "(standard disk drives)"].iter().any(|g| v.eq_ignore_ascii_case(g));
        if generic || p.to_ascii_lowercase().starts_with(&v.to_ascii_lowercase()) { p.to_string() } else { format!("{v} {p}") }
    }
}

/// A STORAGE_DEVICE_DESCRIPTOR as the driver returned it. Strings are found by offset (0 means
/// none) and must lie inside what was returned; anything else is None.
pub fn parse_descriptor(b: &[u8]) -> Option<Descriptor> {
    let r = Bytes(b);
    let size = r.u32(4)? as usize;
    if size < 36 || b.len() < 36 {
        return None;
    }
    let end = size.min(b.len());
    let r = Bytes(&b[..end]);
    let s = |off: usize| -> String {
        match r.u32(off).map(|o| o as usize) {
            Some(o) if o > 0 && o < end => crate::text::clean_max(&r.cstr(o).unwrap_or_default(), 120),
            _ => String::new(),
        }
    };
    Some(Descriptor { vendor: s(12), product: s(16), revision: s(20), serial: s(24), bus: r.u32(28)? as u8, removable: r.u8(10)? != 0 })
}

/// STORAGE_PROPERTY_QUERY for a standard property.
pub fn property_query(id: u32) -> Vec<u8> {
    let mut q = vec![0u8; 12];
    q[..4].copy_from_slice(&id.to_le_bytes());
    q
}

pub const PROP_DEVICE: u32 = 0;
pub const PROP_SEEK_PENALTY: u32 = 7;
pub const PROP_PROTOCOL_SPECIFIC: u32 = 50;

/// DEVICE_SEEK_PENALTY_DESCRIPTOR: IncursSeekPenalty.
pub fn parse_seek_penalty(b: &[u8]) -> Option<bool> {
    let r = Bytes(b);
    (r.u32(4)? >= 9).then_some(())?;
    Some(r.u8(8)? != 0)
}

/// The NVMe health log query: STORAGE_PROPERTY_QUERY (device protocol-specific property) with
/// STORAGE_PROTOCOL_SPECIFIC_DATA (NVMe, log page 0x02, 512 bytes) and room for the page.
pub fn nvme_health_query() -> Vec<u8> {
    let mut q = vec![0u8; 8 + 40 + 512];
    q[0..4].copy_from_slice(&PROP_PROTOCOL_SPECIFIC.to_le_bytes());
    // QueryType 0: PropertyStandardQuery.
    let p = 8;
    q[p..p + 4].copy_from_slice(&3u32.to_le_bytes()); // ProtocolTypeNvme
    q[p + 4..p + 8].copy_from_slice(&2u32.to_le_bytes()); // NVMeDataTypeLogPage
    q[p + 8..p + 12].copy_from_slice(&2u32.to_le_bytes()); // log page 0x02: SMART / health
    q[p + 16..p + 20].copy_from_slice(&40u32.to_le_bytes()); // ProtocolDataOffset
    q[p + 20..p + 24].copy_from_slice(&512u32.to_le_bytes()); // ProtocolDataLength
    q
}

/// The page out of a STORAGE_PROTOCOL_DATA_DESCRIPTOR: Version and Size must be the
/// descriptor's (48), the data offset past the 40-byte header and its length at least 512.
pub fn parse_protocol_page(b: &[u8]) -> Option<Vec<u8>> {
    let r = Bytes(b);
    if r.u32(0)? != 48 || r.u32(4)? != 48 {
        return None;
    }
    let off = r.u32(8 + 16)? as usize;
    let len = r.u32(8 + 20)? as usize;
    if off < 40 || len < 512 {
        return None;
    }
    r.slice(8 + off, 512).map(<[u8]>::to_vec)
}

/// VOLUME_DISK_EXTENTS: (disk number, starting offset, length) of each extent.
pub fn parse_extents(b: &[u8]) -> Option<Vec<(u32, u64, u64)>> {
    let r = Bytes(b);
    let n = r.u32(0)? as usize;
    if n > 64 {
        return None;
    }
    (0..n).map(|i| Some((r.u32(8 + 24 * i)?, r.u64(16 + 24 * i)?, r.u64(24 + 24 * i)?))).collect()
}

// ---------- pass-through requests (the helper) ----------

/// ATA_PASS_THROUGH_EX on x64: CurrentTaskFile at 40, the data after the 48-byte header.
pub const ATA_HEADER: usize = 48;
pub const ATA_TASKFILE: usize = 40;

/// An ATA SMART command through IOCTL_ATA_PASS_THROUGH: `feature` 0xD0 (READ DATA, one sector
/// in) or 0xDA (RETURN STATUS, no data).
pub fn ata_smart_request(feature: u8) -> Vec<u8> {
    let data = if feature == 0xD0 { 512 } else { 0 };
    let mut b = vec![0u8; ATA_HEADER + data];
    b[0..2].copy_from_slice(&(ATA_HEADER as u16).to_le_bytes());
    let flags: u16 = if data > 0 { 0x01 | 0x02 } else { 0x01 }; // DRDY_REQUIRED, DATA_IN
    b[2..4].copy_from_slice(&flags.to_le_bytes());
    b[8..12].copy_from_slice(&(data as u32).to_le_bytes());
    b[12..16].copy_from_slice(&10u32.to_le_bytes()); // seconds
    b[24..32].copy_from_slice(&(if data > 0 { ATA_HEADER as u64 } else { 0 }).to_le_bytes());
    // Features, sector count, LBA low, mid (0x4F), high (0xC2), device, command SMART (0xB0).
    b[ATA_TASKFILE..ATA_TASKFILE + 8].copy_from_slice(&[feature, if data > 0 { 1 } else { 0 }, if data > 0 { 1 } else { 0 }, 0x4F, 0xC2, 0xA0, 0xB0, 0]);
    b
}

/// What a finished IOCTL_ATA_PASS_THROUGH gave back, as the helper sends it: the 8 registers,
/// then only the data bytes the driver said it returned (`got` counts the header). A driver that
/// returned less than the header sends nothing (no registers to believe).
pub fn ata_answer(req: &[u8], got: usize) -> Vec<u8> {
    if got < ATA_HEADER || req.len() < ATA_HEADER {
        return Vec::new();
    }
    [&req[ATA_TASKFILE..ATA_TASKFILE + 8], &req[ATA_HEADER..got.min(req.len())]].concat()
}

/// SCSI_PASS_THROUGH on x64: 56 bytes, then 32 bytes of sense, then the data.
pub const SPT_HEADER: usize = 56;
pub const SPT_SENSE: usize = 32;

/// SMART through a USB bridge: ATA PASS-THROUGH(16) (SAT), READ DATA (PIO in, one block) or
/// RETURN STATUS (non-data, CK_COND so the registers come back in the sense data).
/// What a finished SCSI_PASS_THROUGH gave back, as the helper sends it: the SCSI status, the
/// 32 bytes of sense, then only the data the driver says it moved (DataTransferLength, which it
/// sets on the way out). Less than the header back: nothing.
pub fn sat_answer(req: &[u8], got: usize) -> Vec<u8> {
    if got < SPT_HEADER || req.len() < SPT_HEADER + SPT_SENSE {
        return Vec::new();
    }
    let moved = Bytes(req).u32(12).unwrap_or(0) as usize;
    let data = &req[SPT_HEADER + SPT_SENSE..];
    [&[req[2]][..], &req[SPT_HEADER..SPT_HEADER + SPT_SENSE], &data[..moved.min(data.len())]].concat()
}

pub fn sat_smart_request(feature: u8) -> Vec<u8> {
    let data = if feature == 0xD0 { 512 } else { 0 };
    let mut b = vec![0u8; SPT_HEADER + SPT_SENSE + data];
    b[0..2].copy_from_slice(&(SPT_HEADER as u16).to_le_bytes());
    b[6] = 16; // CdbLength
    b[7] = SPT_SENSE as u8;
    b[8] = if data > 0 { 1 } else { 2 }; // SCSI_IOCTL_DATA_IN / UNSPECIFIED
    b[12..16].copy_from_slice(&(data as u32).to_le_bytes());
    b[16..20].copy_from_slice(&10u32.to_le_bytes());
    b[24..32].copy_from_slice(&(if data > 0 { (SPT_HEADER + SPT_SENSE) as u64 } else { 0 }).to_le_bytes());
    b[32..36].copy_from_slice(&(SPT_HEADER as u32).to_le_bytes());
    let cdb = if data > 0 {
        // Protocol 4 (PIO data-in); T_DIR in, BYT_BLOK, T_LENGTH in the sector count.
        [0x85, 4 << 1, 0x0E, 0, feature, 0, 1, 0, 1, 0, 0x4F, 0, 0xC2, 0, 0xB0, 0]
    } else {
        // Protocol 3 (non-data); CK_COND: the registers come back in the sense data.
        [0x85, 3 << 1, 0x20, 0, feature, 0, 0, 0, 0, 0, 0x4F, 0, 0xC2, 0, 0xB0, 0]
    };
    b[36..52].copy_from_slice(&cdb);
    b
}

// ---------- reading (Windows) ----------

/// What one disk answered, unelevated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskRead {
    /// The interface path (SetupAPI), which the helper's answers name too.
    pub path: Vec<u16>,
    pub number: Option<u32>,
    pub desc: Result<Descriptor, u32>,
    pub seek_penalty: Result<bool, u32>,
    pub size: Result<u64, u32>,
    /// NVMe disks: the health log page, or why not.
    pub nvme: Option<Result<Vec<u8>, u32>>,
    /// Other disks: SMART's own verdict (`IOCTL_STORAGE_PREDICT_FAILURE`), or why not.
    pub predict: Option<Result<bool, u32>>,
}

/// One volume with a drive letter or mount point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeRead {
    /// "C:\" (or the first mount point).
    pub root: String,
    pub label: String,
    /// The file system's name, or why Windows could not read the volume (a damaged or unformatted
    /// drive, or one BitLocker keeps locked).
    pub fs: Result<String, u32>,
    pub size: Option<u64>,
    pub free: Option<u64>,
    /// The disks it lies on (numbers), or why that could not be read.
    pub disks: Result<Vec<u32>, u32>,
    pub system: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageRead {
    pub disks: Result<Vec<DiskRead>, u32>,
    pub volumes: Result<Vec<VolumeRead>, u32>,
}

/// FVE_E_LOCKED_VOLUME: what every read of a drive that BitLocker keeps locked answers.
pub const BITLOCKER_LOCKED: u32 = 0x8031_0000;

/// A drive with no medium in it, such as an empty card reader (ERROR_NOT_READY,
/// ERROR_NO_MEDIA_IN_DRIVE): the only error that leaves a drive letter out of the list.
fn no_medium(error: u32) -> bool {
    matches!(error, 21 | 1112)
}

/// At most this many disks and volumes.
pub const MAX_DISKS: usize = 32;

#[cfg(windows)]
pub fn device_descriptor(h: &crate::win::Handle) -> Result<Descriptor, u32> {
    use windows_sys::Win32::System::Ioctl::IOCTL_STORAGE_QUERY_PROPERTY;
    let out = crate::win::ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &property_query(PROP_DEVICE), 1024)?;
    parse_descriptor(&out).ok_or(windows_sys::Win32::Foundation::ERROR_INVALID_DATA)
}

#[cfg(windows)]
fn nvme_health(h: &crate::win::Handle) -> Result<Vec<u8>, u32> {
    use windows_sys::Win32::System::Ioctl::IOCTL_STORAGE_QUERY_PROPERTY;
    let q = nvme_health_query();
    let out = crate::win::ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, q.len())?;
    parse_protocol_page(&out).ok_or(windows_sys::Win32::Foundation::ERROR_INVALID_DATA)
}

/// Every disk and lettered volume, unelevated.
#[cfg(windows)]
pub fn read() -> StorageRead {
    StorageRead { disks: read_disks(), volumes: read_volumes() }
}

#[cfg(windows)]
fn read_disks() -> Result<Vec<DiskRead>, u32> {
    use windows_sys::Win32::System::Ioctl::*;
    let paths = crate::win::interfaces(&GUID_DEVINTERFACE_DISK, MAX_DISKS)?;
    let mut out = Vec::new();
    for path in paths {
        let h = match crate::win::open_device(&path, 0) {
            Ok(h) => h,
            Err(e) => {
                out.push(DiskRead { path, number: None, desc: Err(e), seek_penalty: Err(e), size: Err(e), nvme: None, predict: None });
                continue;
            }
        };
        let desc = device_descriptor(&h);
        let number = crate::win::ioctl(&h, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], 12).ok().and_then(|b| Bytes(&b).u32(4));
        let seek_penalty = crate::win::ioctl(&h, IOCTL_STORAGE_QUERY_PROPERTY, &property_query(PROP_SEEK_PENALTY), 12)
            .and_then(|b| parse_seek_penalty(&b).ok_or(windows_sys::Win32::Foundation::ERROR_INVALID_DATA));
        // IOCTL_DISK_GET_LENGTH_INFO needs read access (refused on the zero-access handle, measured);
        // the drive geometry asks for none: DISK_GEOMETRY_EX.DiskSize at 24.
        let size = crate::win::ioctl(&h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], 256).and_then(|b| Bytes(&b).u64(24).ok_or(windows_sys::Win32::Foundation::ERROR_INVALID_DATA));
        let is_nvme = desc.as_ref().is_ok_and(|d| d.bus == bus::NVME);
        let nvme = is_nvme.then(|| nvme_health(&h));
        let predict = (!is_nvme).then(|| crate::win::ioctl(&h, IOCTL_STORAGE_PREDICT_FAILURE, &[], 516).and_then(|b| Bytes(&b).u32(0).map(|v| v != 0).ok_or(windows_sys::Win32::Foundation::ERROR_INVALID_DATA)));
        out.push(DiskRead { path, number, desc, seek_penalty, size, nvme, predict });
    }
    Ok(out)
}

#[cfg(windows)]
fn read_volumes() -> Result<Vec<VolumeRead>, u32> {
    use windows_sys::Win32::Storage::FileSystem::*;
    let system = system_root();
    let mut name = vec![0u16; 64];
    // SAFETY: a buffer and its length; the handle is closed below.
    let find = unsafe { FindFirstVolumeW(name.as_mut_ptr(), name.len() as u32) };
    if find == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Err(crate::win::last_error());
    }
    let mut out = Vec::new();
    loop {
        let vol: Vec<u16> = name.iter().copied().take_while(|&c| c != 0).collect();
        if let Some(v) = read_volume(&vol, &system) {
            out.push(v);
        }
        if out.len() >= MAX_DISKS {
            break;
        }
        name.fill(0);
        // SAFETY: the search handle and a buffer.
        if unsafe { FindNextVolumeW(find, name.as_mut_ptr(), name.len() as u32) } == 0 {
            break;
        }
    }
    // SAFETY: the search handle from FindFirstVolumeW.
    unsafe { FindVolumeClose(find) };
    out.sort_by(|a, b| a.root.cmp(&b.root));
    Ok(out)
}

/// The volume Windows runs from: "C:\".
#[cfg(windows)]
pub fn system_root() -> String {
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut b = [0u16; 512];
    // SAFETY: a buffer and its length.
    let n = unsafe { GetSystemWindowsDirectoryW(b.as_mut_ptr(), b.len() as u32) } as usize;
    let s = String::from_utf16_lossy(&b[..n.min(b.len())]);
    s.get(..3).map(str::to_ascii_uppercase).unwrap_or_else(|| "C:\\".into())
}

/// One volume (`\\?\Volume{…}\`): None when it has no letter or mount point, or no medium.
#[cfg(windows)]
fn read_volume(vol: &[u16], system: &str) -> Option<VolumeRead> {
    use windows_sys::Win32::Storage::FileSystem::*;
    let mut z = vol.to_vec();
    z.push(0);
    let mut names = vec![0u16; 1024];
    let mut n = 0u32;
    // SAFETY: a NUL-terminated volume name, a buffer and its length.
    if unsafe { GetVolumePathNamesForVolumeNameW(z.as_ptr(), names.as_mut_ptr(), names.len() as u32, &mut n) } == 0 {
        return None;
    }
    let first: Vec<u16> = names.iter().copied().take_while(|&c| c != 0).collect();
    if first.is_empty() {
        return None; // no letter, no mount point (a recovery or EFI partition)
    }
    let root = String::from_utf16_lossy(&first);
    let mut rz = first.clone();
    rz.push(0);
    let (mut label, mut fs) = ([0u16; 261], [0u16; 64]);
    // SAFETY: a NUL-terminated root, buffers and their lengths.
    let known = unsafe { GetVolumeInformationW(rz.as_ptr(), label.as_mut_ptr(), label.len() as u32, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), fs.as_mut_ptr(), fs.len() as u32) } != 0;
    let fs = if known { Ok(crate::win::from_wide(&fs)) } else { Err(crate::win::last_error()) };
    if fs.as_ref().is_err_and(|e| no_medium(*e)) {
        return None;
    }
    let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
    // SAFETY: a root path and three out values.
    let sized = unsafe { GetDiskFreeSpaceExW(rz.as_ptr(), &mut avail, &mut total, &mut free) } != 0;
    let dev: Vec<u16> = if vol.last() == Some(&(b'\\' as u16)) { vol[..vol.len() - 1].to_vec() } else { vol.to_vec() };
    let disks = crate::win::open_device(&dev, 0).and_then(|h| {
        crate::win::ioctl(&h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], 8 + 24 * 32)
            .and_then(|b| parse_extents(&b).ok_or(windows_sys::Win32::Foundation::ERROR_INVALID_DATA))
            .map(|e| {
                let mut v: Vec<u32> = e.iter().map(|x| x.0).collect();
                v.dedup();
                v
            })
    });
    Some(VolumeRead {
        system: root.eq_ignore_ascii_case(system),
        root,
        label: crate::text::clean_max(&crate::win::from_wide(&label), 64),
        fs,
        size: sized.then_some(total),
        free: sized.then_some(avail),
        disks,
    })
}

/// The helper's job: every disk, opened read-write (admin), its raw health pages. Never parses
/// (beyond the bus type, to know which question to ask).
#[cfg(windows)]
pub fn helper_job(send: &dyn Fn(crate::helper::Msg) -> bool) {
    use crate::helper::{DiskRaw, Item, Msg, what};
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Storage::IscsiDisc::{IOCTL_ATA_PASS_THROUGH, IOCTL_SCSI_PASS_THROUGH};
    use windows_sys::Win32::System::Ioctl::GUID_DEVINTERFACE_DISK;
    let paths = match crate::win::interfaces(&GUID_DEVINTERFACE_DISK, crate::helper::MAX_DISKS) {
        Ok(p) => p,
        Err(e) => {
            send(Msg::Error { stage: crate::helper::stage::LIST, code: e });
            return;
        }
    };
    for path in paths {
        let item = |what: u8, r: Result<Vec<u8>, u32>| match r {
            Ok(bytes) => Item { what, code: 0, bytes },
            Err(code) => Item { what, code, bytes: vec![] },
        };
        let h = match crate::win::open_device(&path, GENERIC_READ | GENERIC_WRITE) {
            Ok(h) => h,
            Err(e) => {
                // Not opened: said with its code, so the app can tell "refused" from "not asked".
                if !send(Msg::Disk(DiskRaw { path, bus: 0, items: vec![item(what::OPEN, Err(e))] })) {
                    return;
                }
                continue;
            }
        };
        let b = device_descriptor(&h).map(|d| d.bus).unwrap_or(0);
        let mut items = Vec::new();
        match b {
            bus::NVME => items.push(item(what::NVME_HEALTH, nvme_health(&h))),
            bus::SATA | bus::ATA => {
                let mut req = ata_smart_request(0xD0);
                // The registers after the command (an abort sets ERR), then the page.
                items.push(item(what::ATA_SMART, crate::win::ioctl_inout(&h, IOCTL_ATA_PASS_THROUGH, &mut req).map(|got| ata_answer(&req, got))));
                let mut req = ata_smart_request(0xDA);
                items.push(item(what::ATA_STATUS, crate::win::ioctl_inout(&h, IOCTL_ATA_PASS_THROUGH, &mut req).map(|got| ata_answer(&req, got))));
            }
            bus::USB => {
                // Once: a bridge that refuses is said so, never asked again in this job.
                let mut req = sat_smart_request(0xD0);
                // The data item carries the SCSI status, the sense (32 bytes) and the block, only
                // as much of it as the driver says it moved: the app checks the status and sense
                // before it believes the block.
                let data = crate::win::ioctl_inout(&h, IOCTL_SCSI_PASS_THROUGH, &mut req).map(|got| sat_answer(&req, got));
                let refused = data.is_err();
                items.push(item(what::SAT_SMART, data));
                if !refused {
                    let mut req = sat_smart_request(0xDA);
                    items.push(item(what::SAT_STATUS, crate::win::ioctl_inout(&h, IOCTL_SCSI_PASS_THROUGH, &mut req).map(|got| sat_answer(&req, got))));
                }
            }
            _ => {}
        }
        if !send(Msg::Disk(DiskRaw { path, bus: b, items })) {
            return; // the pipe broke: the app is gone
        }
    }
    send(Msg::Done);
}

/// The admin check's pages read in THIS process, for the command line in a shell the person has
/// already elevated: `helper_job` itself, with this process's own token
/// opening the disks, its messages collected as the window collects the helper's
/// (`collect_pages`). No relaunch, no pipe, no prompt: called only when the token is elevated;
/// unelevated every disk opens refused, which `collect_pages` keeps as the job's own "could not
/// open" items.
#[cfg(windows)]
pub fn health_in_process() -> crate::storage::Admin {
    collect_pages(&helper_job)
}

/// A disk-health job (`helper_job`'s shape): it hands each message to the sink, which says
/// whether to go on.
pub type PagesJob<'a> = dyn Fn(&dyn Fn(crate::helper::Msg) -> bool) + 'a;

/// A disk-health job's messages as the window's `admin_event` folds the helper's events into its
/// state (`controller::App::admin_event`, `admin_view`): each disk kept up to the helper's
/// `MAX_DISKS`, `Done` whole, a listing error a failure in the window's words (cleaned, at most 200
/// characters), an end without `Done` an early end with what arrived.
pub fn collect_pages(job: &PagesJob<'_>) -> crate::storage::Admin {
    use crate::helper::Msg;
    use crate::storage::Admin;
    let disks = std::cell::RefCell::new(Vec::new());
    let end: std::cell::RefCell<Option<Admin>> = std::cell::RefCell::new(None);
    job(&|m| {
        if end.borrow().is_some() {
            return false;
        }
        match m {
            Msg::Hello { .. } => {}
            Msg::Disk(d) => {
                let mut v = disks.borrow_mut();
                if v.len() < crate::helper::MAX_DISKS {
                    v.push(d);
                }
            }
            Msg::Error { stage, code } => {
                let what = if stage == crate::helper::stage::LIST { "the disks could not be listed" } else { "the check failed" };
                *end.borrow_mut() = Some(Admin::Failed(crate::text::clean_max(&format!("{what} ({})", std::io::Error::from_raw_os_error(code as i32)), 200)));
            }
            Msg::Done => *end.borrow_mut() = Some(Admin::Done { disks: Vec::new(), whole: true }),
        }
        true
    });
    match end.into_inner() {
        Some(Admin::Done { whole, .. }) => Admin::Done { disks: disks.into_inner(), whole },
        Some(other) => other,
        None => Admin::Done { disks: disks.into_inner(), whole: false },
    }
}
