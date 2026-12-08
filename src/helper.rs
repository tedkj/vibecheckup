//! Admin steps, in a short-lived helper (the VibeLink pattern). The app never runs elevated. It
//! creates a named pipe first (`\\.\pipe\vibecheckup-<128-bit random>`, one instance, a DACL for
//! the current user's SID and elevated Administrators, remote clients rejected: an
//! administrator's password typed at the prompt runs the helper as that administrator), then
//! relaunches its own exe from its
//! final path with `ShellExecuteExW` verb `runas`: `VibeCheckup.exe --helper <job> <pipe>` (one
//! UAC prompt; declining changes nothing else). The pipe is listening before the launch, so a
//! helper that connects and ends at once is still seen. The client that connects must be that
//! very process (`GetNamedPipeClientProcessId` against the PID ShellExecuteEx returned) running
//! this very exe (`QueryFullProcessImageNameW` on the handle the launch gave back, compared by
//! file identity, not by path). The helper checks the pipe's server the same way, by its id. A
//! helper running as another account's administrator may not open the app's process by default,
//! so the app first lets elevated Administrators ask which exe it runs (that right only); a
//! helper that still cannot ends with its own code (6), and the app says in plain words what
//! happened and what to do.
//!
//! Each admin step is one named job from a fixed table (only `disk-health` so far). The helper
//! waits for the app's request (the job's typed parameters: none for `disk-health`), does the
//! one bounded job, sends raw results and exits; a watchdog ends it at the job's hard limit, a
//! broken pipe at once. It never parses what it reads: the app does, unelevated, treating every
//! byte from the pipe as untrusted (sizes capped, decoded strictly: `Decoder`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How long the app waits for the helper to connect (the UAC prompt may sit there).
pub const CONNECT_WAIT: Duration = Duration::from_secs(120);
/// How long the helper waits for the app's request once it connected.
pub const REQUEST_WAIT: Duration = Duration::from_secs(10);
pub const PIPE_PREFIX: &str = r"\\.\pipe\vibecheckup-";
/// At most this many disks in one answer.
pub const MAX_DISKS: usize = 32;
/// A device path, at most this many UTF-16 units.
pub const MAX_PATH_UNITS: usize = 512;
/// A raw page (an NVMe log page, ATA SMART data) is 512 bytes; through a USB bridge it comes
/// with the SCSI status byte and 32 bytes of sense data before it (545).
pub const MAX_ITEM: usize = 600;
/// At most this many items per disk.
pub const MAX_ITEMS: usize = 4;

/// The helper's jobs: name on the command line, request byte, hard limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Job {
    DiskHealth,
}

impl Job {
    pub const ALL: [Job; 1] = [Job::DiskHealth];

    pub fn name(self) -> &'static str {
        match self {
            Job::DiskHealth => "disk-health",
        }
    }

    pub fn from_name(s: &str) -> Option<Job> {
        Job::ALL.into_iter().find(|j| j.name() == s)
    }

    /// The byte the app's request starts with.
    pub fn id(self) -> u8 {
        match self {
            Job::DiskHealth => 1,
        }
    }

    /// The helper ends itself at this age whatever happens.
    pub fn hard_limit(self) -> Duration {
        match self {
            Job::DiskHealth => Duration::from_secs(60),
        }
    }
}

// ---------- the wire ----------

/// What one disk answered: an NVMe health log, ATA SMART data and status, or the same through
/// a USB bridge (SAT). Raw bytes; `code` is 0 when the read worked, else its Win32 error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub what: u8,
    pub code: u32,
    pub bytes: Vec<u8>,
}

pub mod what {
    /// NVMe log page 0x02 (512 bytes).
    pub const NVME_HEALTH: u8 = 1;
    /// ATA SMART READ DATA through IOCTL_ATA_PASS_THROUGH: the 8 registers after it, then the
    /// 512-byte page.
    pub const ATA_SMART: u8 = 2;
    /// ATA SMART RETURN STATUS: the 8 task-file registers after the command.
    pub const ATA_STATUS: u8 = 3;
    /// SMART READ DATA through a USB bridge (SCSI ATA PASS-THROUGH(16)): the SCSI status byte,
    /// 32 bytes of sense, then the page.
    pub const SAT_SMART: u8 = 4;
    /// SMART RETURN STATUS through a USB bridge: the SCSI status byte and 32 bytes of sense
    /// (CK_COND puts the ATA registers there).
    pub const SAT_STATUS: u8 = 5;
    /// The helper could not open the disk (read-write, admin): `code` says why.
    pub const OPEN: u8 = 6;
}

/// One disk the helper found: its interface path (as SetupAPI names it), its bus type, and
/// what it read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskRaw {
    pub path: Vec<u16>,
    pub bus: u8,
    pub items: Vec<Item>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Msg {
    Hello { pid: u32 },
    Disk(DiskRaw),
    /// A step of the whole job failed (the disks could not be listed): stage and code.
    Error { stage: u8, code: u32 },
    Done,
}

pub mod stage {
    pub const LIST: u8 = 1;
}

const KIND_HELLO: u8 = 1;
const KIND_DISK: u8 = 2;
const KIND_ERROR: u8 = 3;
const KIND_DONE: u8 = 4;
/// The app's request: this kind, then the job's id (and its parameters: none so far).
pub const KIND_REQUEST: u8 = 0x52;
/// The largest Disk message: path, bus, count, and every item at its cap.
pub const MAX_DISK_MSG: usize = 2 + MAX_PATH_UNITS * 2 + 1 + 1 + MAX_ITEMS * (1 + 4 + 2 + MAX_ITEM);

fn put_disk(d: &DiskRaw) -> Vec<u8> {
    let path = &d.path[..d.path.len().min(MAX_PATH_UNITS)];
    let mut p = Vec::new();
    p.extend_from_slice(&(path.len() as u16).to_le_bytes());
    for u in path {
        p.extend_from_slice(&u.to_le_bytes());
    }
    p.push(d.bus);
    let items = &d.items[..d.items.len().min(MAX_ITEMS)];
    p.push(items.len() as u8);
    for it in items {
        let b = &it.bytes[..it.bytes.len().min(MAX_ITEM)];
        p.push(it.what);
        p.extend_from_slice(&it.code.to_le_bytes());
        p.extend_from_slice(&(b.len() as u16).to_le_bytes());
        p.extend_from_slice(b);
    }
    p
}

/// A Disk payload read back strictly: every length within its cap and the payload used whole.
fn get_disk(p: &[u8]) -> Option<DiskRaw> {
    let b = crate::win::Bytes(p);
    let n = b.u16(0)? as usize;
    if n > MAX_PATH_UNITS {
        return None;
    }
    let path: Vec<u16> = b.slice(2, n * 2)?.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let mut o = 2 + n * 2;
    let bus = b.u8(o)?;
    let count = b.u8(o + 1)? as usize;
    o += 2;
    if count > MAX_ITEMS {
        return None;
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let what = b.u8(o)?;
        let code = b.u32(o + 1)?;
        let len = b.u16(o + 5)? as usize;
        if len > MAX_ITEM || !(what::NVME_HEALTH..=what::OPEN).contains(&what) {
            return None;
        }
        let bytes = b.slice(o + 7, len)?.to_vec();
        o += 7 + len;
        items.push(Item { what, code, bytes });
    }
    (o == p.len()).then_some(DiskRaw { path, bus, items })
}

/// A message as bytes: kind, length (u32 LE), payload.
pub fn encode(m: &Msg) -> Vec<u8> {
    let (kind, payload): (u8, Vec<u8>) = match m {
        Msg::Hello { pid } => (KIND_HELLO, pid.to_le_bytes().to_vec()),
        Msg::Disk(d) => (KIND_DISK, put_disk(d)),
        Msg::Error { stage, code } => (KIND_ERROR, [&[*stage][..], &code.to_le_bytes()].concat()),
        Msg::Done => (KIND_DONE, vec![]),
    };
    let mut out = vec![kind];
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

/// The app's request for `job`.
pub fn request(job: Job) -> Vec<u8> {
    vec![KIND_REQUEST, job.id()]
}

/// The helper's reading of what came on the pipe: the job id when it is exactly a request
/// (its kind byte and one id), None for anything else.
pub fn request_of(got: &[u8]) -> Option<u8> {
    (got.len() == 2 && got[0] == KIND_REQUEST).then(|| got[1])
}

/// Reads messages out of the byte stream from the helper. Strict: an unknown kind, a size over
/// its cap, a malformed payload, a message out of order (anything before Hello, a second Hello,
/// anything after Done) or too many disks end the stream as broken for good (the helper is
/// ours, so anything else means someone else).
#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
    disks: usize,
    hello: bool,
    done: bool,
    broken: bool,
}

impl Decoder {
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Msg>, String> {
        if self.broken {
            return Err("the helper's stream was already broken".into());
        }
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 5 {
                break;
            }
            let kind = self.buf[0];
            let len = u32::from_le_bytes(self.buf[1..5].try_into().unwrap()) as usize;
            let cap = match kind {
                KIND_HELLO => 4,
                KIND_DISK => MAX_DISK_MSG,
                KIND_ERROR => 5,
                KIND_DONE => 0,
                k => return self.fail(format!("an unknown message ({k})")),
            };
            if len > cap {
                return self.fail(format!("a message of {len} bytes (at most {cap})"));
            }
            if self.buf.len() < 5 + len {
                break;
            }
            let p: Vec<u8> = self.buf[5..5 + len].to_vec();
            self.buf.drain(..5 + len);
            let m = match kind {
                KIND_HELLO if len == 4 => Msg::Hello { pid: u32::from_le_bytes(p[..4].try_into().unwrap()) },
                KIND_DISK => match get_disk(&p) {
                    Some(d) => Msg::Disk(d),
                    None => return self.fail("a malformed disk record".into()),
                },
                KIND_ERROR if len == 5 => Msg::Error { stage: p[0], code: u32::from_le_bytes(p[1..5].try_into().unwrap()) },
                KIND_DONE if len == 0 => Msg::Done,
                _ => return self.fail(format!("a malformed message (kind {kind}, {len} bytes)")),
            };
            if self.done {
                return self.fail("a message after done".into());
            }
            match (&m, self.hello) {
                (Msg::Hello { .. }, false) => self.hello = true,
                (Msg::Hello { .. }, true) => return self.fail("a second hello".into()),
                (_, false) => return self.fail("a message before hello".into()),
                _ => {}
            }
            match &m {
                Msg::Disk(_) => {
                    self.disks += 1;
                    if self.disks > MAX_DISKS {
                        return self.fail(format!("more than {MAX_DISKS} disks"));
                    }
                }
                Msg::Done | Msg::Error { .. } => self.done = true,
                Msg::Hello { .. } => {}
            }
            out.push(m);
        }
        Ok(out)
    }

    fn fail(&mut self, why: String) -> Result<Vec<Msg>, String> {
        self.broken = true;
        self.buf.clear();
        Err(format!("the helper sent {why}"))
    }
}

/// The helper's arguments: `--helper <job> <pipe>`, the job from the table and the pipe exactly
/// as the app makes it (lower-case hex).
pub fn parse_args(args: &[String]) -> Option<(Job, String)> {
    let [flag, job, pipe] = args else { return None };
    if flag != "--helper" {
        return None;
    }
    let job = Job::from_name(job)?;
    let hex = pipe.strip_prefix(PIPE_PREFIX)?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    Some((job, pipe.clone()))
}

/// The pipe's name: 128 random bits from the system's generator, lower-case hex.
pub fn pipe_name(random: &[u8; 16]) -> String {
    format!("{PIPE_PREFIX}{}", random.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// A file identity: the volume serial and the 128-bit file id.
pub(crate) type FileIdent = (u64, [u8; 16]);

/// Two identities are one file: equal, and neither the serial nor the id is zero (a zero is
/// "unknown", never "the same": VIBEWARE "Identity, not names").
pub(crate) fn same_id(a: FileIdent, b: FileIdent) -> bool {
    a == b && a.0 != 0 && a.1 != [0; 16]
}

/// The identity where a file system has no `FILE_ID_INFO` (FAT, exFAT: where a USB stick
/// usually is): the 32-bit serial and the 64-bit index in the low 8 bytes, the high 8 zero.
pub(crate) fn fallback_id(serial: u32, index_high: u32, index_low: u32) -> FileIdent {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&((u64::from(index_high) << 32) | u64::from(index_low)).to_le_bytes());
    (u64::from(serial), id)
}

/// A verbatim path's plain form: `\\?\C:\x` → `C:\x`, `\\?\UNC\srv\share\x` → `\\srv\share\x`.
/// None for anything else (no prefix, or a volume GUID path that has no plain form).
pub(crate) fn strip_verbatim(p: &[u16]) -> Option<Vec<u16>> {
    let s = String::from_utf16(p).ok()?;
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return Some(format!(r"\\{rest}").encode_utf16().collect());
    }
    let rest = s.strip_prefix(r"\\?\")?;
    let b = rest.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\').then(|| rest.encode_utf16().collect())
}

// ---------- the app's side ----------

/// What an admin job tells the window, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The UAC prompt is up (or about to be).
    Asking,
    /// The user said no at the prompt.
    Declined,
    /// The helper connected and is who it should be.
    Connected,
    Disk(DiskRaw),
    Done,
    Failed(String),
    /// The helper went away before saying Done (killed, crashed): what it sent is kept.
    Gone,
    /// Nobody connected within two minutes (the prompt left open), or the helper ended first.
    NeverConnected(String),
}

#[cfg(windows)]
mod sys {
    use super::*;
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::*;
    use windows_sys::Win32::System::Pipes::*;
    use windows_sys::Win32::System::Threading::*;

    /// This exe's path, as Windows has it (exact UTF-16 units).
    pub fn own_exe() -> Option<Vec<u16>> {
        use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a buffer and its length in units.
        let n = unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        (n > 0 && n < buf.len()).then(|| buf[..n].to_vec())
    }

    /// The image path of process `pid` (None when it cannot be opened or asked).
    pub fn image_of(pid: u32) -> Option<Vec<u16>> {
        // SAFETY: a query-only open of a process by id; closed below.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let img = image_of_handle(h);
        // SAFETY: the handle opened above, closed once.
        unsafe { CloseHandle(h) };
        img
    }

    /// The image path of a process we hold a handle to. The app asks the helper it launched this
    /// way: when the helper runs as another account's administrator, opening it again by its id
    /// is refused, while the handle Windows gave back at the launch can still be asked.
    pub fn image_of_handle(h: HANDLE) -> Option<Vec<u16>> {
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        let mut n = buf.len() as u32;
        // SAFETY: a process handle the caller holds open, a buffer and its length in units.
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) } != 0;
        ok.then(|| buf[..n as usize].to_vec())
    }

    /// What elevated Administrators may do to this process: ask which exe it runs, nothing more
    /// (the helper opens the app's process with exactly this right, and nothing else of it).
    pub const ADMIN_RIGHTS: u32 = PROCESS_QUERY_LIMITED_INFORMATION;

    /// Adds one entry to this process's own access list: Administrators may ask which exe it
    /// runs (`ADMIN_RIGHTS`). A process's default list admits only its own account, SYSTEM and
    /// its logon session, so a helper running as another account's administrator could not check
    /// it is talking to VibeCheckup. An unelevated administrator holds Administrators deny-only,
    /// so only an elevated one gains this, and an elevated administrator can already do far more.
    /// The entries already there stay as they are. Ok, or the Win32 code (the caller carries on:
    /// the helper then ends with its own code and the app says what to do).
    pub fn admit_admins() -> Result<(), u32> {
        use windows_sys::Win32::Security::Authorization::{EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_KERNEL_OBJECT, SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W};
        let mut admins = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
        let mut admins_len = SECURITY_MAX_SID_SIZE;
        // SAFETY: a buffer of SECURITY_MAX_SID_SIZE bytes for the well-known SID, its size given.
        if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admins.as_mut_ptr().cast(), &mut admins_len) } == 0 {
            // SAFETY: no arguments: this thread's last error.
            return Err(unsafe { GetLastError() });
        }
        // SAFETY: the pseudo handle of this process (all access, READ_CONTROL and WRITE_DAC with
        // it); `dacl` points into `sd`, which the system allocated and is freed once below, after
        // the last use of `dacl`; the new list is the system's too, freed once after it is set.
        unsafe {
            let me = GetCurrentProcess();
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let e = GetSecurityInfo(me, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), &mut dacl, std::ptr::null_mut(), &mut sd);
            if e != ERROR_SUCCESS {
                return Err(e);
            }
            if dacl.is_null() {
                // No list at all admits everyone already; a list of one entry would shut out the rest.
                LocalFree(sd as HLOCAL);
                return Ok(());
            }
            let ea = EXPLICIT_ACCESS_W {
                grfAccessPermissions: ADMIN_RIGHTS,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: NO_INHERITANCE,
                Trustee: TRUSTEE_W { pMultipleTrustee: std::ptr::null_mut(), MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE, TrusteeForm: TRUSTEE_IS_SID, TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP, ptstrName: admins.as_mut_ptr().cast() },
            };
            let mut new: *mut ACL = std::ptr::null_mut();
            let e = SetEntriesInAclW(1, &ea, dacl, &mut new);
            LocalFree(sd as HLOCAL);
            if e != ERROR_SUCCESS {
                return Err(e);
            }
            let e = SetSecurityInfo(me, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), new, std::ptr::null());
            LocalFree(new as HLOCAL);
            if e == ERROR_SUCCESS { Ok(()) } else { Err(e) }
        }
    }

    /// A file's identity: its volume's serial number and its 128-bit file id (`FILE_ID_INFO`),
    /// else, where the file system has no `FILE_ID_INFO`, the 32-bit serial and 64-bit index.
    pub(crate) fn file_id(path: &[u16]) -> Option<FileIdent> {
        let mut p = path.to_vec();
        p.push(0);
        // SAFETY: a NUL-terminated path, attributes only, sharing everything; closed below.
        let h = unsafe { CreateFileW(p.as_ptr(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        // SAFETY: plain structs filled by the calls, sizes given.
        let id = unsafe {
            let mut info: FILE_ID_INFO = std::mem::zeroed();
            if GetFileInformationByHandleEx(h, FileIdInfo, (&mut info as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) != 0 {
                Some((info.VolumeSerialNumber, info.FileId.Identifier))
            } else {
                let mut bh: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
                (GetFileInformationByHandle(h, &mut bh) != 0).then(|| fallback_id(bh.dwVolumeSerialNumber, bh.nFileIndexHigh, bh.nFileIndexLow))
            }
        };
        unsafe { CloseHandle(h) };
        id
    }

    /// Two paths name the same file: compared by identity, never by name. A zero serial or id
    /// is unknown, never "the same".
    pub fn same_file(a: &[u16], b: &[u16]) -> bool {
        match (file_id(a), file_id(b)) {
            (Some(x), Some(y)) => same_id(x, y),
            _ => false,
        }
    }

    /// The path the elevated helper is started from: this exe's final path on its volume
    /// (VibeLink R-LINK-1). The elevated token is another logon session with its own drive
    /// letters, so a subst or mapped letter the app was started through does not exist there.
    pub fn launch_path() -> Option<Vec<u16>> {
        own_exe().map(|p| launch_path_of(&p))
    }

    /// `p`'s final path (`GetFinalPathNameByHandleW`, normalized, with its DOS drive letter),
    /// in plain form where that form names the same path; `p` itself when it cannot be opened.
    pub(crate) fn launch_path_of(p: &[u16]) -> Vec<u16> {
        final_path(p).map(plain_if_valid).unwrap_or_else(|| p.to_vec())
    }

    pub(crate) fn final_path(path: &[u16]) -> Option<Vec<u16>> {
        let mut p = path.to_vec();
        p.push(0);
        // SAFETY: a NUL-terminated path, attributes only, sharing everything; closed below.
        let h = unsafe { CreateFileW(p.as_ptr(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a buffer and its length in units.
        let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
        unsafe { CloseHandle(h) };
        (n > 0 && n < buf.len()).then(|| buf[..n].to_vec())
    }

    /// `\\?\C:\x` as `C:\x` and `\\?\UNC\srv\share\x` as `\\srv\share\x`, but only when the plain
    /// form is valid: under MAX_PATH and unchanged by Win32 path normalization. Else verbatim.
    pub(crate) fn plain_if_valid(verbatim: Vec<u16>) -> Vec<u16> {
        let Some(plain) = super::strip_verbatim(&verbatim) else { return verbatim };
        let mut z = plain.clone();
        z.push(0);
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a NUL-terminated path, a buffer and its length in units.
        let n = unsafe { GetFullPathNameW(z.as_ptr(), buf.len() as u32, buf.as_mut_ptr(), std::ptr::null_mut()) } as usize;
        if plain.len() < MAX_PATH as usize && n > 0 && n < buf.len() && buf[..n] == plain[..] { plain } else { verbatim }
    }

    pub fn random16() -> Option<[u8; 16]> {
        use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
        let mut b = [0u8; 16];
        // SAFETY: a 16-byte buffer; the system's preferred generator.
        (unsafe { BCryptGenRandom(std::ptr::null_mut(), b.as_mut_ptr(), 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } == 0).then_some(b)
    }

    /// The process runs elevated (its token's TokenElevation).
    pub fn elevated() -> bool {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process's token, query only; closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
            return false;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut n = 0u32;
        let ok = unsafe { GetTokenInformation(tok, TokenElevation, (&mut e as *mut TOKEN_ELEVATION).cast(), size_of::<TOKEN_ELEVATION>() as u32, &mut n) } != 0;
        unsafe { CloseHandle(tok) };
        ok && e.TokenIsElevated != 0
    }

    /// A security descriptor whose DACL allows the current user and elevated Administrators (read
    /// and write). The Administrators entry matches only an elevated token: when a standard user
    /// types an administrator's password at the Windows prompt, the helper runs as that
    /// administrator and must still reach the pipe. Who may open the pipe is not the gate: the app
    /// takes as its client only the process it launched, running this very exe (`serve`).
    struct UserAndAdmins {
        _token_user: Vec<u64>,
        _admins: Vec<u64>,
        _acl: Vec<u64>,
        sd: Box<SECURITY_DESCRIPTOR>,
    }

    fn user_and_admins() -> Option<UserAndAdmins> {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process's token, query only; closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
            return None;
        }
        let mut need = 0u32;
        unsafe { GetTokenInformation(tok, TokenUser, std::ptr::null_mut(), 0, &mut need) };
        let mut tu = vec![0u64; (need as usize).div_ceil(8).max(8)];
        let ok = unsafe { GetTokenInformation(tok, TokenUser, tu.as_mut_ptr().cast(), (tu.len() * 8) as u32, &mut need) } != 0;
        unsafe { CloseHandle(tok) };
        if !ok {
            return None;
        }
        // SAFETY: the buffer holds a TOKEN_USER written by the call above.
        let sid = unsafe { (*(tu.as_ptr() as *const TOKEN_USER)).User.Sid };
        // SAFETY: `sid` points into `tu`, a TOKEN_USER the call above filled.
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        let mut admins = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
        let mut admins_len = SECURITY_MAX_SID_SIZE;
        // SAFETY: a buffer of SECURITY_MAX_SID_SIZE bytes for the well-known SID, its size given.
        if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admins.as_mut_ptr().cast(), &mut admins_len) } == 0 {
            return None;
        }
        let acl_len = size_of::<ACL>() + 2 * size_of::<ACCESS_ALLOWED_ACE>() + sid_len + admins_len as usize;
        let mut acl = vec![0u64; acl_len.div_ceil(8)];
        let pacl = acl.as_mut_ptr() as *mut ACL;
        // SAFETY: an ACL buffer of `acl_len` bytes, room for two ACEs: the user's SID and
        // Administrators', both valid SIDs in buffers that outlive the call.
        unsafe {
            if InitializeAcl(pacl, acl_len as u32, ACL_REVISION) == 0
                || AddAccessAllowedAce(pacl, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, sid) == 0
                || AddAccessAllowedAce(pacl, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, admins.as_mut_ptr().cast()) == 0
            {
                return None;
            }
        }
        let mut sd: Box<SECURITY_DESCRIPTOR> = Box::new(unsafe { std::mem::zeroed() });
        let psd = (&mut *sd as *mut SECURITY_DESCRIPTOR).cast();
        // SAFETY: a descriptor in our memory, the DACL above (both outlive the pipe's creation).
        unsafe {
            if InitializeSecurityDescriptor(psd, 1 /* SECURITY_DESCRIPTOR_REVISION */) == 0 || SetSecurityDescriptorDacl(psd, 1, pacl, 0) == 0 {
                return None;
            }
        }
        Some(UserAndAdmins { _token_user: tu, _admins: admins, _acl: acl, sd })
    }

    /// The app's end of the pipe: one instance, overlapped, the user and elevated Administrators
    /// only, no remote clients.
    pub struct Server {
        pub h: HANDLE,
        pub name: String,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            // SAFETY: created in `create`, closed once.
            unsafe { CloseHandle(self.h) };
        }
    }

    // SAFETY: the handle is used by one thread at a time (the admin worker's).
    unsafe impl Send for Server {}

    pub fn create() -> Result<Server, String> {
        let r = random16().ok_or("no random numbers from the system")?;
        let name = pipe_name(&r);
        let sec = user_and_admins().ok_or("the pipe's access rules could not be made")?;
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: (&*sec.sd as *const SECURITY_DESCRIPTOR) as *mut _, bInheritHandle: 0 };
        let w = crate::win::wide(&name);
        // SAFETY: a NUL-terminated name and attributes that live through the call.
        let h = unsafe {
            CreateNamedPipeW(
                w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                64 * 1024,
                64 * 1024,
                0,
                &sa,
            )
        };
        drop(sec);
        if h == INVALID_HANDLE_VALUE {
            return Err(format!("the pipe did not open ({})", std::io::Error::last_os_error()));
        }
        Ok(Server { h, name })
    }

    /// How an overlapped wait ended.
    pub enum End {
        Done(u32),
        Deadline,
        Stopped,
        ProcessGone,
        Error(u32),
    }

    /// Wait for an overlapped operation in 100 ms steps until done, `deadline`, `stop`, or
    /// `process` ends; anything but done cancels it first.
    pub fn wait(h: HANDLE, ov: &mut OVERLAPPED, deadline: Instant, stop: &AtomicBool, process: HANDLE) -> End {
        loop {
            let mut n = 0u32;
            // SAFETY: the operation started on `h` with `ov`; a 100 ms wait.
            if unsafe { GetOverlappedResultEx(h, ov, &mut n, 100, 0) } != 0 {
                return End::Done(n);
            }
            let e = unsafe { GetLastError() };
            if e != WAIT_TIMEOUT && e != WAIT_IO_COMPLETION && e != ERROR_IO_INCOMPLETE {
                return End::Error(e);
            }
            let why = if Instant::now() >= deadline {
                Some(End::Deadline)
            } else if stop.load(Ordering::SeqCst) {
                Some(End::Stopped)
            } else if !process.is_null() && unsafe { WaitForSingleObject(process, 0) } == WAIT_OBJECT_0 {
                Some(End::ProcessGone)
            } else {
                None
            };
            if let Some(w) = why {
                // SAFETY: cancel our own operation, then wait for it to finish with `ov`.
                unsafe {
                    CancelIoEx(h, ov);
                    let mut n = 0u32;
                    GetOverlappedResult(h, ov, &mut n, 1);
                }
                return w;
            }
        }
    }

    pub struct WinEvent(pub HANDLE);
    impl Drop for WinEvent {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    pub fn event() -> WinEvent {
        // SAFETY: an unnamed manual-reset event.
        WinEvent(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })
    }

    pub fn overlapped(ev: &WinEvent) -> OVERLAPPED {
        // SAFETY: all-zero is a valid OVERLAPPED.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = ev.0;
        ov
    }

    /// The app's pipe, listening: the connect is under way before the helper is launched, so a
    /// helper that connects at once, and maybe ends at once, is still seen connecting.
    pub struct Listening {
        h: HANDLE,
        _ev: WinEvent,
        ov: Box<OVERLAPPED>,
        /// The connect is still under way (cancelled when this goes).
        pending: bool,
    }

    impl Drop for Listening {
        fn drop(&mut self) {
            if self.pending {
                // SAFETY: cancel our own connect, then wait for it to finish with `ov`, which
                // lives until the fields go, after this.
                unsafe {
                    CancelIoEx(self.h, &*self.ov);
                    let mut n = 0u32;
                    GetOverlappedResult(self.h, &*self.ov, &mut n, 1);
                }
            }
        }
    }

    /// Start listening on `server` (it must outlive the result). Someone already connected is
    /// fine here: the client check after the launch tells who it is.
    pub fn listen(server: &Server) -> Result<Listening, String> {
        let ev = event();
        let mut ov = Box::new(overlapped(&ev));
        // SAFETY: an overlapped connect on our pipe; `ov` is boxed, so it stays put until the
        // connect is done or cancelled (`Listening`'s drop).
        let c = unsafe { ConnectNamedPipe(server.h, &mut *ov) };
        // SAFETY: no arguments: this thread's last error.
        let err = unsafe { GetLastError() };
        let pending = if c != 0 || err == ERROR_PIPE_CONNECTED {
            false
        } else if err == ERROR_IO_PENDING {
            true
        } else {
            return Err(format!("the pipe did not wait ({})", std::io::Error::from_raw_os_error(err as i32)));
        };
        Ok(Listening { h: server.h, _ev: ev, ov, pending })
    }

    /// The relaunch: this exe (from its final path), elevated, with the job's arguments. Blocks
    /// until the UAC prompt is answered. Ok(process handle), or Err(Win32 code): 1223 is "the
    /// user said no".
    pub fn relaunch(job: Job, pipe: &str, hwnd: isize) -> Result<HANDLE, u32> {
        use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx};
        use windows_sys::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
        let mut file = launch_path().ok_or(2u32)?;
        file.push(0);
        let params = crate::win::wide(&format!("--helper {} {pipe}", job.name()));
        let verb = crate::win::wide("runas");
        // SAFETY: COM for the shell on this thread; the struct's strings outlive the call.
        unsafe {
            CoInitializeEx(std::ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
            let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
            info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
            info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
            info.hwnd = hwnd as *mut _;
            info.lpVerb = verb.as_ptr();
            info.lpFile = file.as_ptr();
            info.lpParameters = params.as_ptr();
            info.nShow = 0; // SW_HIDE: the helper has no window anyway
            if ShellExecuteExW(&mut info) == 0 {
                return Err(GetLastError());
            }
            if info.hProcess.is_null() {
                return Err(ERROR_INVALID_HANDLE);
            }
            Ok(info.hProcess)
        }
    }

    /// One admin job, start to end, on the calling (worker) thread: everything it learns goes
    /// to `emit`, in order. `stop` gives up (the window closed, or the job was superseded).
    pub fn run_job(job: Job, hwnd: isize, stop: &AtomicBool, emit: &dyn Fn(Event)) {
        let started = Instant::now();
        let server = match create() {
            Ok(s) => s,
            Err(e) => return emit(Event::Failed(e)),
        };
        // The helper may run as another account's administrator (a password typed at the
        // prompt): let it check this process. If that fails, the helper says so by its exit code.
        let _ = admit_admins();
        let listening = match listen(&server) {
            Ok(l) => l,
            Err(e) => return emit(Event::Failed(e)),
        };
        emit(Event::Asking);
        let process = match relaunch(job, &server.name, hwnd) {
            Ok(p) => p,
            Err(ERROR_CANCELLED) => return emit(Event::Declined),
            Err(e) => return emit(Event::Failed(format!("the helper did not start ({})", std::io::Error::from_raw_os_error(e as i32)))),
        };
        let proc_ = crate::win::Handle(process);
        // SAFETY: a process handle we hold.
        let helper_pid = unsafe { GetProcessId(proc_.raw()) };
        if stop.load(Ordering::SeqCst) {
            return; // given up while the prompt was open: the helper finds no pipe and ends
        }
        serve(&server, listening, proc_.raw(), helper_pid, job, started + CONNECT_WAIT, stop, emit);
    }

    /// How long the app waits for a helper that broke off to end, to read why from its exit code.
    /// Only a failure waits this long; a helper ending on its own takes far less, even on a busy PC.
    const ENDED_WAIT: u32 = 5000;

    /// The exit code of `process` once it has ended, waiting at most `ENDED_WAIT` (None: still
    /// running, no handle, or not readable).
    fn ended(process: HANDLE) -> Option<u32> {
        if process.is_null() {
            return None;
        }
        // SAFETY: a process handle the caller holds open; a bounded wait.
        if unsafe { WaitForSingleObject(process, ENDED_WAIT) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: the same handle and an out value.
        (unsafe { GetExitCodeProcess(process, &mut code) } != 0 && code != 259).then_some(code)
    }

    /// The helper went away. Before its hello, a helper that ended because it could not check
    /// the app never read a disk, so that is said in plain words, not as an early end.
    fn gone(process: HANDLE, hello: bool) -> Event {
        if !hello && ended(process) == Some(EXIT_NO_REACH) {
            return Event::NeverConnected(super::gone_text(Some(EXIT_NO_REACH)));
        }
        Event::Gone
    }

    /// Wait for the helper (`pid`, started as `process`) to connect on `l` until `deadline`,
    /// check it is that process running this exe, send it the request, then read what it says
    /// until done.
    #[allow(clippy::too_many_arguments)]
    pub fn serve(server: &Server, mut l: Listening, process: HANDLE, pid: u32, job: Job, deadline: Instant, stop: &AtomicBool, emit: &dyn Fn(Event)) {
        if l.pending {
            let end = wait(server.h, &mut l.ov, deadline, stop, process);
            // Done, or cancelled and finished by `wait`.
            l.pending = false;
            match end {
                End::Done(_) => {}
                End::Deadline => return emit(Event::NeverConnected("the helper did not connect within 2 minutes".into())),
                End::Stopped => return,
                End::ProcessGone => return emit(Event::NeverConnected(super::gone_text(ended(process)))),
                End::Error(e) => return emit(Event::Failed(format!("the pipe failed ({})", std::io::Error::from_raw_os_error(e as i32)))),
            }
        }
        drop(l);
        // Who connected: the process we started (by id), running this exe, asked through the
        // handle the launch gave back (a helper running as another account's administrator
        // refuses to be opened again by its id).
        let mut client = 0u32;
        // SAFETY: our pipe handle and an out value.
        let ok = unsafe { GetNamedPipeClientProcessId(server.h, &mut client) } != 0;
        let same = match (own_exe(), image_of_handle(process)) {
            (Some(a), Some(b)) => same_file(&a, &b),
            _ => false,
        };
        if !(ok && client == pid && same) {
            if ok && client != pid {
                return emit(Event::Failed(super::STRANGER.into()));
            }
            // Our helper, or a client already gone: a helper that ended says why by its code.
            return emit(match ended(process) {
                Some(code) => Event::NeverConnected(super::gone_text(Some(code))),
                None if ok => Event::Failed(super::unchecked_helper()),
                None => Event::Failed(super::STRANGER.into()),
            });
        }
        emit(Event::Connected);
        // The request: only now does the helper start its job.
        let req = request(job);
        let wev = event();
        let mut wov = overlapped(&wev);
        // SAFETY: an overlapped write of `req`, waited for below while `req` lives.
        let r = unsafe { WriteFile(server.h, req.as_ptr(), req.len() as u32, std::ptr::null_mut(), &mut wov) };
        if r == 0 && unsafe { GetLastError() } == ERROR_IO_PENDING {
            let never = AtomicBool::new(false);
            if !matches!(wait(server.h, &mut wov, Instant::now() + Duration::from_secs(5), &never, std::ptr::null_mut()), End::Done(_)) {
                return emit(gone(process, false));
            }
        } else if r == 0 {
            return emit(gone(process, false));
        }
        read_loop(server, process, job, stop, emit);
    }

    fn read_loop(server: &Server, process: HANDLE, job: Job, stop: &AtomicBool, emit: &dyn Fn(Event)) {
        let mut hello = false;
        let mut dec = Decoder::default();
        let mut buf = vec![0u8; 16 * 1024];
        // The helper's own watchdog ends it at its limit; a little more for the pipe to say so.
        let end = Instant::now() + job.hard_limit() + Duration::from_secs(15);
        loop {
            let ev = event();
            let mut ov = overlapped(&ev);
            // SAFETY: an overlapped read into `buf`, waited for below before `buf` is touched.
            let r = unsafe { ReadFile(server.h, buf.as_mut_ptr(), buf.len() as u32, std::ptr::null_mut(), &mut ov) };
            let err = unsafe { GetLastError() };
            let n = if r != 0 {
                let mut n = 0u32;
                unsafe { GetOverlappedResult(server.h, &ov, &mut n, 1) };
                n
            } else if err == ERROR_IO_PENDING {
                match wait(server.h, &mut ov, end, stop, std::ptr::null_mut()) {
                    End::Done(n) => n,
                    // Stopped: the window is closing; the helper sees its pipe close and ends.
                    End::Stopped => return,
                    End::Deadline | End::ProcessGone | End::Error(_) => return emit(gone(process, hello)),
                }
            } else {
                // ERROR_BROKEN_PIPE: the helper is gone.
                return emit(gone(process, hello));
            };
            if n == 0 {
                continue;
            }
            match dec.push(&buf[..n as usize]) {
                Ok(msgs) => {
                    for m in msgs {
                        match m {
                            Msg::Hello { .. } => hello = true,
                            Msg::Disk(d) => emit(Event::Disk(d)),
                            Msg::Error { stage, code } => {
                                let what = if stage == super::stage::LIST { "the helper could not list the disks" } else { "the helper failed" };
                                return emit(Event::Failed(format!("{what} ({})", std::io::Error::from_raw_os_error(code as i32))));
                            }
                            Msg::Done => return emit(Event::Done),
                        }
                    }
                }
                Err(e) => return emit(Event::Failed(e)),
            }
        }
    }

    // ---------- the helper's side ----------

    /// The helper's end of the pipe (synchronous: one thread reads and writes).
    pub struct Client(pub HANDLE);
    impl Drop for Client {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    impl Client {
        pub fn send(&self, m: &Msg) -> bool {
            let b = encode(m);
            let mut n = 0u32;
            // SAFETY: a synchronous write of `b`.
            unsafe { WriteFile(self.0, b.as_ptr(), b.len() as u32, &mut n, std::ptr::null_mut()) != 0 && n as usize == b.len() }
        }

        /// The app's request, within `wait`: Some(job id) when it came whole and well-formed.
        pub fn request(&self, wait: Duration) -> Option<u8> {
            let t0 = Instant::now();
            let mut got = Vec::new();
            while t0.elapsed() < wait {
                let mut avail = 0u32;
                // SAFETY: a peek that copies nothing.
                if unsafe { PeekNamedPipe(self.0, std::ptr::null_mut(), 0, std::ptr::null_mut(), &mut avail, std::ptr::null_mut()) } == 0 {
                    return None; // the pipe broke
                }
                if avail == 0 {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                let mut b = [0u8; 16];
                let mut n = 0u32;
                // SAFETY: a read of at most what is waiting.
                if unsafe { ReadFile(self.0, b.as_mut_ptr(), avail.min(16), &mut n, std::ptr::null_mut()) } == 0 {
                    return None;
                }
                got.extend_from_slice(&b[..n as usize]);
                if got.len() >= 2 {
                    return crate::helper::request_of(&got);
                }
            }
            None
        }
    }

    /// Connect to the app's pipe, identification-level only (the app cannot act as us), and
    /// check that its server is this exe. Err: the exit code, `EXIT_NO_REACH` when the app's
    /// process could not be opened to check it, else 5.
    pub fn connect(pipe: &str) -> Result<Client, u32> {
        let w = crate::win::wide(pipe);
        for _ in 0..3 {
            // SAFETY: a NUL-terminated name; the handle is ours.
            let h = unsafe {
                CreateFileW(w.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, std::ptr::null_mut())
            };
            if h == INVALID_HANDLE_VALUE {
                if unsafe { GetLastError() } == ERROR_PIPE_BUSY {
                    unsafe { WaitNamedPipeW(w.as_ptr(), 2000) };
                    continue;
                }
                return Err(5);
            }
            let c = Client(h);
            let mut server = 0u32;
            if unsafe { GetNamedPipeServerProcessId(h, &mut server) } == 0 {
                return Err(5);
            }
            // The helper checks a real path of its own (R-LINK-1: started from the final path).
            let mine = launch_path().ok_or(5u32)?;
            let theirs = image_of(server).ok_or(EXIT_NO_REACH)?;
            return if same_file(&mine, &theirs) { Ok(c) } else { Err(5) };
        }
        Err(5)
    }
}

#[cfg(windows)]
pub use sys::{Client, connect, elevated, launch_path, own_exe, run_job, same_file, serve};

/// The helper's exit code when it could not open the app's process to check it is VibeCheckup:
/// it runs as another account's administrator, and Windows kept it out.
pub const EXIT_NO_REACH: u32 = 6;

/// Why the helper ended before it read a disk, from its exit code (`run`): 3, Windows started it
/// without administrator rights; 5, it found no pipe it could open, or something other than this
/// app at the other end; 6, it ran as another account's administrator and could not open this
/// app to check it. The app lets an elevated administrator check it, so that should get through;
/// if it still does not, signing in as that administrator does. Each text fits the 200
/// characters the window keeps of a failure.
pub fn gone_text(code: Option<u32>) -> String {
    match code {
        Some(EXIT_NO_REACH) => "the helper ran as the administrator whose password was typed and Windows kept it from checking VibeCheckup, so no disk was read; sign in as that administrator, or run it from an account that is one".into(),
        Some(3) => "Windows started the helper without administrator rights".into(),
        Some(5) => "the helper started but could not connect back to VibeCheckup".into(),
        _ => "the helper ended before it connected".into(),
    }
}

/// The helper Windows started connected, but its exe could not be checked through the handle
/// the launch gave back.
pub fn unchecked_helper() -> String {
    "Windows started the helper, but VibeCheckup could not check that it is VibeCheckup, so it was closed and no disk was read; if you typed another account's password, sign in as that administrator".into()
}

/// The alarm for a process on the helper's pipe that is not the one VibeCheckup started.
pub const STRANGER: &str = "something else connected to the helper's pipe: it was closed";

/// The helper's whole life (`VibeCheckup.exe --helper <job> <pipe>`): the exit code.
/// 0 done, 2 bad arguments or a job not in the table, 3 not elevated, 4 the hard limit,
/// 5 the pipe or its server was wrong (or no valid request came), 6 (`EXIT_NO_REACH`) the app's
/// process could not be opened to check it (another account's administrator, kept out).
#[cfg(windows)]
pub fn run(args: &[String]) -> i32 {
    let Some((job, pipe)) = parse_args(args) else { return 2 };
    if !elevated() {
        return 3;
    }
    let limit = job.hard_limit();
    std::thread::spawn(move || {
        std::thread::sleep(limit);
        // SAFETY: ends this process; the OS closes every handle with it.
        unsafe { windows_sys::Win32::System::Threading::ExitProcess(4) };
    });
    let client = match connect(&pipe) {
        Ok(c) => c,
        Err(code) => return code as i32,
    };
    if !client.send(&Msg::Hello { pid: std::process::id() }) {
        return 5;
    }
    if client.request(REQUEST_WAIT) != Some(job.id()) {
        return 5;
    }
    match job {
        Job::DiskHealth => crate::disks::helper_job(&|m| client.send(&m)),
    }
    0
}
