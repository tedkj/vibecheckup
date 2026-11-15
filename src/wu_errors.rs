//! Windows Update error codes in plain words: a short table of the ones techs meet most (Ted
//! adds to it). Anything else is shown raw.

use crate::say::{Txt, raw, t, tf};

/// The meaning of an update error, when the table knows it.
pub fn meaning(code: u32) -> Option<&'static str> {
    Some(match code {
        0x800F0922 => "the update could not finish: often too little room on the system reserved partition, or a VPN or network problem during the update",
        0x80070002 => "a file the update needs was not found (a damaged download)",
        0x8024A105 => "Windows Update could not finish the download (a network or Windows Update problem)",
        0x800F081F => "files Windows needs to repair itself were not found (damaged component store)",
        0x80073712 => "a file the update needs is missing or damaged (damaged component store)",
        0x80070643 => "the installation failed (often a recovery partition that is too small)",
        0x8007000D => "the update's data is invalid or damaged",
        0x80240034 => "the update could not be downloaded",
        0x800F0988 => "cleaning up old updates failed",
        0x80070070 => "there is not enough free disk space",
        0x80070005 => "access was denied",
        _ => return None,
    })
}

/// "0x80073712: a file the update needs is missing or damaged …", or the code alone.
pub fn describe(code: u32) -> Txt {
    match meaning(code) {
        Some(m) => tf("{0}: {1}", vec![raw(format!("0x{code:08X}")), t(m)]),
        None => raw(format!("0x{code:08X}")),
    }
}

/// "0x80073712" (the event's errorCode field), "-2146498794" or "2148468530": the code, or None.
pub fn parse_code(s: &str) -> Option<u32> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u32::from_str_radix(h, 16).ok();
    }
    if let Ok(n) = s.parse::<i64>() {
        return u32::try_from(n).ok().or_else(|| i32::try_from(n).ok().map(|v| v as u32));
    }
    None
}
