//! Device Manager's problem codes (CM_PROB_*) in plain words. Code 22 (disabled) is information,
//! not an error; code 28 on a device of no known class is an unknown device without a driver.
//! Other codes are shown raw.

use crate::say::{Txt, int, t, tf};

pub const DISABLED: u32 = 22;
pub const FAILED_INSTALL: u32 = 28;

/// Every code with words.
pub const KNOWN: [u32; 19] = [1, 3, 10, 12, 14, 18, 19, 21, 24, 28, 31, 32, 37, 39, 41, 43, 48, 49, 52];

pub fn words(code: u32) -> Option<&'static str> {
    Some(match code {
        1 => "not configured correctly",
        3 => "its driver may be damaged, or the PC is low on memory",
        10 => "cannot start",
        12 => "cannot find enough free resources",
        14 => "needs a restart to work",
        18 => "its driver needs reinstalling",
        19 => "its registry entry is damaged",
        21 => "Windows is removing it",
        24 => "is not present or not working",
        28 => "has no driver installed",
        31 => "is not working: Windows could not load its driver",
        32 => "its driver's service is disabled",
        37 => "its driver failed to start",
        39 => "its driver is damaged or missing",
        41 => "its driver loaded but the hardware was not found",
        43 => "was stopped after it reported a problem",
        48 => "its driver is blocked because it is known to cause problems",
        49 => "the system's registry is too large",
        52 => "its driver is not signed",
        _ => return None,
    })
}

/// A problem in words: "cannot start (code 10)", or "problem code 47" for the rest; code 28 on
/// an unknown class: "unknown device: no driver (code 28)".
pub fn describe(code: u32, unknown_class: bool) -> Txt {
    if code == FAILED_INSTALL && unknown_class {
        return tf("unknown device: no driver (code {0})", vec![int(code)]);
    }
    match words(code) {
        Some(w) => tf("{0} (code {1})", vec![t(w), int(code)]),
        None => tf("problem code {0}", vec![int(code)]),
    }
}
