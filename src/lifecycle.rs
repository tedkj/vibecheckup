//! Windows' support status from the bundled, dated `assets/lifecycle.txt` (one line per
//! Windows version and edition family), the edition from `EditionID` (never `ProductName`, which
//! says "Windows 10" on Windows 11), and today's date (injected, so the tests walk every end
//! date). Stated plainly.

use crate::say::{Txt, Ymd, raw, t, tf};
use crate::section::{Finding, Fix, Level};

pub const FILE: &str = include_str!("../assets/lifecycle.txt");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    HomePro,
    EntEdu,
    Ltsc,
    IotLtsc,
}

impl Family {
    fn key(self) -> &'static str {
        match self {
            Family::HomePro => "home-pro",
            Family::EntEdu => "ent-edu",
            Family::Ltsc => "ltsc",
            Family::IotLtsc => "iot-ltsc",
        }
    }
}

/// `EditionID` as people call it ("Core" is Home), and its lifecycle family. Unknown IDs: None
/// (the caller shows the ID raw).
pub fn edition(id: &str) -> Option<(&'static str, Family)> {
    use Family::*;
    Some(match id {
        "Core" => ("Home", HomePro),
        "CoreN" => ("Home N", HomePro),
        "CoreSingleLanguage" => ("Home Single Language", HomePro),
        "CoreCountrySpecific" => ("Home China", HomePro),
        "Professional" => ("Pro", HomePro),
        "ProfessionalN" => ("Pro N", HomePro),
        "ProfessionalEducation" => ("Pro Education", HomePro),
        "ProfessionalEducationN" => ("Pro Education N", HomePro),
        "ProfessionalWorkstation" => ("Pro for Workstations", HomePro),
        "ProfessionalWorkstationN" => ("Pro for Workstations N", HomePro),
        "CloudEdition" => ("SE", HomePro),
        "CloudEditionN" => ("SE N", HomePro),
        "Enterprise" => ("Enterprise", EntEdu),
        "EnterpriseN" => ("Enterprise N", EntEdu),
        "EnterpriseG" => ("Enterprise G", EntEdu),
        "Education" => ("Education", EntEdu),
        "EducationN" => ("Education N", EntEdu),
        "IoTEnterprise" => ("IoT Enterprise", EntEdu),
        "ServerRdsh" => ("Enterprise multi-session", EntEdu),
        "EnterpriseS" => ("Enterprise LTSC", Ltsc),
        "EnterpriseSN" => ("Enterprise N LTSC", Ltsc),
        "IoTEnterpriseS" => ("IoT Enterprise LTSC", IotLtsc),
        _ => return None,
    })
}

/// One line of the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub windows: u8,
    pub version: String,
    pub family: String,
    pub last: Ymd,
    /// Shipped on new PCs only: never offered as an update.
    pub new_pcs: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    pub checked: Option<Ymd>,
    pub entries: Vec<Entry>,
}

/// The table, read strictly: a line that does not parse is skipped (and a test fails on it).
pub fn parse(text: &str) -> Table {
    let mut checked = None;
    let mut entries = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(d) = line.strip_prefix("checked:") {
            checked = checked.or(Ymd::parse(d));
            continue;
        }
        let f: Vec<&str> = line.split('|').map(str::trim).collect();
        if !(4..=5).contains(&f.len()) {
            continue;
        }
        let (Ok(windows), Some(last)) = (f[0].parse::<u8>(), Ymd::parse(f[3])) else { continue };
        entries.push(Entry { windows, version: f[1].to_string(), family: f[2].to_string(), last, new_pcs: f.get(4) == Some(&"new-pcs") });
    }
    Table { checked, entries }
}

pub fn table() -> Table {
    parse(FILE)
}

impl Table {
    pub fn last_day(&self, windows: u8, version: &str, family: Family) -> Option<Ymd> {
        self.entries.iter().find(|e| e.windows == windows && e.version.eq_ignore_ascii_case(version) && e.family == family.key()).map(|e| e.last)
    }

    /// The oldest newer version still supported on `today` that is offered as an update:
    /// "updating to 25H2 is free".
    fn next_version(&self, windows: u8, family: Family, after: Ymd, today: Ymd) -> Option<&Entry> {
        self.entries
            .iter()
            .filter(|e| e.windows == windows && e.family == family.key() && !e.new_pcs && e.version != "*" && e.version != "esu" && e.last > after && e.last >= today && !e.version.starts_with("lts"))
            .min_by_key(|e| e.last)
    }
}

/// What the registry says about this Windows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Os {
    pub edition_id: Option<String>,
    pub display_version: Option<String>,
    pub release_id: Option<String>,
    pub build: Option<u32>,
}

impl Os {
    pub fn windows(&self) -> Option<u8> {
        self.build.map(|b| if b >= 22000 { 11 } else { 10 })
    }

    /// The table's version key: "25H2", "2004", or the LTSC release by build.
    pub fn version_key(&self) -> Option<String> {
        let fam = self.edition_id.as_deref().and_then(edition).map(|e| e.1);
        if matches!(fam, Some(Family::Ltsc) | Some(Family::IotLtsc)) {
            return match self.build? {
                14393 => Some("ltsb2016".into()),
                17763 => Some("ltsc2019".into()),
                19044 => Some("ltsc2021".into()),
                26100 => Some("ltsc2024".into()),
                _ => None,
            };
        }
        self.display_version.clone().filter(|v| !v.is_empty()).or_else(|| self.release_id.clone()).map(|v| v.to_ascii_uppercase())
    }
}

/// The support verdict as a finding: plainly when it ends or ended, unknown when the table does
/// not know this edition or version.
pub fn support(os: &Os, table: &Table, today: Ymd) -> Finding {
    let checked = table.checked.unwrap_or(Ymd::new(1970, 1, 1));
    let (Some(windows), Some(id)) = (os.windows(), os.edition_id.as_deref()) else {
        return Finding::new(Level::Unknown, t("Which Windows this is could not be read."));
    };
    let Some((name, family)) = edition(id) else {
        return Finding::new(Level::Unknown, tf("The support status of this edition ({0}) is not in VibeCheckup's table.", vec![raw(id)]));
    };
    let version = os.version_key().unwrap_or_default();
    let ltsc = matches!(family, Family::Ltsc | Family::IotLtsc);
    // Windows 11 SE: 24H2 was its last version (Microsoft's Home and Pro page), so there is
    // nothing to update to: past its end it is said like LTSC, without update advice.
    let se = matches!(id, "CloudEdition" | "CloudEditionN");
    // "Windows 11 24H2" (the version), and the whole name: "Windows 11 25H2 Pro", "Windows 10
    // Enterprise LTSC 2021".
    let label = || -> Txt { tf("Windows {0} {1}", vec![raw(windows.to_string()), raw(version.clone())]) };
    let full = || -> Txt {
        if ltsc {
            tf("Windows {0} {1} {2}", vec![raw(windows.to_string()), raw(name), raw(ltsc_year(&version))])
        } else {
            tf("Windows {0} {1} {2}", vec![raw(windows.to_string()), raw(version.clone()), raw(name)])
        }
    };
    let last = table.last_day(windows, &version, family).or_else(|| if windows == 10 && !ltsc { table.last_day(10, "*", family) } else { None });
    let Some(last) = last else {
        return Finding::new(Level::Unknown, tf("The support status of {0} is not in VibeCheckup's table (checked {1}).", vec![full(), Txt::Date(checked)]));
    };
    // Windows 10 (not LTSC): the product ended as a whole; the version does not matter.
    if windows == 10 && !ltsc {
        let w10_end = table.last_day(10, "22H2", family).unwrap_or(last);
        if today > w10_end {
            let esu = table.last_day(10, "esu", Family::HomePro).filter(|_| family == Family::HomePro);
            return match esu {
                Some(e) if today <= e => Finding::new(
                    Level::Warn,
                    tf("Windows 10 stopped getting security updates on {0}. Home users can get a free extra year of security updates (ESU) until {1}; after that this PC gets no security fixes.", vec![Txt::LongDate(w10_end), Txt::LongDate(e)]),
                )
                .fix(Fix::LeaveWindows10),
                Some(e) => Finding::new(Level::Bad, tf("Windows 10 stopped getting security updates on {0}. The free extra year for home users (ESU) ended {1}. This PC no longer gets security fixes.", vec![Txt::LongDate(w10_end), Txt::LongDate(e)]))
                    .fix(Fix::LeaveWindows10),
                None => Finding::new(
                    Level::Warn,
                    tf("Windows 10 stopped getting security updates on {0}. This PC no longer gets security fixes, unless your organisation pays Microsoft for Extended Security Updates.", vec![Txt::LongDate(w10_end)]),
                )
                .fix(Fix::LeaveWindows10),
            };
        }
        if today > last {
            // An old Windows 10 version before the product's end.
            return Finding::new(Level::Warn, tf("{0} got its last security update on {1}. Updating to 22H2 is free, through Windows Update.", vec![full(), Txt::LongDate(last)])).fix(Fix::RunUpdates);
        }
        return near_or_ok(full(), last, today);
    }
    if today > last {
        if ltsc || se {
            return Finding::new(Level::Bad, tf("{0} got its last security update on {1}. This PC no longer gets security fixes.", vec![full(), Txt::LongDate(last)]));
        }
        let fam_words = match family {
            Family::HomePro => t("Home and Pro"),
            _ => t("Enterprise and Education"),
        };
        return match table.next_version(windows, family, last, today) {
            Some(next) => Finding::new(
                Level::Warn,
                tf("{0} {1} got their last security update on {2}. Updating to {3} is free, through Windows Update.", vec![label(), fam_words, Txt::LongDate(last), raw(next.version.clone())]),
            )
            .fix(Fix::UpdateWindows11),
            None => Finding::new(Level::Warn, tf("{0} {1} got their last security update on {2}. Updating to a newer version is free, through Windows Update.", vec![label(), fam_words, Txt::LongDate(last)])).fix(Fix::UpdateWindows11),
        };
    }
    near_or_ok(full(), last, today)
}

/// Supported: said with its end date; the last 90 days are worth a look.
fn near_or_ok(full: Txt, last: Ymd, today: Ymd) -> Finding {
    if last.days() - today.days() <= 90 {
        Finding::new(Level::Warn, tf("{0} gets security updates only until {1}.", vec![full, Txt::LongDate(last)]))
    } else {
        Finding::new(Level::Ok, tf("{0} gets security updates until {1}.", vec![full, Txt::LongDate(last)]))
    }
}

fn ltsc_year(v: &str) -> String {
    v.trim_start_matches("ltsc").trim_start_matches("ltsb").to_string()
}

/// The table's date is more than a year before today (About shows it in the warn colour).
pub fn stale(checked: Option<Ymd>, today: Ymd) -> bool {
    checked.is_none_or(|c| today.days() - c.days() > 365)
}
