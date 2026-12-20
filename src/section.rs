//! What a section of the check says: its state, a one-line finding, every finding with its
//! level, what we suggest, and every field for the technician. Pure data (`Txt`),
//! built by each reader's `eval` and shown by the window and the reports alike.

use crate::say::{Txt, t};

/// The sections, in the order the window and the report list them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sec {
    Summary,
    Hardware,
    Storage,
    Battery,
    Windows,
    Devices,
    Protection,
    Win11,
}

impl Sec {
    pub const ALL: [Sec; 8] = [Sec::Summary, Sec::Hardware, Sec::Storage, Sec::Battery, Sec::Windows, Sec::Devices, Sec::Protection, Sec::Win11];

    pub fn name(self) -> Txt {
        t(match self {
            Sec::Summary => "Summary",
            Sec::Hardware => "Hardware",
            Sec::Storage => "Storage",
            Sec::Battery => "Battery",
            Sec::Windows => "Windows",
            Sec::Devices => "Devices",
            Sec::Protection => "Protection",
            Sec::Win11 => "Windows 11",
        })
    }
}

/// How much a finding matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// A plain fact that is fine.
    Ok,
    /// A hint: not a verdict (uptime, many startup programs, free space on a data drive).
    Info,
    /// It could not be read: unknown, never "ok".
    Unknown,
    /// Worth a look.
    Warn,
    /// Important.
    Bad,
}

/// A section's state as the dot, the word and the colours show it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    Checking,
    Good,
    Unknown,
    Warn,
    Bad,
}

impl State {
    /// The verdict word: Good / Worth a look / Important.
    pub fn word(self) -> Txt {
        t(match self {
            State::Checking => "Checking…",
            State::Good => "Good",
            State::Unknown => "Unknown",
            State::Warn => "Worth a look",
            State::Bad => "Important",
        })
    }

    /// For readers without colour (the report in greyscale, screen readers).
    pub fn symbol(self) -> &'static str {
        match self {
            State::Checking => "…",
            State::Good => "✓",
            State::Unknown => "?",
            State::Warn => "!",
            State::Bad => "!!",
        }
    }
}

/// What we suggest, deduplicated across sections, most urgent first (the order here).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fix {
    BackupNow,
    ReplaceDisk,
    LeaveWindows10,
    UpdateWindows11,
    SetUpBackup,
    Ssd,
    FreeSpace,
    Restart,
    RunUpdates,
    FixDevices,
    GraphicsDriver,
    Activate,
    Antivirus,
    RecoveryKey,
    Battery,
    MoreMemory,
    FewerStartup,
    EnableTpm,
    SecureBoot,
}

impl Fix {
    pub const ALL: [Fix; 19] = [
        Fix::BackupNow,
        Fix::ReplaceDisk,
        Fix::LeaveWindows10,
        Fix::UpdateWindows11,
        Fix::SetUpBackup,
        Fix::Ssd,
        Fix::FreeSpace,
        Fix::Restart,
        Fix::RunUpdates,
        Fix::FixDevices,
        Fix::GraphicsDriver,
        Fix::Activate,
        Fix::Antivirus,
        Fix::RecoveryKey,
        Fix::Battery,
        Fix::MoreMemory,
        Fix::FewerStartup,
        Fix::EnableTpm,
        Fix::SecureBoot,
    ];

    pub fn say(self) -> Txt {
        t(match self {
            Fix::BackupNow => "Copy your files to another disk or to the cloud now.",
            Fix::ReplaceDisk => "Replace the disk that reports problems, after the backup.",
            Fix::LeaveWindows10 => "Move to Windows 11 (free where this PC can run it) or to a newer PC: Windows 10 no longer gets security fixes.",
            Fix::UpdateWindows11 => "Install the newest Windows 11 version through Windows Update (free).",
            Fix::SetUpBackup => "Set up a backup: OneDrive, File History or an external disk.",
            Fix::Ssd => "Replace the hard disk with an SSD: the PC will start and work much faster.",
            Fix::FreeSpace => "Free up space on the Windows disk (at least 20 GB) so updates can install.",
            Fix::Restart => "Restart the PC to finish installing updates.",
            Fix::RunUpdates => "Open Windows Update and install what is waiting.",
            Fix::FixDevices => "Have the devices with problems looked at (a driver or a cable).",
            Fix::GraphicsDriver => "Install the graphics driver from the PC's or the graphics card's maker.",
            Fix::Activate => "Activate Windows with a valid licence.",
            Fix::Antivirus => "Open Windows Security and see what the antivirus needs.",
            Fix::RecoveryKey => "Make sure you know where the BitLocker recovery key is (aka.ms/myrecoverykey).",
            Fix::Battery => "Consider a new battery: it holds much less than when new.",
            Fix::MoreMemory => "More memory would help, where the PC can take it.",
            Fix::FewerStartup => "Fewer programs starting with Windows would make it start faster.",
            Fix::EnableTpm => "Turn on the TPM in the BIOS (Intel PTT or AMD fTPM).",
            Fix::SecureBoot => "Turn on Secure Boot in the BIOS.",
        })
    }
}

/// One thing a section found, in words a home user understands.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub level: Level,
    pub say: Txt,
    /// What we suggest for it (most urgent first).
    pub fixes: Vec<Fix>,
}

impl Finding {
    pub fn new(level: Level, say: Txt) -> Finding {
        Finding { level, say, fixes: Vec::new() }
    }
    pub fn fix(mut self, f: Fix) -> Finding {
        self.fixes.push(f);
        self
    }
    /// The first fix (tests).
    pub fn first_fix(&self) -> Option<Fix> {
        self.fixes.first().copied()
    }
}

/// One field of the technician's details.
#[derive(Clone, Debug, PartialEq)]
pub struct Field {
    pub key: Txt,
    pub value: Txt,
    /// Numbers, codes, paths: monospaced.
    pub mono: bool,
}

/// A titled group of fields (a disk, a battery, a memory slot).
#[derive(Clone, Debug, PartialEq)]
pub struct Group {
    pub title: Txt,
    pub fields: Vec<Field>,
}

impl Group {
    pub fn new(title: Txt) -> Group {
        Group { title, fields: Vec::new() }
    }
    /// A field in plain type.
    pub fn add(&mut self, key: Txt, value: Txt) -> &mut Group {
        self.fields.push(Field { key, value, mono: false });
        self
    }
    /// A field in mono (numbers, codes).
    pub fn mono(&mut self, key: Txt, value: Txt) -> &mut Group {
        self.fields.push(Field { key, value, mono: true });
        self
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Section {
    pub id: Sec,
    /// Every reader answered (false: "Checking…").
    pub answered: bool,
    /// The one-line summary when nothing needs a look ("Intel Core i9-12900K, 64 GB").
    pub summary: Txt,
    /// The short value at the row's right.
    pub value: Txt,
    pub findings: Vec<Finding>,
    pub groups: Vec<Group>,
}

impl Section {
    pub fn new(id: Sec, summary: Txt) -> Section {
        Section { id, answered: true, summary, value: Txt::Raw(String::new()), findings: Vec::new(), groups: Vec::new() }
    }

    pub fn checking(id: Sec) -> Section {
        Section { id, answered: false, summary: t("Checking…"), value: Txt::Raw(String::new()), findings: Vec::new(), groups: Vec::new() }
    }

    pub fn find(&mut self, f: Finding) {
        self.findings.push(f);
    }

    /// The worst finding decides: important, worth a look, unknown, else good. Hints never
    /// change it.
    pub fn state(&self) -> State {
        if !self.answered {
            return State::Checking;
        }
        match self.findings.iter().map(|f| f.level).max() {
            Some(Level::Bad) => State::Bad,
            Some(Level::Warn) => State::Warn,
            Some(Level::Unknown) => State::Unknown,
            _ => State::Good,
        }
    }

    /// The row's line: the worst finding that needs a look (the first of its level), else the
    /// summary.
    pub fn line(&self) -> Txt {
        self.line_at().map(|i| self.findings[i].say.clone()).unwrap_or_else(|| self.summary.clone())
    }

    /// Which finding is the line: the first of the worst level that needs a look; None when the
    /// line is the summary.
    fn line_at(&self) -> Option<usize> {
        let worst = self.findings.iter().map(|f| f.level).filter(|l| *l >= Level::Unknown).max()?;
        self.findings.iter().position(|f| f.level == worst)
    }

    /// The findings besides the line, worst first, then in order. Only the one finding that is the
    /// line is left out, so two with the same words (two disks of one model) are both counted and
    /// both shown; when the line is the summary, a finding with its words is left out.
    pub fn others(&self) -> Vec<&Finding> {
        let at = self.line_at();
        let mut v: Vec<(usize, &Finding)> = self.findings.iter().enumerate().filter(|(i, f)| if at.is_some() { at != Some(*i) } else { f.say != self.summary }).collect();
        v.sort_by_key(|(i, f)| (std::cmp::Reverse(f.level), *i));
        v.into_iter().map(|(_, f)| f).collect()
    }
}

/// The overall line under the bar: "3 things worth a look, 1 important", "Checking…" until every
/// section answered.
pub fn overall(sections: &[Section]) -> (State, Txt) {
    use crate::say::{int, tf};
    if sections.iter().any(|s| !s.answered) {
        return (State::Checking, t("Checking…"));
    }
    let count = |l: Level| sections.iter().flat_map(|s| &s.findings).filter(|f| f.level == l).count() as u32;
    let (bad, warn, unknown) = (count(Level::Bad), count(Level::Warn), count(Level::Unknown));
    let look = match warn {
        0 => None,
        1 => Some(t("1 thing worth a look")),
        n => Some(tf("{0} things worth a look", vec![int(n)])),
    };
    let imp = (bad > 0).then(|| tf("{0} important", vec![int(bad)]));
    let state = if bad > 0 {
        State::Bad
    } else if warn > 0 {
        State::Warn
    } else if unknown > 0 {
        State::Unknown
    } else {
        State::Good
    };
    let text = match (look, imp) {
        (Some(l), Some(i)) => Txt::Join(vec![l, i], ", "),
        (Some(l), None) => l,
        (None, Some(_)) => match bad {
            1 => t("1 important thing"),
            n => tf("{0} important things", vec![int(n)]),
        },
        (None, None) if unknown == 1 => t("Nothing wrong found, but 1 thing could not be checked"),
        (None, None) if unknown > 1 => tf("Nothing wrong found, but {0} things could not be checked", vec![int(unknown)]),
        (None, None) => t("Everything looks good"),
    };
    (state, text)
}

/// Every Fix suggested, once, most urgent first.
pub fn suggestions(sections: &[Section]) -> Vec<Fix> {
    let mut v: Vec<Fix> = sections.iter().flat_map(|s| &s.findings).flat_map(|f| f.fixes.iter().copied()).collect();
    v.sort();
    v.dedup();
    v
}
