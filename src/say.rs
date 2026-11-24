//! Words VibeCheckup says (English only). Everything it tells a person (a finding, a field's
//! name, a verdict) is a `Txt`: a template with its arguments, a number or a date written one
//! way, or raw text from outside (a model name, a code), which is cleaned when it is shown.

const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

/// A calendar date.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ymd {
    pub y: i32,
    pub m: u32,
    pub d: u32,
}

impl Ymd {
    pub const fn new(y: i32, m: u32, d: u32) -> Ymd {
        Ymd { y, m, d }
    }

    /// "2026-10-22" (None for anything else, or an impossible date).
    pub fn parse(s: &str) -> Option<Ymd> {
        let s = s.trim();
        let b = s.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        let y = s.get(0..4)?.parse().ok()?;
        let m = s.get(5..7)?.parse().ok()?;
        let d = s.get(8..10)?.parse().ok()?;
        let v = Ymd { y, m, d };
        v.valid().then_some(v)
    }

    pub fn valid(&self) -> bool {
        (1..=12).contains(&self.m) && self.d >= 1 && self.d <= days_in(self.y, self.m)
    }

    /// Days since 1970-01-01 (proleptic Gregorian).
    pub fn days(&self) -> i64 {
        let (y, m) = if self.m <= 2 { (self.y as i64 - 1, self.m as i64 + 9) } else { (self.y as i64, self.m as i64 - 3) };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let doy = (153 * m + 2) / 5 + self.d as i64 - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        era * 146_097 + doe - 719_468
    }

    pub fn from_days(z: i64) -> Ymd {
        let z = z + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        let y = (yoe + era * 400 + if m <= 2 { 1 } else { 0 }) as i32;
        Ymd { y, m, d }
    }

    pub fn from_unix(t: i64) -> Ymd {
        Ymd::from_days(t.div_euclid(86_400))
    }

    pub fn add_days(&self, n: i64) -> Ymd {
        Ymd::from_days(self.days() + n)
    }
}

fn days_in(y: i32, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

/// A local date and time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp {
    pub date: Ymd,
    pub h: u32,
    pub min: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Txt {
    /// Text from outside (a model, a device name, an update's title) or a code, hex, a
    /// version: cleaned when shown.
    Raw(String),
    /// A template with `{0}`, `{1}`…
    T(&'static str, Vec<Txt>),
    /// A whole number: "1,234".
    Int(u128),
    /// A number with `places` decimals: "71.5".
    Dec(f64, u8),
    /// A size in decimal units (disks): "512 GB", "1.0 TB".
    Bytes(u64),
    /// A size in binary units (memory): "16 GB" for 16 GiB.
    Mem(u64),
    /// "2026-10-22".
    Date(Ymd),
    /// "14 October 2025".
    LongDate(Ymd),
    /// "2026-10-22 14:02".
    Stamp(Stamp),
    /// Parts joined by a separator (", ", " · ").
    Join(Vec<Txt>, &'static str),
    /// Personal data beside the point of a check (a serial number, the SMBIOS UUID, an account's
    /// e-mail address), marked where it is read: shown as the text inside everywhere VibeCheckup
    /// shows it; the command line (companion.rs) withholds it unless asked for it (`--private`).
    Private(Personal, Box<Txt>),
}

/// What kind of personal data a `Txt::Private` holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Personal {
    /// The PC's serial number (SMBIOS) or a disk's (its storage descriptor).
    Serial,
    /// The PC's SMBIOS UUID: a lifelong hardware id.
    Uuid,
    /// The e-mail address of a signed-in account (OneDrive).
    Email,
}

/// Personal data, marked (`Txt::Private`).
pub fn private(kind: Personal, t: Txt) -> Txt {
    Txt::Private(kind, Box::new(t))
}

/// A phrase from the table, no arguments.
pub fn t(key: &'static str) -> Txt {
    Txt::T(key, Vec::new())
}

/// A template from the table with arguments.
pub fn tf(key: &'static str, args: Vec<Txt>) -> Txt {
    Txt::T(key, args)
}

pub fn raw(s: impl Into<String>) -> Txt {
    Txt::Raw(s.into())
}

pub fn int(n: impl Into<u128>) -> Txt {
    Txt::Int(n.into())
}

impl Txt {
    pub fn is_empty(&self) -> bool {
        match self {
            Txt::Raw(s) => s.trim().is_empty(),
            Txt::T(k, a) => k.is_empty() && a.is_empty(),
            Txt::Join(v, _) => v.iter().all(Txt::is_empty),
            Txt::Private(_, inner) => inner.is_empty(),
            _ => false,
        }
    }

    pub fn say(&self) -> String {
        match self {
            Txt::Raw(s) => crate::text::clean_max(s, 400),
            Txt::T(key, args) => fill(key, args),
            Txt::Int(n) => int_text(*n),
            Txt::Dec(x, places) => dec_text(*x, *places),
            Txt::Bytes(b) => bytes_text(*b, 1000.0, &["bytes", "KB", "MB", "GB", "TB", "PB"]),
            Txt::Mem(b) => bytes_text(*b, 1024.0, &["bytes", "KB", "MB", "GB", "TB", "PB"]),
            Txt::Date(d) => format!("{:04}-{:02}-{:02}", d.y, d.m, d.d),
            Txt::LongDate(d) => format!("{} {} {}", d.d, MONTHS[(d.m as usize).clamp(1, 12) - 1], d.y),
            Txt::Stamp(s) => format!("{} {:02}:{:02}", Txt::Date(s.date).say(), s.h, s.min),
            Txt::Join(parts, sep) => parts.iter().map(Txt::say).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(sep),
            Txt::Private(_, inner) => inner.say(),
        }
    }
}

/// `{0}`…`{9}` replaced by the arguments. A placeholder without its argument stays as it is (a
/// template mistake shows, it never panics).
fn fill(tpl: &str, args: &[Txt]) -> String {
    let mut out = String::with_capacity(tpl.len() + 16);
    let mut chars = tpl.char_indices().peekable();
    while let Some((_, c)) = chars.next() {
        if c == '{'
            && let Some(&(_, d)) = chars.peek()
            && let Some(i) = d.to_digit(10)
        {
            let mut look = chars.clone();
            look.next();
            if let Some(&(_, '}')) = look.peek()
                && let Some(a) = args.get(i as usize)
            {
                chars.next();
                chars.next();
                out.push_str(&a.say());
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// Digits grouped by three with ",".
pub fn int_text(n: u128) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A decimal number, its whole part grouped: "1,234.5".
pub fn dec_text(x: f64, places: u8) -> String {
    if !x.is_finite() {
        return "?".into();
    }
    let neg = x < 0.0;
    let s = format!("{:.*}", places as usize, x.abs());
    let (whole, frac) = s.split_once('.').unwrap_or((&s, ""));
    let w = int_text(whole.parse().unwrap_or(0));
    let mut out = if neg { format!("-{w}") } else { w };
    if !frac.is_empty() {
        out.push('.');
        out.push_str(frac);
    }
    out
}

/// A size: whole units from 100 up or when whole, one decimal below ("512 GB", "73.4 GB", "1 TB").
fn bytes_text(b: u64, base: f64, units: &[&str]) -> String {
    if b < 1000 {
        return format!("{} {}", b, units[0]);
    }
    let mut x = b as f64;
    let mut u = 0;
    while x >= 999.95 && u + 1 < units.len() {
        x /= base;
        u += 1;
    }
    // Whole numbers without a decimal ("16 GB", "1 TB"), whole units from 100 up.
    let places = if x >= 100.0 || (x - x.round()).abs() < 0.05 { 0 } else { 1 };
    format!("{} {}", dec_text(x, places), units[u])
}
