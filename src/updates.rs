//! The last updates Windows installed, from the System event log (`EvtQuery`, readable without
//! admin): provider `Microsoft-Windows-WindowsUpdateClient`, event 19 (installed, with the
//! update's title) and 20 (failed, with its error code), the last 90 days, newest 500. Only
//! event ids, times and EventData fields are read, never the message text, so a Windows in any
//! language reads the same.

use crate::say::{Stamp, Txt, Ymd, int, raw, t, tf};
use crate::section::{Field, Finding, Fix, Group, Level};

/// One event, as parsed from its XML.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub id: u32,
    /// Seconds since 1970 (UTC).
    pub time: i64,
    pub title: String,
    pub code: Option<u32>,
}

/// What the log answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdatesRead {
    /// Newest first (as queried), or the Win32 error (access denied: unknown).
    pub events: Result<Vec<Event>, u32>,
    /// The System log's oldest event (does the log reach back 45 days?).
    pub oldest: Option<i64>,
    /// The read stopped early with this error (the log stopped answering, a timeout among
    /// them): `events` holds what came before it, which covers less than was asked.
    pub partial: Option<u32>,
}

pub const MAX_EVENTS: usize = 500;
pub const DAYS: i64 = 90;

/// XML text with the five entities and numeric references decoded.
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let c = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => ent
                .strip_prefix("#x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| ent.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        match c {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The text of the first `<tag …>text</tag>`.
pub(crate) fn element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let mut from = 0;
    while let Some(i) = xml[from..].find(&open) {
        let start = from + i;
        let after = &xml[start + open.len()..];
        // `<EventID>` or `<EventID Qualifiers='0'>`, not `<EventIDx>`.
        if after.starts_with('>') || after.starts_with(' ') {
            let gt = after.find('>')?;
            if after[..gt].ends_with('/') {
                return Some("");
            }
            let body = &after[gt + 1..];
            let close = format!("</{tag}>");
            return body.find(&close).map(|e| &body[..e]);
        }
        from = start + open.len();
    }
    None
}

/// An attribute value in the first `<tag …>`, either quote.
fn attribute<'a>(xml: &'a str, tag: &str, name: &str) -> Option<&'a str> {
    let i = xml.find(&format!("<{tag} "))?;
    let head = &xml[i..i + xml[i..].find('>')?];
    for q in ['\'', '"'] {
        let key = format!("{name}={q}");
        if let Some(j) = head.find(&key) {
            let v = &head[j + key.len()..];
            return v.find(q).map(|e| &v[..e]);
        }
    }
    None
}

/// `<Data Name='updateTitle'>…</Data>` values.
fn data<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    for q in ['\'', '"'] {
        let key = format!("<Data Name={q}{name}{q}>");
        if let Some(i) = xml.find(&key) {
            let v = &xml[i + key.len()..];
            return v.find("</Data>").map(|e| &v[..e]);
        }
        let empty = format!("<Data Name={q}{name}{q}/>");
        if xml.contains(&empty) {
            return Some("");
        }
    }
    None
}

/// "2026-10-15T03:12:45.1234567Z" as Unix seconds.
pub fn parse_time(s: &str) -> Option<i64> {
    let d = Ymd::parse(s.get(..10)?)?;
    if s.as_bytes().get(10) != Some(&b'T') {
        return None;
    }
    let hh: i64 = s.get(11..13)?.parse().ok()?;
    let mm: i64 = s.get(14..16)?.parse().ok()?;
    let ss: i64 = s.get(17..19)?.parse().ok()?;
    if hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    Some(d.days() * 86_400 + hh * 3600 + mm * 60 + ss)
}

/// One event's XML (EvtRender, EvtRenderEventXml) as an Event; None for anything else.
pub fn parse_event(xml: &str) -> Option<Event> {
    let id: u32 = element(xml, "EventID")?.trim().parse().ok()?;
    let time = parse_time(attribute(xml, "TimeCreated", "SystemTime")?)?;
    let title = data(xml, "updateTitle").map(unescape).unwrap_or_default();
    let code = data(xml, "errorCode").and_then(|c| crate::wu_errors::parse_code(&unescape(c)));
    Some(Event { id, time, title, code })
}

/// "KB5031455" out of an update's title.
pub fn kb(title: &str) -> Option<String> {
    let up = title.to_ascii_uppercase();
    let i = up.find("KB")?;
    let d: String = up[i + 2..].chars().take_while(char::is_ascii_digit).collect();
    (d.len() >= 6).then(|| format!("KB{d}"))
}

/// Defender's definitions (KB2267602) and platform (KB4052623) updates.
const DEFENDER: [&str; 2] = ["KB2267602", "KB4052623"];

/// An update of Windows itself: it has a KB number, and it is not Defender's.
pub fn windows_update(title: &str) -> bool {
    kb(title).is_some_and(|k| !DEFENDER.contains(&k.as_str()))
}

/// The monthly Malicious Software Removal Tool (KB890830) and the Windows Security platform
/// (KB5007651): Windows' own, but they keep coming when its cumulative updates do not, so they do
/// not show that Windows is being updated. One that fails is still told.
const KEEP_COMING: [&str; 2] = ["KB890830", "KB5007651"];

/// The same update: the same KB number, or (without one) the same title.
fn same_update(a: &str, b: &str) -> bool {
    match (kb(a), kb(b)) {
        (Some(x), Some(y)) => x == y,
        _ => !a.is_empty() && a == b,
    }
}

/// The findings and fields of the updates part of the Windows section. `local` turns Unix
/// seconds into a local date and time.
pub fn eval(r: &UpdatesRead, now: i64, local: &dyn Fn(i64) -> Stamp) -> (Vec<Finding>, Group) {
    let mut g = Group::new(t("Updates"));
    let mut out = Vec::new();
    let events = match &r.events {
        Ok(e) => e,
        Err(code) => {
            g.add(t("Update history"), tf("could not be read (error {0})", vec![int(*code)]));
            out.push(Finding::new(Level::Unknown, t("The update history in the event log could not be read.")));
            return (out, g);
        }
    };
    let installed: Vec<&Event> = events.iter().filter(|e| e.id == 19).collect();
    let failed: Vec<&Event> = events.iter().filter(|e| e.id == 20).collect();
    if let Some(e) = installed.iter().max_by_key(|e| e.time) {
        g.add(t("Last update of anything"), Txt::Join(vec![Txt::Stamp(local(e.time)), raw(e.title.clone())], " · "));
    }
    // Windows' own updates: the ones with a KB number, Defender's daily definitions aside (they
    // come every day even when Windows Update itself is stuck) and the two in `KEEP_COMING`;
    // store apps and drivers have no KB.
    let newest = installed.iter().filter(|e| windows_update(&e.title) && !kb(&e.title).is_some_and(|k| KEEP_COMING.contains(&k.as_str()))).max_by_key(|e| e.time);
    // A read cut short (the cap, or the log stopped answering) covers only what came.
    let cut = r.partial.is_some() || events.len() >= MAX_EVENTS;
    match newest {
        Some(e) => {
            g.add(t("Last Windows update"), Txt::Join(vec![Txt::Stamp(local(e.time)), raw(e.title.clone())], " · "));
        }
        None if cut => {
            g.add(t("Last Windows update"), t("none among the events read"));
        }
        None => {
            g.add(t("Last Windows update"), tf("none in the last {0} days", vec![int(DAYS as u32)]));
        }
    }
    g.mono(t("Installed (90 days)"), int(installed.len() as u32));
    g.mono(t("Failed (90 days)"), int(failed.len() as u32));
    if let Some(e) = r.partial {
        g.add(t("Events read"), tf("only part: the log stopped answering (error {0})", vec![raw(e.to_string())]));
    } else if events.len() >= MAX_EVENTS {
        g.add(t("Events read"), tf("the newest {0} (the cap)", vec![int(MAX_EVENTS as u32)]));
    }
    if let Some(o) = r.oldest {
        g.add(t("System log reaches back to"), Txt::Stamp(local(o)));
    }
    // No success in 45 days: a warning, but only when what was read reaches back that far. A
    // read cut short (the cap, or the log stopped answering) reaches back to its oldest event
    // only, however deep the log is. A whole read reaches back at least to its oldest event too,
    // which is all there is to go on when the log's own oldest event could not be read.
    let day = 86_400;
    if newest.is_none_or(|e| now - e.time > 45 * day) {
        let read_from = events.iter().map(|e| e.time).min();
        let from = if cut { read_from } else { r.oldest.into_iter().chain(read_from).min() };
        if from.is_some_and(|o| now - o >= 45 * day) {
            out.push(Finding::new(Level::Warn, t("Windows has not installed an update for 45 days.")).fix(Fix::RunUpdates));
        } else if cut || r.oldest.is_none() {
            out.push(Finding::new(Level::Unknown, t("The update history could not be read far enough back to tell whether Windows installed an update in the last 45 days.")));
        } else {
            out.push(Finding::new(Level::Unknown, t("No update was installed in what the event log keeps, and it does not reach back 45 days.")));
        }
    }
    // Failures in the last 30 days that no later success of the same update put right.
    let mut told: Vec<String> = Vec::new();
    let mut warned = 0usize;
    for f in failed.iter().filter(|f| now - f.time <= 30 * day) {
        if installed.iter().any(|i| i.time > f.time && same_update(&i.title, &f.title)) {
            continue;
        }
        let key = kb(&f.title).unwrap_or_else(|| f.title.clone());
        if told.contains(&key) {
            continue;
        }
        told.push(key);
        let code = f.code.map(crate::wu_errors::describe).unwrap_or_else(|| t("no error code"));
        g.fields.push(Field { key: t("Failed"), value: Txt::Join(vec![Txt::Stamp(local(f.time)), raw(f.title.clone()), code.clone()], " · "), mono: false });
        // Store apps and Defender's definitions retry on their own (an app in use fails with
        // 0x80073D02 every time): details only. Windows' own updates are worth a look.
        if !windows_update(&f.title) {
            continue;
        }
        warned += 1;
        if warned <= 3 {
            out.push(Finding::new(Level::Warn, tf("An update failed to install: {0} ({1}).", vec![raw(if f.title.is_empty() { "unnamed".to_string() } else { f.title.clone() }), code])).fix(Fix::RunUpdates));
        }
    }
    if warned > 3 {
        out.push(Finding::new(Level::Warn, tf("{0} more updates failed to install.", vec![int((warned - 3) as u32)])));
    }
    if let Some(e) = newest.filter(|_| out.iter().all(|f| f.level < Level::Unknown)) {
        out.push(Finding::new(Level::Ok, tf("The last update was installed on {0}.", vec![Txt::Date(local(e.time).date)])));
    }
    (out, g)
}

/// The System log, read (Windows).
#[cfg(windows)]
pub fn read() -> UpdatesRead {
    let (events, partial) = query();
    UpdatesRead { events, oldest: oldest(), partial }
}

#[cfg(windows)]
fn render(ev: isize) -> Option<String> {
    use windows_sys::Win32::System::EventLog::{EvtRender, EvtRenderEventXml};
    let mut need = 0u32;
    let mut props = 0u32;
    // SAFETY: a size query.
    unsafe { EvtRender(0, ev, EvtRenderEventXml, 0, std::ptr::null_mut(), &mut need, &mut props) };
    if need == 0 || need > 256 * 1024 {
        return None;
    }
    let mut buf = vec![0u16; (need as usize).div_ceil(2)];
    // SAFETY: a buffer of `need` bytes.
    if unsafe { EvtRender(0, ev, EvtRenderEventXml, need, buf.as_mut_ptr().cast(), &mut need, &mut props) } == 0 {
        return None;
    }
    Some(crate::win::from_wide(&buf))
}

#[cfg(windows)]
/// The events, and the error that cut the read short after some had come (partial).
fn query() -> (Result<Vec<Event>, u32>, Option<u32>) {
    use windows_sys::Win32::System::EventLog::*;
    let path = crate::win::wide("System");
    let xpath = crate::win::wide(&format!(
        "*[System[Provider[@Name='Microsoft-Windows-WindowsUpdateClient'] and (EventID=19 or EventID=20) and TimeCreated[timediff(@SystemTime) <= {}]]]",
        DAYS * 86_400_000
    ));
    // SAFETY: NUL-terminated strings; the handle is closed below.
    let q = unsafe { EvtQuery(0, path.as_ptr(), xpath.as_ptr(), EvtQueryChannelPath | EvtQueryReverseDirection) };
    if q == 0 {
        return (Err(crate::win::last_error()), None);
    }
    let mut out = Vec::new();
    'all: loop {
        let mut batch = [0isize; 64];
        let mut n = 0u32;
        // SAFETY: an array of 64 handles.
        if unsafe { EvtNext(q, batch.len() as u32, batch.as_mut_ptr(), 2000, 0, &mut n) } == 0 {
            let e = crate::win::last_error();
            unsafe { EvtClose(q) };
            // ERROR_NO_MORE_ITEMS: the end.
            if e == 259 {
                break;
            }
            // ERROR_TIMEOUT (a slow log) or anything else after the first batch: what came,
            // said to be partial.
            return if out.is_empty() { (Err(e), None) } else { (Ok(out), Some(e)) };
        }
        for &h in &batch[..n as usize] {
            if let Some(e) = render(h).as_deref().and_then(parse_event) {
                out.push(e);
            }
            // SAFETY: an event handle from EvtNext.
            unsafe { EvtClose(h) };
        }
        if out.len() >= MAX_EVENTS {
            unsafe { EvtClose(q) };
            break 'all;
        }
    }
    out.truncate(MAX_EVENTS);
    (Ok(out), None)
}

#[cfg(windows)]
fn oldest() -> Option<i64> {
    use windows_sys::Win32::System::EventLog::*;
    let path = crate::win::wide("System");
    let all = crate::win::wide("*");
    // SAFETY: NUL-terminated strings; closed below.
    let q = unsafe { EvtQuery(0, path.as_ptr(), all.as_ptr(), EvtQueryChannelPath | EvtQueryForwardDirection) };
    if q == 0 {
        return None;
    }
    let mut h = [0isize; 1];
    let mut n = 0u32;
    // SAFETY: one handle.
    let got = unsafe { EvtNext(q, 1, h.as_mut_ptr(), 2000, 0, &mut n) } != 0 && n == 1;
    let t = if got {
        let x = render(h[0]);
        unsafe { EvtClose(h[0]) };
        x.as_deref().and_then(|x| attribute(x, "TimeCreated", "SystemTime")).and_then(parse_time)
    } else {
        None
    };
    unsafe { EvtClose(q) };
    t
}
