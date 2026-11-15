//! The reports: the customer's page (one self-contained HTML file: inline CSS and SVG, no
//! script, nothing loaded from anywhere, A4 portrait when printed, readable in greyscale: the
//! status is in words and symbols, never colour alone), and the plain-text technician view the
//! window copies. Both are English. Every outside string is cleaned (controls, bidi
//! and invisible characters: `Txt::say`) and HTML-escaped here.

use crate::say::{Stamp, Txt, raw, t, tf};
use crate::section::{Fix, Level, Section, State, overall, suggestions};

/// Everything a report says.
#[derive(Clone, Debug)]
pub struct Report {
    pub sections: Vec<Section>,
    pub checked: Stamp,
    pub pc_name: String,
    pub model: Txt,
    pub serial: Txt,
    pub customer: String,
    /// The technician's line from the settings (name, company, phone, email), "" for none.
    pub tech: String,
    pub version: String,
}

/// `&`, `<`, `>`, `"` and `'` as entities.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            c => o.push(c),
        }
    }
    o
}

fn say(t: &Txt) -> String {
    esc(&t.say())
}

/// The sections, most important first (Important, Worth a look, Unknown, Good), each group in
/// the window's order.
fn by_severity(sections: &[Section]) -> Vec<&Section> {
    let mut v: Vec<(usize, &Section)> = sections.iter().enumerate().collect();
    v.sort_by_key(|(i, s)| {
        let rank = match s.state() {
            State::Bad => 0,
            State::Warn => 1,
            State::Unknown => 2,
            State::Checking => 3,
            State::Good => 4,
        };
        (rank, *i)
    });
    v.into_iter().map(|(_, s)| s).collect()
}

fn state_class(s: State) -> &'static str {
    match s {
        State::Bad => "bad",
        State::Warn => "warn",
        State::Unknown => "unk",
        State::Checking => "unk",
        State::Good => "ok",
    }
}

fn level_symbol(l: Level) -> &'static str {
    match l {
        Level::Bad => "!!",
        Level::Warn => "!",
        Level::Unknown => "?",
        Level::Info => "i",
        Level::Ok => "✓",
    }
}

/// The default file name: "PC checkup <PC name> 2026-10-22.html",
/// with what Windows does not allow in a name taken out.
pub fn file_name(pc: &str, date: crate::say::Ymd) -> String {
    let clean: String = crate::text::clean_max(pc, 60).chars().filter(|c| !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')).collect();
    let clean = clean.trim().trim_end_matches('.').to_string();
    let head = t("PC checkup").say();
    let date = format!("{:04}-{:02}-{:02}", date.y, date.m, date.d);
    if clean.is_empty() { format!("{head} {date}.html") } else { format!("{head} {clean} {date}.html") }
}

/// The path the report is written to: always .html (or .htm), whatever was typed in Save As. A
/// name typed as "x.cmd" or "x.hta" would otherwise get the page and then be run by "open".
pub fn html_path(p: std::path::PathBuf) -> std::path::PathBuf {
    if p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("html") || e.eq_ignore_ascii_case("htm")) {
        return p;
    }
    let mut s = p.into_os_string();
    s.push(".html");
    s.into()
}

const CSS: &str = r#"
:root { --ink: #1b1d21; --ink2: #4a4f57; --ink3: #7a8089; --line: #d9dbe0; --ok: #1f7a4d; --warn: #9a6200; --bad: #b3261e; --accent: #2f6fed; }
* { box-sizing: border-box; }
body { margin: 0; background: #fff; color: var(--ink); font: 14px/1.45 "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif; }
main { max-width: 780px; margin: 0 auto; padding: 28px 24px 40px; }
header { display: flex; gap: 14px; align-items: flex-start; border-bottom: 1px solid var(--line); padding-bottom: 14px; }
header svg { flex: none; }
h1 { font-size: 22px; font-weight: 600; margin: 0 0 2px; }
h2 { font-size: 16px; font-weight: 600; margin: 26px 0 8px; padding-bottom: 4px; border-bottom: 1px solid var(--line); }
h3 { font-size: 14px; font-weight: 600; margin: 18px 0 4px; }
h4 { font-size: 12px; font-weight: 600; margin: 10px 0 2px; color: var(--ink2); }
.meta { color: var(--ink2); font-size: 13px; }
.mono, td.mono { font-family: "Cascadia Mono", Consolas, monospace; font-size: 12px; }
.overall { font-size: 15px; font-weight: 600; margin: 4px 0 10px; }
.row { display: grid; grid-template-columns: 9.5em 1fr; gap: 2px 12px; padding: 7px 0; border-bottom: 1px solid var(--line); break-inside: avoid; }
.word { font-weight: 600; white-space: nowrap; }
.word .sym { display: inline-block; min-width: 1.7em; font-family: "Cascadia Mono", Consolas, monospace; }
.sec { color: var(--ink3); font-size: 12px; }
.more { color: var(--ink2); font-size: 13px; margin: 2px 0 0; padding-left: 0; list-style: none; }
.more li { margin: 1px 0; }
.ok .word { color: var(--ok); } .warn .word { color: var(--warn); } .bad .word { color: var(--bad); } .unk .word { color: var(--ink2); }
ol.suggest { padding-left: 1.4em; margin: 4px 0; } ol.suggest li { margin: 3px 0; }
table { border-collapse: collapse; width: 100%; margin: 0 0 4px; }
td { padding: 2px 8px 2px 0; vertical-align: top; border-bottom: 1px solid #eef0f3; font-size: 12px; }
td.k { width: 38%; color: var(--ink2); }
.group { break-inside: avoid; }
footer { margin-top: 30px; padding-top: 10px; border-top: 1px solid var(--line); color: var(--ink3); font-size: 12px; }
@media print {
  @page { size: A4 portrait; margin: 14mm; }
  main { max-width: none; padding: 0; }
  body { font-size: 12.5px; }
  h2 { break-after: avoid; }
  .tech { break-before: page; }
}
"#;

/// The mark: a cut-corner tile with a tick (VibeWare's geometry: 0, 45 and 90 degrees).
const MARK: &str = r##"<svg width="40" height="40" viewBox="0 0 40 40" aria-hidden="true"><path d="M0 0 H30 L40 10 V40 H0 Z" fill="#1b1d21"/><path d="M10 21 L17 28 L31 14" fill="none" stroke="#fff" stroke-width="3"/></svg>"##;

/// The customer's page.
pub fn html(r: &Report) -> String {
    let l = |k: &'static str| say(&t(k));
    let mut o = String::with_capacity(64 * 1024);
    let date = Txt::Stamp(r.checked).say();
    o.push_str("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    o.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">\n");
    o.push_str(&format!("<title>{} {} {}</title>\n<style>{CSS}</style>\n</head>\n<body>\n<main>\n", l("PC checkup"), esc(&crate::text::clean_max(&r.pc_name, 64)), esc(&date)));
    // ---- header ----
    o.push_str(&format!("<header>{MARK}<div>\n<h1>{}</h1>\n", l("PC checkup")));
    let mut meta = vec![format!("<span class=\"mono\">{}</span>", esc(&crate::text::clean_max(&r.pc_name, 64)))];
    if !r.model.is_empty() {
        meta.push(say(&r.model));
    }
    o.push_str(&format!("<div class=\"meta\">{}</div>\n", meta.join(" · ")));
    o.push_str(&format!("<div class=\"meta\">{}: <span class=\"mono\">{}</span> · {}: {}</div>\n", l("Serial number"), say(&r.serial), l("Checked"), esc(&date)));
    let customer = crate::text::clean_max(&r.customer, 120);
    if !customer.is_empty() {
        o.push_str(&format!("<div class=\"meta\">{}: {}</div>\n", l("Customer"), esc(&customer)));
    }
    o.push_str("</div></header>\n");
    // ---- in plain words ----
    let (ostate, otext) = overall(&r.sections);
    o.push_str(&format!("<section>\n<h2>{}</h2>\n<p class=\"overall {}\">{}</p>\n", l("In plain words"), state_class(ostate), say(&otext)));
    for s in by_severity(&r.sections) {
        let st = s.state();
        o.push_str(&format!(
            "<div class=\"row {}\"><div class=\"word\"><span class=\"sym\">{}</span>{}<div class=\"sec\">{}</div></div><div>{}",
            state_class(st),
            esc(st.symbol()),
            say(&st.word()),
            say(&s.id.name()),
            say(&s.line())
        ));
        let others: Vec<&crate::section::Finding> = s.others().into_iter().filter(|f| f.level != Level::Ok).collect();
        if !others.is_empty() {
            o.push_str("<ul class=\"more\">");
            for f in others {
                o.push_str(&format!("<li><span class=\"mono\">{}</span> {}</li>", esc(level_symbol(f.level)), say(&f.say)));
            }
            o.push_str("</ul>");
        }
        o.push_str("</div></div>\n");
    }
    o.push_str("</section>\n");
    // ---- what we suggest ----
    let fixes: Vec<Fix> = suggestions(&r.sections);
    o.push_str(&format!("<section>\n<h2>{}</h2>\n", l("What we suggest")));
    if fixes.is_empty() {
        o.push_str(&format!("<p>{}</p>\n", l("Nothing to suggest: keep it as it is.")));
    } else {
        o.push_str("<ol class=\"suggest\">\n");
        for f in fixes {
            o.push_str(&format!("<li>{}</li>\n", say(&f.say())));
        }
        o.push_str("</ol>\n");
    }
    o.push_str("</section>\n");
    // ---- details for the technician ----
    o.push_str(&format!("<section class=\"tech\">\n<h2>{}</h2>\n", l("Details for the technician")));
    for s in &r.sections {
        o.push_str(&format!("<h3>{} · {} {}</h3>\n", say(&s.id.name()), esc(s.state().symbol()), say(&s.state().word())));
        for f in &s.findings {
            o.push_str(&format!("<div class=\"meta\"><span class=\"mono\">{}</span> {}</div>\n", esc(level_symbol(f.level)), say(&f.say)));
        }
        for g in &s.groups {
            if g.fields.is_empty() {
                continue;
            }
            o.push_str(&format!("<div class=\"group\"><h4>{}</h4><table>\n", say(&g.title)));
            for f in &g.fields {
                o.push_str(&format!("<tr><td class=\"k\">{}</td><td{}>{}</td></tr>\n", say(&f.key), if f.mono { " class=\"mono\"" } else { "" }, say(&f.value)));
            }
            o.push_str("</table></div>\n");
        }
    }
    o.push_str("</section>\n");
    // ---- footer ----
    let tech = crate::text::clean_max(&r.tech, 200);
    o.push_str(&format!("<footer>{}", say(&tf("Made with VibeCheckup {0}", vec![raw(r.version.clone())]))));
    if !tech.is_empty() {
        o.push_str(&format!(" · {}", esc(&tech)));
    }
    o.push_str("</footer>\n</main>\n</body>\n</html>\n");
    o
}

/// The technician's plain text (Copy report): English, every field.
pub fn text(r: &Report) -> String {
    let mut o = String::new();
    let (_, overall_text) = overall(&r.sections);
    o.push_str(&format!("VibeCheckup {} · {} · {}\n", r.version, crate::text::clean_max(&r.pc_name, 64), Txt::Stamp(r.checked).say()));
    if !r.model.is_empty() {
        o.push_str(&format!("{} · serial {}\n", r.model.say(), r.serial.say()));
    }
    o.push_str(&format!("{}\n", overall_text.say()));
    for s in &r.sections {
        o.push_str(&format!("\n== {} · {} ==\n{}\n", s.id.name().say(), s.state().word().say(), s.line().say()));
        for f in s.others() {
            if f.level != Level::Ok {
                o.push_str(&format!("  {} {}\n", level_symbol(f.level), f.say.say()));
            }
        }
        for g in &s.groups {
            if g.fields.is_empty() {
                continue;
            }
            o.push_str(&format!("  [{}]\n", g.title.say()));
            for f in &g.fields {
                o.push_str(&format!("    {}: {}\n", f.key.say(), f.value.say()));
            }
        }
    }
    let fixes = suggestions(&r.sections);
    if !fixes.is_empty() {
        o.push_str("\nWhat we suggest:\n");
        for (i, f) in fixes.iter().enumerate() {
            o.push_str(&format!("{}. {}\n", i + 1, f.say().say()));
        }
    }
    o
}
