//! VibeCheckup: what this PC is and what shape it is in, on one page. A VibeWare app: Rust and Slint on the software renderer,
//! one small exe, no runtime beside it.
//!
//! `controller` ties the app to the window, which only lays out and draws.

pub mod backup;
pub mod battery;
pub mod bitlocker;
pub mod check;
pub mod cli;
// The command line's shared plumbing is the vibeware-cli library, the same for every
// VibeWare app; the module names are the ones these files had here.
pub use vibeware_cli::{cli_core, cli_guard};
pub mod companion;
pub mod controller;
pub mod devices;
pub mod devprob;
pub mod disks;
pub mod fake;
pub mod hardware;
pub mod helper;
pub mod hints;
pub mod host;
pub mod launch;
pub mod lifecycle;
pub mod nvme;
pub mod pc;
pub mod portable;
pub mod prefs;
pub mod protection;
pub mod report;
pub mod say;
pub mod section;
pub mod smart;
pub mod smbios;
pub mod storage;
pub mod summary;
pub mod text;
pub mod trust;
pub mod updates;
pub mod win;
pub mod win11;
pub mod windows;
pub mod wu_errors;

use serde::{Deserialize, Serialize};
use slint::ComponentHandle;

slint::include_modules!();

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// What the window remembers between runs (prefs.json in %APPDATA%\com.tedkj.vibecheckup).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// "dark" or "light" once the user has picked one; until then the system's choice.
    pub theme: Option<String>,
    /// The technician line on the report (Settings): each part free text, empty for none.
    pub tech_name: String,
    pub tech_company: String,
    pub tech_phone: String,
    pub tech_email: String,
}

impl Prefs {
    pub fn dark(&self) -> bool {
        match self.theme.as_deref() {
            Some("dark") => true,
            Some("light") => false,
            _ => host::system_dark(),
        }
    }

    /// Only the values the window offers survive a hand-edited file; the rest fall back.
    pub fn sanitized(mut self) -> Prefs {
        if !matches!(self.theme.as_deref(), None | Some("dark") | Some("light")) {
            self.theme = None;
        }
        for f in [&mut self.tech_name, &mut self.tech_company, &mut self.tech_phone, &mut self.tech_email] {
            *f = text::clean_max(f, 80);
        }
        self
    }

    /// "Ted · Pinpoint · 900 00 000 · ted@example.no": the parts that are set.
    pub fn tech_line(&self) -> String {
        [&self.tech_name, &self.tech_company, &self.tech_phone, &self.tech_email].iter().map(|s| s.trim()).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · ")
    }
}

/// The window with its basics wired: theme, version, copying. The controller adds the rest (the
/// theme switch too: it saves on the prefs thread).
pub fn window(prefs: prefs::Store<Prefs>) -> Result<AppWindow, slint::PlatformError> {
    let ui = AppWindow::new()?;
    let p = prefs.load().sanitized();
    ui.global::<Theme>().set_dark(p.dark());
    ui.set_version(VERSION.into());
    ui.on_copy_text(|t| host::copy_text(&t).is_ok());
    Ok(ui)
}
