// VibeCheckup: one process, no browser engine, the software renderer.
#![windows_subsystem = "windows"]

use slint::ComponentHandle;
use slint::winit_030::{EventResult, WinitWindowAccessor};
use vibecheckup::host;

/// The real release-list fetcher (WinHTTP), the exe's alone: it is in no test build, not the
/// lib's, not the integration tests', not this exe's own unit tests', so no test can go online
/// (review RAB-2; tests/pe.rs checks this line).
#[cfg(not(test))]
mod net;

fn main() -> Result<(), slint::PlatformError> {
    // LINK-1 (VibeLink), first of all: every DLL loaded from here on comes from System32, never
    // from the exe's own folder (a per-user install folder, or a USB stick anyone holding it can
    // write; the elevated helper is this exe). The static imports are covered by the link flag
    // /DEPENDENTLOADFLAG:0x800 (build.rs).
    // SAFETY: a process-wide setting with a valid flag; nothing has been loaded by name yet.
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    // No Windows "No Disk" box: reading the volumes touches an empty card reader, and the error
    // comes back to the code instead (review fix-popup).
    // SAFETY: a process-wide setting with a valid flag, the bits already set kept.
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_FAILCRITICALERRORS, SetErrorMode};
        SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS);
    }
    // The command line (cli.rs): `VibeCheckup.exe`, the admin helper's exact
    // `--helper <job> <pipe>`, or files dropped on the exe (the window, and a toast that they
    // were left alone). Anything else ends the process before any window, file or instance
    // contact (exit code 2). args_os: an argument that is not Unicode must not panic (panic =
    // abort ends the app).
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let Some(start) = vibecheckup::cli::start(&args) else { std::process::exit(2) };
    let dropped = match start {
        // The admin helper (relaunched elevated by "Check disk health"): no window, one bounded
        // job. It refuses to run unelevated, with a job not in its table or without the app's pipe.
        vibecheckup::cli::Start::Helper(args) => std::process::exit(vibecheckup::helper::run(&args)),
        vibecheckup::cli::Start::Dropped(note) => Some(note),
        vibecheckup::cli::Start::Window => None,
    };
    // Portable (a `portable` file beside the exe, or the exe on a removable drive): settings
    // beside the exe, nothing in the profile. Decided before any prefs are read.
    #[allow(unused_mut)]
    let mut place = vibecheckup::portable::place();
    // Live checks and measurements only: the app's folders in a place of the developer's choosing,
    // so nothing touches the real profile. Never in a shipped build. The place's own folders are
    // overridden, so no copy of the real ones goes on past the probe (review RRF-2).
    #[cfg(feature = "dev-hooks")]
    if let Some(home) = std::env::var_os("VIBECHECKUP_DEV_HOME").map(std::path::PathBuf::from) {
        place.paths = vibecheckup::host::Paths { config: home.join("config"), local_data: home.join("local") };
    }
    // The probe hands back the value it was asked about, and `main` goes on with that one only: the
    // old binding is gone (`dev_probe`, review RRF-2).
    #[cfg(feature = "dev-hooks")]
    let place = dev_probe(place);
    let file = place.paths.config.join("prefs.json");
    // A write-protected stick: the settings are read but live in memory (never the profile).
    let prefs = if place.portable.is_some() && place.read_only { vibecheckup::prefs::Store::memory_only(file) } else { vibecheckup::prefs::Store::new(file) };
    let ui = vibecheckup::window(prefs.clone())?;
    // The one place that names the real release-list fetcher (tests/pe.rs checks it): every test
    // hands the controller a fake, so no test goes online. This exe's unit-test build has no
    // `net` and never runs `main`: it gets a stand-in that fetches nothing.
    #[cfg(not(test))]
    let fetch = std::sync::Arc::new(net::fetch_release_list);
    #[cfg(test)]
    let fetch = std::sync::Arc::new(|_: &str| vibecheckup::check::Fetched::Failed("a test build has no fetcher".into()));
    let app = vibecheckup::controller::App::attach(&ui, prefs, vibecheckup::controller::Services::system(place, fetch));
    if let Some(note) = dropped {
        app.toast(&note, vibecheckup::ToastKind::Info, None);
    }
    // The window opens at its preferred size; on a small or highly scaled screen that runs past
    // the taskbar, so the first window event once it is on screen fits it into the monitor's work
    // area (X15A11Y-3), once (a start minimized waits until the window is restored).
    let fitted = std::cell::Cell::new(false);
    ui.window().on_winit_window_event(move |window, _event| {
        if !fitted.get() && window.with_winit_window(hwnd_of).flatten().and_then(host::fit_to_work_area).is_some() {
            fitted.set(true);
        }
        EventResult::Propagate
    });
    let ran = ui.run();
    app.finish_prefs(); // a change from the last moments, still on its way to disk
    ran
}

/// The window's Win32 handle, for `host::fit_to_work_area`.
fn hwnd_of(w: &slint::winit_030::winit::window::Window) -> Option<isize> {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match w.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
        _ => None,
    }
}

/// Live checks only (review RRE-5, RRF-2): with VIBECHECKUP_DEV_PROBE set, `main` writes the
/// app's data folders, one a line on stdout, and ends (exit 0) right after the dev home, before
/// any of them is used and before any window. Else it hands back the value it was given,
/// unchanged, and `main` goes on with it (`let place = dev_probe(place);`), so the folders the
/// probe names are the ones `main` uses. tests/pe.rs asks this before it starts the exe for real
/// (`run_exe`): every folder must be inside the scratch dev home it gave, so an override that is
/// gone, compiled out or too late fails there, by what the exe does.
#[cfg(feature = "dev-hooks")]
fn dev_probe(place: vibecheckup::portable::Place) -> vibecheckup::portable::Place {
    use std::io::Write;
    if std::env::var_os("VIBECHECKUP_DEV_PROBE").is_some() {
        let mut out = std::io::stdout().lock();
        for f in [&place.paths.config, &place.paths.local_data] {
            let _ = writeln!(out, "{}", f.display());
        }
        let _ = out.flush();
        std::process::exit(0);
    }
    place
}
