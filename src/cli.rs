//! The command line (the family rule, VibeTemplate): `VibeCheckup.exe` alone opens the window.
//! The only argument it takes is the elevated relaunch from helper.rs, `--helper <job> <pipe>`,
//! in exactly the shape `relaunch` sends (the job from the table, the pipe as the app makes it).
//! After that, files dropped on the exe (plain paths only) open the window with a toast that
//! they were left alone (launch.rs). Anything else is refused: `main` ends with exit code 2
//! before any window, file or instance contact. Read from `args_os`: an argument that is not
//! Unicode never reaches the helper and is never a panic.

use std::ffi::OsString;

/// What a start was asked for.
#[derive(Debug, PartialEq, Eq)]
pub enum Start {
    /// No arguments: the window.
    Window,
    /// The admin helper, with its arguments as `helper::run` takes them.
    Helper(Vec<String>),
    /// Files dropped on the exe: the window, and this toast. Nothing is read.
    Dropped(String),
}

/// The start the arguments (after the exe's own name) ask for, or None (exit code 2). The app's
/// own lines come first; only a line they refuse can be dropped files (`launch::start`).
pub fn start(args: &[OsString]) -> Option<Start> {
    taken(args).or_else(|| match crate::launch::start(args) {
        crate::launch::Start::Dropped(note) => Some(Start::Dropped(note)),
        crate::launch::Start::Window | crate::launch::Start::Refused => None,
    })
}

/// The lines the app takes itself (`start` before the dropped files).
fn taken(args: &[OsString]) -> Option<Start> {
    if args.is_empty() {
        return Some(Start::Window);
    }
    let a = args.iter().map(|x| x.to_str().map(str::to_string)).collect::<Option<Vec<String>>>()?;
    crate::helper::parse_args(&a)?;
    Some(Start::Helper(a))
}
