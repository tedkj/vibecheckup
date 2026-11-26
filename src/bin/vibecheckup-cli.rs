// VibeCheckup-cli.exe: VibeCheckup's command line for scripts and AI agents (src/companion.rs). A
// console program beside the window's exe, so every shell waits for it and reads its stdout; it
// never makes a window, and it only reads (the disk health that needs administrator rights only in
// a shell already elevated; it never asks for the rights).

fn main() {
    // DLL hardening, first of all, as in the window's exe (VibeLink LINK-1): every DLL loaded from
    // here on comes from System32, never from the exe's own folder. The static imports are covered
    // by the link flag /DEPENDENTLOADFLAG:0x800 (build.rs). tests/pe.rs checks this block comes
    // first.
    // SAFETY: a process-wide setting with a valid flag; nothing has been loaded by name yet.
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    // No Windows "No Disk" box: reading the volumes touches an empty card reader, and the error
    // comes back to the code instead (review fix-popup); and no "has stopped working" box either
    // (SEM_NOGPFAULTERRORBOX): a script waiting on this exe must never wait on a dialog nobody
    // sees. The command line only; the window's exe keeps its own block. tests/pe.rs checks this
    // block comes next.
    // SAFETY: a process-wide setting with valid flags, the bits already set kept.
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode};
        SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    }
    // The command, its document on stdout, its exit code (tests/pe.rs checks this is all); the
    // services are built inside the command line's run, after its panic hook is in place.
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    std::process::exit(vibecheckup::companion::run(&args, vibecheckup::companion::Services::real));
}
