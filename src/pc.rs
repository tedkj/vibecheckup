//! The PC being checked, behind a trait: the real one reads Windows, the window tests read a
//! scripted one (`fake`). Each method is one section's read and runs on its own worker.

use crate::battery::BatteriesRead;
use crate::devices::DevicesRead;
use crate::disks::StorageRead;
use crate::hardware::HardwareRead;
use crate::helper::Event;
use crate::protection::ProtectionRead;
use crate::summary::SummaryRead;
use crate::win11::Win11Read;
use crate::windows::WindowsRead;
use std::sync::atomic::AtomicBool;

pub trait Pc: Send + Sync {
    fn summary(&self) -> SummaryRead;
    fn hardware(&self) -> HardwareRead;
    fn storage(&self) -> StorageRead;
    fn battery(&self) -> BatteriesRead;
    fn windows(&self) -> WindowsRead;
    fn devices(&self) -> DevicesRead;
    fn protection(&self) -> ProtectionRead;
    fn win11(&self) -> Win11Read;
    /// The admin disk check (the helper), start to end; every event to `emit`, in order. `stop`
    /// gives up (the window closing).
    fn disk_health(&self, hwnd: isize, stop: &AtomicBool, emit: &dyn Fn(Event));
}

/// This PC.
pub struct System;

#[cfg(windows)]
impl Pc for System {
    fn summary(&self) -> SummaryRead {
        crate::summary::read()
    }
    fn hardware(&self) -> HardwareRead {
        crate::hardware::read()
    }
    fn storage(&self) -> StorageRead {
        crate::disks::read()
    }
    fn battery(&self) -> BatteriesRead {
        crate::battery::read()
    }
    fn windows(&self) -> WindowsRead {
        crate::windows::read()
    }
    fn devices(&self) -> DevicesRead {
        crate::devices::read()
    }
    fn protection(&self) -> ProtectionRead {
        crate::protection::read()
    }
    fn win11(&self) -> Win11Read {
        crate::win11::read()
    }
    fn disk_health(&self, hwnd: isize, stop: &AtomicBool, emit: &dyn Fn(Event)) {
        crate::helper::run_job(crate::helper::Job::DiskHealth, hwnd, stop, emit)
    }
}
