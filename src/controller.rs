//! The window's brain. It lives on the UI thread: it keeps the prefs (in memory, saved on the
//! prefs thread), the toasts, the theme, the run of checks, the admin disk check and the
//! dialogs. The .slint files lay out what it hands them; every word and choice is made here.
//!
//! A run: each of the eight sections is read on its own worker at once. Every answer carries
//! its run's seq; an answer for an older run does nothing. The verdict stays "Checking…" until
//! every section answered, or until the command line's deadline (`companion::DEADLINE`), when a
//! read still out is unknown as it is there (an answer after it still takes its place). The admin
//! check has its own epoch the same way.

use crate::check::{Dot, Fetched, Local, Release, Rows};
use crate::helper::Event;
use crate::pc::Pc;
use crate::portable::Place;
use crate::prefs::{Change, Store};
use crate::say::{Stamp, Txt, Ymd};
use crate::section::{Level, Sec, Section, State as SState, overall};
use crate::storage::Admin;
use crate::{AppWindow, CheckDot, CheckRow, DetailInfo, DetailPair, Prefs, SecRow, Theme, ToastItem, ToastKind, VerdictInfo};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Save As: the name offered, the path picked (None: cancelled).
pub type SaveDialog = Box<dyn Fn(&str) -> Option<PathBuf>>;
/// A saved file opened in the browser (on a worker).
pub type OpenFile = Arc<dyn Fn(&Path) -> Result<(), String> + Send + Sync>;

/// What the controller needs from the outside world; the tests hand it fakes.
pub struct Services {
    pub copy: Box<dyn Fn(&str) -> bool>,
    /// A file shown selected in Explorer (a toast's "Show").
    pub reveal: Box<dyn Fn(&Path)>,
    pub save_dialog: SaveDialog,
    /// Whether to replace this existing file (asked when ".html" was added to the name picked in
    /// Save As, whose own overwrite prompt asked only about the name as typed).
    pub replace: Box<dyn Fn(&Path) -> bool>,
    /// The saved report opened in the browser (called on a worker).
    pub open_file: OpenFile,
    pub pc: Arc<dyn Pc>,
    /// Unix seconds now, and local time for Unix seconds.
    pub now: Box<dyn Fn() -> i64>,
    pub local: Arc<dyn Fn(i64) -> Stamp + Send + Sync>,
    /// The window to put the UAC prompt over.
    pub hwnd: Box<dyn Fn() -> isize>,
    pub place: Place,
    /// Tests: work runs on the UI thread, at once or held (`hold`) until `release`.
    pub manual: bool,
    pub hold: Cell<bool>,
    /// A web page in the browser (About's link).
    pub open_url: Box<dyn Fn(&str)>,
    /// The install check's offline half, on its worker: this copy's files, their signatures and
    /// hashes (`trust::inspect_from`; true: installed, so the uninstaller too).
    pub inspect: Fetcher<bool, Local>,
    /// The install check's online half, on its worker: the release list at a path on the site,
    /// waited for at most `release.wait`. Only `main` hands in the real one (the exe's
    /// `net::fetch_release_list`, in no test build); the tests hand in fakes.
    pub fetch: Fetcher<str, Fetched>,
    /// What the check holds the list to: the app, its version, the list's key, the code signer.
    pub release: Release,
}

/// A blocking call the check's worker makes.
pub type Fetcher<A, R> = Arc<dyn Fn(&A) -> R + Send + Sync>;

impl Services {
    /// The real services. `fetch` is the release-list fetcher: `main` hands in the exe's
    /// `net::fetch_release_list`, and is the only place that names it.
    pub fn system(place: Place, fetch: Fetcher<str, Fetched>) -> Services {
        // The exe's identity as this process started from it, taken now, before an install
        // could replace it, and handed to every check.
        let started = crate::trust::exe_identity();
        Services {
            copy: Box::new(|t| crate::host::copy_text(t).is_ok()),
            reveal: Box::new(|p| {
                let _ = crate::host::reveal(p, true);
            }),
            save_dialog: Box::new(crate::host::save_dialog),
            replace: Box::new(crate::host::confirm_replace),
            open_file: Arc::new(crate::host::open_file),
            pc: Arc::new(crate::pc::System),
            now: Box::new(crate::host::now_unix),
            local: Arc::new(crate::host::local_stamp),
            hwnd: Box::new(crate::host::active_window),
            place,
            manual: false,
            hold: Cell::new(false),
            // The shell can take a moment: never on the window's thread.
            open_url: Box::new(|u| {
                let u = u.to_string();
                std::thread::spawn(move || {
                    let _ = crate::host::open_url(&u);
                });
            }),
            inspect: Arc::new(move |installed: &bool| crate::trust::inspect_from(started, &crate::trust::own_exe(), *installed)),
            fetch,
            release: Release::this(),
        }
    }
}

/// What Windows records of any program, said in the Portable chip's tip (About's, until About v2).
const PORTABLE_TRACE: &str = "Windows itself still records that a program ran and which folders its file dialogs visited; VibeCheckup does not try to clean that.";

/// The CPU and GPU temperatures VibeCheckup doesn't read, said beside the processor in the
/// Hardware details (About's, until About v2).
const TEMPERATURES: &str = "not read for the processor or graphics: that needs a kernel driver, which Defender now blocks";

/// How often the window looks whether a running check has its answer.
const CHECK_POLL_MS: u64 = 50;

/// `fetch` on a thread of its own, waited for at most `deadline` (FETCH_DEADLINE):
/// past it the answer is `TimedOut`, whatever the site or a proxy is doing, and the thread is
/// left to end by itself (the real fetcher's read loop stops at the same deadline, and WinHTTP's
/// own timeouts bound each step); its late answer goes nowhere.
fn fetch_within(fetch: Fetcher<str, Fetched>, path: String, deadline: Duration) -> Fetched {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(fetch(&path));
    });
    match rx.recv_timeout(deadline) {
        Ok(f) => f,
        Err(RecvTimeoutError::Timeout) => Fetched::TimedOut,
        Err(RecvTimeoutError::Disconnected) => Fetched::Failed("the fetch stopped before it answered".into()),
    }
}

type PrefsChange = Change<Prefs>;
const PREFS_TELL_MS: u64 = 500;
/// How long the window waits at exit for its prefs writer, and then for the last write.
const PREFS_FINISH: Duration = Duration::from_secs(2);

/// The thread that saves prefs changes, in order: `save_prefs` queues each change on the store
/// (`Store::queue`: no disk) and wakes this thread once per change. It takes every wake already
/// waiting and writes ONCE for the burst (`Store::flush`: every queued change put onto the file
/// as read right before the write, in order, so the last value of each setting wins; a
/// memory-only store keeps them in memory). Once the store is stopped (`finish_prefs_of` gave
/// up) it writes nothing more and ends.
fn prefs_writer(store: Store<Prefs>, pending: Arc<AtomicUsize>) -> Sender<()> {
    let (tx, rx) = channel::<()>();
    std::thread::spawn(move || {
        while rx.recv().is_ok() {
            let mut woken = 1;
            while rx.try_recv().is_ok() {
                woken += 1;
            }
            store.flush();
            pending.fetch_sub(woken, Ordering::SeqCst);
            if store.stopped() {
                break;
            }
        }
    });
    tx
}

/// At exit (and in tests): let the prefs writer take every change waiting (at most `limit`), then
/// write what is unwritten onto the file as it is now, on a thread of its own, waited for at most
/// `limit` too: a prefs file on a share that stopped answering never holds the window's thread
/// for good. When either wait gives up, the store is stopped
/// (`Store::stop`): after this returns, the only write that can still land is one already inside
/// `write_atomic` at that moment (whole or not at all; the folder made if missing, so a caller
/// that removes the folder waits for it first with `Store::settle`). Every later flush writes
/// nothing; the changes not written are lost, unsaid, as they would be when the process ends.
fn finish_prefs_of(store: &Store<Prefs>, pending: &AtomicUsize, limit: Duration) {
    let start = Instant::now();
    while pending.load(Ordering::SeqCst) > 0 && start.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(2));
    }
    if pending.load(Ordering::SeqCst) > 0 {
        store.stop();
        return;
    }
    let s = store.clone();
    let (tx, rx) = channel::<()>();
    std::thread::spawn(move || {
        s.flush();
        let _ = tx.send(());
    });
    if rx.recv_timeout(limit).is_err() {
        store.stop();
    }
}

/// One section's read.
pub enum Read {
    Summary(crate::summary::SummaryRead),
    Hardware(Box<crate::hardware::HardwareRead>),
    Storage(crate::disks::StorageRead),
    Battery(crate::battery::BatteriesRead),
    Windows(Box<crate::windows::WindowsRead>),
    Devices(crate::devices::DevicesRead),
    Protection(crate::protection::ProtectionRead),
    Win11(crate::win11::Win11Read),
}

/// What a worker brings back.
pub enum Msg {
    Read { seq: u64, read: Read },
    Admin { epoch: u64, ev: Event },
    Saved(Result<(PathBuf, Result<(), String>), String>),
}

/// The run's reads so far.
#[derive(Default)]
struct Run {
    seq: u64,
    summary: Option<crate::summary::SummaryRead>,
    hardware: Option<crate::hardware::HardwareRead>,
    storage: Option<crate::disks::StorageRead>,
    battery: Option<crate::battery::BatteriesRead>,
    windows: Option<crate::windows::WindowsRead>,
    devices: Option<crate::devices::DevicesRead>,
    protection: Option<crate::protection::ProtectionRead>,
    win11: Option<crate::win11::Win11Read>,
    /// When every section had answered, or the deadline passed.
    checked: Option<i64>,
    /// The deadline passed with a read still out: that section is unknown, not "Checking…".
    late: bool,
}

#[derive(Default)]
struct State {
    prefs: Prefs,
    toast_seq: i32,
    toast_paths: HashMap<i32, PathBuf>,
    toast_time: HashMap<i32, (u64, u64)>,
    run: Run,
    /// The row the user picked (None: the one that needs the most attention).
    row: Option<Sec>,
    sections: Vec<Section>,
    // The admin check.
    admin: Admin,
    admin_epoch: u64,
    admin_disks: Vec<crate::helper::DiskRaw>,
    admin_stop: Option<Arc<AtomicBool>>,
    /// The bundled tables are over a year old (said beside their dates in the details).
    support_stale: bool,
    cpus_stale: bool,
    /// The install check: its number (an answer for another one does nothing), and while it
    /// runs, where its answer comes from.
    check_seq: u64,
    check_rx: Option<Receiver<(u64, Rows)>>,
}

thread_local! {
    static APP: RefCell<std::rc::Weak<App>> = const { RefCell::new(std::rc::Weak::new()) };
}

pub struct App {
    ui: Weak<AppWindow>,
    svc: Services,
    store: Store<Prefs>,
    st: RefCell<State>,
    prefs_tx: Sender<()>,
    /// Changes queued on the store whose wake the prefs thread has not handled yet (written, or
    /// found unwritable, by its flush).
    prefs_pending: Arc<AtomicUsize>,
    toasts: Rc<VecModel<ToastItem>>,
    rows: Rc<VecModel<SecRow>>,
    pairs: Rc<VecModel<DetailPair>>,
    me: RefCell<std::rc::Weak<App>>,
    inbox: Arc<Mutex<Vec<Msg>>>,
    held: RefCell<Vec<Box<dyn FnOnce() -> Msg>>>,
    check_rows: Rc<VecModel<CheckRow>>,
    check_timer: Timer,
    /// The run's deadline: a read stuck in a driver never holds the window at "Checking…".
    run_timer: Timer,
}

fn s(t: impl AsRef<str>) -> SharedString {
    t.as_ref().into()
}

fn state_int(s: SState) -> i32 {
    match s {
        SState::Checking => 0,
        SState::Good => 1,
        SState::Warn => 3,
        SState::Bad => 4,
        SState::Unknown => 5,
    }
}

fn level_mark(l: Level) -> &'static str {
    match l {
        Level::Bad => "!! ",
        Level::Warn => "! ",
        Level::Unknown => "? ",
        Level::Info => "i ",
        Level::Ok => "",
    }
}

impl App {
    /// Wire the controller to a window made by `crate::window`, and start the first run.
    pub fn attach(ui: &AppWindow, store: Store<Prefs>, svc: Services) -> Rc<App> {
        let prefs = store.load().sanitized();
        let prefs_pending = Arc::new(AtomicUsize::new(0));
        let prefs_tx = prefs_writer(store.clone(), prefs_pending.clone());
        let app = Rc::new(App {
            ui: ui.as_weak(),
            svc,
            store,
            st: RefCell::new(State { prefs, ..State::default() }),
            prefs_tx,
            prefs_pending,
            toasts: Rc::new(VecModel::default()),
            rows: Rc::new(VecModel::default()),
            pairs: Rc::new(VecModel::default()),
            me: RefCell::new(std::rc::Weak::new()),
            inbox: Arc::new(Mutex::new(Vec::new())),
            held: RefCell::new(Vec::new()),
            check_rows: Rc::new(VecModel::default()),
            check_timer: Timer::default(),
            run_timer: Timer::default(),
        });
        *app.me.borrow_mut() = Rc::downgrade(&app);
        APP.with(|a| *a.borrow_mut() = Rc::downgrade(&app));
        ui.set_toasts(ModelRc::from(app.toasts.clone()));
        ui.set_rows(ModelRc::from(app.rows.clone()));
        ui.set_detail_pairs(ModelRc::from(app.pairs.clone()));
        ui.set_check_rows(ModelRc::from(app.check_rows.clone()));
        app.show_rows(&Rows::idle());
        app.wire(ui);
        app.about(ui);
        // A read-only portable copy writes nothing, so it keeps no copy aside either.
        if app.store.broken() && app.store.is_memory_only() {
            app.toast("prefs.json could not be read: the settings are back to their defaults.", ToastKind::Error, None);
        } else if app.store.broken() {
            app.toast("prefs.json could not be read: the settings are back to their defaults, and the old file will be kept as prefs.json.broken.", ToastKind::Error, None);
        }
        if app.svc.place.portable.is_some() && app.store.is_memory_only() {
            app.toast("Portable, read-only: settings will not be kept.", ToastKind::Info, None);
        }
        app.refresh();
        // The keys (F5, Ctrl+C, the arrows) work from the start: the list has the focus.
        ui.invoke_focus_list();
        app
    }

    fn wire(self: &Rc<Self>, ui: &AppWindow) {
        macro_rules! on {
            ($setter:ident, |$a:ident $(, $arg:ident)*| $body:expr) => {{
                let w = Rc::downgrade(self);
                ui.$setter(move |$($arg),*| {
                    let Some($a) = w.upgrade() else { return Default::default() };
                    $body
                });
            }};
        }
        on!(on_toggle_theme, |a| a.toggle_theme());
        on!(on_copy_text, |a, t| (a.svc.copy)(&t));
        on!(on_toast_dismissed, |a, id| a.drop_toast(id));
        on!(on_toast_action, |a, id| a.toast_action(id));
        on!(on_dialogs_closed, |a| a.dialogs_closed());
        on!(on_check_install, |a| a.check_install());
        on!(on_open_site, |a| (a.svc.open_url)(crate::check::SITE));
        on!(on_run_again, |a| a.refresh());
        on!(on_disk_health, |a| a.disk_health());
        on!(on_save_report, |a| a.save_report());
        on!(on_save_confirm, |a| a.save_confirm());
        on!(on_save_cancel, |a| a.save_cancel());
        on!(on_copy_report, |a| a.copy_report());
        on!(on_settings, |a| a.settings_open());
        on!(on_settings_save, |a, n, c, p, e| a.settings_save(&n, &c, &p, &e));
        on!(on_settings_cancel, |a| a.settings_cancel());
        on!(on_row_clicked, |a, i| a.row_clicked(i));
        on!(on_key, |a, t, c, sh| a.key(&t, c, sh));
    }

    fn ui(&self) -> Option<AppWindow> {
        self.ui.upgrade()
    }

    /// About's version line, and whether the bundled tables are over a year old: said beside
    /// their dates in the Windows and Windows 11 details (About said it until About v2).
    fn about(&self, ui: &AppWindow) {
        let today = Ymd::from_unix((self.svc.now)());
        let support = crate::lifecycle::table().checked;
        let cpus = crate::win11::cpu_list().date;
        {
            let mut st = self.st.borrow_mut();
            st.support_stale = crate::lifecycle::stale(support, today);
            st.cpus_stale = crate::lifecycle::stale(cpus, today);
        }
        let bits = if cfg!(target_pointer_width = "64") { "64-bit" } else { "32-bit" };
        let how = if self.svc.place.portable.is_some() { "portable" } else { "installed for you" };
        ui.set_about_line(s(format!("version {} · {bits} · {how}", crate::VERSION)));
    }

    // ---------- prefs ----------

    pub fn prefs(&self) -> Prefs {
        self.st.borrow().prefs.clone()
    }

    pub fn save_prefs(&self, change: impl Fn(&mut Prefs) + Send + Sync + 'static) {
        let f: PrefsChange = Arc::new(change);
        f(&mut self.st.borrow_mut().prefs);
        // Queued on the store (no disk here); the prefs thread writes a burst once.
        self.store.queue(Arc::new(move |p: &mut Prefs| {
            *p = std::mem::take(p).sanitized();
            f(p);
        }));
        self.prefs_pending.fetch_add(1, Ordering::SeqCst);
        if self.prefs_tx.send(()).is_err() {
            self.prefs_pending.fetch_sub(1, Ordering::SeqCst);
        }
        let w = self.me.borrow().clone();
        Timer::single_shot(Duration::from_millis(PREFS_TELL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.tell_garbled();
            }
        });
    }

    fn tell_garbled(&self) {
        if self.store.take_garbled() {
            self.toast("prefs.json was damaged: it is kept as prefs.json.broken, and this window's settings are saved in its place.", ToastKind::Error, None);
        }
    }

    /// At exit (and in tests): give up a running admin check (the helper sees its pipe close),
    /// then the prefs writer's last changes onto the file, two seconds at most for each wait;
    /// when one gives up nothing more is written (`finish_prefs_of`).
    pub fn finish_prefs(&self) {
        if let Some(stop) = &self.st.borrow().admin_stop {
            stop.store(true, Ordering::SeqCst);
        }
        finish_prefs_of(&self.store, &self.prefs_pending, PREFS_FINISH);
    }

    fn toggle_theme(&self) {
        let Some(ui) = self.ui() else { return };
        let theme = ui.global::<Theme>();
        let dark = !theme.get_dark();
        theme.set_dark(dark);
        self.save_prefs(move |p| p.theme = Some(if dark { "dark" } else { "light" }.into()));
    }

    // ---------- About's install check ----------

    /// "Check this install": one at a time, on a worker (it reads the files and may go online);
    /// the window looks for the answer every CHECK_POLL_MS meanwhile and goes on. Closing About
    /// leaves it running: the answer lands in the rows, which About shows when it opens again.
    fn check_install(&self) {
        let Some(ui) = self.ui() else { return };
        let seq = {
            let mut st = self.st.borrow_mut();
            if st.check_rx.is_some() {
                return;
            }
            st.check_seq += 1;
            st.check_seq
        };
        let (tx, rx) = channel();
        self.st.borrow_mut().check_rx = Some(rx);
        ui.set_checking(true);
        let (inspect, fetch, release) = (self.svc.inspect.clone(), self.svc.fetch.clone(), self.svc.release.clone());
        let installed = self.svc.place.portable.is_none();
        std::thread::spawn(move || {
            let local = inspect(&installed);
            // The exe updated or replaced under this one while it ran: nothing to compare.
            let rows = if local.replaced {
                crate::check::replaced_rows(&release, &local)
            } else {
                let fetched = fetch_within(fetch, crate::check::list_path(release.app), release.wait);
                crate::check::rows(&release, &local, fetched)
            };
            let _ = tx.send((seq, rows));
        });
        let w = self.me.borrow().clone();
        self.check_timer.start(TimerMode::Repeated, Duration::from_millis(CHECK_POLL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.poll_check();
            }
        });
    }

    /// The check's answer, once it is there: the rows, and the button back.
    fn poll_check(&self) {
        let got = {
            let st = self.st.borrow();
            let Some(rx) = st.check_rx.as_ref() else { return };
            match rx.try_recv() {
                Ok((seq, rows)) => Some((seq == st.check_seq).then_some(rows)),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Some(Rows::stopped())),
            }
        };
        let Some(rows) = got else { return };
        self.check_timer.stop();
        self.st.borrow_mut().check_rx = None;
        if let Some(rows) = rows {
            self.show_rows(&rows);
        }
        if let Some(ui) = self.ui() {
            ui.set_checking(false);
            ui.set_checked(true);
        }
    }

    fn show_rows(&self, rows: &Rows) {
        let dot = |d: Dot| match d {
            Dot::Idle => CheckDot::Idle,
            Dot::Ok => CheckDot::Ok,
            Dot::Warn => CheckDot::Warn,
            Dot::Danger => CheckDot::Danger,
        };
        let all: Vec<CheckRow> = rows.all().iter().map(|(name, r)| CheckRow { name: s(name), text: s(&r.text), dot: dot(r.dot) }).collect();
        self.check_rows.set_vec(all);
    }

    // ---------- workers ----------

    fn bg(&self, work: impl FnOnce() -> Msg + Send + 'static) {
        if self.svc.manual {
            if self.svc.hold.get() {
                self.held.borrow_mut().push(Box::new(work));
            } else {
                let m = work();
                self.handle(m);
            }
            return;
        }
        let inbox = self.inbox.clone();
        let _ = std::thread::Builder::new().name("worker".into()).stack_size(1024 * 1024).spawn(move || {
            let m = work();
            inbox.lock().unwrap_or_else(|e| e.into_inner()).push(m);
            let _ = slint::invoke_from_event_loop(|| {
                APP.with(|a| {
                    if let Some(app) = a.borrow().upgrade() {
                        app.drain();
                    }
                })
            });
        });
    }

    /// Tests: the jobs held back so far.
    pub fn held(&self) -> usize {
        self.held.borrow().len()
    }

    /// Tests: let the held jobs answer, in the order they were started.
    pub fn release(&self) {
        let jobs = std::mem::take(&mut *self.held.borrow_mut());
        for j in jobs {
            let m = j();
            self.handle(m);
        }
    }

    /// Tests: let only the `n`th held job answer (the others stay held).
    pub fn release_one(&self, n: usize) {
        let job = {
            let mut h = self.held.borrow_mut();
            if n >= h.len() {
                return;
            }
            h.remove(n)
        };
        let m = job();
        self.handle(m);
    }

    fn drain(&self) {
        let msgs = std::mem::take(&mut *self.inbox.lock().unwrap_or_else(|e| e.into_inner()));
        for m in msgs {
            self.handle(m);
        }
    }

    /// One message, as if a worker had brought it (tests send them directly too).
    pub fn handle(&self, m: Msg) {
        match m {
            Msg::Read { seq, read } => self.read_in(seq, read),
            Msg::Admin { epoch, ev } => self.admin_event(epoch, ev),
            Msg::Saved(r) => match r {
                Ok((p, opened)) => match opened {
                    Ok(()) => self.toast("Saved and opened in your browser: print from there (Ctrl+P).", ToastKind::Ok, Some(p)),
                    Err(e) => self.toast(&format!("Saved. {e}"), ToastKind::Error, Some(p)),
                },
                Err(e) => self.toast(&e, ToastKind::Error, None),
            },
        }
        self.rebuild();
    }

    // ---------- the run ----------

    /// The run's seq now (tests answer for it).
    pub fn run_seq(&self) -> u64 {
        self.st.borrow().run.seq
    }

    /// A new run of every section.
    pub fn refresh(&self) {
        let seq = {
            let mut st = self.st.borrow_mut();
            st.run = Run { seq: st.run.seq + 1, ..Run::default() };
            st.run.seq
        };
        self.rebuild();
        macro_rules! go {
            ($method:ident, $wrap:expr) => {{
                let pc = self.svc.pc.clone();
                self.bg(move || Msg::Read { seq, read: $wrap(pc.$method()) });
            }};
        }
        go!(summary, Read::Summary);
        go!(hardware, |r| Read::Hardware(Box::new(r)));
        go!(storage, Read::Storage);
        go!(battery, Read::Battery);
        go!(windows, |r| Read::Windows(Box::new(r)));
        go!(devices, Read::Devices);
        go!(protection, Read::Protection);
        go!(win11, Read::Win11);
        // The command line's deadline: a read still out then is unknown, so Run again and the
        // reports come back with what did answer, as the command line gives them.
        let w = self.me.borrow().clone();
        self.run_timer.start(TimerMode::SingleShot, crate::companion::DEADLINE, move || {
            if let Some(a) = w.upgrade() {
                a.deadline(seq);
            }
        });
    }

    /// The run's deadline passed: what has not answered yet is unknown, and the run is checked.
    fn deadline(&self, seq: u64) {
        {
            let mut st = self.st.borrow_mut();
            if seq != st.run.seq || st.run.checked.is_some() {
                return;
            }
            st.run.late = true;
            st.run.checked = Some((self.svc.now)());
        }
        self.rebuild();
    }

    fn read_in(&self, seq: u64, read: Read) {
        let done = {
            let mut st = self.st.borrow_mut();
            if seq != st.run.seq {
                return; // an older run's
            }
            let r = &mut st.run;
            match read {
                Read::Summary(x) => r.summary = Some(x),
                Read::Hardware(x) => r.hardware = Some(*x),
                Read::Storage(x) => r.storage = Some(x),
                Read::Battery(x) => r.battery = Some(x),
                Read::Windows(x) => r.windows = Some(*x),
                Read::Devices(x) => r.devices = Some(x),
                Read::Protection(x) => r.protection = Some(x),
                Read::Win11(x) => r.win11 = Some(x),
            }
            r.summary.is_some() && r.hardware.is_some() && r.storage.is_some() && r.battery.is_some() && r.windows.is_some() && r.devices.is_some() && r.protection.is_some() && r.win11.is_some()
        };
        if done {
            let now = (self.svc.now)();
            self.st.borrow_mut().run.checked.get_or_insert(now);
        }
    }

    /// The admin state as the Storage section sees it: while the check still runs, what arrived
    /// so far is shown and the rest is still running.
    fn admin_view(&self) -> Admin {
        let st = self.st.borrow();
        match &st.admin {
            Admin::Done { whole, .. } => Admin::Done { disks: st.admin_disks.clone(), whole: *whole },
            Admin::Running if !st.admin_disks.is_empty() => Admin::Partial(st.admin_disks.clone()),
            a => a.clone(),
        }
    }

    /// The sections from what the run has so far (unanswered ones say "Checking…", or past the
    /// deadline are unknown), and how many of them answered.
    fn sections(&self) -> (Vec<Section>, usize) {
        let admin = self.admin_view();
        let st = self.st.borrow();
        let r = &st.run;
        let now = (self.svc.now)();
        let today = (self.svc.local)(now).date;
        let local = self.svc.local.clone();
        let mut out = Vec::new();
        let mut done = 0;
        for id in Sec::ALL {
            let sec = match id {
                Sec::Summary => r.summary.as_ref().map(crate::summary::eval),
                Sec::Hardware => r.hardware.as_ref().map(crate::hardware::eval),
                Sec::Storage => r.storage.as_ref().map(|x| crate::storage::eval(x, &admin)),
                Sec::Battery => r.battery.as_ref().map(crate::battery::eval),
                Sec::Windows => r.windows.as_ref().map(|x| crate::windows::eval(x, today, now, &|t| local(t))),
                Sec::Devices => r.devices.as_ref().map(crate::devices::eval),
                Sec::Protection => r.protection.as_ref().map(crate::protection::eval),
                Sec::Win11 => match (&r.win11, &r.hardware, &r.storage, &r.windows) {
                    (Some(w), Some(h), Some(s), Some(win)) => {
                        let system_disk = s
                            .volumes
                            .as_ref()
                            .ok()
                            .and_then(|v| v.iter().find(|v| v.system))
                            .and_then(|v| v.disks.as_ref().ok()?.first().copied())
                            .and_then(|n| s.disks.as_ref().ok()?.iter().find(|d| d.number == Some(n))?.size.ok());
                        let memory = h.installed.or_else(|| h.smbios.as_ref().ok().and_then(|b| crate::smbios::parse(b)).map(|p| p.memory_devices().iter().filter_map(|d| d.size).sum::<u64>()).filter(|m| *m > 0));
                        let facts = crate::win11::Facts { cpu: h.cpu.as_ref().ok().map(String::as_str), machine: h.machine, memory, system_disk, build: win.os.build };
                        Some(crate::win11::eval(w, &facts, &crate::win11::cpu_list()))
                    }
                    _ => None,
                },
            };
            match sec {
                Some(x) => {
                    done += 1;
                    out.push(x);
                }
                None if r.late => out.push(crate::companion::timed_out(id)),
                None => out.push(Section::checking(id)),
            }
        }
        (out, done)
    }

    /// Whether every section answered, or the run's deadline passed.
    pub fn answered(&self) -> bool {
        self.st.borrow().run.checked.is_some()
    }

    /// Whether a report can be made now: every section answered and no admin check running, so a
    /// saved or copied report never says a check is still running.
    pub fn report_ready(&self) -> bool {
        self.answered() && !matches!(self.st.borrow().admin, Admin::Running)
    }

    // ---------- the window ----------

    /// Put the state into the window: rows, verdict, detail, bar, status.
    fn rebuild(&self) {
        let Some(ui) = self.ui() else { return };
        let (sections, done) = self.sections();
        let (ostate, otext) = overall(&sections);
        // The row shown: the user's pick, else the section that needs the most attention.
        let row = {
            let st = self.st.borrow();
            st.row
                .or_else(|| {
                    let rank = |x: &Section| match x.state() {
                        SState::Bad => 3,
                        SState::Warn => 2,
                        SState::Unknown => 1,
                        _ => 0,
                    };
                    sections.iter().filter(|x| rank(x) > 0).max_by_key(|x| (rank(x), std::cmp::Reverse(x.id))).map(|x| x.id)
                })
                .unwrap_or(Sec::Summary)
        };
        let rows: Vec<SecRow> = sections
            .iter()
            .enumerate()
            .map(|(i, sec)| {
                let st = sec.state();
                let line = sec.line().say();
                let value = sec.value.say();
                SecRow {
                    id: i as i32,
                    name: s(sec.id.name().say().to_uppercase()),
                    line: s(&line),
                    value: s(&value),
                    state: state_int(st),
                    selected: sec.id == row,
                    a11y: s(format!("{}: {}{}", st.word().say(), line, if value.is_empty() { String::new() } else { format!(" ({value})") })),
                }
            })
            .collect();
        set_model(&self.rows, rows);
        if let Some(sec) = sections.iter().find(|x| x.id == row) {
            let notes: Vec<SharedString> = sec.others().iter().filter(|f| f.level != Level::Ok).map(|f| s(format!("{}{}", level_mark(f.level), f.say.say()))).collect();
            ui.set_detail(DetailInfo {
                title: s(sec.id.name().say()),
                state: state_int(sec.state()),
                state_word: s(sec.state().word().say()),
                line: s(sec.line().say()),
                notes: ModelRc::new(VecModel::from(notes)),
                action: s(""),
            });
            let (support_stale, cpus_stale) = {
                let st = self.st.borrow();
                (st.support_stale, st.cpus_stale)
            };
            let mut pairs = Vec::new();
            for g in &sec.groups {
                if g.fields.is_empty() {
                    continue;
                }
                pairs.push(DetailPair { key: s(g.title.say()), value: s(""), mono: false, section: true });
                for f in &g.fields {
                    let (key, mut value) = (f.key.say(), f.value.say());
                    // A bundled table over a year old says so beside its date (the window only;
                    // it was About's, in the warn colour, until About v2).
                    if (sec.id == Sec::Windows && key == "Support table checked" && support_stale) || (sec.id == Sec::Win11 && key == "Processor list" && cpus_stale) {
                        value = format!("{value} (over a year old: newer releases may be missing)");
                    }
                    pairs.push(DetailPair { key: s(key), value: s(value), mono: f.mono, section: false });
                }
                // What the Hardware section can't show, where one would look for it (it was
                // About's until About v2): the window only, the report is unchanged.
                if sec.id == Sec::Hardware && g.title.say() == "Processor" {
                    pairs.push(DetailPair { key: s("Temperature"), value: s(TEMPERATURES), mono: false, section: false });
                }
            }
            set_model(&self.pairs, pairs);
        }
        ui.set_verdict(VerdictInfo { state: state_int(ostate), text: s(otext.say()), notes: ModelRc::new(VecModel::from(Vec::<SharedString>::new())) });
        // The bar.
        let st = self.st.borrow();
        let all = st.run.checked.is_some();
        ui.set_running(!all);
        let admin_running = matches!(st.admin, Admin::Running);
        ui.set_has_report(all && !admin_running);
        ui.set_admin_running(admin_running);
        let disks = st.run.storage.as_ref().and_then(|x| x.disks.as_ref().ok());
        let needs = disks.is_some_and(|d| d.iter().any(crate::storage::needs_admin));
        let scsi = disks.is_some_and(|d| d.iter().any(crate::storage::behind_scsi));
        let storage_in = st.run.storage.is_some();
        ui.set_can_admin(storage_in && needs);
        ui.set_admin_tip(s(if admin_running {
            "The admin check is running"
        } else if !storage_in {
            "Waiting for the disks to be listed"
        } else if needs {
            "Read the disks' health in detail (one admin prompt)"
        } else if scsi {
            "The admin check cannot read disks behind a SCSI or SAS controller"
        } else {
            "Every disk answered without admin rights"
        }));
        let portable = self.svc.place.portable.is_some();
        ui.set_portable(portable);
        // What Windows records of any program run is said where portable mode is (it was About's).
        ui.set_portable_tip(s(self.svc.place.data_dir.as_ref().map(|d| format!("Settings are kept beside the program: {}{}. {PORTABLE_TRACE}", crate::text::clean(&d.display().to_string()), if self.store.is_memory_only() { " (read-only here: not kept)" } else { "" })).unwrap_or_default()));
        // The status line.
        let when = match st.run.checked {
            Some(t) => {
                let l = (self.svc.local)(t);
                format!("Checked {:02}:{:02}", l.h, l.min)
            }
            None => "Checking".into(),
        };
        ui.set_status_left(s(format!("{}{when} · {done} of {} sections answered", if portable { "Portable · " } else { "" }, sections.len())));
        ui.set_status_right(s(match &st.admin {
            Admin::Running | Admin::Partial(_) => "Admin check running",
            Admin::Declined => "Admin check declined",
            Admin::Failed(_) => "Admin check failed",
            Admin::Done { whole: true, .. } => "Admin check done",
            Admin::Done { whole: false, .. } => "Admin check ended early",
            // NotAvailable is the command line's; the window never holds it.
            Admin::NotRun | Admin::NotAvailable => "",
        }));
        drop(st);
        self.st.borrow_mut().sections = sections;
    }

    /// The sections as the window shows them now.
    pub fn shown(&self) -> Vec<Section> {
        self.st.borrow().sections.clone()
    }

    fn row_clicked(&self, i: i32) {
        let id = self.st.borrow().sections.get(i.max(0) as usize).filter(|_| i >= 0).map(|x| x.id);
        if let Some(id) = id {
            self.st.borrow_mut().row = Some(id);
            self.rebuild();
        }
    }

    /// Up/Down by `d` rows; Home/End to the first or last. The row comes into view.
    fn move_row(&self, d: i32) -> bool {
        let n = self.rows.row_count();
        if n == 0 {
            return false;
        }
        let cur = (0..n).find(|&i| self.rows.row_data(i).is_some_and(|r| r.selected));
        let next = match cur {
            Some(c) => (c as i32 + d).clamp(0, n as i32 - 1) as usize,
            None => 0,
        };
        let id = self.st.borrow().sections.get(next).map(|x| x.id);
        if let Some(id) = id {
            self.st.borrow_mut().row = Some(id);
            self.rebuild();
            if let Some(ui) = self.ui() {
                ui.set_scroll_to(next as i32);
                ui.set_scroll_seq(ui.get_scroll_seq() + 1);
            }
        }
        true
    }

    fn key(&self, text: &str, ctrl: bool, _shift: bool) -> bool {
        use slint::platform::Key;
        let k = |key: Key| text == SharedString::from(key).as_str();
        if k(Key::F5) {
            // As the toolbar's button (enabled only once every section answered): a held-down F5
            // never starts run after run, each one's eight readers on top of the
            // last's.
            if self.st.borrow().run.checked.is_some() {
                self.refresh();
            }
            return true;
        }
        if ctrl && text.eq_ignore_ascii_case("c") {
            return self.copy_report();
        }
        if k(Key::UpArrow) {
            return self.move_row(-1);
        }
        if k(Key::DownArrow) {
            return self.move_row(1);
        }
        if k(Key::Home) {
            return self.move_row(-1000);
        }
        if k(Key::End) {
            return self.move_row(1000);
        }
        false
    }

    // ---------- the admin check ----------

    /// The admin check's epoch now (tests answer for it).
    pub fn admin_epoch(&self) -> u64 {
        self.st.borrow().admin_epoch
    }

    pub fn admin_state(&self) -> Admin {
        self.admin_view()
    }

    fn disk_health(&self) {
        let (epoch, stop) = {
            let mut st = self.st.borrow_mut();
            if matches!(st.admin, Admin::Running) {
                return;
            }
            st.admin_epoch += 1;
            st.admin = Admin::Running;
            st.admin_disks.clear();
            let stop = Arc::new(AtomicBool::new(false));
            st.admin_stop = Some(stop.clone());
            st.row = Some(Sec::Storage);
            (st.admin_epoch, stop)
        };
        let hwnd = (self.svc.hwnd)();
        let pc = self.svc.pc.clone();
        self.rebuild();
        if self.svc.manual {
            let events = RefCell::new(Vec::new());
            pc.disk_health(hwnd, &stop, &|ev| events.borrow_mut().push(ev));
            if !self.svc.hold.get() {
                for ev in events.into_inner() {
                    self.handle(Msg::Admin { epoch, ev });
                }
            } else {
                for ev in events.into_inner() {
                    self.held.borrow_mut().push(Box::new(move || Msg::Admin { epoch, ev }));
                }
            }
            return;
        }
        let _ = std::thread::Builder::new().name("admin".into()).spawn(move || {
            pc.disk_health(hwnd, &stop, &|ev| {
                let _ = slint::invoke_from_event_loop(move || {
                    APP.with(|a| {
                        if let Some(app) = a.borrow().upgrade() {
                            app.handle(Msg::Admin { epoch, ev });
                        }
                    })
                });
            });
        });
    }

    /// One thing the admin check learned, for its epoch (another epoch's does nothing).
    pub fn admin_event(&self, epoch: u64, ev: Event) {
        let mut st = self.st.borrow_mut();
        if epoch != st.admin_epoch || !matches!(st.admin, Admin::Running) {
            return;
        }
        match ev {
            Event::Asking | Event::Connected => {}
            Event::Disk(d) => {
                if st.admin_disks.len() < crate::helper::MAX_DISKS {
                    st.admin_disks.push(d);
                }
            }
            Event::Done => st.admin = Admin::Done { disks: Vec::new(), whole: true },
            Event::Gone => st.admin = Admin::Done { disks: Vec::new(), whole: false },
            Event::Declined => st.admin = Admin::Declined,
            Event::Failed(e) | Event::NeverConnected(e) => st.admin = Admin::Failed(crate::text::clean_max(&e, 200)),
        }
        let declined = matches!(st.admin, Admin::Declined);
        drop(st);
        if declined {
            self.toast("Not done: administrator rights were declined.", ToastKind::Info, None);
        }
    }

    // ---------- the reports ----------

    fn report(&self) -> crate::report::Report {
        let st = self.st.borrow();
        let sections = st.sections.clone();
        let checked = (self.svc.local)(st.run.checked.unwrap_or_else(|| (self.svc.now)()));
        let summary = st.run.summary.clone();
        let tech = st.prefs.tech_line();
        drop(st);
        let (pc_name, model, serial) = match &summary {
            // The serial marked as personal data at its source (`summary::report_serial`), the same
            // words as before: the window's reports show it; the command line withholds it.
            Some(r) => (
                r.name.clone().unwrap_or_default(),
                sections.iter().find(|x| x.id == Sec::Summary).map(|x| x.summary.clone()).unwrap_or(Txt::Raw(String::new())),
                crate::summary::report_serial(r),
            ),
            None => (String::new(), Txt::Raw(String::new()), crate::say::t("unknown")),
        };
        crate::report::Report { sections, checked, pc_name, model, serial, customer: String::new(), tech, version: crate::VERSION.into() }
    }

    /// The technician's text report (English).
    pub fn report_text(&self) -> String {
        crate::report::text(&self.report())
    }

    /// The customer's page as it would be saved now.
    pub fn report_html(&self, customer: &str) -> String {
        let mut r = self.report();
        r.customer = customer.to_string();
        crate::report::html(&r)
    }

    fn copy_report(&self) -> bool {
        if !self.report_ready() {
            return false;
        }
        let ok = (self.svc.copy)(&self.report_text());
        if !ok {
            self.toast("Could not copy the report: the clipboard is busy.", ToastKind::Error, None);
        }
        ok
    }

    fn save_report(&self) {
        if !self.report_ready() {
            return;
        }
        let tech = self.st.borrow().prefs.tech_line();
        if let Some(ui) = self.ui() {
            ui.set_save_customer(s(""));
            ui.set_save_tech(s(tech));
            ui.set_save_open(true);
        }
    }

    fn save_cancel(&self) {
        if let Some(ui) = self.ui() {
            ui.set_save_open(false);
            ui.set_save_customer(s(""));
        }
    }

    /// Save…: the system's Save As (modal), then the page is written on a worker, whole or not
    /// at all, and opened in the browser.
    fn save_confirm(&self) {
        let Some(ui) = self.ui() else { return };
        let customer = ui.get_save_customer().to_string();
        ui.set_save_open(false);
        ui.set_save_customer(s("")); // never kept
        let date = (self.svc.local)((self.svc.now)()).date;
        let pc = self.st.borrow().run.summary.as_ref().and_then(|x| x.name.clone().ok()).unwrap_or_default();
        let name = crate::report::file_name(&pc, date);
        let Some(picked) = (self.svc.save_dialog)(&name) else { return };
        let path = crate::report::html_path(picked.clone());
        // Save As asked about the name as typed; the file written is another one when ".html"
        // was added, so ask about that one if it is there.
        if path != picked && path.exists() && !(self.svc.replace)(&path) {
            return;
        }
        let html = self.report_html(&customer);
        let open = self.svc.open_file.clone();
        self.bg(move || {
            Msg::Saved(match crate::prefs::write_atomic(&path, html.as_bytes()) {
                Ok(()) => {
                    let opened = open(&path);
                    Ok((path, opened))
                }
                Err(e) => Err(format!("Could not save the report: {e}")),
            })
        });
    }

    // ---------- settings ----------

    fn settings_open(&self) {
        let p = self.prefs();
        if let Some(ui) = self.ui() {
            ui.set_tech_name(s(&p.tech_name));
            ui.set_tech_company(s(&p.tech_company));
            ui.set_tech_phone(s(&p.tech_phone));
            ui.set_tech_email(s(&p.tech_email));
            ui.set_settings_open(true);
        }
    }

    fn settings_cancel(&self) {
        if let Some(ui) = self.ui() {
            ui.set_settings_open(false);
        }
    }

    fn settings_save(&self, name: &str, company: &str, phone: &str, email: &str) {
        let (n, c, p, e) = (name.trim().to_string(), company.trim().to_string(), phone.trim().to_string(), email.trim().to_string());
        self.save_prefs(move |x| {
            x.tech_name = n.clone();
            x.tech_company = c.clone();
            x.tech_phone = p.clone();
            x.tech_email = e.clone();
        });
        let clean = std::mem::take(&mut self.st.borrow_mut().prefs).sanitized();
        self.st.borrow_mut().prefs = clean;
        if let Some(ui) = self.ui() {
            ui.set_settings_open(false);
        }
    }

    // ---------- toasts ----------

    /// A toast, bottom right: errors stay 10 s, the rest 5 s. With `reveal` it offers "Show".
    pub fn toast(&self, text: &str, kind: ToastKind, reveal: Option<PathBuf>) {
        let id = {
            let mut st = self.st.borrow_mut();
            st.toast_seq += 1;
            let id = st.toast_seq;
            if let Some(p) = reveal.clone() {
                st.toast_paths.insert(id, p);
            }
            id
        };
        while self.toasts.row_count() >= 3 {
            let old = self.toasts.row_data(0).map(|t| t.id).unwrap_or(0);
            self.drop_toast(old);
        }
        self.toasts.push(ToastItem { id, text: s(crate::text::clean_max(text, 400)), kind, action: if reveal.is_some() { s("Show") } else { s("") } });
        self.arm_toast(id, if kind == ToastKind::Error { 10_000 } else { 5_000 });
    }

    fn dialog_open(&self) -> bool {
        self.ui().is_some_and(|ui| ui.get_about_open() || ui.get_save_open() || ui.get_settings_open())
    }

    fn arm_toast(&self, id: i32, ms: u64) {
        let generation = {
            let mut st = self.st.borrow_mut();
            let t = st.toast_time.entry(id).or_insert((0, ms));
            t.0 += 1;
            t.0
        };
        let w = self.me.borrow().clone();
        Timer::single_shot(Duration::from_millis(ms), move || {
            let Some(a) = w.upgrade() else { return };
            let current = a.st.borrow().toast_time.get(&id).is_some_and(|t| t.0 == generation);
            if current && !a.dialog_open() {
                a.drop_toast(id);
            }
        });
    }

    fn dialogs_closed(&self) {
        let all: Vec<(i32, u64)> = self.st.borrow().toast_time.iter().map(|(id, t)| (*id, t.1)).collect();
        for (id, ms) in all {
            self.arm_toast(id, ms);
        }
    }

    fn drop_toast(&self, id: i32) {
        if let Some(i) = self.toasts.iter().position(|t| t.id == id) {
            self.toasts.remove(i);
        }
        self.st.borrow_mut().toast_time.remove(&id);
        self.st.borrow_mut().toast_paths.remove(&id);
    }

    fn toast_action(&self, id: i32) {
        let p = self.st.borrow().toast_paths.get(&id).cloned();
        if let Some(p) = p {
            (self.svc.reveal)(&p);
        }
        self.drop_toast(id);
    }
}

/// Replace a model's rows in place (row by row where they changed, so the list keeps its
/// scroll and focus).
fn set_model<T: Clone + PartialEq + 'static>(m: &VecModel<T>, rows: Vec<T>) {
    let n = rows.len();
    for (i, r) in rows.into_iter().enumerate() {
        if i < m.row_count() {
            if m.row_data(i).as_ref() != Some(&r) {
                m.set_row_data(i, r);
            }
        } else {
            m.push(r);
        }
    }
    while m.row_count() > n {
        m.remove(m.row_count() - 1);
    }
}
