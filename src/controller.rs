//! The window's brain. It lives on the UI thread: it keeps the prefs (in memory, saved on the
//! prefs thread), the toasts, what was read and the held keys, and makes every decision. The
//! .slint files lay out what it hands them; every word and choice is made here.
//!
//! Reads (volumes, accounts, events) and every admin step run on workers; each answer carries
//! the epoch (seq) it was asked under, and an answer for an older epoch does nothing.
//!
//! The recovery passwords (`Secret`s, locked memory) are held in `keys` for 10 minutes after
//! Read keys, then wiped; Forget wipes at once; closing the window wipes; so does sleep. Each of
//! these also voids a Read keys still running (its answer is dropped). A password reaches the
//! window only while "Show key" is on (60 s), as the one Slint property `ProtectorRow.digits`,
//! which is set to "" when it hides. No password is ever in a toast, the status line, Copy
//! report, prefs, a log, a window title or an accessible name other than the digits' own.

use crate::accounts::{Accounts, Entra};
use crate::backup::{self, Evidence, Known};
use crate::bitlocker::{self as bl, Shell};
use crate::card::{self, CardKey};
use crate::check::{Dot, Fetched, Local, Release, Rows};
use crate::cardfile::{self, Saved, Warnings};
use crate::events::{BackupEvent, ReadError};
use crate::fve::{VolumeInfo, what};
use crate::helper::{Job, Outcome, WANT_EVENTS};
use crate::portable::Mode;
use crate::prefs::{Change, Store};
use crate::secret::Secret;
use crate::smbios::SystemInfo;
use crate::volumes::Volume;
use crate::{AppWindow, CheckDot, CheckRow, DetailInfo, DetailPair, HeadInfo, Prefs, ProtectorRow, Theme, ToastItem, ToastKind, VolumeRow};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long read keys are held.
pub const HOLD_S: u32 = 600;
/// How long a shown key stays on screen.
pub const SHOW_S: u32 = 60;

/// The PC as the app reads it; the tests hand it a script (`fake::FakeSystem`).
pub trait System: Send + Sync {
    fn volumes(&self) -> Result<Vec<Volume>, String>;
    fn accounts(&self) -> Accounts;
    fn events(&self) -> Result<Vec<BackupEvent>, ReadError>;
    /// One admin step through the elevated helper (blocks while the UAC prompt is up).
    fn job(&self, job: Job, flags: u8, hwnd: isize, stop: &AtomicBool) -> Outcome;
    /// This PC's name and its SMBIOS maker, model and serial.
    fn pc(&self) -> (String, SystemInfo);
    fn onedrive(&self) -> Vec<PathBuf>;
    fn volume_of(&self, folder: &Path) -> Option<String>;
}

/// This PC. `started`: the exe's identity as this process started from it.
pub struct Real {
    started: Option<(u32, u64)>,
}

impl System for Real {
    fn volumes(&self) -> Result<Vec<Volume>, String> {
        crate::volumes::read()
    }
    fn accounts(&self) -> Accounts {
        crate::accounts::read()
    }
    fn events(&self) -> Result<Vec<BackupEvent>, ReadError> {
        crate::events::read()
    }
    fn job(&self, job: Job, flags: u8, hwnd: isize, stop: &AtomicBool) -> Outcome {
        // An update while the window was open put a new exe at its path: the helper would be
        // that exe, which refuses to work for this older window after the prompt. Said first,
        // with no prompt.
        if crate::trust::swapped(self.started, &crate::trust::own_exe()) {
            return Outcome::NeverConnected(crate::helper::UPDATED.into());
        }
        crate::helper::run(job, flags, hwnd, stop)
    }
    fn pc(&self) -> (String, SystemInfo) {
        (crate::host::computer_name(), crate::smbios::read().unwrap_or_default())
    }
    fn onedrive(&self) -> Vec<PathBuf> {
        cardfile::onedrive_folders()
    }
    fn volume_of(&self, folder: &Path) -> Option<String> {
        cardfile::volume_of(folder)
    }
}

/// Something the app opens outside itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opening {
    /// aka.ms/myrecoverykey in the browser.
    RecoveryKeyPage,
    /// The saved card, in the default browser, for printing.
    Card(PathBuf),
}

/// Save As: the name offered and the owner window in, the path picked (or None) out. Called on a
/// worker, never on the window's thread.
pub type SaveDialog = Arc<dyn Fn(&str, isize) -> Option<PathBuf> + Send + Sync>;

/// What the controller needs from the outside world; the tests hand it fakes.
pub struct Services {
    pub copy: Box<dyn Fn(&str) -> bool>,
    /// A file shown selected in Explorer.
    pub reveal: Box<dyn Fn(&Path)>,
    /// Open a page or the card (a shell call: on its own thread in the real app).
    pub open: Box<dyn Fn(Opening)>,
    /// Save As for the card, with this name (or whole path) filled in: the path picked, or None.
    pub save_dialog: SaveDialog,
    pub system: Arc<dyn System>,
    /// Unix seconds now.
    pub now: Box<dyn Fn() -> i64>,
    /// The local time's offset from UTC at a moment, in seconds.
    pub utc_offset: Arc<dyn Fn(i64) -> i64 + Send + Sync>,
    /// The window to put the UAC prompt over.
    pub hwnd: Box<dyn Fn() -> isize>,
    /// Tests: work runs on the UI thread, at once or held (`hold`) until `release`.
    pub manual: bool,
    pub hold: Cell<bool>,
    /// Installed or portable.
    pub mode: Mode,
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
    pub fn system(mode: Mode, fetch: Fetcher<str, Fetched>) -> Services {
        // The exe's identity as this process started from it, taken now, before an install
        // could replace it, and handed to every check.
        let started = crate::trust::exe_identity();
        Services {
            copy: Box::new(|t| crate::host::copy_text(t).is_ok()),
            reveal: Box::new(|p| {
                let _ = crate::host::reveal(p, true);
            }),
            // A shell call never runs on the window's thread; a failure comes back as a toast.
            open: Box::new(|o| {
                std::thread::spawn(move || {
                    let r = match &o {
                        Opening::RecoveryKeyPage => crate::host::open_url("https://aka.ms/myrecoverykey"),
                        Opening::Card(p) => crate::host::open_file(p),
                    };
                    if let Err(e) = r {
                        let _ = slint::invoke_from_event_loop(move || {
                            APP.with(|a| {
                                if let Some(app) = a.borrow().upgrade() {
                                    app.toast(&crate::text::clean(&e), ToastKind::Error, None);
                                }
                            })
                        });
                    }
                });
            }),
            save_dialog: Arc::new(crate::host::save_dialog),
            system: Arc::new(Real { started }),
            now: Box::new(crate::host::now_unix),
            utc_offset: Arc::new(crate::host::utc_offset),
            hwnd: Box::new(crate::host::active_window),
            manual: false,
            hold: Cell::new(false),
            mode,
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

/// What Windows records of any program it runs: said where portable mode is (the chip's tip; it
/// was About's portable paragraph).
const PORTABLE_TRACE: &str = "Nothing goes to this PC's profile or registry, but Windows still records that a program ran (Prefetch, recent-programs lists).";

thread_local! {
    /// The window's controller, for workers' answers (they come back on this thread).
    static APP: RefCell<std::rc::Weak<App>> = const { RefCell::new(std::rc::Weak::new()) };
}

/// The running admin step and its own stop flag.
type JobStop = Mutex<Option<(Job, Arc<AtomicBool>)>>;

/// What the power callback (it runs on a thread of Windows' own) wipes there and then as the PC
/// goes to sleep or hibernation, before memory is written to the hiberfile: the held keys
/// and a key-read's passwords on their way (`wipe_reads`).
struct SleepWipe {
    keys: std::sync::Weak<Mutex<Vec<HeldKey>>>,
    inbox: std::sync::Weak<Mutex<Vec<Msg>>>,
    job_stop: std::sync::Weak<JobStop>,
    read_wiped: std::sync::Weak<AtomicBool>,
}

static SLEEP_WIPE: Mutex<Option<SleepWipe>> = Mutex::new(None);

/// A key-read's passwords outside the held keys go: a key-read still running is told
/// to stop (the helper exchange ends and drops what it collected), and its answer, if it already
/// waits in the inbox, is wiped in place (the step still ends there, with nothing). Called by the
/// window as it forgets, and by the power callback on its own thread. True when there was a
/// key-read to stop: its step stays set until the window handles its answer, so an answer
/// waiting in the inbox counts too.
fn wipe_reads(inbox: &Mutex<Vec<Msg>>, job_stop: &JobStop) -> bool {
    let mut wiped = false;
    if let Some((Job::Read, stop)) = lock(job_stop).as_ref() {
        stop.store(true, Ordering::SeqCst);
        wiped = true;
    }
    for m in lock(inbox).iter_mut() {
        if let Msg::Job { job: Job::Read, outcome, .. } = m {
            *outcome = Outcome::Stopped; // the passwords in the old one are wiped as it drops
        }
    }
    wiped
}

/// The PC is about to sleep or hibernate: the held keys and a key-read's passwords on their way
/// are wiped now, on the calling thread, and the window forgets them too (its shown text
/// included, a key-read still running voided), waited for up to 1.5 s.
pub fn going_to_sleep() {
    let parts = lock(&SLEEP_WIPE).as_ref().map(|w| (w.keys.upgrade(), w.inbox.upgrade(), w.job_stop.upgrade(), w.read_wiped.upgrade()));
    if let Some((keys, inbox, job_stop, read_wiped)) = parts {
        if let Some(k) = keys {
            lock(&k).clear();
        }
        if let (Some(i), Some(j)) = (inbox, job_stop)
            && wipe_reads(&i, &j)
            && let Some(f) = read_wiped
        {
            // The drain posted before this may end that step before `slept` runs.
            f.store(true, Ordering::SeqCst);
        }
    }
    let (tx, rx) = channel();
    let posted = slint::invoke_from_event_loop(move || {
        APP.with(|a| {
            if let Some(app) = a.borrow().upgrade() {
                app.slept();
            }
        });
        let _ = tx.send(());
    });
    if posted.is_ok() {
        let _ = rx.recv_timeout(Duration::from_millis(1500));
    }
}

/// Back from sleep or hibernation: the window says what was forgotten.
pub fn woke_up() {
    let _ = slint::invoke_from_event_loop(|| {
        APP.with(|a| {
            if let Some(app) = a.borrow().upgrade() {
                app.woke();
            }
        })
    });
}

/// Windows' power callback (`RegisterSuspendResumeNotification`).
unsafe extern "system" fn on_power(_context: *const std::ffi::c_void, kind: u32, _setting: *const std::ffi::c_void) -> u32 {
    use windows_sys::Win32::UI::WindowsAndMessaging::{PBT_APMRESUMEAUTOMATIC, PBT_APMSUSPEND};
    match kind {
        PBT_APMSUSPEND => going_to_sleep(),
        PBT_APMRESUMEAUTOMATIC => woke_up(),
        _ => {}
    }
    0
}

/// Why the keys were forgotten.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Why {
    Asked,
    Timed,
    Sleep,
}

/// One change to the prefs, applied by the prefs thread onto the newest saved ones.
type PrefsChange = Change<Prefs>;

/// After a change, when the window looks whether the prefs thread met a garbled file.
const PREFS_TELL_MS: u64 = 500;

/// How long the window waits at exit for its prefs writer, and then for the last write.
const PREFS_FINISH: Duration = Duration::from_secs(2);

/// The thread that saves prefs changes, in order (VibeTemplate's; reading prefs.json is the disk
/// too: never on the window's thread). `save_prefs` queues each change on the store
/// (`Store::queue`: no disk) and wakes this thread once per change. It takes every wake already
/// waiting and writes ONCE for the burst (`Store::flush`: every queued change put onto the file
/// as read right before the write, in order, so the last value of each setting wins). Once the
/// store is stopped (`finish_prefs_of` gave up) it writes nothing more and ends.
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

/// How long the window's close waits for a card write or delete still under way.
const CARD_FINISH: Duration = Duration::from_secs(10);

/// At exit: wait until no card write or delete is under way (at most `limit`), so the process
/// does not end between the temp file's making and its rename, leaving the key in it. True when
/// none is left.
fn wait_card_work(pending: &AtomicUsize, limit: Duration) -> bool {
    let start = Instant::now();
    while pending.load(Ordering::SeqCst) > 0 {
        if start.elapsed() >= limit {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

/// Counts one card write or delete as under way until it is dropped (on the worker, when the
/// work is done, a panic included).
struct CardWork(Arc<AtomicUsize>);

impl CardWork {
    fn start(pending: &Arc<AtomicUsize>) -> CardWork {
        pending.fetch_add(1, Ordering::SeqCst);
        CardWork(pending.clone())
    }
}

impl Drop for CardWork {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A held recovery password: its volume, its protector, the digits.
struct HeldKey {
    volume: String,
    id: String,
    secret: Secret,
}

/// A worker's answer, with the epoch it belongs to.
enum Msg {
    Read { seq: u64, volumes: Result<Vec<Volume>, String>, accounts: Accounts, events: Result<Vec<BackupEvent>, ReadError>, pc: (String, SystemInfo) },
    Job { seq: u64, job: Job, outcome: Outcome },
    Chosen { seq: u64, path: Option<PathBuf> },
    Checked { seq: u64, path: PathBuf, warnings: Warnings },
    Saved { seq: u64, result: Result<Saved, String> },
    Deleted { path: PathBuf, result: Result<(), cardfile::Refused> },
}

/// What a toast's button does.
#[derive(Clone, Debug)]
enum ToastAct {
    Reveal(PathBuf),
    DeleteCard(PathBuf),
}

/// The Save card dialog.
#[derive(Default)]
struct SaveState {
    seq: u64,
    /// (label, volume ids) per option.
    options: Vec<(String, Vec<String>)>,
    pick: usize,
    path: Option<PathBuf>,
    warnings: Option<Warnings>,
    checking: bool,
    writing: bool,
}

#[derive(Default)]
struct State {
    prefs: Prefs,
    toast_seq: i32,
    toast_acts: HashMap<i32, ToastAct>,
    /// Each toast's timer generation (only the newest timer counts) and its full time in ms.
    toast_time: HashMap<i32, (u64, u64)>,
    // ---- what was read (no admin) ----
    run_seq: u64,
    refreshing: bool,
    volumes: Vec<Volume>,
    volumes_error: Option<String>,
    accounts: Option<Accounts>,
    events: Vec<BackupEvent>,
    events_known: Known,
    pc: Option<(String, SystemInfo)>,
    read_at: Option<i64>,
    /// The `run_seq` of the last volume read that succeeded, and the `run_seq` when key-read's
    /// answer came: a volume read started after that answer lists every volume there is.
    volumes_run: u64,
    keys_run: u64,
    // ---- admin steps ----
    job_seq: u64,
    job: Option<Job>,
    /// key-read's metadata, held with the keys.
    infos: Vec<VolumeInfo>,
    /// The recovery-password protector ids of the last key-read, per volume (ids only, never a
    /// password): kept after the keys are forgotten, so "the backed-up key is an older one" is
    /// still said. None before any Read keys.
    recovery_ids: Option<HashMap<String, Vec<String>>>,
    /// When that key-read answered.
    ids_at: i64,
    held: bool,
    /// The last Read keys read no recovery key: its 10 minutes end without a word, as nothing
    /// was held to forget.
    held_none: bool,
    hold_seq: u64,
    held_left: u32,
    /// The shown key (protector id) and how long it has left.
    shown: Option<String>,
    show_seq: u64,
    show_left: u32,
    /// What the last suspend or resume answered (protection, suspend count).
    changed: Option<(Option<u32>, Option<u32>)>,
    /// The keys were forgotten as the PC went to sleep: said when it is back.
    slept: bool,
    /// The running key-read was voided: the keys were forgotten while it ran, so its answer is
    /// dropped whole when it comes.
    read_void: bool,
    // ---- the window ----
    /// The selected row's volume id.
    selected: Option<String>,
    scroll_seq: i32,
    save: SaveState,
    cards: Vec<Saved>,
    /// The install check: its number (an answer for another one does nothing), and while it
    /// runs, where its answer comes from.
    check_seq: u64,
    check_rx: Option<Receiver<(u64, Rows)>>,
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
    /// Card writes and deletes started on a worker and not done yet: the window's close waits
    /// for them (`CARD_FINISH` at most), so a write is never cut off with the key in its temp file.
    card_work: Arc<AtomicUsize>,
    /// Save As is open (on its worker): a second click does not open another.
    choosing: Cell<bool>,
    toasts: Rc<VecModel<ToastItem>>,
    rows: Rc<VecModel<VolumeRow>>,
    pairs: Rc<VecModel<DetailPair>>,
    more: Rc<VecModel<DetailPair>>,
    protectors: Rc<VecModel<ProtectorRow>>,
    me: RefCell<std::rc::Weak<App>>,
    inbox: Arc<Mutex<Vec<Msg>>>,
    held_jobs: RefCell<Vec<Box<dyn FnOnce() -> Msg>>>,
    /// The recovery passwords read, while held. Shared with the card writer's worker.
    keys: Arc<Mutex<Vec<HeldKey>>>,
    /// The running admin step's own stop flag: set when the window closes, and for a key-read
    /// when the keys are forgotten. Shared with the power callback.
    job_stop: Arc<JobStop>,
    /// The power callback wiped a key-read (stopped it, or its answer waiting): `slept` says so
    /// on wake even when the window drained that answer first.
    read_wiped: Arc<AtomicBool>,
    tick: Timer,
    /// The shown key's text (protector id, digits), built once when it is shown and handed to
    /// every render while it stays shown; dropped when it hides (a fresh copy per
    /// second's render would leave a freed heap block with the digits each time).
    shown_text: RefCell<Option<(String, SharedString)>>,
    /// The window said that the keys' memory went without its guard (once per run).
    told_unguarded: Cell<bool>,
    check_rows: Rc<VecModel<CheckRow>>,
    check_timer: Timer,
}

fn s(t: impl AsRef<str>) -> SharedString {
    t.as_ref().into()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The digits as the window shows them, in locked memory: two lines of four groups, as on the
/// card ("013574-062458-099132-380237" / "624679-…").
fn shown_text(k: &Secret) -> Option<crate::secret::Locked> {
    let mut l = crate::secret::Locked::new(64)?;
    for i in 0..8 {
        if i == 4 {
            l.push(b"\n");
        } else if i > 0 {
            l.push(b"-");
        }
        l.push(k.group(i));
    }
    Some(l)
}

/// The card's path as saved: Save As keeps a name typed with an extension of its own ("key.htm",
/// "key.txt"), and only an .html file is opened for printing, so ".html" is added to it.
fn html_path(p: PathBuf) -> PathBuf {
    if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("html")) {
        return p;
    }
    let mut s = p.into_os_string();
    s.push(".html");
    PathBuf::from(s)
}

/// Save As, answered with the card's path (`html_path`). Windows asks before a file is replaced,
/// but only about the name as typed: when ".html" added to it names a file that is already there,
/// Save As opens again with that name filled in, so Windows asks about that one too.
fn ask_path(dialog: &SaveDialog, mut name: String, owner: isize) -> Option<PathBuf> {
    loop {
        let typed = dialog(&name, owner)?;
        let path = html_path(typed.clone());
        if path == typed || std::fs::symlink_metadata(&path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            return Some(path);
        }
        name = path.to_string_lossy().into_owned();
    }
}

/// "9:59".
fn mmss(s: u32) -> String {
    format!("{}:{:02}", s / 60, s % 60)
}

// The merge rules (`wmi_state`, `merged`, `no_bitlocker`) are bitlocker.rs's, shared with the
// command line (src/companion.rs), so the two can never say different things of one volume.
use crate::bitlocker::wmi_state;

/// One row as the window shows it.
struct Entry {
    id: String,
    name: String,
    letter: Option<String>,
    size: Option<u64>,
    fs: String,
    removable: bool,
    media: bool,
    system: bool,
    shell: Shell,
}

impl App {
    /// Wire the controller to a window made by `crate::window`.
    pub fn attach(ui: &AppWindow, store: Store<Prefs>, svc: Services) -> Rc<App> {
        let prefs = store.load().sanitized();
        let prefs_pending = Arc::new(AtomicUsize::new(0));
        let prefs_tx = prefs_writer(store.clone(), prefs_pending.clone());
        let app = Rc::new(App {
            ui: ui.as_weak(),
            svc,
            store,
            st: RefCell::new(State { prefs, events_known: Known::Pending, ..State::default() }),
            prefs_tx,
            prefs_pending,
            card_work: Arc::new(AtomicUsize::new(0)),
            choosing: Cell::new(false),
            toasts: Rc::new(VecModel::default()),
            rows: Rc::new(VecModel::default()),
            pairs: Rc::new(VecModel::default()),
            more: Rc::new(VecModel::default()),
            protectors: Rc::new(VecModel::default()),
            me: RefCell::new(std::rc::Weak::new()),
            inbox: Arc::new(Mutex::new(Vec::new())),
            held_jobs: RefCell::new(Vec::new()),
            keys: Arc::new(Mutex::new(Vec::new())),
            job_stop: Arc::new(Mutex::new(None)),
            read_wiped: Arc::new(AtomicBool::new(false)),
            tick: Timer::default(),
            shown_text: RefCell::new(None),
            told_unguarded: Cell::new(false),
            check_rows: Rc::new(VecModel::default()),
            check_timer: Timer::default(),
        });
        *app.me.borrow_mut() = Rc::downgrade(&app);
        APP.with(|a| *a.borrow_mut() = Rc::downgrade(&app));
        ui.set_toasts(ModelRc::from(app.toasts.clone()));
        ui.set_rows(ModelRc::from(app.rows.clone()));
        ui.set_detail_pairs(ModelRc::from(app.pairs.clone()));
        ui.set_detail_more(ModelRc::from(app.more.clone()));
        ui.set_protectors(ModelRc::from(app.protectors.clone()));
        ui.set_check_rows(ModelRc::from(app.check_rows.clone()));
        app.show_rows(&Rows::idle());
        let bits = if cfg!(target_pointer_width = "64") { "64-bit" } else { "32-bit" };
        let how = if app.svc.mode.portable() { "portable" } else { "installed for you" };
        ui.set_about_line(s(format!("version {} · {bits} · {how}", crate::VERSION)));
        app.wire(ui);
        if app.store.broken() {
            app.toast("prefs.json could not be read: the settings are back to their defaults, and the old file will be kept as prefs.json.broken.", ToastKind::Error, None);
        }
        if matches!(app.svc.mode, Mode::ReadOnly { .. }) {
            app.toast("Portable, read-only: settings will not be kept.", ToastKind::Info, None);
        }
        app.render();
        app.refresh();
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
        on!(on_refresh, |a| a.refresh());
        on!(on_read_keys, |a| a.read_keys());
        on!(on_forget_keys, |a| a.forget(false));
        on!(on_save_card, |a| a.open_save());
        on!(on_suspend_clicked, |a| a.suspend_clicked());
        on!(on_suspend_confirm, |a| a.suspend_confirm());
        on!(on_resume_clicked, |a| a.run_job(Job::Resume));
        on!(on_row_clicked, |a, i| a.row_clicked(i));
        on!(on_key, |a, t, c, sh| a.key(&t, c, sh));
        on!(on_detail_action, |a| (a.svc.open)(Opening::RecoveryKeyPage));
        on!(on_show_key, |a, i| a.show_key(i));
        on!(on_delete_card, |a| a.delete_selected_card());
        on!(on_copy_report, |a| a.copy_report());
        on!(on_save_pick_changed, |a, i| a.save_pick(i));
        on!(on_save_choose, |a| a.save_choose());
        on!(on_save_confirm, |a| a.save_confirm());
        on!(on_save_cancel, |a| a.close_save());
    }

    fn ui(&self) -> Option<AppWindow> {
        self.ui.upgrade()
    }

    fn me(&self) -> std::rc::Weak<App> {
        self.me.borrow().clone()
    }

    fn dialog_open(&self) -> bool {
        self.ui().is_some_and(|ui| ui.get_about_open() || ui.get_suspend_open() || ui.get_save_open())
    }

    // ---------- prefs ----------

    /// The prefs as this window has them (its own choices, in memory).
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
        let w = self.me();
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

    /// At exit (and in tests): a running admin step is told to end (a key-read voided), the keys
    /// are wiped (a shown key's text zeroed), a card write or delete under way is waited for
    /// (`CARD_FINISH` at most; its worker holds its own copies of the keys), then the prefs
    /// writer's last changes go onto the file, two seconds at most for each wait; when one gives
    /// up nothing more is written (`finish_prefs_of`).
    pub fn finish_prefs(&self) {
        if let Some((_, stop)) = lock(&self.job_stop).as_ref() {
            stop.store(true, Ordering::SeqCst);
        }
        self.void_read();
        lock(&self.keys).clear();
        // A key still shown as the window closes: the render hides it and zeroes its text.
        if self.shown_text.borrow().is_some() {
            self.st.borrow_mut().shown = None;
            self.render();
        }
        // The tests' held work runs only on this thread, so there is nothing to wait for there.
        if !self.svc.manual {
            wait_card_work(&self.card_work, CARD_FINISH);
        }
        finish_prefs_of(&self.store, &self.prefs_pending, PREFS_FINISH);
    }

    /// Tests: let the prefs thread write what it has (the keys stay).
    pub fn flush_prefs(&self) {
        let start = Instant::now();
        while self.prefs_pending.load(Ordering::SeqCst) > 0 && start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(2));
        }
        self.store.flush();
    }

    fn toggle_theme(&self) {
        let Some(ui) = self.ui() else { return };
        let theme = ui.global::<Theme>();
        let dark = !theme.get_dark();
        theme.set_dark(dark);
        self.save_prefs(move |p| p.theme = Some(if dark { "dark" } else { "light" }.into()));
    }

    // ---------- toasts ----------

    /// A toast, bottom right: errors stay 10 s, the rest 5 s. Never a password in it: every
    /// text is built here from words and ids.
    pub fn toast(&self, text: &str, kind: ToastKind, reveal: Option<PathBuf>) {
        self.toast_with(text, kind, reveal.map(ToastAct::Reveal));
    }

    fn toast_with(&self, text: &str, kind: ToastKind, act: Option<ToastAct>) {
        let id = {
            let mut st = self.st.borrow_mut();
            st.toast_seq += 1;
            let id = st.toast_seq;
            if let Some(a) = act.clone() {
                st.toast_acts.insert(id, a);
            }
            id
        };
        while self.toasts.row_count() >= 3 {
            let old = self.toasts.row_data(0).map(|t| t.id).unwrap_or(0);
            self.drop_toast(old);
        }
        let action = match act {
            Some(ToastAct::Reveal(_)) => "Show",
            Some(ToastAct::DeleteCard(_)) => "Delete card file",
            None => "",
        };
        self.toasts.push(ToastItem { id, text: s(text), kind, action: s(action) });
        self.arm_toast(id, if kind == ToastKind::Error { 10_000 } else if action == "Delete card file" { 15_000 } else { 5_000 });
    }

    /// A toast's timer, `ms` from now. Only its newest timer counts, and while a dialog is open
    /// it waits (`dialogs_closed` gives it its full time again).
    fn arm_toast(&self, id: i32, ms: u64) {
        let generation = {
            let mut st = self.st.borrow_mut();
            let t = st.toast_time.entry(id).or_insert((0, ms));
            t.0 += 1;
            t.0
        };
        let w = self.me();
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
        let mut st = self.st.borrow_mut();
        st.toast_time.remove(&id);
        st.toast_acts.remove(&id);
    }

    fn toast_action(&self, id: i32) {
        let act = self.st.borrow().toast_acts.get(&id).cloned();
        self.drop_toast(id);
        match act {
            Some(ToastAct::Reveal(p)) => (self.svc.reveal)(&p),
            Some(ToastAct::DeleteCard(p)) => self.delete_card(&p),
            None => {}
        }
    }

    /// Tests: the toasts' texts.
    pub fn toast_texts(&self) -> Vec<String> {
        self.toasts.iter().map(|t| t.text.to_string()).collect()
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
        let installed = !self.svc.mode.portable();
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

    /// Run `work` off the UI thread; its message comes back to `handle` (tests: at once, or
    /// held until `release`).
    fn bg(&self, work: impl FnOnce() -> Msg + Send + 'static) {
        self.bg_on(Some(512 * 1024), work);
    }

    /// `bg` on a worker with `stack` bytes of stack (None: Rust's default, for Save As, whose
    /// folder views run the shell's extensions on its thread).
    fn bg_on(&self, stack: Option<usize>, work: impl FnOnce() -> Msg + Send + 'static) {
        if self.svc.manual {
            if self.svc.hold.get() {
                self.held_jobs.borrow_mut().push(Box::new(work));
            } else {
                let m = work();
                self.handle(m);
            }
            return;
        }
        let inbox = self.inbox.clone();
        let mut b = std::thread::Builder::new().name("worker".into());
        if let Some(n) = stack {
            b = b.stack_size(n);
        }
        let _ = b.spawn(move || {
            let m = work();
            lock(&inbox).push(m);
            let _ = slint::invoke_from_event_loop(|| {
                APP.with(|a| {
                    if let Some(app) = a.borrow().upgrade() {
                        app.drain();
                    }
                })
            });
        });
    }

    /// Tests: the work held back so far.
    pub fn held(&self) -> usize {
        self.held_jobs.borrow().len()
    }

    /// Tests: card writes and deletes under way (the window's close waits for them).
    pub fn card_work(&self) -> usize {
        self.card_work.load(Ordering::SeqCst)
    }

    /// Tests: let the held work answer, in the order it was started.
    pub fn release(&self) {
        let jobs = std::mem::take(&mut *self.held_jobs.borrow_mut());
        for j in jobs {
            let m = j();
            self.handle(m);
        }
    }

    /// Tests: let the held work answer newest first (threads finish in any order).
    pub fn release_newest_first(&self) {
        let jobs = std::mem::take(&mut *self.held_jobs.borrow_mut());
        for j in jobs.into_iter().rev() {
            let m = j();
            self.handle(m);
        }
    }

    /// Tests: let the held work answer into the inbox, as a worker thread does, without handling
    /// it yet (`drain` does).
    pub fn release_queued(&self) {
        let jobs = std::mem::take(&mut *self.held_jobs.borrow_mut());
        for j in jobs {
            let m = j();
            lock(&self.inbox).push(m);
        }
    }

    /// Handle the workers' answers waiting in the inbox (each worker asks for it; tests too).
    pub fn drain(&self) {
        let msgs = std::mem::take(&mut *lock(&self.inbox));
        for m in msgs {
            self.handle(m);
        }
    }

    fn handle(&self, m: Msg) {
        match m {
            Msg::Read { seq, volumes, accounts, events, pc } => self.read_done(seq, volumes, accounts, events, pc),
            Msg::Job { seq, job, outcome } => self.job_done(seq, job, outcome),
            Msg::Chosen { seq, path } => self.save_chosen(seq, path),
            Msg::Checked { seq, path, warnings } => self.save_checked(seq, path, warnings),
            Msg::Saved { seq, result } => self.save_done(seq, result),
            Msg::Deleted { path, result } => self.delete_done(path, result),
        }
        self.tell_unguarded();
    }

    /// Once per run: a key's memory could not be pinned or left out of crash reports.
    fn tell_unguarded(&self) {
        if crate::secret::unguarded() && !self.told_unguarded.replace(true) {
            self.toast("Windows did not let VibeKey keep the keys out of the page file or crash reports (its memory limits ran out). The keys are still forgotten on time.", ToastKind::Error, None);
        }
    }

    // ---------- reading (no admin) ----------

    /// Read everything again: volumes and their states, accounts, the backup events, this PC.
    pub fn refresh(&self) {
        let seq = {
            let mut st = self.st.borrow_mut();
            st.run_seq += 1;
            st.refreshing = true;
            st.run_seq
        };
        self.render();
        let sys = self.svc.system.clone();
        self.bg(move || Msg::Read { seq, volumes: sys.volumes(), accounts: sys.accounts(), events: sys.events(), pc: sys.pc() });
    }

    fn read_done(&self, seq: u64, volumes: Result<Vec<Volume>, String>, accounts: Accounts, events: Result<Vec<BackupEvent>, ReadError>, pc: (String, SystemInfo)) {
        {
            let mut st = self.st.borrow_mut();
            if seq != st.run_seq {
                return; // an older read's answer
            }
            st.refreshing = false;
            st.read_at = Some((self.svc.now)());
            match volumes {
                Ok(v) => {
                    st.volumes = v;
                    st.volumes_error = None;
                    st.volumes_run = seq;
                }
                Err(e) => st.volumes_error = Some(crate::text::clean(&e)),
            }
            st.accounts = Some(accounts);
            st.pc = Some(pc);
            // Events the helper read stay until the next admin read; a fresh unelevated read wins.
            match events {
                Ok(e) => {
                    st.events = e;
                    st.events_known = Known::Read;
                }
                Err(ReadError::Refused) if st.events_known == Known::Read && st.held => {}
                Err(ReadError::Refused) => {
                    st.events.clear();
                    st.events_known = Known::Refused;
                }
                Err(ReadError::NoLog) => {
                    st.events.clear();
                    st.events_known = Known::Read;
                }
                Err(ReadError::Failed(_)) => {
                    st.events.clear();
                    st.events_known = Known::Failed;
                }
            }
            if st.selected.is_none() || !st.volumes.iter().any(|v| Some(&v.id) == st.selected.as_ref()) {
                st.selected = None;
            }
        }
        self.render();
    }

    // ---------- admin steps ----------

    fn read_keys(&self) {
        self.run_job(Job::Read);
    }

    fn suspend_clicked(&self) {
        if let Some(ui) = self.ui() {
            ui.set_suspend_open(true);
        }
    }

    fn suspend_confirm(&self) {
        if let Some(ui) = self.ui() {
            ui.set_suspend_open(false);
        }
        if Self::suspend_words(&self.st.borrow()).1 {
            self.run_job(Job::Suspend);
        }
    }

    /// The Suspend dialog's text, and whether it offers Suspend. The helper refuses a
    /// Windows volume without a recovery password; once its protectors were read (keys
    /// held: `infos` goes with them), the dialog says so up front and offers nothing; otherwise
    /// it says the check comes after the prompt. A protector list or type that failed to read
    /// counts as not known.
    fn suspend_words(st: &State) -> (String, bool) {
        const WHAT: &str = "Until the next restart this disk opens without the TPM check, and its key sits openly on the disk. Do the BIOS update or the hardware change, then restart: protection comes back by itself after one restart.";
        let known = st.infos.iter().find(|i| i.os).filter(|i| !i.failures.iter().any(|f| f.what == what::PROTECTORS || f.what == what::TYPE));
        match known {
            Some(i) if i.recovery_ids().next().is_none() => (
                format!(
                    "Suspend needs a recovery password on this disk, and it has none: if the update makes the PC ask for one, nothing can unlock it. Add one first (as administrator: manage-bde -protectors -add {} -RecoveryPassword), then Read keys again to save it.",
                    i.letter
                ),
                false,
            ),
            Some(_) => (format!("{WHAT} Suspend needs a recovery password, and this disk has one: have it at hand (Show key or Save card) before you restart, in case the PC asks for it."), true),
            None => (format!("{WHAT} Suspend needs a recovery password on this disk: VibeKey checks for one after the administrator prompt, and suspends nothing without it."), true),
        }
    }

    /// Start an admin step (one UAC prompt). One at a time.
    fn run_job(&self, job: Job) {
        let (seq, flags) = {
            let mut st = self.st.borrow_mut();
            if st.job.is_some() {
                return;
            }
            st.job_seq += 1;
            st.job = Some(job);
            let flags = if job == Job::Read && st.events_known != Known::Read { WANT_EVENTS } else { 0 };
            (st.job_seq, flags)
        };
        self.render();
        let sys = self.svc.system.clone();
        let hwnd = (self.svc.hwnd)();
        let stop = Arc::new(AtomicBool::new(false));
        *lock(&self.job_stop) = Some((job, stop.clone()));
        self.bg(move || Msg::Job { seq, job, outcome: sys.job(job, flags, hwnd, &stop) });
    }

    fn job_done(&self, seq: u64, job: Job, outcome: Outcome) {
        {
            let mut st = self.st.borrow_mut();
            if seq != st.job_seq {
                return; // `outcome` drops here: any password in it is wiped
            }
            st.job = None;
            *lock(&self.job_stop) = None;
            if std::mem::take(&mut st.read_void) {
                // The keys were forgotten while it ran: nothing of it is shown or held, and any
                // password in it is wiped as it drops here.
                drop(st);
                drop(outcome);
                self.render();
                return;
            }
        }
        let what = match job {
            Job::Read => "Read keys",
            Job::Suspend => "Suspend",
            Job::Resume => "Resume",
        };
        // A Suspend or Resume that ended without its answer may still have changed BitLocker (the
        // helper can end right after the change): the row is read again.
        let maybe_changed = job != Job::Read && matches!(outcome, Outcome::Gone | Outcome::Failed(_));
        match outcome {
            Outcome::Declined => self.toast("Not done: administrator rights were declined.", ToastKind::Info, None),
            Outcome::Stopped => {}
            Outcome::Gone if job != Job::Read => self.toast(&format!("{what} did not finish: the helper ended before it was done. It may have happened anyway, so the drive's state is read again."), ToastKind::Error, None),
            Outcome::Gone => self.toast(&format!("{what} did not finish: the helper ended before it was done. Nothing it sent is shown."), ToastKind::Error, None),
            // The helper's own sentences for another account's password run past the usual cap.
            Outcome::Failed(e) | Outcome::NeverConnected(e) => self.toast(&format!("{what} failed: {}.", crate::text::clean_max(&e, 400)), ToastKind::Error, None),
            Outcome::Read { volumes, passwords, events } => {
                let n = passwords.len();
                {
                    let mut st = self.st.borrow_mut();
                    let held: Vec<HeldKey> = passwords.into_iter().filter_map(|k| volumes.get(k.volume).map(|v| HeldKey { volume: v.device.to_ascii_lowercase(), id: k.id, secret: k.secret })).collect();
                    *lock(&self.keys) = held;
                    st.infos = volumes;
                    st.keys_run = st.run_seq;
                    for i in st.infos.iter_mut() {
                        i.device = i.device.to_ascii_lowercase();
                    }
                    // Only volumes whose ids were really read (no protector list or type that
                    // failed): a volume missing here is never called "older".
                    st.recovery_ids = Some(st.infos.iter().filter(|i| !i.failures.iter().any(|f| f.what == what::PROTECTORS || f.what == what::TYPE)).map(|i| (i.device.clone(), i.recovery_ids().map(str::to_string).collect())).collect());
                    st.ids_at = (self.svc.now)();
                    if let Some(e) = events {
                        st.events = e;
                        st.events_known = Known::Read;
                    }
                    st.held = true;
                    st.held_none = n == 0;
                    st.hold_seq += 1;
                    st.held_left = HOLD_S;
                    st.shown = None;
                }
                self.arm_hold();
                let text = match n {
                    // Nothing held: what was read (the protectors, the states) stays as long.
                    0 => "Read: no recovery key was read. The protectors are shown for 10 minutes, then forgotten.".to_string(),
                    1 => "Read: 1 recovery key. Held for 10 minutes in locked memory, then forgotten; never on the clipboard or in a file but the card you save.".to_string(),
                    _ => format!("Read: {n} recovery keys. Held for 10 minutes in locked memory, then forgotten; never on the clipboard or in a file but the card you save."),
                };
                self.toast(&text, ToastKind::Ok, None);
            }
            Outcome::Changed { protection, suspend_count } => {
                {
                    let mut st = self.st.borrow_mut();
                    st.changed = Some((protection, suspend_count));
                    // What Read keys held for the Windows volume is older than this answer: the
                    // detail, Copy report and (where the shell says nothing) the row take the answer.
                    if let Some(i) = st.infos.iter_mut().find(|i| i.os) {
                        i.protection = protection;
                        i.suspend_count = suspend_count;
                        i.failures.retain(|f| f.what != what::PROTECTION && f.what != what::SUSPEND);
                    }
                }
                let text = match (job, protection) {
                    (Job::Suspend, Some(0)) => bl::suspend_words(suspend_count) + ". Do the BIOS update or the hardware change, then restart.",
                    (Job::Resume, Some(1)) => "Protection is on again.".into(),
                    (_, Some(p)) => format!("{what} done, but BitLocker now says protection is {}.", bl::protection_words(Some(p), Some(1)).to_lowercase()),
                    (_, None) => format!("{what} done, but the protection status could not be read again."),
                };
                self.toast(&text, ToastKind::Ok, None);
                // The row reads the shell property again.
                self.refresh();
            }
        }
        if maybe_changed {
            // The protection Read keys held may no longer be true: it reads "Not read" until read again.
            if let Some(i) = self.st.borrow_mut().infos.iter_mut().find(|i| i.os) {
                i.protection = None;
                i.suspend_count = None;
                i.failures.retain(|f| f.what != what::PROTECTION && f.what != what::SUSPEND);
            }
            self.refresh();
        }
        self.render();
    }

    /// The 10-minute wipe, and the 1-second countdown in the status line.
    fn arm_hold(&self) {
        let generation = self.st.borrow().hold_seq;
        let w = self.me();
        Timer::single_shot(Duration::from_secs(u64::from(HOLD_S)), move || {
            let Some(a) = w.upgrade() else { return };
            if a.st.borrow().hold_seq == generation && a.st.borrow().held {
                a.forget(true);
            }
        });
        self.start_tick();
    }

    fn start_tick(&self) {
        if self.tick.running() {
            return;
        }
        let w = self.me();
        self.tick.start(TimerMode::Repeated, Duration::from_secs(1), move || {
            let Some(a) = w.upgrade() else { return };
            a.on_tick();
        });
    }

    fn on_tick(&self) {
        let busy = {
            let mut st = self.st.borrow_mut();
            st.held_left = st.held_left.saturating_sub(1);
            if st.shown.is_some() {
                st.show_left = st.show_left.saturating_sub(1);
            }
            st.held
        };
        if !busy {
            self.tick.stop();
        }
        self.render();
    }

    /// Wipe every held key and what was read with them. `timed`: the 10 minutes ran out.
    pub fn forget(&self, timed: bool) {
        self.forget_for(if timed { Why::Timed } else { Why::Asked });
    }

    /// Wipe the keys as for Forget whenever the PC goes to sleep or hibernation (the real app:
    /// main calls this once). True when Windows took the registration.
    pub fn watch_sleep(&self) -> bool {
        use windows_sys::Win32::System::Power::{DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, RegisterSuspendResumeNotification};
        use windows_sys::Win32::UI::WindowsAndMessaging::DEVICE_NOTIFY_CALLBACK;
        self.keys_for_sleep();
        // Lives as long as the process (the registration is never undone).
        let params: &'static DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS { Callback: Some(on_power), Context: std::ptr::null_mut() }));
        // SAFETY: the parameters live for the process; the callback is a plain function.
        unsafe { RegisterSuspendResumeNotification((params as *const DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS) as _, DEVICE_NOTIFY_CALLBACK) != 0 }
    }

    /// Tests and the power callback: the PC is going to sleep. The keys go; the toast waits
    /// until it is back (`woke`). The shown key's text is zeroed by the render that hides it
    /// (`drop_shown_text`), before this returns.
    pub fn slept(&self) {
        self.forget_for(Why::Sleep);
        // The power callback wiped a key-read, maybe drained already with nothing: still said
        // on wake.
        if self.read_wiped.swap(false, Ordering::SeqCst) {
            self.st.borrow_mut().slept = true;
        }
    }

    /// The shown key's text goes, zeroed rather than just freed (a freed block keeps
    /// its bytes, and the hiberfile is memory on disk). Called by the render that hides the key,
    /// after it replaced the rows: that drops the window's row instances (their copies with
    /// them) there and then, so the reference left is ours to zero. Every path that stops
    /// showing a key ends here: Hide, the 60 s timer, Forget, the 10-minute wipe, sleep, a new
    /// Read keys, another volume selected, and the window closing (`finish_prefs`).
    fn drop_shown_text(&self) {
        let Some((_, mut t)) = self.shown_text.borrow_mut().take() else { return };
        if !t.wipe_if_unique() {
            // Still shared: the row's own Hide button was clicked, and the click holds that
            // row's instance (its copy of the text with it) until it returns. Zeroed right after.
            Timer::single_shot(Duration::ZERO, move || {
                let mut t = t;
                t.wipe_if_unique();
            });
        }
    }

    /// Tests and the power callback: back from sleep.
    pub fn woke(&self) {
        if std::mem::take(&mut self.st.borrow_mut().slept) {
            self.toast("The keys were forgotten: the PC went to sleep. Read keys again if you need them.", ToastKind::Info, None);
        }
    }

    /// These keys, inbox and admin step are the ones `going_to_sleep` wipes.
    fn keys_for_sleep(&self) {
        *lock(&SLEEP_WIPE) = Some(SleepWipe { keys: Arc::downgrade(&self.keys), inbox: Arc::downgrade(&self.inbox), job_stop: Arc::downgrade(&self.job_stop), read_wiped: Arc::downgrade(&self.read_wiped) });
    }

    /// Forgetting voids a key-read still running: its answer is dropped whole when it
    /// comes, its passwords on the way are wiped now (`wipe_reads`). True when one was running.
    fn void_read(&self) -> bool {
        {
            let mut st = self.st.borrow_mut();
            if st.job != Some(Job::Read) {
                return false;
            }
            st.read_void = true;
        }
        wipe_reads(&self.inbox, &self.job_stop);
        true
    }

    fn forget_for(&self, why: Why) {
        lock(&self.keys).clear();
        // Not for the 10 minutes running out: a Read keys still running then was started afresh
        // (to get another 10 minutes), and its answer starts its own hold.
        let voided = why != Why::Timed && self.void_read();
        let none;
        {
            let mut st = self.st.borrow_mut();
            if !st.held {
                // Nothing held yet, but a key-read was on its way: sleep still says so when back.
                if voided && why == Why::Sleep {
                    st.slept = true;
                }
                return;
            }
            st.held = false;
            st.hold_seq += 1;
            st.infos.clear();
            st.shown = None;
            st.show_seq += 1;
            st.held_left = 0;
            // A read that found no recovery key held none: its end, by the clock or by sleep, is
            // not called forgetting keys, unless a key-read on its way was dropped with it.
            none = st.held_none && !voided;
            st.slept = why == Why::Sleep && !none;
        }
        self.tick.stop();
        let save_was_open = self.ui().is_some_and(|ui| ui.get_save_open());
        if save_was_open {
            self.close_save();
        }
        let text = match (why, save_was_open) {
            _ if none => None,
            (Why::Sleep, _) => None,
            (Why::Timed, true) => Some("The keys were forgotten (10 minutes passed), so the card was not saved. Read keys again to save it."),
            (Why::Timed, false) => Some("The keys were forgotten: 10 minutes passed."),
            (Why::Asked, _) => Some("The keys were forgotten."),
        };
        if let Some(text) = text {
            let text = if voided { format!("{text} The Read keys still running is dropped too.") } else { text.to_string() };
            self.toast(&text, ToastKind::Info, None);
        }
        self.render();
    }

    /// Tests: whether the shown key's text is kept (only while a key is shown).
    pub fn shown_text_kept(&self) -> bool {
        self.shown_text.borrow().is_some()
    }

    /// Tests: how many keys are held.
    pub fn held_keys(&self) -> usize {
        lock(&self.keys).len()
    }

    // ---------- Show key ----------

    /// Show (or hide) the key of protector row `i`; one at a time, for 60 s.
    fn show_key(&self, i: i32) {
        let Some(id) = self.protector_ids().get(i as usize).cloned() else { return };
        let now_shown = {
            let mut st = self.st.borrow_mut();
            st.show_seq += 1;
            if st.shown.as_deref() == Some(id.as_str()) {
                st.shown = None;
                false
            } else if lock(&self.keys).iter().any(|k| k.id == id) {
                st.shown = Some(id);
                st.show_left = SHOW_S;
                true
            } else {
                false
            }
        };
        if now_shown {
            let generation = self.st.borrow().show_seq;
            let w = self.me();
            Timer::single_shot(Duration::from_secs(u64::from(SHOW_S)), move || {
                let Some(a) = w.upgrade() else { return };
                if a.st.borrow().show_seq == generation {
                    a.st.borrow_mut().shown = None;
                    a.render();
                }
            });
        }
        self.render();
        self.tell_unguarded();
    }

    /// The protector ids of the selected volume, in row order.
    fn protector_ids(&self) -> Vec<String> {
        let st = self.st.borrow();
        let Some(sel) = st.selected.clone().or_else(|| self.entries(&st).first().map(|e| e.id.clone())) else { return Vec::new() };
        st.infos.iter().find(|i| i.device == sel).map(|i| i.protectors.iter().map(|p| p.id.clone()).collect()).unwrap_or_default()
    }

    // ---------- the rows ----------

    /// The rows: volumes the shell reads (with a mount point), then volumes only key-read knows
    /// (no drive letter), in `volumes::order`.
    fn entries(&self, st: &State) -> Vec<Entry> {
        let mut out: Vec<Entry> = st
            .volumes
            .iter()
            .filter(|v| !v.mounts.is_empty())
            .map(|v| {
                // Where the shell says nothing (Windows Sandbox answers no value for any volume,
                // encrypted or not), what key-read found stands in.
                // WMI's "waiting" (a protector list read and empty) wins over the shell's
                // "suspended" (value 5), should the shell ever say 5 for it (unseen).
                let shell = bl::merged(&v.shell, st.infos.iter().find(|i| i.device == v.id));
                Entry { id: v.id.clone(), name: v.name(), letter: v.letter(), size: v.size, fs: v.fs.clone(), removable: v.removable(), media: v.media, system: v.system, shell }
            })
            .collect();
        // A volume read that succeeded and started after key-read answered lists every volume
        // (those without a drive letter too): a volume key-read saw that it does not list was
        // removed (a pulled stick), and is not shown as present. A later read that fails does
        // not bring it back.
        let listed_since = st.volumes_run > st.keys_run;
        for i in &st.infos {
            if out.iter().any(|e| e.id == i.device) {
                continue;
            }
            let shown = st.volumes.iter().find(|v| v.id == i.device);
            if shown.is_none() && listed_since {
                continue;
            }
            out.push(Entry {
                id: i.device.clone(),
                name: shown.map(Volume::name).unwrap_or_else(|| if i.letter.is_empty() { "No drive letter".into() } else { i.letter.clone() }),
                letter: (!i.letter.is_empty()).then(|| i.letter.clone()),
                size: shown.and_then(|v| v.size),
                fs: shown.map(|v| v.fs.clone()).unwrap_or_default(),
                removable: shown.is_some_and(Volume::removable),
                media: true,
                system: i.os,
                shell: wmi_state(i),
            });
        }
        out
    }

    fn selected_index(&self, st: &State, entries: &[Entry]) -> usize {
        st.selected.as_ref().and_then(|s| entries.iter().position(|e| &e.id == s)).unwrap_or(0)
    }

    fn row_clicked(&self, i: i32) {
        let id = {
            let st = self.st.borrow();
            self.entries(&st).get(i as usize).map(|e| e.id.clone())
        };
        if let Some(id) = id {
            let mut st = self.st.borrow_mut();
            if st.selected.as_ref() != Some(&id) {
                st.shown = None;
                st.show_seq += 1;
            }
            st.selected = Some(id);
        }
        self.render();
    }

    /// A key nothing focused took: Up/Down/Home/End move the selection, F5 reads again, Ctrl+C
    /// copies the report. True when used.
    fn key(&self, t: &str, ctrl: bool, _shift: bool) -> bool {
        use slint::platform::Key;
        let k = |key: Key| SharedString::from(key) == t;
        if ctrl && (t == "c" || t == "C") {
            self.copy_report();
            return true;
        }
        if k(Key::F5) {
            self.refresh();
            return true;
        }
        let n = {
            let st = self.st.borrow();
            self.entries(&st).len()
        };
        if n == 0 {
            return false;
        }
        let cur = {
            let st = self.st.borrow();
            let e = self.entries(&st);
            self.selected_index(&st, &e)
        };
        let next = if k(Key::UpArrow) {
            cur.saturating_sub(1)
        } else if k(Key::DownArrow) {
            (cur + 1).min(n - 1)
        } else if k(Key::Home) {
            0
        } else if k(Key::End) {
            n - 1
        } else {
            return false;
        };
        self.row_clicked(next as i32);
        self.st.borrow_mut().scroll_seq += 1;
        self.render();
        true
    }

    // ---------- the words ----------

    fn date(&self, t: i64) -> String {
        bl::date_text(t, (self.svc.utc_offset)(t))
    }

    fn clock(&self, t: i64) -> String {
        let l = t + (self.svc.utc_offset)(t);
        let d = l.rem_euclid(86_400);
        format!("{:02}:{:02}:{:02}", d / 3600, d % 3600 / 60, d % 60)
    }

    fn tenant(st: &State) -> Option<String> {
        match st.accounts.as_ref().map(|a| &a.entra) {
            Some(Entra::Joined { tenant, user }) => {
                let d = crate::accounts::email_domain(user).map(str::to_string);
                Some(if tenant.is_empty() { d.unwrap_or_default() } else { tenant.clone() })
            }
            _ => None,
        }
    }

    fn domain(st: &State) -> Option<String> {
        st.accounts.as_ref().and_then(|a| a.domain.clone().ok().flatten())
    }

    fn evidence(&self, st: &State, e: &Entry) -> Evidence {
        // From the last Read keys, whether the keys are still held or not; None for a
        // volume whose ids that read did not get (not in it, or its protectors not read), so
        // nothing is called older there.
        let current: Option<Vec<String>> = st.recovery_ids.as_ref().and_then(|m| m.get(&e.id).cloned());
        let known = if st.refreshing && st.read_at.is_none() { Known::Pending } else { st.events_known };
        backup::evidence(&st.events, known, &e.id, e.letter.as_deref(), e.system, current.as_deref().map(|ids| (ids, st.ids_at)))
    }

    /// No volume shows a BitLocker state (the property is unknown, or no volume with a disk in
    /// it has a value), and key-read has not shown otherwise.
    fn no_bitlocker(st: &State) -> bool {
        bl::no_bitlocker(&st.volumes, &st.infos)
    }

    /// A newer volume list knows whether conversion is still under way but has no
    /// percentage. Never combine its state with the previous conversion's progress.
    fn conversion_state(st: &State, e: &Entry, i: &VolumeInfo) -> (String, String) {
        if st.volumes_run > st.keys_run && (matches!(i.conversion, Some(2..=5)) || matches!(e.shell, Shell::Encrypting | Shell::Decrypting)) {
            let (conversion, protection) = match e.shell {
                Shell::On => ("Fully encrypted", "On"),
                Shell::Off => ("Fully decrypted", "Off"),
                Shell::Encrypting => ("Encrypting", "Not read"),
                Shell::Decrypting => ("Decrypting", "Not read"),
                Shell::Suspended => ("Fully encrypted", "Suspended"),
                _ => ("Not read", "Not read"),
            };
            return (conversion.into(), protection.into());
        }
        let protection = if i.waiting() { bl::WAITING_PROTECTION.into() } else { bl::protection_words(i.protection, i.conversion) };
        (bl::conversion_words(i.conversion, i.percent, i.flags), protection)
    }

    fn row_line(st: &State, e: &Entry) -> String {
        if !e.media {
            return "No disk in the drive".into();
        }
        if Self::no_bitlocker(st) {
            return "This Windows cannot encrypt".into();
        }
        let info = st.infos.iter().find(|i| i.device == e.id);
        match (&e.shell, info) {
            // Read keys' own words (with the percent) only while no newer volume list says more, and
            // only when it found the disk converting too.
            (Shell::Encrypting | Shell::Decrypting, Some(i)) if matches!(i.conversion, Some(2..=5)) => Self::conversion_state(st, e, i).0,
            (Shell::Suspended, Some(i)) if i.suspend_count.is_some() => format!("Encrypted, {}", bl::suspend_words(i.suspend_count).to_lowercase()),
            (s, _) => s.line(),
        }
    }

    // ---------- rendering ----------

    /// Hand the window everything it shows, from the state. Called after every change.
    fn render(&self) {
        let Some(ui) = self.ui() else { return };
        let st = self.st.borrow();
        let entries = self.entries(&st);
        let sel = self.selected_index(&st, &entries);
        let first_read = st.read_at.is_none();
        let keys = lock(&self.keys);
        let has_keys = !keys.is_empty();
        // ---- the bar ----
        ui.set_refreshing(st.refreshing);
        ui.set_job_running(st.job.is_some());
        ui.set_has_keys(has_keys);
        // Forget keys only while recovery keys are held: a read that found none holds nothing.
        ui.set_held(st.held && has_keys);
        ui.set_portable(self.svc.mode.portable());
        ui.set_portable_tip(s(match &self.svc.mode {
            Mode::Installed => String::new(),
            Mode::Portable { .. } => format!("Portable: settings are kept beside the exe, in VibeKey-data. {PORTABLE_TRACE}"),
            Mode::ReadOnly { .. } => format!("Portable, read-only: settings are not kept. {PORTABLE_TRACE}"),
        }));
        let sys = entries.iter().find(|e| e.system);
        ui.set_suspend_mode(match sys.map(|e| &e.shell) {
            Some(Shell::On) => 1,
            Some(Shell::Suspended) => 2,
            _ => 0,
        });
        let (suspend_text, suspend_can) = Self::suspend_words(&st);
        ui.set_suspend_text(s(suspend_text));
        ui.set_suspend_can(suspend_can);
        // ---- the head line ----
        let head = if first_read && st.refreshing {
            HeadInfo { state: 0, text: s("Checking…"), notes: ModelRc::default() }
        } else if let Some(e) = &st.volumes_error {
            HeadInfo { state: 5, text: s(format!("The volumes could not be read: {e}")), notes: ModelRc::default() }
        } else if Self::no_bitlocker(&st) {
            HeadInfo {
                state: 2,
                text: s("Windows shows no BitLocker state for any disk: this Windows cannot encrypt (Windows Home without device encryption)."),
                notes: ModelRc::new(VecModel::from(vec![s("Read keys asks BitLocker itself, if it is there.")])),
            }
        } else if let Some(e) = sys {
            let mut text = format!("{} {}.", e.letter.clone().unwrap_or_else(|| e.name.clone()), e.shell.phrase());
            if e.shell.encrypted() {
                let ev = self.evidence(&st, e);
                text.push(' ');
                text.push_str(&backup::short(&ev, Self::tenant(&st).as_deref(), Self::domain(&st).as_deref(), &|t| self.date(t)));
            }
            let mut notes = Vec::new();
            if e.shell == Shell::Suspended {
                let count = st.infos.iter().find(|i| i.device == e.id).and_then(|i| i.suspend_count).or(st.changed.and_then(|c| c.1));
                notes.push(s(bl::suspend_words(count) + ". Its key sits openly on the disk until then."));
            }
            if e.shell == Shell::Waiting {
                notes.push(s("Signing in with a Microsoft account backs the key up and turns protection on."));
            }
            HeadInfo { state: e.shell.state(), text: s(text), notes: ModelRc::new(VecModel::from(notes)) }
        } else {
            HeadInfo { state: 5, text: s("The volume Windows runs from was not found among the volumes."), notes: ModelRc::default() }
        };
        ui.set_head(head);
        // ---- the rows ----
        let rows: Vec<VolumeRow> = entries
            .iter()
            .enumerate()
            .map(|(i, e)| {
                let line = Self::row_line(&st, e);
                let size = e.size.map(bl::size_text).unwrap_or_default();
                let tag = if e.system { "Windows" } else if e.removable { "removable" } else { "" };
                let a11y = [line.clone(), size.clone(), tag.to_string()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(", ");
                VolumeRow { id: i as i32, name: s(&e.name), size: s(size), tag: s(tag), line: s(line), state: if !e.media { 2 } else { e.shell.state() }, selected: i == sel, a11y: s(a11y) }
            })
            .collect();
        self.rows.set_vec(rows);
        ui.set_rows_empty(s(if st.refreshing && first_read { "Checking…" } else { "No volumes." }));
        ui.set_scroll_to(sel as i32);
        ui.set_scroll_seq(st.scroll_seq);
        // ---- the detail ----
        let (detail, pairs, protectors, note, more) = match entries.get(sel) {
            Some(e) => self.detail(&st, e, &keys),
            None => (DetailInfo::default(), Vec::new(), Vec::new(), String::new(), Vec::new()),
        };
        ui.set_detail(detail);
        self.pairs.set_vec(pairs);
        self.protectors.set_vec(protectors);
        ui.set_protectors_note(s(note));
        self.more.set_vec(more);
        // A key no longer shown: its text goes, zeroed (the rows above no longer hold it either).
        let keep = st.shown.as_ref().is_some_and(|id| self.shown_text.borrow().as_ref().is_some_and(|t| &t.0 == id) && keys.iter().any(|k| &k.id == id));
        if !keep {
            self.drop_shown_text();
        }
        // ---- the status line ----
        let mut left = Vec::new();
        if self.svc.mode.portable() {
            left.push("Portable".to_string());
        }
        match (st.job, st.refreshing) {
            (Some(Job::Read), _) => left.push("Reading keys: answer the administrator prompt…".into()),
            (Some(Job::Suspend), _) => left.push("Suspending: answer the administrator prompt…".into()),
            (Some(Job::Resume), _) => left.push("Resuming: answer the administrator prompt…".into()),
            (None, true) => left.push("Reading…".into()),
            (None, false) => {
                if let Some(t) = st.read_at {
                    left.push(format!("Read {}", self.clock(t)));
                }
                let n = entries.len();
                left.push(if n == 1 { "1 volume".into() } else { format!("{n} volumes") });
                let hidden = st.volumes.iter().filter(|v| v.mounts.is_empty() && !entries.iter().any(|e| e.id == v.id)).count();
                if hidden > 0 {
                    left.push(format!("{hidden} without a drive letter not shown"));
                }
            }
        }
        ui.set_status_left(s(left.join(" · ")));
        ui.set_status_right(s(if st.held && has_keys { format!("Keys held for {}", mmss(st.held_left)) } else { String::new() }));
        // ---- the Save card dialog ----
        let sv = &st.save;
        ui.set_save_options(ModelRc::new(VecModel::from(sv.options.iter().map(|o| s(&o.0)).collect::<Vec<_>>())));
        ui.set_save_pick(sv.pick as i32);
        ui.set_save_path(s(sv.path.as_ref().map(|p| crate::text::clean_max(&p.to_string_lossy(), 400)).unwrap_or_default()));
        let mut warn: Vec<SharedString> = Vec::new();
        if sv.checking {
            warn.push(s("Checking the folder…"));
        } else if let Some(w) = &sv.warnings {
            warn.extend(w.lines().into_iter().map(s));
        }
        ui.set_save_warnings(ModelRc::new(VecModel::from(warn)));
        ui.set_save_ready(sv.path.is_some() && !sv.checking && !sv.writing && has_keys);
        ui.set_save_busy(sv.writing);
    }

    /// The detail panel for one volume: header, state fields, protectors, backup and accounts.
    #[allow(clippy::type_complexity)]
    fn detail(&self, st: &State, e: &Entry, keys: &[HeldKey]) -> (DetailInfo, Vec<DetailPair>, Vec<ProtectorRow>, String, Vec<DetailPair>) {
        let pair = |k: &str, v: String, mono: bool| DetailPair { key: s(k), value: s(v), mono, section: false };
        let section = |k: &str| DetailPair { key: s(k), value: s(""), mono: false, section: true };
        let info = st.infos.iter().find(|i| i.device == e.id);
        let mut notes: Vec<SharedString> = Vec::new();
        let line = Self::row_line(st, e);
        // ---- state ----
        let mut pairs = vec![section("STATE")];
        let kind = if e.removable { "Removable" } else { "Fixed" };
        let size = e.size.map(bl::size_text).unwrap_or_else(|| "size unknown".into());
        let drive = if e.fs.is_empty() { format!("{kind}, {size}") } else { format!("{kind}, {}, {size}", e.fs) };
        pairs.push(pair("Drive", drive, false));
        // The GUID alone (`\\?\Volume{…}\` wraps badly and says nothing more).
        let guid = e.id.find('{').map(|i| e.id[i..].trim_end_matches('\\').to_ascii_uppercase()).unwrap_or_else(|| e.id.clone());
        pairs.push(pair("Volume ID", guid, true));
        if let Some(i) = info {
            pairs.push(pair("Method", bl::method_words(i.method, &i.hardware), false));
            let (conversion, protection) = Self::conversion_state(st, e, i);
            pairs.push(pair("Conversion", conversion, false));
            pairs.push(pair("Protection", protection, false));
            if i.protection == Some(0) && i.conversion == Some(1) && !i.waiting() {
                pairs.push(pair("Suspended", bl::suspend_words(i.suspend_count), false));
            }
            pairs.push(pair("Lock", bl::lock_words(i.lock), false));
            for f in &i.failures {
                pairs.push(pair("Not read", format!("{} (0x{:08X})", what::words(f.what), f.code), true));
            }
        }
        if e.system && e.shell == Shell::Suspended && info.is_none() && let Some((_, count)) = st.changed {
            notes.push(s(bl::suspend_words(count)));
        }
        // ---- protectors ----
        let mut prot = Vec::new();
        let note: String = match info {
            None if e.shell.encrypted() || matches!(e.shell, Shell::Unknown(_) | Shell::Unreadable(_)) => {
                "Details need administrator rights: Read keys shows the method, the protectors and the recovery key (one administrator prompt).".into()
            }
            None => String::new(),
            Some(i) => {
                for (n, p) in i.protectors.iter().enumerate() {
                    let (head, tail) = bl::key_id_parts(&p.id);
                    let recovery = p.kind == Some(bl::RECOVERY_PASSWORD);
                    let has_key = keys.iter().any(|k| k.id == p.id);
                    let shown = st.shown.as_deref() == Some(p.id.as_str()) && has_key;
                    // The digits leave locked memory only here, into the one property that
                    // shows them, while shown.
                    let digits = if shown {
                        let mut cache = self.shown_text.borrow_mut();
                        match cache.as_ref() {
                            Some((id, t)) if id == &p.id => t.clone(),
                            _ => {
                                let t = keys.iter().find(|k| k.id == p.id).and_then(|k| shown_text(&k.secret)).map(|l| SharedString::from(std::str::from_utf8(l.as_slice()).unwrap_or(""))).unwrap_or_default();
                                *cache = Some((p.id.clone(), t.clone()));
                                t
                            }
                        }
                    } else {
                        SharedString::default()
                    };
                    let words = bl::protector_words(p.kind);
                    prot.push(ProtectorRow {
                        id: n as i32,
                        kind: s(&words),
                        key_head: s(if head.is_empty() { p.id.clone() } else { head.clone() }),
                        key_tail: s(tail.clone()),
                        recovery: recovery && has_key,
                        shown,
                        digits,
                        hide_text: s(if shown { format!("Hide ({})", mmss(st.show_left)) } else { "Show key".into() }),
                        a11y: s(format!("{words}, key ID {head}{tail}")),
                    });
                }
                if i.protectors.is_empty() && i.failures.iter().any(|f| f.what == what::PROTECTORS) {
                    "The protectors could not be read.".into()
                } else if i.waiting() {
                    "No key protectors yet: there is no recovery key to read or save until Windows finishes setting up encryption.".into()
                } else if i.recovery_ids().next().is_none() && wmi_state(i).encrypted() {
                    if e.system {
                        "No recovery password exists for this disk. If the TPM check ever fails, nothing can unlock it.".into()
                    } else {
                        "No recovery password exists for this disk. If its other protectors are ever lost, nothing can unlock it.".into()
                    }
                } else {
                    String::new()
                }
            }
        };
        // ---- backup and accounts ----
        let mut more = Vec::new();
        let encrypted = e.shell.encrypted() || info.is_some_and(|i| wmi_state(i).encrypted());
        if encrypted {
            more.push(section("BACKUP"));
            let ev = self.evidence(st, e);
            more.push(pair("Evidence", backup::line(&ev, Self::tenant(st).as_deref(), Self::domain(st).as_deref(), &|t| self.date(t)), false));
            if let Some(a) = &st.accounts {
                let ms = match &a.linked {
                    Ok(v) if v.is_empty() => "No account on this PC is linked to a Microsoft account.".to_string(),
                    Ok(v) => format!(
                        "Device encryption saves the key to the Microsoft account of the first administrator who signed in. Linked accounts on this PC: {}. Check at aka.ms/myrecoverykey, signed in as that account.",
                        crate::accounts::linked_text(v)
                    ),
                    Err(err) => format!("Unknown: {}", crate::text::clean(err)),
                };
                more.push(pair("Microsoft account", ms, false));
                let work = match &a.entra {
                    Entra::Joined { tenant, user } if user.is_empty() => format!("This PC is joined to the work account {tenant}: BitLocker can back the key up there. Its IT can look it up."),
                    Entra::Joined { tenant, user } => format!("This PC is joined to the work account {tenant} (by {user}): BitLocker can back the key up there. Its IT can look it up."),
                    Entra::Registered { tenant } => format!("A work account ({tenant}) is added to Windows, but the PC is not joined to it: BitLocker keys are not backed up there."),
                    Entra::None => "Not joined to a work account (Entra ID).".into(),
                    Entra::Unknown(c) => format!("Unknown ({c})."),
                };
                more.push(pair("Work account", work, false));
                let dom = match &a.domain {
                    Ok(Some(d)) => format!("This PC is in the domain {d}: BitLocker can back the key up to Active Directory. Its IT can look it up."),
                    Ok(None) => "Not in a domain.".into(),
                    Err(err) => format!("Unknown ({err})."),
                };
                more.push(pair("Domain", dom, false));
            }
            more.push(pair("Printed or saved", "Windows does not record a key that was printed or saved to a file or a USB stick.".into(), false));
        }
        let card = st.cards.iter().rev().find(|c| c.volumes.iter().any(|v| v == &e.id));
        let d = DetailInfo {
            title: s(&e.name),
            state: if !e.media { 2 } else { e.shell.state() },
            state_word: s(if !e.media { "no disk" } else { e.shell.word() }),
            line: s(line),
            notes: ModelRc::new(VecModel::from(notes)),
            action: s(if encrypted && st.accounts.as_ref().is_some_and(|a| a.linked.as_ref().is_ok_and(|v| !v.is_empty())) { "Open aka.ms/myrecoverykey" } else { "" }),
            card: s(card.map(|c| format!("Card file: {}", crate::text::clean_max(&c.path.to_string_lossy(), 400))).unwrap_or_default()),
        };
        (d, pairs, prot, note, more)
    }

    // ---------- Copy report ----------

    /// Plain text of the states, protectors, key ids and backup evidence. Never a password.
    pub fn report(&self) -> String {
        let st = self.st.borrow();
        let entries = self.entries(&st);
        let mut r = String::new();
        let now = (self.svc.now)();
        let (pc, sys) = st.pc.clone().unwrap_or_default();
        r.push_str(&format!("VibeKey {} report, {}, {} {}\n", crate::VERSION, crate::text::clean(&pc), self.date(now), self.clock(now)));
        let mm = [sys.maker.as_str(), sys.model.as_str()].iter().filter(|x| !x.is_empty()).copied().collect::<Vec<_>>().join(" ");
        if !mm.is_empty() || !sys.serial.is_empty() {
            r.push_str(&format!("PC: {mm}{}\n", if sys.serial.is_empty() { String::new() } else { format!(", serial {}", sys.serial) }));
        }
        for e in &entries {
            let size = e.size.map(bl::size_text).unwrap_or_else(|| "size unknown".into());
            r.push_str(&format!("\n{}{}, {size}\n", e.name, if e.system { " [Windows]" } else { "" }));
            r.push_str(&format!("  State: {}\n", Self::row_line(&st, e)));
            if let Some(i) = st.infos.iter().find(|i| i.device == e.id) {
                let (conversion, protection) = Self::conversion_state(&st, e, i);
                r.push_str(&format!("  Method: {}\n  Conversion: {conversion}\n  Protection: {protection}\n  Lock: {}\n", bl::method_words(i.method, &i.hardware), bl::lock_words(i.lock)));
                for p in &i.protectors {
                    let (h, t) = bl::key_id_parts(&p.id);
                    r.push_str(&format!("  Protector: {}, key ID {h}{t}\n", bl::protector_words(p.kind)));
                }
                for f in &i.failures {
                    r.push_str(&format!("  Not read: {} (0x{:08X})\n", what::words(f.what), f.code));
                }
            }
            if e.shell.encrypted() {
                let ev = self.evidence(&st, e);
                r.push_str(&format!("  Backup: {}\n", backup::line(&ev, Self::tenant(&st).as_deref(), Self::domain(&st).as_deref(), &|t| self.date(t))));
            }
        }
        if let Some(a) = &st.accounts {
            r.push('\n');
            match &a.linked {
                Ok(v) if v.is_empty() => r.push_str("Microsoft accounts: none linked\n"),
                Ok(v) => r.push_str(&format!("Microsoft accounts: {}\n", crate::accounts::linked_text(v))),
                Err(e) => r.push_str(&format!("Microsoft accounts: unknown ({e})\n")),
            }
            r.push_str(&match &a.entra {
                Entra::Joined { tenant, user } => format!("Work account: joined to {tenant} ({user})\n"),
                Entra::Registered { tenant } => format!("Work account: {tenant} registered, not joined\n"),
                Entra::None => "Work account: not joined\n".into(),
                Entra::Unknown(c) => format!("Work account: unknown ({c})\n"),
            });
            r.push_str(&match &a.domain {
                Ok(Some(d)) => format!("Domain: {d}\n"),
                Ok(None) => "Domain: none\n".into(),
                Err(e) => format!("Domain: unknown ({e})\n"),
            });
        }
        r
    }

    fn copy_report(&self) -> bool {
        let r = self.report();
        (self.svc.copy)(&r)
    }

    // ---------- the Save card dialog ----------

    fn open_save(&self) {
        let options = {
            let st = self.st.borrow();
            let keys = lock(&self.keys);
            let entries = self.entries(&st);
            let mut opts: Vec<(String, Vec<String>)> = entries.iter().filter(|e| keys.iter().any(|k| k.volume == e.id)).map(|e| (e.name.clone(), vec![e.id.clone()])).collect();
            if opts.len() > 1 {
                let all: Vec<String> = opts.iter().flat_map(|o| o.1.clone()).collect();
                opts.push(("All encrypted volumes with a recovery key".into(), all));
            }
            opts
        };
        if options.is_empty() {
            // Keys held for a drive pulled since: its row is gone, its keys stay until forgotten.
            let held = !lock(&self.keys).is_empty();
            self.toast(if held { "The drive this key is for is no longer connected. Plug it in and press F5." } else { "No recovery key is held: Read keys first." }, ToastKind::Info, None);
            return;
        }
        {
            let mut st = self.st.borrow_mut();
            st.save = SaveState { seq: st.save.seq + 1, options, pick: 0, ..SaveState::default() };
        }
        self.render();
        if let Some(ui) = self.ui() {
            ui.set_save_open(true);
        }
    }

    fn close_save(&self) {
        {
            let mut st = self.st.borrow_mut();
            st.save.seq += 1;
            st.save.path = None;
            st.save.warnings = None;
            st.save.checking = false;
            st.save.writing = false;
        }
        if let Some(ui) = self.ui() {
            ui.set_save_open(false);
        }
        self.render();
    }

    fn save_pick(&self, i: i32) {
        let refresh = {
            let mut st = self.st.borrow_mut();
            // Rechecking the folder would invalidate the result of the current write.
            if st.save.writing {
                return;
            }
            if i >= 0 && (i as usize) < st.save.options.len() {
                st.save.pick = i as usize;
            }
            st.save.path.clone()
        };
        // A folder checked for other volumes is checked again for these.
        if let Some(p) = refresh {
            self.check_folder(p);
        }
        self.render();
    }

    /// Save As (the system's dialog, modal to the window) on a worker, so the window's timers
    /// (the shown key's hide, the keys' wipe) and the sleep wipe go on while it is open; then the
    /// folder's warnings on a worker.
    fn save_choose(&self) {
        if self.choosing.get() || self.st.borrow().save.writing {
            return;
        }
        let (name, seq) = {
            let st = self.st.borrow();
            let pc = st.pc.as_ref().map(|p| p.0.clone()).unwrap_or_default();
            (card::file_name(&pc), st.save.seq)
        };
        self.choosing.set(true);
        let dialog = self.svc.save_dialog.clone();
        let owner = (self.svc.hwnd)();
        self.bg_on(None, move || Msg::Chosen { seq, path: ask_path(&dialog, name, owner) });
    }

    /// Save As answered. A path picked after the Save card dialog closed (the keys forgotten
    /// meanwhile) is dropped.
    fn save_chosen(&self, seq: u64, path: Option<PathBuf>) {
        self.choosing.set(false);
        let Some(path) = path else { return };
        if seq != self.st.borrow().save.seq {
            return;
        }
        self.check_folder(path);
    }

    fn check_folder(&self, path: PathBuf) {
        let (seq, volumes) = {
            let mut st = self.st.borrow_mut();
            if st.save.writing {
                return;
            }
            st.save.seq += 1;
            st.save.path = Some(path.clone());
            st.save.warnings = None;
            st.save.checking = true;
            (st.save.seq, st.save.options.get(st.save.pick).map(|o| o.1.clone()).unwrap_or_default())
        };
        self.render();
        let sys = self.svc.system.clone();
        self.bg(move || {
            let folder = path.parent().map(Path::to_path_buf).unwrap_or_default();
            let w = cardfile::warnings(&folder, &volumes, &sys.onedrive(), &|f| sys.volume_of(f));
            Msg::Checked { seq, path, warnings: w }
        });
    }

    fn save_checked(&self, seq: u64, path: PathBuf, warnings: Warnings) {
        {
            let mut st = self.st.borrow_mut();
            if seq != st.save.seq || st.save.path.as_ref() != Some(&path) {
                return;
            }
            st.save.checking = false;
            st.save.warnings = Some(warnings);
        }
        self.render();
    }

    /// The cards for the picked option, and the secrets' order.
    fn card_input(&self) -> Option<(card::Input, Vec<String>, Vec<String>)> {
        let st = self.st.borrow();
        let sv = &st.save;
        let vols = sv.options.get(sv.pick)?.1.clone();
        let entries = self.entries(&st);
        let keys = lock(&self.keys);
        let mut cards = Vec::new();
        let mut order: Vec<String> = Vec::new();
        for v in &vols {
            let e = entries.iter().find(|e| &e.id == v)?;
            let info = st.infos.iter().find(|i| &i.device == v)?;
            for k in keys.iter().filter(|k| &k.volume == v) {
                order.push(k.id.clone());
                cards.push(CardKey {
                    volume: e.name.clone(),
                    volume_id: v.clone(),
                    key_id: k.id.clone(),
                    key: order.len() - 1,
                    method: info.method.map(|m| bl::method_words(Some(m), &info.hardware)),
                    protectors: info.protectors.iter().map(|p| (p.kind, p.id.clone())).collect(),
                    evidence: self.evidence(&st, e),
                    tenant: Self::tenant(&st),
                    domain: Self::domain(&st),
                });
            }
        }
        if cards.is_empty() {
            return None;
        }
        let (pc, system) = st.pc.clone().unwrap_or_default();
        let now = (self.svc.now)();
        let linked = st.accounts.as_ref().and_then(|a| a.linked.clone().ok()).unwrap_or_default();
        Some((card::Input { pc, system, now, utc_offset: (self.svc.utc_offset)(now), version: crate::VERSION.into(), linked, cards }, order, vols))
    }

    /// Write the card on a worker, from the held keys.
    fn save_confirm(&self) {
        let path = self.st.borrow().save.path.clone();
        let Some(path) = path else { return };
        if self.st.borrow().save.checking || self.st.borrow().save.writing {
            return;
        }
        let Some((input, order, vols)) = self.card_input() else {
            self.toast("The keys for this card are no longer held: Read keys again.", ToastKind::Error, None);
            self.close_save();
            return;
        };
        let seq = {
            let mut st = self.st.borrow_mut();
            st.save.writing = true;
            st.save.seq
        };
        self.render();
        // Copies of the keys (locked memory, zeroed when the write is done): the writer never
        // holds the window's keys while it writes, so a slow share cannot freeze the window.
        let copies: Option<Vec<Secret>> = {
            let held = lock(&self.keys);
            order.iter().map(|id| held.iter().find(|k| &k.id == id).and_then(|k| k.secret.copy_locked())).collect()
        };
        let work = CardWork::start(&self.card_work);
        self.bg(move || {
            let _work = work;
            let segs = card::render(&input);
            let result = match &copies {
                Some(s) => cardfile::write(&path, &segs, &s.iter().collect::<Vec<_>>(), vols).map_err(|e| e.to_string()),
                None => Err("the keys were forgotten before the card was written".into()),
            };
            drop(copies);
            Msg::Saved { seq, result }
        });
    }

    fn save_done(&self, seq: u64, result: Result<Saved, String>) {
        if seq != self.st.borrow().save.seq {
            // The dialog was closed or the keys forgotten meanwhile: a card written anyway is
            // still the user's file, kept and offered for deletion.
            if let Ok(saved) = result {
                self.saved(saved);
            }
            return;
        }
        match result {
            Ok(saved) => {
                self.close_save();
                self.saved(saved);
            }
            Err(e) => {
                self.st.borrow_mut().save.writing = false;
                self.toast(&format!("The card was not saved: {}.", crate::text::clean(&e)), ToastKind::Error, None);
                self.render();
            }
        }
    }

    fn saved(&self, saved: Saved) {
        let path = saved.path.clone();
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        {
            // One record per path, the newest: a card saved over another at the same path
            // replaced that file (its record is dead), and Delete must take the file there now.
            let mut st = self.st.borrow_mut();
            st.cards.retain(|c| c.path != saved.path);
            st.cards.push(saved);
        }
        self.toast_with(&format!("Card saved: {}. It opens in the browser for printing; delete the file once it is printed.", crate::text::clean(&name)), ToastKind::Ok, Some(ToastAct::DeleteCard(path.clone())));
        (self.svc.open)(Opening::Card(path));
        self.render();
    }

    fn delete_selected_card(&self) {
        let path = {
            let st = self.st.borrow();
            let entries = self.entries(&st);
            let sel = entries.get(self.selected_index(&st, &entries)).map(|e| e.id.clone());
            sel.and_then(|id| st.cards.iter().rev().find(|c| c.volumes.contains(&id)).map(|c| c.path.clone()))
        };
        if let Some(p) = path {
            self.delete_card(&p);
        }
    }

    /// Delete a saved card on a worker (only while it is still the file that was saved).
    fn delete_card(&self, path: &Path) {
        let saved = self.st.borrow().cards.iter().find(|c| c.path == path).cloned();
        let Some(saved) = saved else { return };
        let p = path.to_path_buf();
        let work = CardWork::start(&self.card_work);
        self.bg(move || {
            let _work = work;
            Msg::Deleted { path: p, result: cardfile::delete(&saved) }
        });
    }

    fn delete_done(&self, path: PathBuf, result: Result<(), cardfile::Refused>) {
        match result {
            Ok(()) => {
                self.st.borrow_mut().cards.retain(|c| c.path != path);
                self.toast("Card file deleted. On an SSD a deleted file may stay readable until the space is reused.", ToastKind::Ok, None);
            }
            Err(r) => {
                // Gone or replaced: there is nothing of ours to delete any more.
                if matches!(r, cardfile::Refused::Gone | cardfile::Refused::Replaced) {
                    self.st.borrow_mut().cards.retain(|c| c.path != path);
                }
                self.toast(&r.words(), ToastKind::Error, None);
            }
        }
        self.render();
    }
}

impl Drop for App {
    fn drop(&mut self) {
        // Closing the window wipes (the secrets' own Drop zeroes them).
        lock(&self.keys).clear();
    }
}
