//! The admin steps, in a short-lived helper (the VibeLink pattern). The app
//! never runs elevated. It creates a named pipe first (`\\.\pipe\vibekey-<128-bit random>`, one
//! instance, first instance only, remote clients rejected, a DACL for the current user's SID
//! and elevated Administrators: an administrator's password typed at the prompt runs the helper
//! as that administrator), then relaunches its own exe from its final path with `ShellExecuteExW` verb `runas`:
//! `VibeKey.exe --helper <job> <pipe>` (one UAC prompt; declining changes nothing). The pipe is
//! listening before the launch, so a helper that connects and ends at once is still seen. The
//! client must be that very process (`GetNamedPipeClientProcessId` against the PID
//! ShellExecuteEx returned) running this very exe (`QueryFullProcessImageNameW` on the handle the
//! launch gave back, compared by file identity); the helper connects at identification level and
//! checks the server the same way, by its id. A helper running as another account's
//! administrator may not open the app's process by default, so the app first lets elevated
//! Administrators ask which exe it runs (that right only); a helper that still cannot ends with
//! its own code, and the app says in plain words what happened and what to do.
//!
//! The helper does one bounded job (`key-read`, `key-suspend`, `key-resume`): it says Hello,
//! reads one request (the job again, a flag and a 16-byte nonce), checks it against its own
//! arguments, does the job against its own fresh read, sends the result and exits. A watchdog
//! ends it at the job's hard limit; a broken pipe ends it at once. The app treats every byte from
//! the pipe as untrusted (`Decoder`: sizes capped per kind, order enforced, parsed strictly), and
//! a recovery password goes from the pipe straight into locked memory.

use crate::events::BackupEvent;
use crate::fve::{KeyPassword, MAX_PASSWORDS, MAX_VOLUMES, VolumeInfo};
use crate::secret::{Locked, Secret};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How long the app waits for the helper to connect (the UAC prompt may sit there).
pub const CONNECT_WAIT: Duration = Duration::from_secs(120);
pub const PIPE_PREFIX: &str = r"\\.\pipe\vibekey-";

/// One admin step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Job {
    Read = 1,
    Suspend = 2,
    Resume = 3,
}

impl Job {
    pub fn name(self) -> &'static str {
        match self {
            Job::Read => "key-read",
            Job::Suspend => "key-suspend",
            Job::Resume => "key-resume",
        }
    }

    pub fn from_name(s: &str) -> Option<Job> {
        [Job::Read, Job::Suspend, Job::Resume].into_iter().find(|j| j.name() == s)
    }

    fn from_byte(b: u8) -> Option<Job> {
        [Job::Read, Job::Suspend, Job::Resume].into_iter().find(|j| *j as u8 == b)
    }

    /// The helper ends itself at this age whatever happens.
    pub fn hard_limit(self) -> Duration {
        match self {
            Job::Read => Duration::from_secs(30),
            Job::Suspend | Job::Resume => Duration::from_secs(20),
        }
    }
}

// ---------- the wire ----------

const KIND_HELLO: u8 = 1;
const KIND_VOLUME: u8 = 2;
const KIND_PASSWORD: u8 = 3;
const KIND_EVENTS: u8 = 4;
const KIND_ERROR: u8 = 5;
const KIND_DONE: u8 = 6;

pub const MAX_VOLUME_JSON: usize = 16 * 1024;
pub const MAX_EVENTS_JSON: usize = 128 * 1024;
/// A password message: volume index (u16 LE), the protector id (38 ASCII), 48 digits.
pub const PASSWORD_LEN: usize = 2 + 38 + 48;
const DONE_LEN: usize = 16 + 4 + 4;
/// The app's request: job, flags, nonce.
pub const REQUEST_LEN: usize = 18;
/// Request flag: the app could not read the BitLocker events itself.
pub const WANT_EVENTS: u8 = 1;

/// Where a helper failed (an Error message).
pub mod stage {
    pub const CONNECT: u8 = 1;
    pub const LIST: u8 = 2;
    pub const NO_SYSTEM: u8 = 3;
    pub const NOT_ON: u8 = 4;
    pub const NOT_SUSPENDED: u8 = 5;
    pub const READ: u8 = 6;
    pub const CHANGE: u8 = 7;
    pub const NO_RECOVERY: u8 = 8;
}

/// A failure stage in words.
pub fn stage_words(stage: u8, code: u32) -> String {
    match (stage, code) {
        (stage::CONNECT, crate::wmi::WBEM_E_INVALID_NAMESPACE) => "the BitLocker service is not available (BitLocker is not part of this Windows)".into(),
        (stage::CONNECT, c) => format!("BitLocker's management interface did not answer (0x{c:08X})"),
        (stage::LIST, c) => format!("BitLocker's volumes could not be listed (0x{c:08X})"),
        (stage::NO_SYSTEM, _) => "the Windows volume is not among BitLocker's volumes".into(),
        (stage::NOT_ON, _) => "protection is not on, so there is nothing to suspend".into(),
        (stage::NOT_SUSPENDED, _) => "protection is not suspended, so there is nothing to resume".into(),
        (stage::READ, c) => format!("BitLocker's state could not be read (0x{c:08X})"),
        (stage::CHANGE, c) => format!("BitLocker refused the change (0x{c:08X})"),
        (stage::NO_RECOVERY, _) => "this disk has no recovery password, so if the update makes the PC ask for one, nothing can unlock it. Add a recovery password first (as administrator: manage-bde -protectors -add C: -RecoveryPassword, with the Windows drive's letter), then save it with Read keys".into(),
        (_, c) => format!("the helper failed (0x{c:08X})"),
    }
}

/// A message from the helper as the app decodes it.
#[derive(Debug)]
pub enum Msg {
    Hello { pid: u32 },
    Volume(VolumeInfo),
    Password(KeyPassword),
    Events(Vec<BackupEvent>),
    Error { stage: u8, code: u32 },
    Done { protection: Option<u32>, suspend_count: Option<u32> },
}

fn header(kind: u8, len: usize) -> [u8; 5] {
    let l = (len as u32).to_le_bytes();
    [kind, l[0], l[1], l[2], l[3]]
}

/// A message without a secret, as bytes: kind, length (u32 LE), payload.
pub fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = header(kind, payload.len()).to_vec();
    out.extend_from_slice(payload);
    out
}

pub fn hello(pid: u32) -> Vec<u8> {
    frame(KIND_HELLO, &pid.to_le_bytes())
}

pub fn volume(v: &VolumeInfo) -> Vec<u8> {
    frame(KIND_VOLUME, &serde_json::to_vec(v).unwrap_or_default())
}

pub fn events(e: &[BackupEvent]) -> Vec<u8> {
    frame(KIND_EVENTS, &serde_json::to_vec(e).unwrap_or_default())
}

pub fn error(stage: u8, code: u32) -> Vec<u8> {
    let c = code.to_le_bytes();
    frame(KIND_ERROR, &[stage, c[0], c[1], c[2], c[3]])
}

const NONE: u32 = u32::MAX;

pub fn done(nonce: &[u8; 16], protection: Option<u32>, suspend_count: Option<u32>) -> Vec<u8> {
    let mut p = nonce.to_vec();
    p.extend_from_slice(&protection.unwrap_or(NONE).to_le_bytes());
    p.extend_from_slice(&suspend_count.unwrap_or(NONE).to_le_bytes());
    frame(KIND_DONE, &p)
}

/// A password message, built in locked memory (the caller writes it out, then drops it).
pub fn password(k: &KeyPassword) -> Option<Locked> {
    let mut l = Locked::new(5 + PASSWORD_LEN)?;
    let ok = l.push(&header(KIND_PASSWORD, PASSWORD_LEN)) && l.push(&(k.volume as u16).to_le_bytes()) && k.id.len() == 38 && l.push(k.id.as_bytes()) && k.secret.digits().len() == 48 && l.push(k.secret.digits());
    ok.then_some(l)
}

pub fn request(job: Job, flags: u8, nonce: &[u8; 16]) -> [u8; REQUEST_LEN] {
    let mut r = [0u8; REQUEST_LEN];
    r[0] = job as u8;
    r[1] = flags;
    r[2..].copy_from_slice(nonce);
    r
}

/// The helper's check of the app's request: the job it was started for, known flags.
pub fn parse_request(r: &[u8; REQUEST_LEN], job: Job) -> Option<(u8, [u8; 16])> {
    (Job::from_byte(r[0]) == Some(job) && r[1] & !WANT_EVENTS == 0).then(|| (r[1], r[2..].try_into().unwrap()))
}

/// Reads the helper's messages out of the byte stream. Strict: an unknown kind, a size over its
/// cap or not its own, a message out of order, a password for a protector the read did not list
/// as a recovery password, a second Done, anything after Done or Error: the stream is broken for
/// good (the helper is ours, so anything else means someone else). A password's bytes go into
/// locked memory only, and are zeroed there once copied into its `Secret`.
pub struct Decoder {
    job: Job,
    nonce: [u8; 16],
    head: [u8; 5],
    hlen: usize,
    need: usize,
    plain: Vec<u8>,
    secret: Option<Locked>,
    hello: bool,
    ended: bool,
    broken: bool,
    volumes: Vec<VolumeInfo>,
    passwords: Vec<String>,
    events: bool,
}

impl Decoder {
    pub fn new(job: Job, nonce: [u8; 16]) -> Decoder {
        Decoder { job, nonce, head: [0; 5], hlen: 0, need: 0, plain: Vec::new(), secret: None, hello: false, ended: false, broken: false, volumes: Vec::new(), passwords: Vec::new(), events: false }
    }

    /// The stream ended with Done or Error.
    pub fn ended(&self) -> bool {
        self.ended
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Msg>, String> {
        if self.broken {
            return Err("the helper's stream was already broken".into());
        }
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if self.ended {
                return self.fail("bytes after its last message".into());
            }
            if self.hlen < 5 {
                let n = (5 - self.hlen).min(bytes.len() - i);
                self.head[self.hlen..self.hlen + n].copy_from_slice(&bytes[i..i + n]);
                self.hlen += n;
                i += n;
                if self.hlen < 5 {
                    break;
                }
                let kind = self.head[0];
                let len = u32::from_le_bytes(self.head[1..5].try_into().unwrap()) as usize;
                let fits = match kind {
                    KIND_HELLO => len == 4,
                    KIND_VOLUME => (2..=MAX_VOLUME_JSON).contains(&len),
                    KIND_PASSWORD => len == PASSWORD_LEN,
                    KIND_EVENTS => (2..=MAX_EVENTS_JSON).contains(&len),
                    KIND_ERROR => len == 5,
                    KIND_DONE => len == DONE_LEN,
                    k => return self.fail(format!("an unknown message ({k})")),
                };
                if !fits {
                    return self.fail(format!("a message of {len} bytes (kind {kind})"));
                }
                self.need = len;
                self.plain.clear();
                if kind == KIND_PASSWORD {
                    match Locked::new(PASSWORD_LEN) {
                        Some(l) => self.secret = Some(l),
                        None => return self.fail("a password with no memory to put it in".into()),
                    }
                }
            }
            let kind = self.head[0];
            let have = if kind == KIND_PASSWORD { self.secret.as_ref().map_or(0, Locked::len) } else { self.plain.len() };
            let n = (self.need - have).min(bytes.len() - i);
            if kind == KIND_PASSWORD {
                if let Some(l) = self.secret.as_mut() {
                    l.push(&bytes[i..i + n]);
                }
            } else {
                self.plain.extend_from_slice(&bytes[i..i + n]);
            }
            i += n;
            if have + n < self.need {
                break;
            }
            self.hlen = 0;
            let m = self.message(kind)?;
            out.push(m);
        }
        Ok(out)
    }

    fn message(&mut self, kind: u8) -> Result<Msg, String> {
        if kind != KIND_HELLO && !self.hello {
            return self.fail("a message before hello".into());
        }
        let p = std::mem::take(&mut self.plain);
        let read = self.job == Job::Read;
        match kind {
            KIND_HELLO if !self.hello => {
                self.hello = true;
                Ok(Msg::Hello { pid: u32::from_le_bytes(p[..4].try_into().unwrap()) })
            }
            KIND_HELLO => self.fail("a second hello".into()),
            KIND_VOLUME if read && !self.events => {
                if self.volumes.len() >= MAX_VOLUMES {
                    return self.fail("too many volumes".into());
                }
                match serde_json::from_slice::<VolumeInfo>(&p) {
                    Ok(v) if v.valid() => {
                        self.volumes.push(v.clone());
                        Ok(Msg::Volume(v))
                    }
                    _ => self.fail("a volume that is not in shape".into()),
                }
            }
            KIND_PASSWORD if read && !self.events => {
                let mut l = self.secret.take().ok_or_else(|| "no password buffer".to_string())?;
                let b = l.as_slice();
                let volume = u16::from_le_bytes([b[0], b[1]]) as usize;
                let id = std::str::from_utf8(&b[2..40]).ok().filter(|s| crate::bitlocker::valid_key_id(s)).map(str::to_string);
                let secret = Secret::from_ascii(&b[40..88]);
                l.wipe();
                drop(l);
                let listed = id.as_deref().is_some_and(|id| self.volumes.get(volume).is_some_and(|v| v.recovery_ids().any(|r| r == id)));
                match (id, secret) {
                    (Some(id), Some(secret)) if listed && secret.valid() && !self.passwords.contains(&id) && self.passwords.len() < MAX_PASSWORDS => {
                        self.passwords.push(id.clone());
                        Ok(Msg::Password(KeyPassword { volume, id, secret }))
                    }
                    _ => self.fail("a password that is not one of the read's recovery passwords".into()),
                }
            }
            KIND_EVENTS if read && !self.events => {
                self.events = true;
                match serde_json::from_slice::<Vec<BackupEvent>>(&p) {
                    Ok(v) if v.len() <= crate::events::MAX_EVENTS && v.iter().all(event_ok) => Ok(Msg::Events(v)),
                    _ => self.fail("events that are not in shape".into()),
                }
            }
            KIND_ERROR => {
                self.ended = true;
                Ok(Msg::Error { stage: p[0], code: u32::from_le_bytes(p[1..5].try_into().unwrap()) })
            }
            KIND_DONE => {
                if p[..16] != self.nonce {
                    return self.fail("an answer to another request".into());
                }
                self.ended = true;
                let n = |b: &[u8]| Some(u32::from_le_bytes(b.try_into().unwrap())).filter(|v| *v != NONE);
                Ok(Msg::Done { protection: n(&p[16..20]), suspend_count: n(&p[20..24]) })
            }
            k => self.fail(format!("a message out of order ({k})")),
        }
    }

    fn fail<T>(&mut self, why: String) -> Result<T, String> {
        self.broken = true;
        self.plain.clear();
        if let Some(mut l) = self.secret.take() {
            l.wipe();
        }
        Err(format!("the helper sent {why}"))
    }
}

/// An event from the pipe in the shape `events::parse_event` makes.
fn event_ok(e: &BackupEvent) -> bool {
    (e.protector.is_empty() || crate::bitlocker::valid_key_id(&e.protector)) && (e.volume.is_empty() || crate::bitlocker::valid_volume_path(&e.volume)) && e.mount.chars().count() <= 64 && crate::events::IDS.contains(&e.id)
}

/// The helper's arguments: `--helper <job> <pipe>`, the pipe exactly as the app makes it.
pub fn parse_args(args: &[String]) -> Option<(Job, String)> {
    let [flag, job, pipe] = args else { return None };
    if flag != "--helper" {
        return None;
    }
    let job = Job::from_name(job)?;
    let hex = pipe.strip_prefix(PIPE_PREFIX)?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    Some((job, pipe.clone()))
}

/// The pipe's name: 128 random bits from the system's generator, lower-case hex.
pub fn pipe_name(random: &[u8; 16]) -> String {
    format!("{PIPE_PREFIX}{}", random.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// A file identity: the volume serial and the 128-bit file id.
pub type FileIdent = (u64, [u8; 16]);

/// Two identities are one file: equal, and neither the serial nor the id is zero (a zero is
/// "unknown", never "the same").
pub(crate) fn same_id(a: FileIdent, b: FileIdent) -> bool {
    a == b && a.0 != 0 && a.1 != [0; 16]
}

/// The identity where a file system has no `FILE_ID_INFO` (FAT, exFAT: a USB stick): the 32-bit
/// serial and the 64-bit index in the low 8 bytes.
pub(crate) fn fallback_id(serial: u32, index_high: u32, index_low: u32) -> FileIdent {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&((u64::from(index_high) << 32) | u64::from(index_low)).to_le_bytes());
    (u64::from(serial), id)
}

/// A verbatim path's plain form: `\\?\C:\x` → `C:\x`, `\\?\UNC\srv\share\x` → `\\srv\share\x`.
pub(crate) fn strip_verbatim(p: &[u16]) -> Option<Vec<u16>> {
    let s = String::from_utf16(p).ok()?;
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return Some(format!(r"\\{rest}").encode_utf16().collect());
    }
    let rest = s.strip_prefix(r"\\?\")?;
    let b = rest.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\').then(|| rest.encode_utf16().collect())
}

// ---------- what a job gives the app ----------

/// How an admin step ended, as the controller sees it.
#[derive(Debug)]
pub enum Outcome {
    /// The user said no at the UAC prompt.
    Declined,
    /// It did not happen (why, in words).
    Failed(String),
    /// Nobody connected in time, or the helper ended before it did.
    NeverConnected(String),
    /// The helper went away before it finished: nothing it sent is kept.
    Gone,
    /// key-read: every volume, every recovery password, the events if asked.
    Read { volumes: Vec<VolumeInfo>, passwords: Vec<KeyPassword>, events: Option<Vec<BackupEvent>> },
    /// key-suspend, key-resume: what the system volume says now.
    Changed { protection: Option<u32>, suspend_count: Option<u32> },
    /// The window closed or asked to stop meanwhile.
    Stopped,
}

/// Collects a job's messages; only a stream that ends in Done gives an answer (a helper killed
/// mid-read leaves nothing: its passwords are dropped, which wipes them).
pub struct Collect {
    pid: u32,
    job: Job,
    volumes: Vec<VolumeInfo>,
    passwords: Vec<KeyPassword>,
    events: Option<Vec<BackupEvent>>,
    pub outcome: Option<Outcome>,
}

impl Collect {
    pub fn new(pid: u32, job: Job) -> Collect {
        Collect { pid, job, volumes: Vec::new(), passwords: Vec::new(), events: None, outcome: None }
    }

    /// One message; false once the stream has its outcome (or was refused).
    pub fn take(&mut self, m: Msg) -> bool {
        match m {
            Msg::Hello { pid } if pid != self.pid => {
                self.outcome = Some(Outcome::Failed("the helper said it was another process".into()));
                return false;
            }
            Msg::Hello { .. } => {}
            Msg::Volume(v) => self.volumes.push(v),
            Msg::Password(k) => self.passwords.push(k),
            Msg::Events(e) => self.events = Some(e),
            Msg::Error { stage, code } => {
                self.passwords.clear();
                self.outcome = Some(Outcome::Failed(stage_words(stage, code)));
                return false;
            }
            Msg::Done { protection, suspend_count } => {
                self.outcome = Some(if self.job != Job::Read {
                    Outcome::Changed { protection, suspend_count }
                } else {
                    Outcome::Read { volumes: std::mem::take(&mut self.volumes), passwords: std::mem::take(&mut self.passwords), events: self.events.take() }
                });
                return false;
            }
        }
        true
    }

    /// The stream ended without Done: whatever came is dropped.
    pub fn gone(&mut self) -> Outcome {
        self.passwords.clear();
        self.volumes.clear();
        Outcome::Gone
    }
}

#[cfg(windows)]
mod sys {
    use super::*;
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::*;
    use windows_sys::Win32::System::Pipes::*;
    use windows_sys::Win32::System::Threading::*;

    /// This exe's path, as Windows has it (exact UTF-16 units).
    pub fn own_exe() -> Option<Vec<u16>> {
        use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a buffer and its length in units.
        let n = unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        (n > 0 && n < buf.len()).then(|| buf[..n].to_vec())
    }

    /// The image path of process `pid` (None when it cannot be opened or asked).
    pub fn image_of(pid: u32) -> Option<Vec<u16>> {
        // SAFETY: a query-only open of a process by id; closed below.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let img = image_of_handle(h);
        // SAFETY: the handle opened above, closed once.
        unsafe { CloseHandle(h) };
        img
    }

    /// The image path of a process we hold a handle to. The app asks the helper it launched this
    /// way: when the helper runs as another account's administrator, opening it again by its id
    /// is refused, while the handle Windows gave back at the launch can still be asked.
    pub fn image_of_handle(h: HANDLE) -> Option<Vec<u16>> {
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        let mut n = buf.len() as u32;
        // SAFETY: a process handle the caller holds open, a buffer and its length in units.
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) } != 0;
        ok.then(|| buf[..n as usize].to_vec())
    }

    /// What elevated Administrators may do to this process: ask which exe it runs, nothing more.
    /// The helper opens the app's process with that right alone (`image_of`) and never its token.
    pub const ADMIN_RIGHTS: u32 = PROCESS_QUERY_LIMITED_INFORMATION;

    /// Adds one entry to this process's own access list: Administrators may ask which exe it
    /// runs (`ADMIN_RIGHTS`). A process's default list admits only its own account, SYSTEM and
    /// its logon session, so a helper running as another account's administrator could not check
    /// it is talking to VibeKey. An unelevated administrator holds Administrators deny-only, so
    /// only an elevated one gains this, and an elevated administrator can already do far more.
    /// The entries already there stay as they are. Ok, or the Win32 code (the caller carries on:
    /// the helper then ends with its own code and the app says what to do).
    pub fn admit_admins() -> Result<(), u32> {
        // SAFETY: the pseudo handle of this process, all access, nothing to close.
        admit_admins_on(unsafe { GetCurrentProcess() })
    }

    /// `admit_admins` on the process `p` (a handle with READ_CONTROL and WRITE_DAC, which this
    /// process's own pseudo handle has; the tests use a child's).
    pub(super) fn admit_admins_on(p: HANDLE) -> Result<(), u32> {
        use windows_sys::Win32::Security::Authorization::{EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_KERNEL_OBJECT, SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W};
        let mut admins = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
        let mut admins_len = SECURITY_MAX_SID_SIZE;
        // SAFETY: a buffer of SECURITY_MAX_SID_SIZE bytes for the well-known SID, its size given.
        if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admins.as_mut_ptr().cast(), &mut admins_len) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        // SAFETY: `p` per the caller (READ_CONTROL and WRITE_DAC); `dacl` points into `sd`,
        // which the system allocated and is freed once below, after the last use of `dacl`; the
        // new list is the system's too, freed once after it is set.
        unsafe {
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let e = GetSecurityInfo(p, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), &mut dacl, std::ptr::null_mut(), &mut sd);
            if e != ERROR_SUCCESS {
                return Err(e);
            }
            if dacl.is_null() {
                // No list at all admits everyone already; a list of one entry would shut out the rest.
                LocalFree(sd as HLOCAL);
                return Ok(());
            }
            let ea = EXPLICIT_ACCESS_W {
                grfAccessPermissions: ADMIN_RIGHTS,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: NO_INHERITANCE,
                Trustee: TRUSTEE_W { pMultipleTrustee: std::ptr::null_mut(), MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE, TrusteeForm: TRUSTEE_IS_SID, TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP, ptstrName: admins.as_mut_ptr().cast() },
            };
            let mut new: *mut ACL = std::ptr::null_mut();
            let e = SetEntriesInAclW(1, &ea, dacl, &mut new);
            LocalFree(sd as HLOCAL);
            if e != ERROR_SUCCESS {
                return Err(e);
            }
            let e = SetSecurityInfo(p, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), new, std::ptr::null());
            LocalFree(new as HLOCAL);
            if e == ERROR_SUCCESS { Ok(()) } else { Err(e) }
        }
    }

    /// A file's identity (`FILE_ID_INFO`, else the serial and 64-bit index).
    pub fn file_id(path: &[u16]) -> Option<FileIdent> {
        let mut p = path.to_vec();
        p.push(0);
        // SAFETY: a NUL-terminated path, attributes only, sharing everything; closed below.
        let h = unsafe { CreateFileW(p.as_ptr(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        // SAFETY: the handle just opened.
        let id = unsafe { handle_id(h) };
        unsafe { CloseHandle(h) };
        id
    }

    /// The identity of an open file.
    ///
    /// # Safety
    /// `h` is an open file handle of this process.
    pub unsafe fn handle_id(h: HANDLE) -> Option<FileIdent> {
        // SAFETY: plain structs filled by the calls, sizes given; `h` per the caller.
        unsafe {
            let mut info: FILE_ID_INFO = std::mem::zeroed();
            if GetFileInformationByHandleEx(h, FileIdInfo, (&mut info as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) != 0 {
                Some((info.VolumeSerialNumber, info.FileId.Identifier))
            } else {
                let mut bh: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
                (GetFileInformationByHandle(h, &mut bh) != 0).then(|| fallback_id(bh.dwVolumeSerialNumber, bh.nFileIndexHigh, bh.nFileIndexLow))
            }
        }
    }

    /// Two paths name the same file, by identity (a subst or mapped drive, a junction or an 8.3
    /// name of the very same exe still matches; a zero id never does).
    pub fn same_file(a: &[u16], b: &[u16]) -> bool {
        match (file_id(a), file_id(b)) {
            (Some(x), Some(y)) => same_id(x, y),
            _ => false,
        }
    }

    /// The path the helper is started from: this exe's final path (as in VibeLink: the
    /// elevated session has its own drive letters).
    pub fn launch_path() -> Option<Vec<u16>> {
        own_exe().map(|p| launch_path_of(&p))
    }

    pub(super) fn launch_path_of(p: &[u16]) -> Vec<u16> {
        final_path(p).map(plain_if_valid).unwrap_or_else(|| p.to_vec())
    }

    fn final_path(path: &[u16]) -> Option<Vec<u16>> {
        let mut p = path.to_vec();
        p.push(0);
        // SAFETY: a NUL-terminated path, attributes only, sharing everything; closed below.
        let h = unsafe { CreateFileW(p.as_ptr(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a buffer and its length in units.
        let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
        unsafe { CloseHandle(h) };
        (n > 0 && n < buf.len()).then(|| buf[..n].to_vec())
    }

    fn plain_if_valid(verbatim: Vec<u16>) -> Vec<u16> {
        let Some(plain) = super::strip_verbatim(&verbatim) else { return verbatim };
        let mut z = plain.clone();
        z.push(0);
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a NUL-terminated path, a buffer and its length in units.
        let n = unsafe { GetFullPathNameW(z.as_ptr(), buf.len() as u32, buf.as_mut_ptr(), std::ptr::null_mut()) } as usize;
        if plain.len() < MAX_PATH as usize && n > 0 && n < buf.len() && buf[..n] == plain[..] { plain } else { verbatim }
    }

    pub fn random16() -> Option<[u8; 16]> {
        use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
        let mut b = [0u8; 16];
        // SAFETY: a 16-byte buffer; the system's preferred generator.
        (unsafe { BCryptGenRandom(std::ptr::null_mut(), b.as_mut_ptr(), 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } == 0).then_some(b)
    }

    /// The process runs elevated (its token's TokenElevation).
    pub fn elevated() -> bool {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process's token, query only; closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
            return false;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut n = 0u32;
        let ok = unsafe { GetTokenInformation(tok, TokenElevation, (&mut e as *mut TOKEN_ELEVATION).cast(), size_of::<TOKEN_ELEVATION>() as u32, &mut n) } != 0;
        unsafe { CloseHandle(tok) };
        ok && e.TokenIsElevated != 0
    }

    /// A security descriptor whose DACL allows the current user and elevated Administrators (read
    /// and write). The Administrators entry matches only an elevated token: when a standard user
    /// types an administrator's password at the Windows prompt, the helper runs as that
    /// administrator and must still reach the pipe. Who may open the pipe is not the gate: the app
    /// takes as its client only the process it launched, running this very exe (`serve`).
    struct UserAndAdmins {
        _token_user: Vec<u64>,
        _admins: Vec<u64>,
        _acl: Vec<u64>,
        sd: Box<SECURITY_DESCRIPTOR>,
    }

    fn user_and_admins() -> Option<UserAndAdmins> {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process's token, query only; closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
            return None;
        }
        let mut need = 0u32;
        unsafe { GetTokenInformation(tok, TokenUser, std::ptr::null_mut(), 0, &mut need) };
        let mut tu = vec![0u64; (need as usize).div_ceil(8).max(8)];
        let ok = unsafe { GetTokenInformation(tok, TokenUser, tu.as_mut_ptr().cast(), (tu.len() * 8) as u32, &mut need) } != 0;
        unsafe { CloseHandle(tok) };
        if !ok {
            return None;
        }
        // SAFETY: the buffer holds a TOKEN_USER written by the call above.
        let sid = unsafe { (*(tu.as_ptr() as *const TOKEN_USER)).User.Sid };
        // SAFETY: `sid` points into `tu`, a TOKEN_USER the call above filled.
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        let mut admins = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
        let mut admins_len = SECURITY_MAX_SID_SIZE;
        // SAFETY: a buffer of SECURITY_MAX_SID_SIZE bytes for the well-known SID, its size given.
        if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admins.as_mut_ptr().cast(), &mut admins_len) } == 0 {
            return None;
        }
        let acl_len = size_of::<ACL>() + 2 * size_of::<ACCESS_ALLOWED_ACE>() + sid_len + admins_len as usize;
        let mut acl = vec![0u64; acl_len.div_ceil(8)];
        let pacl = acl.as_mut_ptr() as *mut ACL;
        // SAFETY: an ACL buffer of `acl_len` bytes, room for two ACEs: the user's SID and
        // Administrators', both valid SIDs in buffers that outlive the call.
        unsafe {
            if InitializeAcl(pacl, acl_len as u32, ACL_REVISION) == 0
                || AddAccessAllowedAce(pacl, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, sid) == 0
                || AddAccessAllowedAce(pacl, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, admins.as_mut_ptr().cast()) == 0
            {
                return None;
            }
        }
        let mut sd: Box<SECURITY_DESCRIPTOR> = Box::new(unsafe { std::mem::zeroed() });
        let psd = (&mut *sd as *mut SECURITY_DESCRIPTOR).cast();
        // SAFETY: a descriptor in our memory, the DACL above (both outlive the pipe's creation).
        unsafe {
            if InitializeSecurityDescriptor(psd, 1 /* SECURITY_DESCRIPTOR_REVISION */) == 0 || SetSecurityDescriptorDacl(psd, 1, pacl, 0) == 0 {
                return None;
            }
        }
        Some(UserAndAdmins { _token_user: tu, _admins: admins, _acl: acl, sd })
    }

    /// The app's end of the pipe: one instance, overlapped, the user and elevated Administrators
    /// only, no remote clients.
    pub struct Server {
        pub h: HANDLE,
        pub name: String,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            // SAFETY: created in `create`, closed once.
            unsafe { CloseHandle(self.h) };
        }
    }

    // SAFETY: the handle is used by one thread at a time (the job's worker).
    unsafe impl Send for Server {}

    pub fn create() -> Result<Server, String> {
        let r = random16().ok_or("no random numbers from the system")?;
        let name = pipe_name(&r);
        let sec = user_and_admins().ok_or("the pipe's access rules could not be made")?;
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: (&*sec.sd as *const SECURITY_DESCRIPTOR) as *mut _, bInheritHandle: 0 };
        let w = crate::host::wide(&name);
        // SAFETY: a NUL-terminated name and attributes that live through the call.
        let h = unsafe {
            CreateNamedPipeW(w.as_ptr(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS, 1, 4096, 4096, 0, &sa)
        };
        drop(sec);
        if h == INVALID_HANDLE_VALUE {
            return Err(format!("the pipe did not open ({})", std::io::Error::last_os_error()));
        }
        Ok(Server { h, name })
    }

    /// How an overlapped wait ended.
    pub enum End {
        Done(u32),
        Deadline,
        Stopped,
        ProcessGone,
        Error(u32),
    }

    /// Wait for an overlapped operation in 100 ms steps until done, `deadline`, `stop`, or
    /// `process` ends; anything but done cancels it first.
    pub fn wait(h: HANDLE, ov: &mut OVERLAPPED, deadline: Instant, stop: &AtomicBool, process: HANDLE) -> End {
        loop {
            let mut n = 0u32;
            // SAFETY: the operation started on `h` with `ov`; a 100 ms wait.
            if unsafe { GetOverlappedResultEx(h, ov, &mut n, 100, 0) } != 0 {
                return End::Done(n);
            }
            let e = unsafe { GetLastError() };
            if e != WAIT_TIMEOUT && e != WAIT_IO_COMPLETION && e != ERROR_IO_INCOMPLETE {
                return End::Error(e);
            }
            let why = if Instant::now() >= deadline {
                Some(End::Deadline)
            } else if stop.load(Ordering::SeqCst) {
                Some(End::Stopped)
            } else if !process.is_null() && unsafe { WaitForSingleObject(process, 0) } == WAIT_OBJECT_0 {
                Some(End::ProcessGone)
            } else {
                None
            };
            if let Some(w) = why {
                // SAFETY: cancel our own operation, then wait for it to finish with `ov`.
                unsafe {
                    CancelIoEx(h, ov);
                    let mut n = 0u32;
                    GetOverlappedResult(h, ov, &mut n, 1);
                }
                return w;
            }
        }
    }

    pub struct Event(pub HANDLE);
    impl Drop for Event {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    pub fn event() -> Event {
        // SAFETY: an unnamed manual-reset event.
        Event(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })
    }

    pub fn overlapped(ev: &Event) -> OVERLAPPED {
        // SAFETY: all-zero is a valid OVERLAPPED.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = ev.0;
        ov
    }

    /// The app's pipe, listening: the connect is under way before the helper is launched, so a
    /// helper that connects at once, and maybe ends at once, is still seen connecting.
    pub struct Listening {
        h: HANDLE,
        _ev: Event,
        ov: Box<OVERLAPPED>,
        /// The connect is still under way (cancelled when this goes).
        pending: bool,
    }

    impl Drop for Listening {
        fn drop(&mut self) {
            if self.pending {
                // SAFETY: cancel our own connect, then wait for it to finish with `ov`, which
                // lives until the fields go, after this.
                unsafe {
                    CancelIoEx(self.h, &*self.ov);
                    let mut n = 0u32;
                    GetOverlappedResult(self.h, &*self.ov, &mut n, 1);
                }
            }
        }
    }

    /// Start listening on `server` (it must outlive the result). Someone already connected is
    /// fine here: the client check after the launch tells who it is.
    pub fn listen(server: &Server) -> Result<Listening, String> {
        let ev = event();
        let mut ov = Box::new(overlapped(&ev));
        // SAFETY: an overlapped connect on our pipe; `ov` is boxed, so it stays put until the
        // connect is done or cancelled (`Listening`'s drop).
        let c = unsafe { ConnectNamedPipe(server.h, &mut *ov) };
        let err = unsafe { GetLastError() };
        let pending = if c != 0 || err == ERROR_PIPE_CONNECTED {
            false
        } else if err == ERROR_IO_PENDING {
            true
        } else {
            return Err(format!("the pipe did not wait ({})", std::io::Error::from_raw_os_error(err as i32)));
        };
        Ok(Listening { h: server.h, _ev: ev, ov, pending })
    }

    /// The relaunch: this exe (from its final path), elevated, with the job's arguments. Blocks
    /// until the UAC prompt is answered. Ok(process handle), or Err(Win32 code): 1223 is "the
    /// user said no".
    pub fn relaunch(job: Job, pipe: &str, hwnd: isize) -> Result<HANDLE, u32> {
        use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx};
        use windows_sys::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
        let mut file = launch_path().ok_or(2u32)?;
        file.push(0);
        let params = crate::host::wide(&format!("--helper {} {pipe}", job.name()));
        let verb = crate::host::wide("runas");
        // SAFETY: COM for the shell on this thread; the struct's strings outlive the call.
        unsafe {
            CoInitializeEx(std::ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
            let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
            info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
            info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
            info.hwnd = hwnd as *mut _;
            info.lpVerb = verb.as_ptr();
            info.lpFile = file.as_ptr();
            info.lpParameters = params.as_ptr();
            info.nShow = 0; // SW_HIDE: the helper has no window anyway
            if ShellExecuteExW(&mut info) == 0 {
                return Err(GetLastError());
            }
            if info.hProcess.is_null() {
                return Err(ERROR_INVALID_HANDLE);
            }
            Ok(info.hProcess)
        }
    }

    /// One admin step, start to end, on the calling (worker) thread. `stop` ends it early (the
    /// window closed): the pipe closes, the helper sees it and exits.
    pub fn run(job: Job, flags: u8, hwnd: isize, stop: &AtomicBool) -> Outcome {
        run_with(job, flags, stop, CONNECT_WAIT, &|pipe| relaunch(job, pipe, hwnd))
    }

    /// `run` with the relaunch and the connect wait handed in (tests). The wait starts when the
    /// relaunch returns: the UAC prompt has been answered and the helper started, so a prompt
    /// left open for minutes does not use it up.
    pub fn run_with(job: Job, flags: u8, stop: &AtomicBool, connect_wait: Duration, relaunch: &dyn Fn(&str) -> Result<HANDLE, u32>) -> Outcome {
        let server = match create() {
            Ok(s) => s,
            Err(e) => return Outcome::Failed(e),
        };
        // The helper may run as another account's administrator (a password typed at the
        // prompt): let it check this process. If that fails, the helper says so by its exit code.
        let _ = admit_admins();
        let listening = match listen(&server) {
            Ok(l) => l,
            Err(e) => return Outcome::Failed(e),
        };
        let process = match relaunch(&server.name) {
            Ok(p) => p,
            Err(1223) => return Outcome::Declined,
            Err(e) => return Outcome::Failed(format!("the helper did not start ({})", std::io::Error::from_raw_os_error(e as i32))),
        };
        struct Proc(HANDLE);
        impl Drop for Proc {
            fn drop(&mut self) {
                unsafe { CloseHandle(self.0) };
            }
        }
        let proc_ = Proc(process);
        let deadline = Instant::now() + connect_wait;
        let pid = unsafe { GetProcessId(process) };
        if stop.load(Ordering::SeqCst) {
            return Outcome::Stopped;
        }
        let nonce = random16().unwrap_or([7; 16]);
        serve(&server, listening, proc_.0, pid, job, flags, nonce, deadline, stop)
    }

    /// The exit code of a process that has ended; None when Windows does not say.
    fn exit_code(process: HANDLE) -> Option<u32> {
        let mut code = 0u32;
        // SAFETY: the helper's process handle, still held by the caller; an out value.
        (unsafe { GetExitCodeProcess(process, &mut code) } != 0).then_some(code)
    }

    /// How long the app waits for a helper that broke off to end, to read why from its exit code.
    /// Only a failure waits this long; a helper ending on its own takes far less, even on a busy PC.
    const ENDED_WAIT: u32 = 5000;

    /// The exit code of `process` once it has ended, waiting at most `ENDED_WAIT` (None: still
    /// running, no handle, or not readable).
    fn ended(process: HANDLE) -> Option<u32> {
        // SAFETY: a process handle the caller holds open; a bounded wait.
        (!process.is_null() && unsafe { WaitForSingleObject(process, ENDED_WAIT) } == WAIT_OBJECT_0).then(|| exit_code(process)).flatten()
    }

    /// The helper went away: whatever it sent is dropped. Before its hello, a helper that ended
    /// because it could not check the app never had the request, so that is said in plain words.
    fn gone(got: &mut Collect, process: HANDLE, hello: bool) -> Outcome {
        let o = got.gone();
        if !hello && ended(process) == Some(super::EXIT_NO_REACH) {
            return Outcome::NeverConnected(super::gone_text(Some(super::EXIT_NO_REACH)));
        }
        o
    }

    /// Wait for the helper (`pid`, started as `process`) to connect on `l` until `deadline`,
    /// check it is that process running this exe, send the request, then read what it says until
    /// it is done, fails, goes away, or passes its hard limit.
    #[allow(clippy::too_many_arguments)]
    pub fn serve(server: &Server, mut l: Listening, process: HANDLE, pid: u32, job: Job, flags: u8, nonce: [u8; 16], deadline: Instant, stop: &AtomicBool) -> Outcome {
        if l.pending {
            let end = wait(server.h, &mut l.ov, deadline, stop, process);
            // Done, or cancelled and finished by `wait`.
            l.pending = false;
            match end {
                End::Done(_) => {}
                End::Deadline => return Outcome::NeverConnected("the helper did not connect within 2 minutes".into()),
                End::Stopped => return Outcome::Stopped,
                End::ProcessGone => return Outcome::NeverConnected(super::gone_text(exit_code(process))),
                End::Error(e) => return Outcome::Failed(format!("the pipe failed ({})", std::io::Error::from_raw_os_error(e as i32))),
            }
        }
        drop(l);
        // Who connected: the process we started (by id), running this exe, asked through the
        // handle the launch gave back (a helper running as another account's administrator
        // refuses to be opened again by its id).
        let mut client = 0u32;
        let ok = unsafe { GetNamedPipeClientProcessId(server.h, &mut client) } != 0;
        let same = match (own_exe(), image_of_handle(process)) {
            (Some(a), Some(b)) => same_file(&a, &b),
            _ => false,
        };
        if !(ok && client == pid && same) {
            if ok && client != pid {
                return Outcome::Failed(super::STRANGER.into());
            }
            // Our helper, or a client already gone: a helper that ended says why by its code.
            return match ended(process) {
                Some(code) => Outcome::NeverConnected(super::gone_text(Some(code))),
                None if ok => Outcome::Failed(super::unchecked_helper()),
                None => Outcome::Failed(super::STRANGER.into()),
            };
        }
        let never = AtomicBool::new(false);
        let end = Instant::now() + job.hard_limit() + Duration::from_secs(5);
        let mut dec = Decoder::new(job, nonce);
        let mut got = Collect::new(pid, job);
        // The request.
        {
            let req = request(job, flags, &nonce);
            let ev = event();
            let mut ov = overlapped(&ev);
            // SAFETY: an overlapped write of `req`, waited for before `req` goes.
            let r = unsafe { WriteFile(server.h, req.as_ptr(), req.len() as u32, std::ptr::null_mut(), &mut ov) };
            if r == 0 && unsafe { GetLastError() } == ERROR_IO_PENDING {
                if !matches!(wait(server.h, &mut ov, end, &never, std::ptr::null_mut()), End::Done(_)) {
                    return gone(&mut got, process, false);
                }
            } else if r == 0 {
                return gone(&mut got, process, false);
            }
        }
        // The read buffer is locked memory too: a password passes through it.
        let Some(mut buf) = Locked::new(4096) else { return Outcome::Failed("no memory for the pipe".into()) };
        loop {
            let ev = event();
            let mut ov = overlapped(&ev);
            let cap = buf.capacity();
            // SAFETY: an overlapped read into `buf`, waited for below before `buf` is touched.
            let r = unsafe { ReadFile(server.h, buf.spare().as_mut_ptr(), cap as u32, std::ptr::null_mut(), &mut ov) };
            let err = unsafe { GetLastError() };
            let n = if r != 0 {
                let mut n = 0u32;
                unsafe { GetOverlappedResult(server.h, &ov, &mut n, 1) };
                n
            } else if err == ERROR_IO_PENDING {
                match wait(server.h, &mut ov, end, stop, std::ptr::null_mut()) {
                    End::Done(n) => n,
                    End::Stopped => return Outcome::Stopped,
                    _ => return gone(&mut got, process, dec.hello),
                }
            } else {
                return gone(&mut got, process, dec.hello); // ERROR_BROKEN_PIPE: the helper is gone
            };
            buf.set_len(n as usize);
            let msgs = dec.push(buf.as_slice());
            buf.wipe();
            match msgs {
                Ok(msgs) => {
                    for m in msgs {
                        if !got.take(m) {
                            return got.outcome.take().unwrap_or(Outcome::Gone);
                        }
                    }
                }
                Err(e) => {
                    got.gone();
                    return Outcome::Failed(e);
                }
            }
            if n == 0 && dec.ended() {
                return got.outcome.take().unwrap_or(Outcome::Gone);
            }
        }
    }

    // ---------- the helper's side ----------

    /// The helper's end of the pipe (synchronous: one thread reads and writes).
    pub struct Client(pub HANDLE);
    impl Drop for Client {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    impl Client {
        pub fn send(&self, b: &[u8]) -> bool {
            let mut n = 0u32;
            // SAFETY: a synchronous write of `b`.
            unsafe { WriteFile(self.0, b.as_ptr(), b.len() as u32, &mut n, std::ptr::null_mut()) != 0 && n as usize == b.len() }
        }

        /// Exactly `REQUEST_LEN` bytes from the app (None when the pipe breaks first).
        pub fn read_request(&self) -> Option<[u8; REQUEST_LEN]> {
            let mut r = [0u8; REQUEST_LEN];
            let mut have = 0usize;
            while have < REQUEST_LEN {
                let mut n = 0u32;
                // SAFETY: a synchronous read into the rest of `r`.
                if unsafe { ReadFile(self.0, r[have..].as_mut_ptr(), (REQUEST_LEN - have) as u32, &mut n, std::ptr::null_mut()) } == 0 || n == 0 {
                    return None;
                }
                have += n as usize;
            }
            Some(r)
        }
    }

    /// Connect to the app's pipe, identification-level only (the app cannot act as us), and
    /// check that its server is this exe. Err: the exit code, `EXIT_NO_REACH` when the app's
    /// process could not be opened to check it, else 5.
    pub fn connect(pipe: &str) -> Result<Client, u32> {
        let w = crate::host::wide(pipe);
        for _ in 0..3 {
            // SAFETY: a NUL-terminated name; the handle is ours.
            let h = unsafe { CreateFileW(w.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, std::ptr::null_mut()) };
            if h == INVALID_HANDLE_VALUE {
                if unsafe { GetLastError() } == ERROR_PIPE_BUSY {
                    unsafe { WaitNamedPipeW(w.as_ptr(), 2000) };
                    continue;
                }
                return Err(5);
            }
            let c = Client(h);
            let mut server = 0u32;
            if unsafe { GetNamedPipeServerProcessId(h, &mut server) } == 0 {
                return Err(5);
            }
            let mine = own_exe().ok_or(5u32)?;
            let theirs = image_of(server).ok_or(super::EXIT_NO_REACH)?;
            return if same_file(&mine, &theirs) { Ok(c) } else { Err(5) };
        }
        Err(5)
    }
}

#[cfg(windows)]
pub use sys::{Client, connect, elevated, file_id, handle_id, run, same_file, serve};

/// The job's work, once the request checked out, over `fve`; every message goes to `client`.
/// The exit code: 0 done, 5 the pipe broke.
pub fn work(client: &dyn Fn(&[u8]) -> bool, job: Job, flags: u8, nonce: &[u8; 16], fve: Result<&dyn crate::fve::Fve, u32>) -> i32 {
    use crate::fve::{Refusal, read_all, resume, suspend};
    let fve = match fve {
        Ok(f) => f,
        Err(code) => return if client(&error(stage::CONNECT, code)) { 0 } else { 5 },
    };
    let system = crate::fve::system_letter().unwrap_or_else(|| "C:".into());
    match job {
        Job::Read => {
            let broke = std::cell::Cell::new(false);
            let r = read_all(
                fve,
                &system,
                &mut |v| {
                    let ok = client(&volume(&v));
                    broke.set(broke.get() || !ok);
                    ok
                },
                &mut |k| {
                    // Built in locked memory, written, zeroed (Drop) right after.
                    let ok = password(&k).is_some_and(|b| client(b.as_slice()));
                    broke.set(broke.get() || !ok);
                    ok
                },
            );
            if broke.get() {
                return 5;
            }
            if let Err(code) = r {
                return if client(&error(stage::LIST, code)) { 0 } else { 5 };
            }
            if flags & WANT_EVENTS != 0 {
                // Read here only because the app could not; a refusal here too leaves no evidence.
                if let Ok(e) = crate::events::read()
                    && !client(&events(&e))
                {
                    return 5;
                }
            }
            if client(&done(nonce, None, None)) { 0 } else { 5 }
        }
        Job::Suspend | Job::Resume => {
            let r = if job == Job::Suspend { suspend(fve, &system) } else { resume(fve, &system) };
            let msg = match r {
                Ok(a) => done(nonce, a.protection, a.suspend_count),
                Err(Refusal::NoSystemVolume) => error(stage::NO_SYSTEM, 0),
                Err(Refusal::NotOn) => error(stage::NOT_ON, 0),
                Err(Refusal::NotSuspended) => error(stage::NOT_SUSPENDED, 0),
                Err(Refusal::NoRecoveryPassword) => error(stage::NO_RECOVERY, 0),
                Err(Refusal::Read(c)) => error(stage::READ, c),
                Err(Refusal::Refused(c)) => error(stage::CHANGE, c),
            };
            if client(&msg) { 0 } else { 5 }
        }
    }
}

/// The helper's exit code when it could not open the app's process to check it is VibeKey: it
/// runs as another account's administrator, and Windows kept it out.
pub const EXIT_NO_REACH: u32 = 7;

/// What still works when the helper runs as another account (the end of a sentence).
const OTHER_ACCOUNT: &str = "sign in to Windows as that administrator and run VibeKey there, or use an account that is an administrator itself (Windows then asks only Yes or No)";

/// Why the helper ended before it connected, from its exit code (`run_helper`): 7, it could not
/// open the app's process to check it; 3, Windows started it without administrator rights; 5, it
/// found no pipe it could open, or something other than this app at the other end. Another
/// administrator's password at the prompt runs it as that account; the app lets an elevated
/// administrator check it, so that should get through. If it still does not, signing in as that
/// administrator does.
pub fn gone_text(code: Option<u32>) -> String {
    match code {
        Some(EXIT_NO_REACH) => format!("the helper ran as the administrator whose password was typed, and Windows did not let it check VibeKey, so nothing was read or changed. To read keys, suspend or resume, {OTHER_ACCOUNT}"),
        Some(3) => "Windows started the helper without administrator rights".into(),
        Some(5) => "the helper started but could not connect back to VibeKey".into(),
        _ => "the helper ended before it connected".into(),
    }
}

/// Why an admin step is not started after VibeKey was updated while its window was open (the
/// helper would be the new exe, which does not work for this older window).
pub const UPDATED: &str = "VibeKey was updated while this window was open, so nothing was read or changed. Close VibeKey and start it again";

/// The helper Windows started connected, but its exe could not be checked through the handle
/// the launch gave back.
pub fn unchecked_helper() -> String {
    format!("Windows started the helper, but VibeKey could not check that it is VibeKey, so it was closed and nothing was read or changed. If you typed another account's password, {OTHER_ACCOUNT}")
}

/// The alarm for a process on the helper's pipe that is not the one VibeKey started.
pub const STRANGER: &str = "something else connected to the helper's pipe: it was closed";

/// The helper's whole life (`VibeKey.exe --helper <job> <pipe>`): the exit code.
/// 2: bad arguments, 3: not elevated, 4: the hard limit, 5: the pipe or its server was wrong,
/// 6: the request did not match the job, 7 (`EXIT_NO_REACH`): the app's process could not be
/// opened to check it (another account's administrator, kept out), before anything was asked.
#[cfg(windows)]
pub fn run_helper(args: &[String]) -> i32 {
    let Some((job, pipe)) = parse_args(args) else { return 2 };
    if !elevated() {
        return 3;
    }
    let limit = job.hard_limit();
    std::thread::spawn(move || {
        std::thread::sleep(limit);
        // SAFETY: ends this process; Windows closes its handles with it.
        unsafe { windows_sys::Win32::System::Threading::ExitProcess(4) };
    });
    let client = match connect(&pipe) {
        Ok(c) => c,
        Err(code) => return code as i32,
    };
    if !client.send(&hello(std::process::id())) {
        return 5;
    }
    let Some(req) = client.read_request() else { return 5 };
    let Some((flags, nonce)) = parse_request(&req, job) else { return 6 };
    let fve = crate::wmi::Bitlocker::connect();
    let f: Result<&dyn crate::fve::Fve, u32> = match &fve {
        Ok(b) => Ok(b),
        Err(c) => Err(*c),
    };
    work(&|b| client.send(b), job, flags, &nonce, f)
}
