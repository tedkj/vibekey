//! The command line, for scripts and AI agents: `VibeKey-cli.exe <command> [arguments]` (contract
//! 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibekey-cli.rs hands over here). The window's own argument parser is `cli.rs`; this
//! module is the companion's (family rule F5). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, tray, elevation, release-list check or prefs write, and no network.
//!
//! One command does work, `status`: is each volume encrypted, and is its recovery key backed up,
//! and where. It reads what the window reads without administrator rights (the volumes and the
//! shell's BitLocker state, `volumes::read`; the BitLocker Management events, `events::read`; the
//! accounts and the joins, `accounts::read`; the PC's name and its firmware's maker, model and
//! serial), and it always tries BitLocker's own records (WMI) for the metadata the window's Read
//! keys shows: the token decides. Not elevated, Windows answers access denied and each volume says
//! `protection_state: needs_admin` (a read that half works is not a refusal, F6); elevated, it
//! reads the method, the conversion, the protection, the lock and the protector list as types.
//!
//! `suspend` and `resume` (LOOSEN row 1, the owner's Q5 ruling of 2026-11-26): in a shell that is
//! ALREADY elevated, the window's Suspend for one restart and Resume now, by the window's helper's
//! own functions (`fve::suspend`, `fve::resume`) in this process over `wmi::Bitlocker`'s narrow
//! `fve::Switch` calls; unelevated `needs_admin` and nothing asked. Never a UAC prompt, never the
//! window's elevated copy.
//!
//! The recovery password has no code route here (F9). `read_meta` asks BitLocker through `Meta`,
//! a trait of this module that holds the metadata calls only, and `suspend`/`resume` reach
//! BitLocker through `fve::Switch`, which holds the metadata a change needs and the two protection
//! calls: neither has a method that could fetch a key or take the window's elevated path, so
//! neither this file nor the companion's exe can reach one (tests/pe.rs pins the sources and the
//! built exe). The window's admin path, its key read and its card are not used at all. What may be said of a key
//! is a fact about it: its protector's type, `recovery_password: true|false`, and whether the key
//! Windows last backed up is no longer among the current ones (`older_key`).
//!
//! Volume arguments only pick from the volumes Windows lists in this run (F13): a letter or a
//! volume id compared as text with that list, never handed to Windows as typed.
//!
//! Personal data beside the point (F10) is left out without `--private` and named in `withheld`:
//! the volume ids, the protectors' key ids (also the backed-up key's), the PC's serial number, the
//! linked Microsoft accounts (their mail domains too) and local account names, the work account's
//! user and a merely registered work account's organisation, and the profile folder's name in a
//! folder a volume is mounted in. Refs stand in for
//! the ids (`v1`, `k1`: handed out in order within one answer, never made from the value, F11).
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out` checked before any work, the panic
//! document; `cli_guard`: the path rule and the writer). An error's `message` is always one of the
//! fixed sentences here or in the shared files: what the caller typed and what came from outside
//! goes beside it, in `value`, `detail`, `items` and `state`.

use crate::accounts::{Accounts, Entra};
use crate::backup::{self, Known};
use crate::bitlocker::Shell;
use crate::cli_core::{self as core, Arg, Call, Cmd, Failure, J, Outcome, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Probe, Protected};
use crate::events::{BackupEvent, Dest, ReadError};
use crate::fve::{ProtectorInfo, VolumeInfo};
use crate::smbios::SystemInfo;
use crate::volumes::Volume;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibeKey; this is a bug.";
/// How long Windows gets to list the volumes (an empty card reader or a slow stick takes seconds;
/// one that never answers must not hold a script for ever).
pub const VOLUMES_WAIT: Duration = Duration::from_secs(60);
/// How long BitLocker's records (WMI) get to answer; past it each volume says `no_answer`.
pub const META_WAIT: Duration = Duration::from_secs(30);
/// `--limit`: default and ceiling (`volumes::read` lists at most 256 volumes).
const LIMIT: u64 = 64;
const LIMIT_MAX: u64 = 256;
/// The recovery key page, as the window's button opens it.
pub const RECOVERY_PAGE: &str = "https://aka.ms/myrecoverykey";

/// BitLocker's WMI answers that mean "not this token" and "no BitLocker on this Windows".
const ACCESS_DENIED: [u32; 2] = [crate::wmi::WBEM_E_ACCESS_DENIED, crate::wmi::E_ACCESSDENIED];

// ---------- the command table (what the parser takes and help says) ----------

const STATE_VALUES: &[&str] = &["protected", "suspended", "waiting", "not_encrypted", "encrypting", "decrypting", "locked", "not_encryptable", "no_state", "no_disk", "no_bitlocker", "unknown"];
const PROTECTION_STATE_VALUES: &[&str] = &["read", "needs_admin", "not_listed", "no_bitlocker", "unreadable", "no_answer"];
const STATUS_VALUES: &[&str] = &["on", "suspended", "waiting", "off_until_encrypted", "off_decrypting", "off", "locked", "unknown"];
const CONVERSION_VALUES: &[&str] = &["fully_decrypted", "fully_encrypted", "encrypting", "decrypting", "encryption_paused", "decryption_paused", "unknown"];
const LOCK_VALUES: &[&str] = &["unlocked", "locked", "unknown"];
const METHOD_VALUES: &[&str] = &["none", "aes_cbc_128_diffuser", "aes_cbc_256_diffuser", "aes_cbc_128", "aes_cbc_256", "hardware", "xts_aes_128", "xts_aes_256", "unknown"];
const TYPE_VALUES: &[&str] = &["unknown", "tpm", "startup_key", "recovery_password", "tpm_pin", "tpm_startup_key", "tpm_pin_startup_key", "public_key", "password", "tpm_certificate", "ad_account", "other"];
const WHAT_VALUES: &[&str] = &["conversion", "protection", "lock", "method", "suspend_count", "protectors", "protector_type"];
const EVIDENCE_VALUES: &[&str] = &["read", "needs_admin", "unreadable"];
const DESTINATION_VALUES: &[&str] = &["entra", "ad", "msa"];
const JOIN_VALUES: &[&str] = &["joined", "registered", "none", "unknown"];

const VOLUME: Arg = Arg {
    name: "volume",
    ty: Type::Text("drive letter or volume id"),
    required: false,
    many: true,
    meaning: "A volume to report on: a drive letter (C, C: or C:\\) or a volume id exactly as status --private gives it (\\\\?\\Volume{...}\\), any case. Give several for several; none: every volume. Each only picks from the volumes Windows lists in this same run; it is never opened or handed to Windows as typed. One that matches none is error not_found, the ones not found in error.items.",
};

const STATUS: Cmd = Cmd {
    name: "status",
    purpose: "Is each volume encrypted with BitLocker, is its recovery key backed up and where, and (from an elevated shell) how it is protected: the protector types and whether a recovery password exists. Never the recovery password itself.",
    args: &[VOLUME],
    options: &[
        core::limit(1, LIMIT_MAX, LIMIT, "How many volumes are listed, and with --private how many linked Microsoft accounts (and their mail domains)."),
        core::private("Also give the personal data the answer leaves out by default (withheld names them): the volume ids, the profile folder's name in a folder a volume is mounted in, the protectors' key ids, the backed-up key's id, the PC's serial number, the linked Microsoft accounts' mail domains, addresses and local account names, the work account's user, and the organisation of a work account that is only registered. Never a recovery password: nothing gives that."),
    ],
    examples: &["status", "status C:", "status C: D: --private", "status --limit 4 --out key-status.json"],
    result: "summary (the Windows volume's state, or the first listed volume's, and its backup in plain words; no label, account or organisation name), pc { name, maker, model, serial (with --private) }, bitlocker_available (false: Windows shows no BitLocker state for any disk, or BitLocker's records are not on this Windows), volumes [ { ref (v1, v2...: this answer's name for the volume), id (with --private: \\\\?\\Volume{...}\\), mounts (C:\\, or a folder it is mounted in; without --private the profile folder's name in one is masked: X:\\Users\\•••\\...), letter (C:, or null), label (\"\" for none), file_system (null with no disk in it), size_bytes, removable, system (the volume Windows runs from), media (a disk is in the drive), state (of state_values: the shell's word for it, or BitLocker's own when the shell says nothing), state_reason (only when the shell was not asked: of state_reason_values; profile_off_pc: this user's local app data folder is not a folder on this PC), encrypted, protection_state (of protection_state_values: read; needs_admin: this token may not read BitLocker's records, unknown, not missing; not_listed: BitLocker's records do not list the volume; no_bitlocker; unreadable with protection_code; no_answer), protection (null unless read: { status (of status_values), conversion (of conversion_values), percent, used_space_only, lock (of lock_values), method (of method_values), method_code, hardware (the drive's own name for hardware encryption, or null), suspend_count (restarts left while suspended; 0 until resumed by hand; null when not suspended or not read), protectors [ { key_ref (k1, k2...), key_id (with --private), type (of type_values), type_code } ], recovery_password (true when one of the protectors is a recovery password; null when the protectors could not be read), failures [ { what (of what_values), code, code_hex } ] (each read BitLocker refused) }), backup (null for a volume not encrypted: { evidence (of evidence_values: read; needs_admin: the events need administrator rights to read, unknown, never \"no backup\"; unreadable), destination (of destination_values, the newest successful backup; null: none Windows can show), at, key_ref and key_id (with --private) of the key backed up, older_key (true: the key backed up is no longer among the volume's recovery passwords; null unless the protectors were read), failed_after { destination, at, code } (a failed backup newer than the last success, or null) }) } ], volumes_total, more (the volume list was cut at --limit), hidden_volumes (volumes with no drive letter or folder, such as recovery partitions, not listed, as in the window), accounts { microsoft { read, count (local accounts linked to a Microsoft account), domains [ mail domains such as outlook.com ] and domains_total, linked [ { email, account } ] and linked_total (these four with --private), more (one of those lists was cut at --limit), detail (why it could not be read) }, work { join (of join_values), tenant (the organisation's name; for a work account that is only registered, with --private), user (with --private), code (when unknown) }, domain { join, name, detail } }, recovery_page (the page that lists a Microsoft account's keys, when a listed volume is encrypted and an account here is linked to one; else null), withheld [ the fields left out without --private ]. Times are local RFC 3339 with the offset; code is an HRESULT as a number, code_hex the same in hex.",
    notes: &[
        "Not elevated, protection_state is needs_admin for every volume and the command still succeeds (exit 0): Windows lets only an elevated token read BitLocker's records. From an elevated shell the same command reads them (it never elevates itself). The backup events may also need administrator rights on some PCs (backup.evidence needs_admin).",
        "Before suspending BitLocker for a firmware update, the answer to look at is the Windows volume's protection.recovery_password (true: a recovery password exists) and backup (where it was backed up, and older_key). The command never shows the password.",
    ],
    values: &[
        ("state", STATE_VALUES),
        ("state_reason", &[PROFILE_OFF_PC]),
        ("protection_state", PROTECTION_STATE_VALUES),
        ("status", STATUS_VALUES),
        ("conversion", CONVERSION_VALUES),
        ("lock", LOCK_VALUES),
        ("method", METHOD_VALUES),
        ("type", TYPE_VALUES),
        ("what", WHAT_VALUES),
        ("evidence", EVIDENCE_VALUES),
        ("destination", DESTINATION_VALUES),
        ("join", JOIN_VALUES),
    ],
    ..Cmd::EMPTY
};

const SWITCH_RESULT: &str = "summary (what changed, in plain words), volume (the Windows volume as status gives it, read again after the change: its protection.status, protection.suspend_count, protection.recovery_password and backup with older_key; null when it could not be read again), after { status (of status_values: the protection as BitLocker reads it right after the change), suspend_count (restarts left before protection comes back by itself; null when protection is on) }, withheld [ the fields left out without --private ].";

const SUSPEND: Cmd = Cmd {
    name: "suspend",
    purpose: "Suspend BitLocker on the Windows volume for one restart, as VibeKey's Suspend for one restart does (for a BIOS or firmware update, or a hardware change): until the next restart the disk opens without the TPM check, and protection comes back by itself after that one restart. Only in a shell that is already elevated (it never asks for administrator rights), only the Windows volume, and only when BitLocker's own fresh read says it is encrypted, protected and has a recovery password protector; otherwise nothing is changed.",
    options: &[core::private("Also give the personal data the volume row leaves out by default (as status --private). Never a recovery password: nothing gives that.")],
    examples: &["suspend", "suspend --out suspend.json"],
    result: SWITCH_RESULT,
    notes: &[
        "Have the recovery password at hand before the restart (VibeKey's window shows it: Show key, or Save card), in case the PC asks for it; this command line never shows it. A suspend is undone by resume, or by itself after one restart.",
        "Refusals (nothing changed): needs_admin (the shell is not elevated), no_windows_volume, not_on (protection is not on: already suspended, still encrypting, or not encrypted), no_recovery_password (a restart that asks for one would leave nothing to unlock the disk), bitlocker_refused (BitLocker said no; error.detail has its code), no_bitlocker. no_answer: BitLocker did not answer in time, so whether it changed is not known (status says).",
    ],
    values: &[("status", STATUS_VALUES)],
    ..Cmd::EMPTY
};

const RESUME: Cmd = Cmd {
    name: "resume",
    purpose: "Turn BitLocker's protection on the Windows volume back on now, as VibeKey's Resume now does. Only in a shell that is already elevated (it never asks for administrator rights), only the Windows volume, and only when BitLocker's own fresh read says it is encrypted and suspended (device encryption still waiting to be finished is not suspended: nothing to resume).",
    options: &[core::private("Also give the personal data the volume row leaves out by default (as status --private). Never a recovery password: nothing gives that.")],
    examples: &["resume", "resume --out resume.json"],
    result: SWITCH_RESULT,
    notes: &["Refusals (nothing changed): needs_admin (the shell is not elevated), no_windows_volume, not_suspended, bitlocker_refused (error.detail has its code), no_bitlocker. no_answer: BitLocker did not answer in time, so whether it changed is not known (status says)."],
    values: &[("status", STATUS_VALUES)],
    ..Cmd::EMPTY
};

/// VibeKey's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibekey",
    title: "VibeKey",
    exe: "VibeKey-cli.exe",
    version: crate::VERSION,
    purpose: "Says whether each disk is encrypted with BitLocker and whether, and where, its recovery key is backed up; in a shell that is already elevated it also suspends BitLocker on the Windows volume for one restart and resumes it, as the window does. Its command line never reads, shows or saves a recovery key: that stays in VibeKey's window.",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[core::HELP, core::VERSION, STATUS, SUSPEND, RESUME],
    // Windows or BitLocker did not answer in time; suspend's and resume's refusals; every other
    // word is core's (--out's refusals).
    states: &["no_answer", "needs_admin", "no_windows_volume", "not_on", "not_suspended", "no_recovery_password", "bitlocker_refused", "no_bitlocker", "unreadable"],
    notes: &[
        "VibeKey's command line never reads, shows, prints or saves a recovery password (the 48 digits), nor any part, hash or length of one, and holds no code that could: no option changes that, --private neither. Read keys, Show key and the printable card are in VibeKey's window only.",
        "Other tools print the recovery password in clear text beside the protectors. status gives what an agent needs instead: each protector's type, recovery_password true or false, and whether the key Windows last backed up is an older one.",
        "suspend and resume change BitLocker's protection of the Windows volume, the window's Suspend for one restart and Resume now, through BitLocker's own records (WMI) with this shell's token: only when that token is already elevated (from an ordinary shell they are refused needs_admin, nothing changed), never a UAC prompt, never the window's elevated copy. They take no volume: only the Windows volume. They check BitLocker's own fresh state first, as the window does, and suspend only with a recovery password protector there and only for one restart.",
        "It never opens a window, a dialog or a UAC prompt, never asks for administrator rights, never changes the window's settings and sends nothing over the network. It reads Windows' list of volumes, the shell's BitLocker state of each, the BitLocker Management event log, this PC's accounts and its work account and domain joins (Windows' local records), the PC's name and the firmware's maker, model and serial, and BitLocker's own records (WMI), which answer only an elevated token. It keeps nothing and reads none of VibeKey's files. Every folder of this user's settings is named without Windows checking that it is there, so a profile kept on a server is never opened: an --out inside VibeKey's own folders there is refused (own_folder), and with the local app data folder not on this PC the shell is not asked for any volume's state (state_reason profile_off_pc).",
        "Without --private these are left out and named in withheld: the volume ids, the profile folder's name in a folder mount (X:\\Users\\•••\\...), the protectors' key ids and the backed-up key's id, the PC's serial number, the linked Microsoft accounts' mail domains, addresses and local account names, the work account's user, and the organisation of a work account that is only registered (keys are never backed up there). Refs stand in (v1, v2 for volumes; k1, k2 for keys), handed out in order within one answer: one ref is one key there. Always given: the PC's name, maker and model (the recovery key page lists keys by the device's name), the organisation of a joined work account and the domain (whose IT can look a key up).",
        "Sizes are bytes, times local RFC 3339 with the offset; unknown is null. Labels and names are as Windows gives them, cleaned of invisible characters at the source.",
    ],
    ..core::App::EMPTY
};

// ---------- the services ----------

/// BitLocker's metadata calls, and nothing else: the companion's whole view of BitLocker's
/// records. There is no method here that reads a key or changes protection, so no code reached
/// through this trait can (F9).
pub trait Meta {
    /// Every encryptable volume: (`\\?\Volume{…}\`, "C:" or "").
    fn volumes(&self) -> Result<Vec<(String, String)>, u32>;
    /// (ConversionStatus, EncryptionPercentage, EncryptionFlags).
    fn conversion(&self, dev: &str) -> Result<(u32, u32, u32), u32>;
    fn protection(&self, dev: &str) -> Result<u32, u32>;
    fn lock(&self, dev: &str) -> Result<u32, u32>;
    /// (EncryptionMethod, the drive's own name for hardware encryption).
    fn method(&self, dev: &str) -> Result<(i32, String), u32>;
    fn suspend_count(&self, dev: &str) -> Result<u32, u32>;
    /// The protectors' ids.
    fn protectors(&self, dev: &str) -> Result<Vec<String>, u32>;
    fn protector_type(&self, dev: &str, id: &str) -> Result<u32, u32>;
}

/// The real records (`wmi::Bitlocker`), through its metadata calls only, each named as it is.
impl Meta for crate::wmi::Bitlocker {
    fn volumes(&self) -> Result<Vec<(String, String)>, u32> {
        crate::fve::Fve::volumes(self)
    }
    fn conversion(&self, dev: &str) -> Result<(u32, u32, u32), u32> {
        crate::fve::Fve::conversion(self, dev)
    }
    fn protection(&self, dev: &str) -> Result<u32, u32> {
        crate::fve::Fve::protection(self, dev)
    }
    fn lock(&self, dev: &str) -> Result<u32, u32> {
        crate::fve::Fve::lock(self, dev)
    }
    fn method(&self, dev: &str) -> Result<(i32, String), u32> {
        crate::fve::Fve::method(self, dev)
    }
    fn suspend_count(&self, dev: &str) -> Result<u32, u32> {
        crate::fve::Fve::suspend_count(self, dev)
    }
    fn protectors(&self, dev: &str) -> Result<Vec<String>, u32> {
        crate::fve::Fve::protectors(self, dev)
    }
    fn protector_type(&self, dev: &str, id: &str) -> Result<u32, u32> {
        crate::fve::Fve::protector_type(self, dev, id)
    }
}

/// What BitLocker's records answered.
#[derive(Clone, Debug, PartialEq)]
pub enum MetaRead {
    /// Each volume's metadata (ids lower-case, as `volumes::read` has them).
    Read(Vec<VolumeInfo>),
    /// The records could not be read: the code (access denied for a token that is not elevated).
    Failed(u32),
    /// No answer within `META_WAIT`.
    NoAnswer,
}

/// Every volume's metadata through `Meta`, as the window's Read keys reads it (the method, the
/// conversion, the protection, the lock, the protectors and their types; the suspend count only
/// where Windows keeps one), the same rules and caps, and nothing more. Err: the volumes could
/// not be listed (the code).
pub fn read_meta(m: &dyn Meta, system: &str) -> Result<Vec<VolumeInfo>, u32> {
    use crate::fve::what;
    let list = m.volumes()?;
    let mut out = Vec::new();
    for (dev, letter) in list.into_iter().take(crate::fve::MAX_VOLUMES) {
        if !crate::bitlocker::valid_volume_path(&dev) {
            continue;
        }
        let mut v = VolumeInfo { os: !letter.is_empty() && letter.eq_ignore_ascii_case(system), letter: letter.to_ascii_uppercase(), device: dev.to_ascii_lowercase(), ..VolumeInfo::default() };
        if !v.letter.is_empty() && !(v.letter.len() == 2 && v.letter.as_bytes()[0].is_ascii_uppercase() && v.letter.ends_with(':')) {
            v.letter.clear();
        }
        let fail = |w: u8, code: u32, v: &mut VolumeInfo| v.failures.push(crate::fve::Failure { what: w, code });
        match m.conversion(&dev) {
            Ok((c, p, f)) => (v.conversion, v.percent, v.flags) = (Some(c), Some(p.min(100)), Some(f)),
            Err(e) => fail(what::CONVERSION, e, &mut v),
        }
        match m.protection(&dev) {
            Ok(p) => v.protection = Some(p),
            Err(e) => fail(what::PROTECTION, e, &mut v),
        }
        match m.lock(&dev) {
            Ok(l) => v.lock = Some(l),
            Err(e) => fail(what::LOCK, e, &mut v),
        }
        match m.method(&dev) {
            Ok((x, hw)) => (v.method, v.hardware) = (Some(x), crate::text::clean_max(&hw, 120)),
            Err(e) => fail(what::METHOD, e, &mut v),
        }
        match m.protectors(&dev) {
            Ok(ids) => {
                for id in ids.into_iter().take(crate::fve::MAX_PROTECTORS) {
                    let id = id.trim().to_ascii_uppercase();
                    if !crate::bitlocker::valid_key_id(&id) {
                        continue;
                    }
                    let kind = match m.protector_type(&dev, &id) {
                        Ok(k) => Some(k),
                        Err(e) => {
                            fail(what::TYPE, e, &mut v);
                            None
                        }
                    };
                    v.protectors.push(ProtectorInfo { id, kind });
                }
            }
            Err(e) => fail(what::PROTECTORS, e, &mut v),
        }
        // Only the Windows volume has a suspend count, and only a fully encrypted one whose
        // protection is off and that is not waiting for activation (the window's rule, R-KEY-5).
        if v.os && v.protection == Some(0) && v.conversion == Some(1) && !v.waiting() {
            match m.suspend_count(&dev) {
                Ok(c) => v.suspend_count = Some(c),
                Err(e) => fail(what::SUSPEND, e, &mut v),
            }
        }
        out.push(v);
    }
    Ok(out)
}

/// `f` on a thread of its own, waited for at most `wait`; None past it (the thread is left to end
/// by itself: the process ends once the document is out).
fn within<T: Send + 'static>(wait: Duration, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(wait).ok()
}

/// BitLocker's records as this token may read them: WMI on a thread of its own (COM there), the
/// metadata only (`read_meta`), within `META_WAIT`.
pub fn read_wmi() -> MetaRead {
    let system = crate::fve::system_letter().unwrap_or_default();
    within(META_WAIT, move || match crate::wmi::Bitlocker::connect() {
        Err(code) => MetaRead::Failed(code),
        Ok(b) => match read_meta(&b, &system) {
            Ok(v) => MetaRead::Read(v),
            Err(code) => MetaRead::Failed(code),
        },
    })
    .unwrap_or(MetaRead::NoAnswer)
}

/// How long BitLocker gets to make a suspend or resume and read the volume again; past it the
/// answer is `no_answer` (whether it changed is not known).
pub const CHANGE_WAIT: Duration = Duration::from_secs(60);

/// Which change `suspend` and `resume` ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Suspend,
    Resume,
}

/// A change made (`fve::suspend` / `fve::resume`, the window's helper's own), None past
/// `CHANGE_WAIT`.
pub type SwitchFn = Box<dyn Fn(Change) -> Option<Result<crate::fve::After, crate::fve::Refusal>>>;

/// The change in this process with this token (asked only when it is elevated): BitLocker's
/// records on a thread of their own (COM there), the Windows volume from the Windows folder, then
/// the window's helper's own function over `wmi::Bitlocker`'s `Switch` calls (no key read linked).
pub fn switch_wmi(c: Change) -> Option<Result<crate::fve::After, crate::fve::Refusal>> {
    within(CHANGE_WAIT, move || {
        let system = crate::fve::system_letter().unwrap_or_default();
        let b = crate::wmi::Bitlocker::connect().map_err(crate::fve::Refusal::Read)?;
        match c {
            Change::Suspend => crate::fve::suspend(&b, &system),
            Change::Resume => crate::fve::resume(&b, &system),
        }
    })
}

/// An output file written whole or not at all (path, bytes, may replace, protected folders).
pub type WriteFn = Box<core::Writer>;

/// What `status` reads from the outside world: the real ones in `main`, fakes in the tests.
pub struct Services {
    /// Every volume and the shell's state of each (`volumes::read_with`, the shell asked only when
    /// `shell_allowed`, within `VOLUMES_WAIT`; None:
    /// no answer in time).
    pub volumes: Box<dyn Fn() -> Option<Result<Vec<Volume>, String>>>,
    /// BitLocker's records (`read_wmi`).
    pub meta: Box<dyn Fn() -> MetaRead>,
    /// A suspend or resume (`switch_wmi`), called only when `elevated` is `Some(true)`.
    pub switch: SwitchFn,
    /// The BitLocker Management events (`events::read`).
    pub events: Box<dyn Fn() -> Result<Vec<BackupEvent>, ReadError>>,
    /// The linked Microsoft accounts and the joins (`accounts::read`).
    pub accounts: Box<dyn Fn() -> Accounts>,
    /// This PC's name and its firmware's maker, model and serial.
    pub pc: Box<dyn Fn() -> (String, SystemInfo)>,
    /// `--out`: the file written whole or not at all (`cli_guard::write_output`).
    pub write: WriteFn,
    /// What is at a path now (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> Probe>,
    /// The app's own folders (`folders`), which nothing is written into.
    pub own: Vec<PathBuf>,
    /// Whether the companion's token is elevated (`cli_guard::elevation`); None: unreadable.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are protected: unless the token
    /// clearly says it is not elevated.
    pub protect_system: bool,
    /// The servers this logon session has a drive letter mapped to (`cli_guard::session_servers`),
    /// for an `--out` on a share.
    pub connected: Box<dyn Fn() -> Vec<String>>,
}

impl Services {
    pub fn real() -> Services {
        Services {
            // The shell is asked for each volume's state only when this user's local app data
            // folder (where it keeps, and makes, its caches) is a folder on this PC.
            volumes: Box::new(|| within(VOLUMES_WAIT, || crate::volumes::read_with(shell_allowed(&crate::host::local_app_data_unverified)))),
            meta: Box::new(read_wmi),
            switch: Box::new(switch_wmi),
            events: Box::new(crate::events::read),
            accounts: Box::new(crate::accounts::read),
            pc: Box::new(|| (crate::host::computer_name(), crate::smbios::read().unwrap_or_default())),
            write: Box::new(guard::write_output),
            probe: Box::new(guard::probe),
            own: folders(),
            elevated: guard::elevation(),
            protect_system: guard::elevation() != Some(false),
            connected: Box::new(guard::session_servers),
        }
    }
}

/// VibeKey remembers no places: a share is known only by a drive letter mapped to its server.
impl Places for Services {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        (self.connected)()
    }
}

/// The app's own folders, which `--out` never writes into: the profile's
/// (`host::paths_unverified`: fetched without Windows checking that they are there, so a profile
/// redirected to a share is never contacted; `own_off_pc` judges the text), or a dev home's in a
/// dev-hooks build with VIBEKEY_DEV_HOME set, as the window's `main` takes it; and a portable
/// copy's beside the exe (`portable::paths`), decided without `portable::detect`, which writes a
/// probe file there. The companion reads none of them.
pub fn folders() -> Vec<PathBuf> {
    #[allow(unused_mut)]
    let mut p = crate::host::paths_unverified();
    // Live checks only: a dev home stands in for the profile's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(home) = std::env::var_os("VIBEKEY_DEV_HOME").map(PathBuf::from) {
        p = crate::host::Paths { config: home.join("config"), local_data: home.join("local") };
    }
    let mut own = vec![p.config, p.local_data];
    if let Some(dir) = std::env::current_exe().ok().as_deref().and_then(Path::parent) {
        let q = crate::portable::paths(dir);
        own.extend([q.config, q.local_data]);
    }
    own
}

// ---------- folders off this PC (a profile kept on a server) ----------

/// The word a volume's `state_reason` gives when the shell was not asked for its state
/// (`volumes::read_with(false)`): this user's local app data folder is not a folder on this PC.
pub const PROFILE_OFF_PC: &str = crate::volumes::PROFILE_OFF_PC;

/// The guard's walk of one folder (`walk`: from the drive down, each step looked at as itself, a
/// junction judged by its target, nothing followed, any error but "not found" a refusal), and
/// whether it ends on a folder that is there.
fn walk_folder(c: &Checked) -> Result<bool, guard::WalkRefusal> {
    guard::walk(c, guard::WalkRules { junctions: true, ..guard::WalkRules::default() }).map(|w| w.is_folder())
}

/// Whether `p` is on this PC: its text passes the path rule with no server known, and `walk`
/// judges every step local (or finds one not there: nothing past it can be reached; its text still
/// protects it). A share, a mapped network drive, a link, a device, an odd name or a step that
/// cannot be looked at is off this PC, and the folder is then never opened.
fn on_pc_by(p: &Path, walk: &dyn Fn(&Checked) -> Result<bool, guard::WalkRefusal>) -> bool {
    let Ok(c) = guard::check_path(p, Path::new(""), &guard::NoPlaces) else { return false };
    matches!(walk(&c), Ok(_) | Err(guard::WalkRefusal::Missing { .. }))
}

/// Whether the shell may be asked for the volumes' BitLocker state: the local app data folder
/// `fetch` names (`host::local_app_data_unverified`: nothing opened to name it) is a folder that is
/// there on this PC (`on_pc_by`, and it exists: Windows makes the shell's cache folders under it
/// otherwise).
pub fn shell_allowed(fetch: &dyn Fn() -> Option<PathBuf>) -> bool {
    shell_allowed_by(fetch, &walk_folder)
}

fn shell_allowed_by(fetch: &dyn Fn() -> Option<PathBuf>, walk: &dyn Fn(&Checked) -> Result<bool, guard::WalkRefusal>) -> bool {
    let Some(p) = fetch() else { return false };
    let Ok(c) = guard::check_path(&p, Path::new(""), &guard::NoPlaces) else { return false };
    matches!(walk(&c), Ok(true))
}

/// The own folders split: on this PC (protected by the guard, which opens them) and not (compared
/// by text only, `off_pc_refusal`).
fn own_off_pc(own: &[PathBuf]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    own.iter().cloned().partition(|p| on_pc_by(p, &walk_folder))
}

/// A path's text for comparing with a folder off this PC, nothing opened: absolute and verbatim
/// (`cli_guard::verbatim`, text), the verbatim prefix taken off (`\\?\UNC\srv` is `\\srv`), a drive
/// letter that `table` maps to a share written as that share (`\Device\LanmanRedirector\;Z:…\srv\
/// share`, the newer `\Device\Mup\;LanmanRedirector\;Z:…\srv\share`, `\??\UNC\srv\share` for a
/// `subst` onto one) and a `subst` onto a local path followed (at most four times), then lower
/// case with no trailing separator.
fn share_key(p: &Path, table: &dyn Fn(u16) -> Option<Vec<u16>>) -> String {
    use std::os::windows::ffi::OsStrExt;
    let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let starts = |v: &[u16], pre: &str| v.len() >= pre.len() && String::from_utf16_lossy(&v[..pre.encode_utf16().count()]).eq_ignore_ascii_case(pre);
    let mut v: Vec<u16> = guard::verbatim(p, Path::new("")).as_os_str().encode_wide().collect();
    for _ in 0..4 {
        if starts(&v, r"\\?\UNC\") {
            v = [w(r"\\"), v[8..].to_vec()].concat();
        } else if starts(&v, r"\\?\") {
            v = v[4..].to_vec();
        }
        let letter = v.len() >= 2 && v[1] == u16::from(b':') && v[0] < 128 && (v[0] as u8).is_ascii_alphabetic();
        let Some(target) = letter.then(|| table(v[0])).flatten() else { break };
        let rest = v[2..].to_vec();
        if starts(&target, r"\??\UNC\") {
            v = [w(r"\\"), target[8..].to_vec(), rest].concat();
            break;
        }
        if starts(&target, r"\??\") {
            v = [target[4..].to_vec(), rest].concat();
            continue;
        }
        // A redirector's name for the drive: the share follows its `\;X:<id>` part.
        let t = String::from_utf16_lossy(&target);
        if let Some(at) = t.rfind(r"\;").and_then(|i| t[i + 2..].find('\\').map(|j| i + 2 + j + 1)) {
            v = [w(r"\\"), w(&t[at..]), rest].concat();
        }
        break;
    }
    String::from_utf16_lossy(&v).to_lowercase().trim_end_matches('\\').to_string()
}

/// `path` is one of `folders` or inside one, by text only (`share_key`, whole parts).
fn inside_by_share(path: &Path, folders: &[PathBuf], table: &dyn Fn(u16) -> Option<Vec<u16>>) -> bool {
    let k = share_key(path, table);
    folders.iter().map(|f| share_key(f, table)).any(|f| !f.is_empty() && (k == f || k.strip_prefix(&f).is_some_and(|r| r.starts_with('\\'))))
}

/// The refusal of an `--out` inside an own folder that is not on this PC (`own_off_pc`), by its
/// text alone (case-blind, whole parts, a mapped letter through its share from `table`: Windows'
/// drive table, read locally), in core's shape (`own_folder`), before core runs: so a session
/// connected to that server can never replace the window's files there. None: core judges the line
/// as always.
fn off_pc_refusal(args: &[OsString], s: &Services, off_pc: &[PathBuf], table: &dyn Fn(u16) -> Option<Vec<u16>>) -> Option<(String, i32)> {
    if off_pc.is_empty() {
        return None;
    }
    let p = core::parse(&APP, args).ok()?;
    let v = p.text("--out")?;
    let cwd = std::env::current_dir().unwrap_or_default();
    let c = guard::check_path(Path::new(v), &cwd, s).ok()?;
    inside_by_share(c.as_path(), off_pc, table).then(|| (core::render::<()>(&APP, s.elevated, Some(p.name()), None, Some(&core::file_refusal(&APP, "--out", &[".json"], Path::new(v), guard::Refusal::OwnFolder))), 1))
}

// ---------- the command line, typed ----------

/// A volume argument, judged by its text alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pick {
    /// A drive letter, upper case.
    Letter(u8),
    /// A volume id, lower case with its last backslash (`\\?\volume{…}\`).
    Id(String),
}

/// A command line that makes sense: the volumes asked for (as typed, and as picks), `--private`,
/// `--limit`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub volumes: Vec<(String, Pick)>,
    pub private: bool,
    pub limit: usize,
}

/// A volume argument as a pick: `C`, `C:`, `C:\` (any case), or a volume id with or without its
/// last backslash. None for anything else.
pub fn pick(s: &str) -> Option<Pick> {
    let b = s.as_bytes();
    let letter = |c: u8| c.is_ascii_alphabetic().then(|| Pick::Letter(c.to_ascii_uppercase()));
    match b {
        [c] | [c, b':'] | [c, b':', b'\\'] => letter(*c),
        _ => {
            let id = if s.ends_with('\\') { s.to_string() } else { format!("{s}\\") };
            crate::bitlocker::valid_volume_path(&id).then(|| Pick::Id(id.to_ascii_lowercase()))
        }
    }
}

/// A parsed line as VibeKey's own: each volume argument judged by its text before anything is
/// read (F13: it only ever picks from the list).
pub fn line(p: &core::Parsed) -> Result<Line, Usage> {
    if p.name() == SUSPEND.name || p.name() == RESUME.name {
        return Ok(Line { volumes: Vec::new(), private: p.flag("--private"), limit: LIMIT as usize });
    }
    if p.name() != STATUS.name {
        return Ok(Line { volumes: Vec::new(), private: false, limit: LIMIT as usize });
    }
    let mut volumes: Vec<(String, Pick)> = Vec::new();
    for k in 0..p.args.len() {
        let text = p.arg_str(k)?.unwrap_or_default();
        let Some(pk) = pick(text) else {
            return Err(core::usage(&APP, Some(STATUS.name), "A volume is a drive letter such as C: or a volume id as status --private gives it.", Some(p.args[k].as_os_str())));
        };
        if !volumes.iter().any(|(_, x)| *x == pk) {
            volumes.push((text.to_string(), pk));
        }
    }
    let limit = usize::try_from(p.number("--limit").unwrap_or(LIMIT)).unwrap_or(usize::MAX);
    Ok(Line { volumes, private: p.flag("--private"), limit })
}

/// The arguments after the exe's name: the table's parser, then `line`.
pub fn parse(args: &[OsString]) -> Result<Line, Usage> {
    line(&core::parse(&APP, args)?)
}

// ---------- running ----------

/// The whole run with the real stdout (`cli_core::run`: the panic hook first, then the services,
/// then the document printed once) and its exit code back, for `main`.
pub fn run(args: &[OsString], services: impl FnOnce() -> Services) -> i32 {
    let code = core::run(&APP, services, |s| execute(args, s));
    // Live checks only: stay a moment, so a late panic asked for (VIBEKEY_DEV_PANIC=late) comes
    // while the process lives. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if std::env::var("VIBEKEY_DEV_PANIC").as_deref() == Ok("late") {
        std::thread::sleep(Duration::from_millis(800));
    }
    code
}

/// The document a panic answers with (`cli_core::panic_doc`).
pub fn panic_doc(command: Option<&str>, at: Option<String>) -> String {
    core::panic_doc(&APP, command, at)
}

/// The document and the exit code for a command line (`cli_core::execute`): 0 did everything
/// asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], s: &Services) -> (String, i32) {
    let write: &core::Writer = &*s.write;
    // An own folder that is not on this PC (a profile kept on a server) is never opened: left out
    // of the folders the guard opens to protect, and an `--out` inside it refused by its text.
    let (here, off_pc) = own_off_pc(&s.own);
    if let Some(refused) = off_pc_refusal(args, s, &off_pc, &crate::host::dos_target) {
        return refused;
    }
    let world = core::World { places: s, probe: &*s.probe, write, protected: Protected::new(here, s.protect_system), elevated: s.elevated, cwd: std::env::current_dir().unwrap_or_default() };
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer (pe.rs). Never in a shipped
        // build.
        #[cfg(feature = "dev-hooks")]
        match std::env::var("VIBEKEY_DEV_PANIC").as_deref() {
            Ok("late") => {
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(200));
                    panic!("a late panic asked for by VIBEKEY_DEV_PANIC");
                });
            }
            Ok("twice") => {
                for _ in 0..2 {
                    std::thread::spawn(|| panic!("one of two panics asked for by VIBEKEY_DEV_PANIC"));
                }
                std::thread::sleep(Duration::from_secs(3));
            }
            Ok(_) => panic!("a panic asked for by VIBEKEY_DEV_PANIC"),
            Err(_) => {}
        }
        line(p)
    };
    core::execute(&APP, args, &world, prepare, |l: Line, call: &Call| match call.parsed().name() {
        "status" => status(&l, s),
        "suspend" => switch(&l, s, Change::Suspend),
        "resume" => switch(&l, s, Change::Resume),
        // `cli_core` answers help and version itself.
        _ => Outcome { result: None, error: None },
    })
}

// ---------- status ----------

/// One row as the window shows it: a volume the shell lists with a mount point, or one only
/// BitLocker's records know; its state merged as the window merges it (`controller::entries`).
struct Row<'a> {
    id: String,
    mounts: Vec<String>,
    letter: Option<String>,
    label: String,
    fs: String,
    size: Option<u64>,
    removable: bool,
    media: bool,
    system: bool,
    shell: Shell,
    info: Option<&'a VolumeInfo>,
}

/// The window's rows (`controller::App::entries`): volumes with a mount point, their state merged
/// by the rules the window uses (`bitlocker::merged`, shared); then the volumes only BitLocker's
/// records list.
fn rows<'a>(volumes: &[Volume], infos: &'a [VolumeInfo]) -> Vec<Row<'a>> {
    let mut out: Vec<Row> = volumes
        .iter()
        .filter(|v| !v.mounts.is_empty())
        .map(|v| {
            let info = infos.iter().find(|i| i.device == v.id);
            let shell = crate::bitlocker::merged(&v.shell, info);
            Row { id: v.id.clone(), mounts: v.mounts.clone(), letter: v.letter(), label: v.label.clone(), fs: v.fs.clone(), size: v.size, removable: v.removable(), media: v.media, system: v.system, shell, info }
        })
        .collect();
    for i in infos {
        if out.iter().any(|r| r.id == i.device) {
            continue;
        }
        let shown = volumes.iter().find(|v| v.id == i.device);
        let letter = (!i.letter.is_empty()).then(|| i.letter.clone());
        out.push(Row {
            id: i.device.clone(),
            mounts: letter.iter().map(|l| format!("{l}\\")).collect(),
            letter,
            label: shown.map(|v| v.label.clone()).unwrap_or_default(),
            fs: shown.map(|v| v.fs.clone()).unwrap_or_default(),
            size: shown.and_then(|v| v.size),
            removable: shown.is_some_and(Volume::removable),
            media: true,
            system: i.os,
            shell: crate::bitlocker::wmi_state(i),
            info: Some(i),
        });
    }
    out
}

fn state_word(r: &Row, no_bl: bool) -> &'static str {
    if !r.media {
        return "no_disk";
    }
    if no_bl {
        return "no_bitlocker";
    }
    match r.shell {
        Shell::On => "protected",
        Shell::Off => "not_encrypted",
        Shell::Encrypting => "encrypting",
        Shell::Decrypting => "decrypting",
        Shell::Suspended => "suspended",
        Shell::Locked => "locked",
        Shell::NotEncryptable => "not_encryptable",
        Shell::Waiting => "waiting",
        Shell::None | Shell::Empty => "no_state",
        Shell::Missing => "no_bitlocker",
        Shell::Unknown(_) | Shell::Unreadable(_) => "unknown",
    }
}

fn encrypted(r: &Row) -> bool {
    r.shell.encrypted() || r.info.is_some_and(|i| crate::bitlocker::wmi_state(i).encrypted())
}

fn conversion_word(c: u32) -> &'static str {
    match c {
        0 => "fully_decrypted",
        1 => "fully_encrypted",
        2 => "encrypting",
        3 => "decrypting",
        4 => "encryption_paused",
        5 => "decryption_paused",
        _ => "unknown",
    }
}

fn status_word(i: &VolumeInfo) -> Option<&'static str> {
    Some(match i.protection? {
        1 => "on",
        0 if i.waiting() => "waiting",
        0 => match i.conversion {
            Some(1) => "suspended",
            Some(2 | 4) => "off_until_encrypted",
            Some(3 | 5) => "off_decrypting",
            _ => "off",
        },
        2 => "locked",
        _ => "unknown",
    })
}

fn lock_word(l: u32) -> &'static str {
    match l {
        0 => "unlocked",
        1 => "locked",
        _ => "unknown",
    }
}

fn method_word(m: i32) -> &'static str {
    match m {
        0 => "none",
        1 => "aes_cbc_128_diffuser",
        2 => "aes_cbc_256_diffuser",
        3 => "aes_cbc_128",
        4 => "aes_cbc_256",
        5 => "hardware",
        6 => "xts_aes_128",
        7 => "xts_aes_256",
        _ => "unknown",
    }
}

fn type_word(k: u32) -> &'static str {
    match k {
        0 => "unknown",
        1 => "tpm",
        2 => "startup_key",
        3 => "recovery_password",
        4 => "tpm_pin",
        5 => "tpm_startup_key",
        6 => "tpm_pin_startup_key",
        7 => "public_key",
        8 => "password",
        9 => "tpm_certificate",
        10 => "ad_account",
        _ => "other",
    }
}

fn what_word(w: u8) -> &'static str {
    use crate::fve::what;
    match w {
        what::CONVERSION => "conversion",
        what::PROTECTION => "protection",
        what::LOCK => "lock",
        what::METHOD => "method",
        what::SUSPEND => "suspend_count",
        what::PROTECTORS => "protectors",
        _ => "protector_type",
    }
}

fn dest_word(d: Dest) -> &'static str {
    match d {
        Dest::Entra => "entra",
        Dest::Ad => "ad",
        Dest::Msa => "msa",
    }
}

/// An HRESULT in hex, as Windows' documentation writes it.
fn hex(code: u32) -> String {
    format!("0x{code:08X}")
}

/// Refs handed out in order of first sight within one answer (`v1`, `k1`): never made from the
/// value they stand for (F11).
struct Refs {
    prefix: &'static str,
    seen: Vec<String>,
}

impl Refs {
    fn new(prefix: &'static str) -> Refs {
        Refs { prefix, seen: Vec::new() }
    }

    fn of(&mut self, id: &str) -> String {
        let key = id.to_ascii_uppercase();
        let n = match self.seen.iter().position(|s| *s == key) {
            Some(n) => n,
            None => {
                self.seen.push(key);
                self.seen.len() - 1
            }
        };
        format!("{}{}", self.prefix, n + 1)
    }
}

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$(($k.to_string(), J::from($v))),*]) };
}

/// How BitLocker's records answered for a volume: a word, and the code for `unreadable`.
fn protection_state(meta: &MetaRead, r: &Row) -> (&'static str, Option<u32>) {
    match meta {
        MetaRead::Read(_) if r.info.is_some() => ("read", None),
        MetaRead::Read(_) => ("not_listed", None),
        MetaRead::Failed(c) if ACCESS_DENIED.contains(c) => ("needs_admin", None),
        MetaRead::Failed(crate::wmi::WBEM_E_INVALID_NAMESPACE) => ("no_bitlocker", None),
        MetaRead::Failed(c) => ("unreadable", Some(*c)),
        MetaRead::NoAnswer => ("no_answer", None),
    }
}

/// The protection object of a volume BitLocker's records answered for.
fn protection(i: &VolumeInfo, private: bool, keys: &mut Refs) -> J {
    use crate::fve::what;
    let protectors: Vec<J> = i
        .protectors
        .iter()
        .map(|p| {
            let mut o = obj! { "key_ref" => keys.of(&p.id) };
            if private {
                o.set("key_id", p.id.as_str());
            }
            o.set("type", p.kind.map(type_word));
            o.set("type_code", p.kind);
            o
        })
        .collect();
    let read = !i.failures.iter().any(|f| f.what == what::PROTECTORS || f.what == what::TYPE);
    let failures: Vec<J> = i.failures.iter().map(|f| obj! { "what" => what_word(f.what), "code" => f.code, "code_hex" => hex(f.code) }).collect();
    obj! {
        "status" => status_word(i),
        "conversion" => i.conversion.map(conversion_word),
        "percent" => i.percent,
        "used_space_only" => i.flags.map(|f| f & 1 != 0),
        "lock" => i.lock.map(lock_word),
        "method" => i.method.map(method_word),
        "method_code" => i.method.map(i64::from),
        "hardware" => (!i.hardware.is_empty()).then(|| i.hardware.clone()),
        "suspend_count" => i.suspend_count,
        "protectors" => protectors,
        "recovery_password" => read.then(|| i.recovery_ids().next().is_some()),
        "failures" => failures,
    }
}

/// A local date (`2026-03-14`) for the summary, from Unix seconds.
fn day(t: i64) -> String {
    core::rfc3339(t).map(|s| s[..10].to_string()).unwrap_or_else(|| "an unknown date".into())
}

fn dest_words(d: Dest) -> &'static str {
    match d {
        Dest::Entra => "a work account (Entra ID)",
        Dest::Ad => "Active Directory",
        Dest::Msa => "a Microsoft account",
    }
}

/// What the summary says of one volume: its state, its backup and its recovery password, in
/// VibeKey's own words, numbers and drive letters only (no label, account or organisation name:
/// outside text never goes into VibeKey's sentence).
struct Said<'a> {
    letter: Option<&'a str>,
    system: bool,
    state: &'static str,
    encrypted: bool,
    evidence: Known,
    backed: Option<(Dest, i64)>,
    older: Option<bool>,
    failed_after: Option<Dest>,
    protection_state: &'static str,
    recovery_password: Option<bool>,
}

fn phrase(state: &str) -> &'static str {
    match state {
        "protected" => "is encrypted and protected",
        "suspended" => "is encrypted, but its protection is suspended",
        "waiting" => "is encrypted but not protected yet (device encryption is waiting to be finished, so anyone with the disk can read it)",
        "not_encrypted" => "is not encrypted",
        "encrypting" => "is being encrypted",
        "decrypting" => "is being decrypted",
        "locked" => "is encrypted and locked",
        "not_encryptable" => "cannot be encrypted by BitLocker",
        "no_state" => "has no BitLocker state",
        "no_disk" => "has no disk in it",
        "no_bitlocker" => "cannot be encrypted on this Windows",
        _ => "is in a state VibeKey could not read",
    }
}

fn summary(listed: usize, encrypted_n: usize, no_bl: bool, focus: Option<&Said>) -> String {
    let mut out = Vec::new();
    if no_bl {
        out.push("Windows shows no BitLocker state for any disk: this Windows cannot encrypt.".to_string());
    }
    out.push(match (listed, encrypted_n) {
        (0, _) => "No volume to show.".to_string(),
        (1, 1) => "1 volume, encrypted.".to_string(),
        (1, _) => "1 volume, not encrypted.".to_string(),
        (n, e) => format!("{n} volumes, {e} of them encrypted."),
    });
    let Some(f) = focus else { return out.join(" ") };
    let name = match (f.letter, f.system) {
        (Some(l), true) => format!("{l} (the Windows volume)"),
        (Some(l), false) => l.to_string(),
        (None, true) => "The Windows volume".to_string(),
        (None, false) => "A volume without a drive letter".to_string(),
    };
    out.push(format!("{name} {}.", phrase(f.state)));
    if f.encrypted {
        match (f.evidence, f.backed) {
            (Known::Read, Some((d, t))) => {
                out.push(format!("Its key was last backed up to {} on {}.", dest_words(d), day(t)));
                if f.older == Some(true) {
                    out.push("That key is no longer among its recovery passwords: the backup is of an older key.".into());
                }
            }
            (Known::Read, None) => out.push("Windows shows no backup of its key.".into()),
            (Known::Refused, _) => out.push("Whether its key was backed up needs administrator rights to read.".into()),
            _ => out.push("Whether its key was backed up could not be read.".into()),
        }
        if let Some(d) = f.failed_after {
            out.push(format!("A later backup to {} failed.", dest_words(d)));
        }
        match (f.protection_state, f.recovery_password) {
            (_, Some(true)) => out.push("It has a recovery password.".into()),
            (_, Some(false)) => out.push("It has no recovery password.".into()),
            ("needs_admin", None) => out.push("Its protectors need administrator rights to read.".into()),
            _ => {}
        }
    }
    out.join(" ")
}

/// `status`: every volume (or the ones asked for), its state, its protection as this token may
/// read it, its backup, and the accounts the key could be in.
fn status(l: &Line, s: &Services) -> Outcome<J> {
    // BitLocker's records first, on their own thread (WMI's process-wide COM security is set there
    // before the shell's reads start any COM of their own).
    let meta = (s.meta)();
    let volumes = match (s.volumes)() {
        Some(Ok(v)) => v,
        Some(Err(why)) => return Outcome::fail(Failure::new("io", "Windows could not list the volumes.").with_detail(why)),
        None => return Outcome::fail(Failure::new("io", "Windows did not list the volumes in time.").with_state("no_answer")),
    };
    let infos: &[VolumeInfo] = match &meta {
        MetaRead::Read(v) => v,
        _ => &[],
    };
    let all = rows(&volumes, infos);
    // Volume arguments pick from this list only, by its own text (F13).
    let mut chosen: Vec<&Row> = Vec::new();
    let mut missing: Vec<&str> = Vec::new();
    for (typed, pk) in &l.volumes {
        let found: Vec<&Row> = all
            .iter()
            .filter(|r| match pk {
                Pick::Letter(c) => r.letter.as_deref().is_some_and(|x| x.as_bytes()[0] == *c) || r.mounts.iter().any(|m| m.len() == 3 && m.as_bytes()[0].to_ascii_uppercase() == *c && m.ends_with(":\\")),
                Pick::Id(id) => r.id.eq_ignore_ascii_case(id),
            })
            .collect();
        if found.is_empty() {
            missing.push(typed);
        }
        for r in found {
            if !chosen.iter().any(|c| c.id == r.id) {
                chosen.push(r);
            }
        }
    }
    if !missing.is_empty() {
        let f = Failure::new("not_found", "No volume on this PC has that drive letter or id.").with_value(std::ffi::OsStr::new(missing[0]));
        return Outcome::fail(f.with_items(missing.iter().map(|m| J::from(*m)).collect()));
    }
    let listed: Vec<&Row> = if l.volumes.is_empty() { all.iter().collect() } else { all.iter().filter(|r| chosen.iter().any(|c| c.id == r.id)).collect() };
    let events = (s.events)();
    let accounts = (s.accounts)();
    let (pc_name, sys) = (s.pc)();
    let (events, known) = match events {
        Ok(e) => (e, Known::Read),
        Err(ReadError::NoLog) => (Vec::new(), Known::Read),
        Err(ReadError::Refused) => (Vec::new(), Known::Refused),
        Err(ReadError::Failed(_)) => (Vec::new(), Known::Failed),
    };
    let no_bl = crate::bitlocker::no_bitlocker(&volumes, infos);
    let mut vols = Refs::new("v");
    let mut keys = Refs::new("k");
    let mut said: Vec<Said> = Vec::new();
    let mut items: Vec<J> = Vec::new();
    let mut masked = false;
    for r in listed.iter().take(l.limit) {
        let state = state_word(r, no_bl);
        let enc = encrypted(r) && r.media;
        let (pstate, pcode) = protection_state(&meta, r);
        let mut v = obj! { "ref" => vols.of(&r.id) };
        if l.private {
            v.set("id", r.id.as_str());
        }
        let mounts: Vec<(String, bool)> = r.mounts.iter().map(|m| shown_mount(m, l.private)).collect();
        masked |= mounts.iter().any(|m| m.1);
        v.set("mounts", J::Arr(mounts.into_iter().map(|m| J::from(m.0)).collect()));
        v.set("letter", r.letter.clone());
        v.set("label", r.label.as_str());
        v.set("file_system", (!r.fs.is_empty()).then(|| r.fs.clone()));
        v.set("size_bytes", r.size);
        v.set("removable", r.removable);
        v.set("system", r.system);
        v.set("media", r.media);
        v.set("state", state);
        // The shell was not asked (this user's local app data folder is not on this PC): said.
        if matches!(&r.shell, Shell::Unreadable(w) if w == PROFILE_OFF_PC) {
            v.set("state_reason", PROFILE_OFF_PC);
        }
        v.set("encrypted", enc);
        v.set("protection_state", pstate);
        if let Some(c) = pcode {
            v.set("protection_code", c);
            v.set("protection_code_hex", hex(c));
        }
        let read = r.info.filter(|_| pstate == "read");
        v.set("protection", read.map_or(J::Null, |i| protection(i, l.private, &mut keys)));
        // The current recovery passwords' ids, once read without a failure (the window's
        // `recovery_ids`): only then can a backup be called older.
        let current: Option<Vec<String>> = read.filter(|i| !i.failures.iter().any(|f| f.what == crate::fve::what::PROTECTORS || f.what == crate::fve::what::TYPE)).map(|i| i.recovery_ids().map(str::to_string).collect());
        let ev = backup::evidence(&events, known, &r.id, r.letter.as_deref(), current.as_deref());
        let older = ev.backed.as_ref().and_then(|b| (current.is_some() && !b.protector.is_empty()).then_some(b.older));
        if enc {
            let evidence = match known {
                Known::Read => "read",
                Known::Refused => "needs_admin",
                _ => "unreadable",
            };
            let mut b = obj! { "evidence" => evidence };
            b.set("destination", ev.backed.as_ref().map(|x| dest_word(x.dest)));
            b.set("at", ev.backed.as_ref().and_then(|x| core::rfc3339(x.time)));
            let key = ev.backed.as_ref().map(|x| x.protector.as_str()).filter(|p| !p.is_empty());
            b.set("key_ref", key.map(|p| keys.of(p)));
            if l.private {
                b.set("key_id", key);
            }
            b.set("older_key", older);
            b.set(
                "failed_after",
                ev.failed.as_ref().map_or(J::Null, |f| obj! { "destination" => dest_word(f.dest), "at" => core::rfc3339(f.time), "code" => f.error, "code_hex" => f.error.map(hex) }),
            );
            v.set("backup", b);
        } else {
            v.set("backup", J::Null);
        }
        said.push(Said {
            letter: r.letter.as_deref(),
            system: r.system,
            state,
            encrypted: enc,
            evidence: known,
            backed: ev.backed.as_ref().map(|b| (b.dest, b.time)),
            older,
            failed_after: ev.failed.as_ref().map(|f| f.dest),
            protection_state: pstate,
            recovery_password: read.filter(|_| current.is_some()).map(|i| i.recovery_ids().next().is_some()),
        });
        items.push(v);
    }
    let focus = said.iter().find(|x| x.system).or(said.first());
    let encrypted_n = listed.iter().filter(|r| encrypted(r) && r.media).count();
    let summary = summary(listed.len(), encrypted_n, no_bl, focus);
    let hidden = volumes.iter().filter(|v| v.mounts.is_empty() && !all.iter().any(|r| r.id == v.id)).count();
    let any_encrypted = listed.iter().any(|r| encrypted(r) && r.media);
    let linked = accounts.linked.as_ref().ok().filter(|v| !v.is_empty());
    let recovery_page = (any_encrypted && linked.is_some()).then_some(RECOVERY_PAGE);
    let mut pc = obj! { "name" => (!pc_name.is_empty()).then(|| pc_name.clone()), "maker" => (!sys.maker.is_empty()).then(|| sys.maker.clone()), "model" => (!sys.model.is_empty()).then(|| sys.model.clone()) };
    if l.private {
        pc.set("serial", (!sys.serial.is_empty()).then(|| sys.serial.clone()));
    }
    let (accounts, tenant_withheld) = accounts_part(&accounts, l);
    let bitlocker_available = !(no_bl || meta == MetaRead::Failed(crate::wmi::WBEM_E_INVALID_NAMESPACE));
    let mut result = J::result(
        summary,
        vec![
            ("pc", pc),
            ("bitlocker_available", J::from(bitlocker_available)),
            ("volumes", J::Arr(items)),
            ("volumes_total", J::from(listed.len())),
            ("more", J::from(listed.len() > l.limit)),
            ("hidden_volumes", J::from(hidden)),
            ("accounts", accounts),
            ("recovery_page", J::from(recovery_page)),
        ],
    );
    let mut fields = vec!["volumes.id"];
    if masked {
        fields.push("volumes.mounts");
    }
    fields.extend(["protectors.key_id", "backup.key_id", "pc.serial", "accounts.microsoft.domains", "accounts.microsoft.linked", "accounts.work.user"]);
    if tenant_withheld {
        fields.push("accounts.work.tenant");
    }
    result.set("withheld", core::withheld(l.private, &fields));
    Outcome::ok(result)
}

/// `suspend` / `resume` (LOOSEN row 1, Q5): only with a token that is elevated for sure (else
/// `needs_admin`, and the change is never asked for); the window's helper's own function
/// (`fve::suspend` / `fve::resume`: BitLocker's own fresh read first, the Windows volume only, a
/// suspend only with a recovery password protector and for one restart), then the Windows volume
/// read again as `status` reads it. One step, no plan file: nothing on this route rests on a file
/// (a suspend is undone by `resume` or by the next restart; a resume makes the PC safer), and a
/// killed command leaves only BitLocker's own state, which `status` reads and either command can
/// change (F22).
fn switch(l: &Line, s: &Services, c: Change) -> Outcome<J> {
    use crate::fve::Refusal;
    if s.elevated != Some(true) {
        return Outcome::fail(Failure::new("refused", "Suspending or resuming BitLocker needs a shell that is already elevated; this command line never asks for administrator rights, so nothing was changed.").with_state("needs_admin"));
    }
    let after = match (s.switch)(c) {
        None => return Outcome::fail(Failure::new("io", "BitLocker did not answer in time, so whether the protection changed is not known.").with_state("no_answer")),
        Some(Ok(a)) => a,
        Some(Err(r)) => {
            let f = match r {
                Refusal::NoSystemVolume => Failure::new("refused", "BitLocker does not list the Windows volume, so nothing was changed.").with_state("no_windows_volume"),
                Refusal::NotOn => Failure::new("refused", "The Windows volume's protection is not on (already suspended, still encrypting, or not encrypted), so nothing was changed.").with_state("not_on"),
                Refusal::NotSuspended => Failure::new("refused", "The Windows volume's protection is not suspended, so there is nothing to resume.").with_state("not_suspended"),
                Refusal::NoRecoveryPassword => Failure::new("refused", "The Windows volume has no recovery password, so it was not suspended: a restart that asks for one would leave nothing to unlock it with.").with_state("no_recovery_password"),
                Refusal::Read(code) if ACCESS_DENIED.contains(&code) => Failure::new("refused", "BitLocker refused this token, so nothing was changed.").with_state("needs_admin").with_detail(hex(code)),
                Refusal::Read(crate::wmi::WBEM_E_INVALID_NAMESPACE) => Failure::new("refused", "BitLocker's records are not on this Windows, so nothing was changed.").with_state("no_bitlocker"),
                Refusal::Read(code) => Failure::new("io", "BitLocker's state could not be read before the change, so nothing was changed.").with_state("unreadable").with_detail(hex(code)),
                Refusal::Refused(code) => Failure::new("refused", "BitLocker refused the change, so nothing was changed.").with_state("bitlocker_refused").with_detail(hex(code)),
            };
            return Outcome::fail(f);
        }
    };
    // The Windows volume read again as status reads it (its protection, its backup, older_key).
    let again = status(&Line { volumes: Vec::new(), private: l.private, limit: LIMIT_MAX as usize }, s);
    let volume = again.result.as_ref().and_then(|r| r.get("volumes")).and_then(|v| match v {
        J::Arr(rows) => rows.iter().find(|row| row.get("system") == Some(&J::from(true))).cloned(),
        _ => None,
    });
    let withheld = again.result.as_ref().and_then(|r| r.get("withheld")).cloned().unwrap_or(J::Arr(Vec::new()));
    // ProtectionStatus as read right after the change (`fve::After`), of status_values: the volume
    // was fully encrypted with protectors (the engine's own check before it), so 0 is suspended.
    let after_status = after.protection.map(|p| match p {
        1 => "on",
        0 => "suspended",
        2 => "locked",
        _ => "unknown",
    });
    let summary = match (c, after.protection, after.suspend_count) {
        (Change::Suspend, Some(0), Some(n)) => format!("BitLocker on the Windows volume is suspended: until the next restart it opens without the TPM check; protection comes back by itself after {n} restart{}.", if n == 1 { "" } else { "s" }),
        (Change::Suspend, _, _) => "BitLocker on the Windows volume was asked to suspend for one restart; its protection as read again is in after.".to_string(),
        (Change::Resume, Some(1), _) => "BitLocker on the Windows volume is protecting it again.".to_string(),
        (Change::Resume, _, _) => "BitLocker on the Windows volume was asked to resume; its protection as read again is in after.".to_string(),
    };
    let mut result = J::result(summary, vec![("volume", volume.unwrap_or(J::Null)), ("after", obj! { "status" => after_status, "suspend_count" => after.suspend_count })]);
    result.set("withheld", withheld);
    Outcome::ok(result)
}

/// The accounts the key could be in: the Microsoft accounts linked here (a count; with
/// `--private` their mail domains, addresses and account names, each list cut at `--limit`, with
/// the accounts' own `more`), the work account and the domain. Also whether a registered work
/// account's organisation was left out (keys are never backed up to a registered one, so it is
/// beside the point without `--private`, KEY-N-3).
fn accounts_part(a: &Accounts, l: &Line) -> (J, bool) {
    let microsoft = match &a.linked {
        Ok(v) => {
            let mut m = obj! { "read" => true, "count" => v.len() };
            let mut more = false;
            if l.private {
                // A mail domain of one's own is close to the address itself (KEY-N-4).
                let mut domains: Vec<String> = v.iter().filter_map(|x| crate::accounts::email_domain(&x.email)).map(str::to_ascii_lowercase).collect();
                domains.sort();
                domains.dedup();
                let (kept, total, cut) = core::cap_list(domains, l.limit);
                more |= cut;
                m.set("domains", J::Arr(kept.into_iter().map(J::from).collect()));
                m.set("domains_total", total);
                let (kept, total, cut) = core::cap_list(v.clone(), l.limit);
                more |= cut;
                m.set("linked", J::Arr(kept.iter().map(|x| obj! { "email" => x.email.as_str(), "account" => x.user.as_str() }).collect()));
                m.set("linked_total", total);
            }
            m.set("more", more);
            m
        }
        Err(why) => obj! { "read" => false, "count" => J::Null, "more" => false, "detail" => why.as_str() },
    };
    let mut tenant_withheld = false;
    let work = match &a.entra {
        Entra::Joined { tenant, user } => {
            // The organisation's name; where Windows gives none, the joining user's mail domain
            // (the window's `tenant`).
            let t = if tenant.is_empty() { crate::accounts::email_domain(user).map(str::to_string) } else { Some(tenant.clone()) };
            let mut w = obj! { "join" => "joined", "tenant" => t };
            if l.private {
                w.set("user", (!user.is_empty()).then(|| user.clone()));
            }
            w
        }
        Entra::Registered { tenant } if l.private => obj! { "join" => "registered", "tenant" => (!tenant.is_empty()).then(|| tenant.clone()) },
        Entra::Registered { .. } => {
            tenant_withheld = true;
            obj! { "join" => "registered" }
        }
        Entra::None => obj! { "join" => "none", "tenant" => J::Null },
        Entra::Unknown(code) => obj! { "join" => "unknown", "tenant" => J::Null, "code" => code.as_str() },
    };
    let domain = match &a.domain {
        Ok(Some(d)) => obj! { "join" => "joined", "name" => d.as_str() },
        Ok(None) => obj! { "join" => "none", "name" => J::Null },
        Err(why) => obj! { "join" => "unknown", "name" => J::Null, "detail" => why.as_str() },
    };
    (obj! { "microsoft" => microsoft, "work" => work, "domain" => domain }, tenant_withheld)
}

/// What stands for a profile folder's name.
const MASK: &str = "\u{2022}\u{2022}\u{2022}";

/// A mount point as given without `--private`: the profile folder's name in `X:\Users\<name>\...`
/// masked (F10: the account's name; VibePort's rule), Windows' shared profiles kept. True beside it
/// when something was masked (KEY-N-8).
fn shown_mount(p: &str, private: bool) -> (String, bool) {
    let b = p.as_bytes();
    let under = b.len() > 9 && b[0].is_ascii_alphabetic() && p.get(1..9).is_some_and(|x| x.eq_ignore_ascii_case(":\\Users\\"));
    if private || !under {
        return (p.to_string(), false);
    }
    let rest = &p[9..];
    let (name, tail) = rest.split_once('\\').unwrap_or((rest, ""));
    if name.is_empty() || ["public", "default", "default user", "all users"].contains(&name.to_lowercase().as_str()) {
        return (p.to_string(), false);
    }
    let sep = if rest.contains('\\') { "\\" } else { "" };
    (format!("{}{MASK}{sep}{tail}", &p[..9]), true)
}
