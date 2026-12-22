//! "Where would the customer find the key?": what the BitLocker Management events prove about
//! one volume. Pure.

use crate::events::{BackupEvent, Dest};

/// What the events say about a volume.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    /// The newest successful backup.
    pub backed: Option<Backed>,
    /// The newest failed try after it (or at all, with no success).
    pub failed: Option<Failed>,
    /// Whether the events could be read at all.
    pub known: Known,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backed {
    pub dest: Dest,
    pub time: i64,
    pub protector: String,
    /// Its protector is not among the volume's recovery passwords now (known after Read keys).
    pub older: bool,
    /// The drive's letter, when it is all that ties the backup to this drive: the event names no
    /// volume, the drive is not the Windows one, and the key is not known to be among its own. The
    /// letter may have been another drive's then.
    pub by_letter: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failed {
    pub dest: Dest,
    pub time: i64,
    pub error: Option<u32>,
}

/// Whether the event log answered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Known {
    /// Read: what is there is all there is.
    #[default]
    Read,
    /// Refused without admin and not read by the helper yet: unknown, not "none".
    Refused,
    /// Not read yet ("Checking…").
    Pending,
    /// The read failed (unknown).
    Failed,
}

/// The event is about this volume: by its GUID path where the event names one, else by letter.
pub fn about(e: &BackupEvent, volume_id: &str, letter: Option<&str>) -> bool {
    if !e.volume.is_empty() {
        return e.volume.eq_ignore_ascii_case(volume_id);
    }
    letter.is_some_and(|l| e.mount.trim_end_matches('\\').eq_ignore_ascii_case(l))
}

/// The evidence for one volume (`system`: the one Windows runs from). `current`: its recovery
/// passwords' ids and when they were read (None before). A backup made after that is
/// not called older: its key may be a new one the read could not see.
pub fn evidence(events: &[BackupEvent], known: Known, volume_id: &str, letter: Option<&str>, system: bool, current: Option<(&[String], i64)>) -> Evidence {
    if known != Known::Read {
        return Evidence { known, ..Evidence::default() };
    }
    let mine: Vec<&BackupEvent> = events.iter().filter(|e| about(e, volume_id, letter)).collect();
    // Newest first, ties by id: a total order whatever order the log gave.
    let newest = |ok: bool| mine.iter().filter(|e| e.ok == ok).max_by_key(|e| (e.time, e.id)).copied();
    let backed = newest(true).map(|e| {
        let own = current.is_some_and(|(ids, _)| ids.iter().any(|id| id.eq_ignore_ascii_case(&e.protector)));
        let older = !e.protector.is_empty() && current.is_some_and(|(_, read)| e.time <= read) && !own;
        let by_letter = letter.filter(|_| e.volume.is_empty() && !system && !own && !older).map(str::to_string);
        Backed { dest: e.dest, time: e.time, protector: e.protector.clone(), older, by_letter }
    });
    let failed = newest(false).filter(|f| backed.as_ref().is_none_or(|b| f.time > b.time)).map(|e| Failed { dest: e.dest, time: e.time, error: e.error });
    Evidence { backed, failed, known }
}

/// Where a backup went, in the window's words ("work account firma.no").
pub fn dest_words(dest: Dest, tenant: Option<&str>, domain: Option<&str>) -> String {
    match dest {
        Dest::Entra => match tenant {
            Some(t) if !t.is_empty() => format!("work account {t}"),
            _ => "a work account (Entra ID)".into(),
        },
        Dest::Ad => match domain {
            Some(d) if !d.is_empty() => format!("the domain {d}"),
            _ => "Active Directory".into(),
        },
        Dest::Msa => "a Microsoft account".into(),
    }
}

/// The summary line for an encrypted volume: "Key backed up to: work account
/// firma.no (14.03.2026)" or "No backup Windows can show. …". `date` formats Unix seconds.
pub fn line(ev: &Evidence, tenant: Option<&str>, domain: Option<&str>, date: &dyn Fn(i64) -> String) -> String {
    match ev.known {
        Known::Pending => return "Backup: checking…".into(),
        Known::Refused => return "Backup: Windows' BitLocker events need administrator rights to read (Read keys).".into(),
        Known::Failed => return "Backup: unknown (the BitLocker events could not be read).".into(),
        Known::Read => {}
    }
    let mut s = match &ev.backed {
        Some(b) => {
            let mut s = format!("Key backed up to: {} ({})", dest_words(b.dest, tenant, domain), date(b.time));
            if b.older {
                s.push_str("; the backed-up key is an older one: back up the current key");
            }
            if let Some(l) = &b.by_letter {
                s.push_str(&format!(", for the drive that was {l} on that date. That may be another drive; Read keys can tell"));
            }
            s.push('.');
            s
        }
        None => "No backup Windows can show. If the key is not in a Microsoft account, print the card now.".into(),
    };
    if let Some(f) = &ev.failed {
        let code = f.error.map(|c| format!(", 0x{c:08X}")).unwrap_or_default();
        s.push_str(&format!(" The last backup to {} failed ({}{code}).", dest_words(f.dest, tenant, domain), date(f.time)));
    }
    s
}

/// The short form for the line under the bar: "Key backed up to: no backup Windows can show."
pub fn short(ev: &Evidence, tenant: Option<&str>, domain: Option<&str>, date: &dyn Fn(i64) -> String) -> String {
    match (&ev.known, &ev.backed) {
        (Known::Read, Some(b)) if b.older => format!("Key backed up to: {} ({}), but that is an older key.", dest_words(b.dest, tenant, domain), date(b.time)),
        (Known::Read, Some(b)) => format!("Key backed up to: {} ({}).", dest_words(b.dest, tenant, domain), date(b.time)),
        (Known::Read, None) => "Key backed up to: no backup Windows can show.".into(),
        (Known::Pending, _) => "Key backup: checking…".into(),
        (Known::Failed, _) => "Key backup: unknown (the BitLocker events could not be read).".into(),
        (Known::Refused, _) => "Key backup: unknown without administrator rights.".into(),
    }
}
