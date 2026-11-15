//! Evidence of a key backup: the `Microsoft-Windows-BitLocker/BitLocker Management` event log.
//! The ids and their data fields were read from the BitLocker-API provider's own manifest on
//! Ted's box (`Get-WinEvent -ListProvider Microsoft-Windows-BitLocker-API`, DECISIONS.md):
//!
//! | id | meaning | data |
//! |---|---|---|
//! | 845 | backed up to Entra ID | VolumeMountPoint, ProtectorGUID |
//! | 846 | Entra ID backup failed | VolumeMountPoint, ErrorCode |
//! | 784 | backed up to AD DS | VolumeName, VolumeMountPoint, ProtectorGUID |
//! | 783 | already in AD DS | VolumeName, VolumeMountPoint, ProtectorGUID |
//! | 785 | AD DS backup failed | VolumeName, VolumeMountPoint, ProtectorGUID |
//! | 828, 897 | backed up to a Microsoft account | VolumeName, VolumeMountPoint, ProtectorGUID |
//! | 829, 898 | Microsoft account backup failed | VolumeName, VolumeMountPoint, ErrorCode |
//!
//! The log is read unelevated (`EvtQuery`); when that is refused the helper reads it (`key-read`).
//! Each event is rendered as XML and parsed strictly here; what it says is outside text.

use serde::{Deserialize, Serialize};

/// Where a backup went.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dest {
    Entra,
    Ad,
    Msa,
}

/// One backup event, as read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupEvent {
    pub id: u32,
    /// Unix seconds (UTC).
    pub time: i64,
    pub dest: Dest,
    pub ok: bool,
    /// "C:" (845/846 name the volume only by it).
    pub mount: String,
    /// `\\?\Volume{…}\` where the event names it.
    pub volume: String,
    /// The protector backed up, `{…}` upper-case.
    pub protector: String,
    /// The failure's HRESULT.
    pub error: Option<u32>,
}

/// The event ids VibeKey reads.
pub const IDS: [u32; 9] = [845, 846, 783, 784, 785, 828, 897, 829, 898];

pub const CHANNEL: &str = "Microsoft-Windows-BitLocker/BitLocker Management";

/// At most this many events are kept (the newest).
pub const MAX_EVENTS: usize = 200;

fn kind(id: u32) -> Option<(Dest, bool)> {
    Some(match id {
        845 => (Dest::Entra, true),
        846 => (Dest::Entra, false),
        783 | 784 => (Dest::Ad, true),
        785 => (Dest::Ad, false),
        828 | 897 => (Dest::Msa, true),
        829 | 898 => (Dest::Msa, false),
        _ => return None,
    })
}

/// XML text with its five entities and numeric references resolved; None for anything else
/// (an unknown entity is not ours to guess).
fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let end = after.find(';')?;
        let ent = &after[..end];
        let c = match ent {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let n = if let Some(h) = ent.strip_prefix("#x") { u32::from_str_radix(h, 16).ok()? } else { ent.strip_prefix('#')?.parse().ok()? };
                char::from_u32(n)?
            }
        };
        out.push(c);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// The text of the first element `<tag …>text</tag>` (None if missing or empty-tag).
fn element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}");
    let mut from = 0;
    while let Some(i) = xml[from..].find(&open) {
        let at = from + i + open.len();
        let next = xml[at..].chars().next()?;
        if next == '>' || next == ' ' {
            let gt = at + xml[at..].find('>')?;
            if xml[..gt].ends_with('/') {
                return None;
            }
            let close = format!("</{tag}>");
            let end = gt + 1 + xml[gt + 1..].find(&close)?;
            return Some(&xml[gt + 1..end]);
        }
        from = at;
    }
    None
}

/// An attribute's value in the first `<tag …>`, either quote style.
fn attribute<'a>(xml: &'a str, tag: &str, name: &str) -> Option<&'a str> {
    let i = xml.find(&format!("<{tag} "))?;
    let head = &xml[i..i + xml[i..].find('>')?];
    let key = format!("{name}=");
    let j = head.find(&key)? + key.len();
    let q = head[j..].chars().next()?;
    if q != '\'' && q != '"' {
        return None;
    }
    let v = &head[j + 1..];
    Some(&v[..v.find(q)?])
}

/// Every `<Data Name='N'>V</Data>` (an empty `<Data Name='N'/>` is "").
fn data(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<Data ") {
        rest = &rest[i..];
        let Some(gt) = rest.find('>') else { break };
        let head = &rest[..gt];
        let name = attribute(head_with_close(head).as_str(), "Data", "Name").map(str::to_string);
        if head.ends_with('/') {
            if let Some(n) = name {
                out.push((n, String::new()));
            }
            rest = &rest[gt + 1..];
            continue;
        }
        let Some(end) = rest.find("</Data>") else { break };
        // A `</Data>` before the open tag's `>`: no element, skipped, never sliced (IN-VibeKey-1).
        let Some(inner) = rest.get(gt + 1..end) else {
            rest = &rest[end + 7..];
            continue;
        };
        if let (Some(n), Some(v)) = (name, unescape(inner)) {
            out.push((n, v));
        }
        rest = &rest[end + 7..];
        if out.len() > 32 {
            break;
        }
    }
    out
}

fn head_with_close(head: &str) -> String {
    format!("{head}>")
}

/// "2026-03-14T09:21:44.2960417Z" as Unix seconds.
pub fn parse_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || !s.ends_with('Z') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r)?.parse().ok() };
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    // Days from civil (Howard Hinnant).
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + se)
}

/// A GUID as Windows renders it in event data, upper-cased: `{…}`; None if not one.
fn guid(s: &str) -> Option<String> {
    let u = s.trim().to_ascii_uppercase();
    crate::bitlocker::valid_key_id(&u).then_some(u)
}

/// One rendered event (EvtRender's XML) as a backup event. None for any other event, or one
/// whose fields are not in the shape the manifest gives.
pub fn parse_event(xml: &str) -> Option<BackupEvent> {
    if xml.len() > 64 * 1024 {
        return None;
    }
    let id: u32 = element(xml, "EventID")?.trim().parse().ok()?;
    let (dest, ok) = kind(id)?;
    let time = parse_time(attribute(xml, "TimeCreated", "SystemTime")?)?;
    let fields = data(xml);
    let get = |n: &str| fields.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    let mount = crate::text::clean_max(get("VolumeMountPoint").unwrap_or(""), 64);
    let volume = get("VolumeName").map(str::trim).filter(|v| crate::bitlocker::valid_volume_path(v)).unwrap_or("").to_ascii_lowercase();
    let protector = get("ProtectorGUID").and_then(guid).unwrap_or_default();
    let error = get("ErrorCode").and_then(|e| {
        let e = e.trim();
        if let Some(h) = e.strip_prefix("0x").or_else(|| e.strip_prefix("0X")) { u32::from_str_radix(h, 16).ok() } else { e.parse::<i64>().ok().map(|v| v as u32) }
    });
    if mount.is_empty() && volume.is_empty() {
        return None;
    }
    Some(BackupEvent { id, time, dest, ok, mount, volume, protector, error })
}

/// Newest first, at most `MAX_EVENTS`.
pub fn newest(mut v: Vec<BackupEvent>) -> Vec<BackupEvent> {
    v.sort_by_key(|e| std::cmp::Reverse(e.time));
    v.truncate(MAX_EVENTS);
    v
}

/// The XPath query for the ids.
pub fn query() -> String {
    let ids: Vec<String> = IDS.iter().map(|i| format!("EventID={i}")).collect();
    format!("*[System[({})]]", ids.join(" or "))
}

/// Why the log could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// Access denied: the helper reads it.
    Refused,
    /// The channel is not there (an older Windows): no evidence either way.
    NoLog,
    Failed(u32),
}

/// The backup events on this PC, newest first.
pub fn read() -> Result<Vec<BackupEvent>, ReadError> {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_NO_MORE_ITEMS, GetLastError};
    use windows_sys::Win32::System::EventLog::*;
    struct H(EVT_HANDLE);
    impl Drop for H {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: a handle from EvtQuery/EvtNext, closed once.
                unsafe { EvtClose(self.0) };
            }
        }
    }
    let path = crate::host::wide(CHANNEL);
    let q = crate::host::wide(&query());
    // SAFETY: NUL-terminated strings; the handle is closed by `H`.
    let h = H(unsafe { EvtQuery(0, path.as_ptr(), q.as_ptr(), EvtQueryChannelPath | EvtQueryReverseDirection) });
    if h.0 == 0 {
        let e = unsafe { GetLastError() };
        return Err(match e {
            ERROR_ACCESS_DENIED => ReadError::Refused,
            ERROR_EVT_CHANNEL_NOT_FOUND => ReadError::NoLog,
            e => ReadError::Failed(e),
        });
    }
    let mut out = Vec::new();
    let mut seen = 0usize;
    'outer: loop {
        let mut batch = [0isize; 16];
        let mut n = 0u32;
        // SAFETY: an array of 16 handles; `n` says how many were filled.
        if unsafe { EvtNext(h.0, 16, batch.as_mut_ptr(), 2000, 0, &mut n) } == 0 {
            let e = unsafe { GetLastError() };
            if e == ERROR_NO_MORE_ITEMS {
                break;
            }
            return Err(if e == ERROR_ACCESS_DENIED { ReadError::Refused } else { ReadError::Failed(e) });
        }
        let events: Vec<H> = batch[..n as usize].iter().map(|&e| H(e)).collect();
        for ev in &events {
            seen += 1;
            if let Some(x) = render(ev.0)
                && let Some(b) = parse_event(&x)
            {
                out.push(b);
            }
            if seen >= 4 * MAX_EVENTS {
                break 'outer;
            }
        }
    }
    Ok(newest(out))
}

/// An event as XML (EvtRenderEventXml), at most 64 KiB.
fn render(ev: windows_sys::Win32::System::EventLog::EVT_HANDLE) -> Option<String> {
    use windows_sys::Win32::System::EventLog::{EvtRender, EvtRenderEventXml};
    let mut used = 0u32;
    let mut props = 0u32;
    let mut buf = vec![0u16; 4096];
    for _ in 0..2 {
        // SAFETY: a buffer of `len` bytes; `used` is the bytes needed or written.
        let ok = unsafe { EvtRender(0, ev, EvtRenderEventXml, (buf.len() * 2) as u32, buf.as_mut_ptr().cast(), &mut used, &mut props) } != 0;
        if ok {
            let units = (used as usize / 2).min(buf.len());
            let s = &buf[..units];
            let s = s.strip_suffix(&[0]).unwrap_or(s);
            return Some(String::from_utf16_lossy(s));
        }
        if used as usize > 64 * 1024 || (used as usize) / 2 <= buf.len() {
            return None;
        }
        buf = vec![0u16; used as usize / 2 + 1];
    }
    None
}
