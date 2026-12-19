//! What BitLocker's numbers mean, in plain words: the shell property's state (read without
//! admin), and what the elevated helper reads from `Win32_EncryptableVolume` (conversion,
//! protection, lock, method, protectors). Pure: every rule here is unit-tested.
//!
//! The shell property `System.Volume.BitLockerProtection` is undocumented. Its values come from
//! the property's own schema (`IPropertyDescription::GetEnumTypeList`, read on Ted's box by
//! `volumes::tests::the_schema_names_every_value_we_map`) and from what volumes on Ted's
//! machines returned. A value not in the table is "unknown (value N)".

/// The shell property's state of a volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Shell {
    /// 1: encrypted, protection on.
    On,
    /// 2: not encrypted.
    Off,
    /// 3: encryption running.
    Encrypting,
    /// 4: decryption running.
    Decrypting,
    /// 5: encrypted, protection suspended (the key is on the disk in the clear).
    Suspended,
    /// 6: encrypted and locked (a BitLocker To Go stick not unlocked yet).
    Locked,
    /// 7: the schema's "not encryptable".
    NotEncryptable,
    /// 8: device encryption waiting for activation: encrypted with a clear key, no key protectors
    /// (24H2). WMI's numbers say the same with conversion 1, protection 0 and no protectors.
    Waiting,
    /// 0: no BitLocker state (seen on an empty card reader).
    None,
    /// A number not in the table.
    Unknown(u32),
    /// The property has no value on this volume (seen on an empty card reader). When every
    /// volume with a disk in it says so, this Windows has no BitLocker (the controller decides).
    Empty,
    /// Windows does not know the property at all: this Windows has no BitLocker.
    Missing,
    /// The read failed (why, cleaned).
    Unreadable(String),
}

impl Shell {
    pub fn from_value(v: u32) -> Shell {
        match v {
            0 => Shell::None,
            1 => Shell::On,
            2 => Shell::Off,
            3 => Shell::Encrypting,
            4 => Shell::Decrypting,
            5 => Shell::Suspended,
            6 => Shell::Locked,
            7 => Shell::NotEncryptable,
            8 => Shell::Waiting,
            n => Shell::Unknown(n),
        }
    }

    /// The disk holds encrypted data (fully or in part): its key matters.
    pub fn encrypted(&self) -> bool {
        matches!(self, Shell::On | Shell::Suspended | Shell::Locked | Shell::Waiting | Shell::Encrypting | Shell::Decrypting)
    }

    /// The row's line.
    pub fn line(&self) -> String {
        match self {
            Shell::On => "Encrypted, protected".into(),
            Shell::Off => "Not encrypted".into(),
            Shell::Encrypting => "Encrypting".into(),
            Shell::Decrypting => "Decrypting".into(),
            Shell::Suspended => "Encrypted, protection suspended".into(),
            Shell::Locked => "Encrypted, locked: unlock it in Explorer to read it".into(),
            Shell::NotEncryptable => "BitLocker cannot encrypt this volume".into(),
            Shell::Waiting => "Encrypted, but not protected yet: Windows is waiting to finish setting it up (anyone with the disk can read it)".into(),
            Shell::None => "No BitLocker state (value 0)".into(),
            Shell::Unknown(n) => format!("Unknown (value {n})"),
            Shell::Empty => "No BitLocker state".into(),
            Shell::Missing => "This Windows cannot encrypt".into(),
            Shell::Unreadable(why) => format!("Unknown: the state could not be read ({why})"),
        }
    }

    /// The system volume's sentence under the bar: "C: is …".
    pub fn phrase(&self) -> String {
        match self {
            Shell::On => "is encrypted and protected".into(),
            Shell::Off => "is not encrypted".into(),
            Shell::Encrypting => "is being encrypted".into(),
            Shell::Decrypting => "is being decrypted".into(),
            Shell::Suspended => "is encrypted, but its protection is suspended".into(),
            Shell::Locked => "is encrypted and locked".into(),
            Shell::NotEncryptable => "cannot be encrypted by BitLocker".into(),
            Shell::Waiting => "is encrypted, but not protected yet: Windows is waiting to finish setting it up (anyone with the disk can read it)".into(),
            Shell::None => "has no BitLocker state".into(),
            Shell::Unknown(n) => format!("is in a state VibeKey does not know (value {n})"),
            Shell::Empty => "has no BitLocker state".into(),
            Shell::Missing => "cannot be encrypted: this Windows has no BitLocker".into(),
            Shell::Unreadable(why) => format!("is in an unknown state ({why})"),
        }
    }

    /// The row's colour: 1 ok, 2 quiet, 3 warning, 5 unknown (the family's state codes).
    pub fn state(&self) -> i32 {
        match self {
            Shell::On => 1,
            Shell::Suspended | Shell::Waiting => 3,
            Shell::Unknown(_) | Shell::Unreadable(_) => 5,
            _ => 2,
        }
    }

    /// One word for the detail panel's header.
    pub fn word(&self) -> &'static str {
        match self {
            Shell::On => "protected",
            Shell::Off => "not encrypted",
            Shell::Encrypting => "encrypting",
            Shell::Decrypting => "decrypting",
            Shell::Suspended => "suspended",
            Shell::Locked => "locked",
            Shell::NotEncryptable => "not encryptable",
            Shell::Waiting => "not protected yet",
            Shell::None => "no state",
            Shell::Empty => "no state",
            Shell::Missing => "no BitLocker",
            Shell::Unknown(_) | Shell::Unreadable(_) => "unknown",
        }
    }
}

// ---------- the shell's state and BitLocker's records together ----------
//
// The window's rows (`controller::App::entries`) and the command line's (`companion::rows`) both
// go through these three, so the two cannot say different things of one volume.

/// What BitLocker's numbers say of a volume, in the shell's terms (for a volume the shell cannot
/// read).
pub fn wmi_state(i: &crate::fve::VolumeInfo) -> Shell {
    match (i.conversion, i.lock, i.protection) {
        (_, Some(1), _) | (_, _, Some(2)) => Shell::Locked,
        (Some(0), _, _) => Shell::Off,
        (Some(2 | 4), _, _) => Shell::Encrypting,
        (Some(3 | 5), _, _) => Shell::Decrypting,
        (Some(1), _, Some(1)) => Shell::On,
        (Some(1), _, Some(0)) if i.waiting() => Shell::Waiting,
        (Some(1), _, Some(0)) => Shell::Suspended,
        _ => Shell::Unreadable("not read".into()),
    }
}

/// The shell said nothing that can be shown (no value, no property, a failed read).
pub fn shell_silent(s: &Shell) -> bool {
    matches!(s, Shell::Empty | Shell::Missing | Shell::None | Shell::Unreadable(_))
}

/// A volume's state from the shell's and, once read, BitLocker's own: where the shell says
/// nothing (Windows Sandbox answers no value for any volume, encrypted or not), BitLocker's
/// stands in; its "waiting" (a protector list read and empty) wins over the shell's "suspended"
/// (value 5), should the shell ever say 5 for it (unseen).
pub fn merged(shell: &Shell, info: Option<&crate::fve::VolumeInfo>) -> Shell {
    match info {
        Some(i) if shell_silent(shell) => wmi_state(i),
        Some(i) if *shell == Shell::Suspended && i.waiting() => Shell::Waiting,
        _ => shell.clone(),
    }
}

/// No volume shows a BitLocker state (the property is unknown, or no volume with a disk in it
/// has a value), and BitLocker's records have not shown otherwise.
pub fn no_bitlocker(volumes: &[crate::volumes::Volume], infos: &[crate::fve::VolumeInfo]) -> bool {
    let with_media: Vec<&crate::volumes::Volume> = volumes.iter().filter(|v| v.media && !v.mounts.is_empty()).collect();
    infos.is_empty() && !with_media.is_empty() && with_media.iter().all(|v| matches!(v.shell, Shell::Missing | Shell::Empty))
}

// ---------- what the helper reads (Win32_EncryptableVolume) ----------

/// `GetKeyProtectorType`: the protector in plain words.
pub fn protector_words(kind: Option<u32>) -> String {
    match kind {
        Some(0) => "Unknown protector".into(),
        Some(1) => "TPM".into(),
        // Type 2 is also a data drive's automatic unlock key, and a key saved as a .BEK file.
        Some(2) => "External key (startup key, key file or automatic unlock)".into(),
        Some(3) => "Recovery password (48 digits)".into(),
        Some(4) => "TPM and PIN".into(),
        Some(5) => "TPM and startup key".into(),
        Some(6) => "TPM, PIN and startup key".into(),
        Some(7) => "Public key (smart card)".into(),
        Some(8) => "Password".into(),
        Some(9) => "TPM certificate".into(),
        Some(10) => "Active Directory account".into(),
        Some(n) => format!("Unknown protector (type {n})"),
        None => "Protector of an unknown type (not read)".into(),
    }
}

/// The protector type of a recovery password.
pub const RECOVERY_PASSWORD: u32 = 3;

/// `GetEncryptionMethod`: the method, with the drive's own name for hardware encryption.
pub fn method_words(m: Option<i32>, hardware: &str) -> String {
    match m {
        Some(0) => "None".into(),
        Some(1) => "AES-CBC 128 with diffuser".into(),
        Some(2) => "AES-CBC 256 with diffuser".into(),
        Some(3) => "AES-CBC 128".into(),
        Some(4) => "AES-CBC 256".into(),
        Some(5) if hardware.is_empty() => "Hardware encryption (eDrive)".into(),
        Some(5) => format!("Hardware encryption (eDrive: {hardware})"),
        Some(6) => "XTS-AES 128".into(),
        Some(7) => "XTS-AES 256".into(),
        Some(n) => format!("Unknown (value {n})"),
        None => "Not read".into(),
    }
}

/// `GetConversionStatus`: status, percent and the used-space-only flag (EncryptionFlags bit 0).
pub fn conversion_words(status: Option<u32>, percent: Option<u32>, flags: Option<u32>) -> String {
    let p = percent.map(|p| p.min(100));
    let pct = |w: &str| match p {
        Some(p) => format!("{w} {p} %"),
        None => w.to_string(),
    };
    let used = flags.is_some_and(|f| f & 1 != 0);
    match status {
        Some(0) => "Fully decrypted".into(),
        Some(1) if used => "Fully encrypted (used space only)".into(),
        Some(1) => "Fully encrypted".into(),
        Some(2) => pct("Encrypting"),
        Some(3) => pct("Decrypting"),
        Some(4) => pct("Encryption paused at"),
        Some(5) => pct("Decryption paused at"),
        Some(n) => format!("Unknown (value {n})"),
        None => "Not read".into(),
    }
}

/// `GetProtectionStatus` with the conversion: off on a fully encrypted disk is suspended; off
/// while it converts is what BitLocker does until the conversion is done (seen in Windows
/// Sandbox: protection 0 at "encrypting 7 %").
pub fn protection_words(protection: Option<u32>, conversion: Option<u32>) -> String {
    match protection {
        Some(1) => "On".into(),
        Some(0) if conversion == Some(1) => "Suspended".into(),
        Some(0) if matches!(conversion, Some(2 | 4)) => "Off until encryption is done".into(),
        Some(0) if matches!(conversion, Some(3 | 5)) => "Off (decrypting)".into(),
        Some(0) => "Off".into(),
        Some(2) => "Unknown (the volume is locked)".into(),
        Some(n) => format!("Unknown (value {n})"),
        None => "Not read".into(),
    }
}

/// Protection off on a fully encrypted volume with no key protectors at all: device encryption
/// waiting for activation (24H2: a clear key, nothing to resume). Not "suspended".
pub const WAITING_PROTECTION: &str = "Off: no key protectors yet (the disk opens with a clear key)";

/// `GetLockStatus`.
pub fn lock_words(lock: Option<u32>) -> String {
    match lock {
        Some(0) => "Unlocked".into(),
        Some(1) => "Locked".into(),
        Some(n) => format!("Unknown (value {n})"),
        None => "Not read".into(),
    }
}

/// `GetSuspendCount` while protection is suspended: how long it stays so, as Windows says.
pub fn suspend_words(count: Option<u32>) -> String {
    match count {
        Some(0) => "Suspended until protection is resumed by hand".into(),
        Some(1) => "Protection suspended until the next restart".into(),
        Some(n) => format!("Protection suspended for the next {n} restarts"),
        None => "Protection suspended".into(),
    }
}

/// A key protector id as WMI writes it: `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}`, upper-case
/// hex. Anything else is not an id.
pub fn valid_key_id(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() == 38
        && b[0] == b'{'
        && b[37] == b'}'
        && (1..37).all(|i| if matches!(i, 9 | 14 | 19 | 24) { b[i] == b'-' } else { b[i].is_ascii_hexdigit() && !b[i].is_ascii_lowercase() })
}

/// The id as the recovery screen shows it (no braces), split into its first 8 characters (what
/// the screen asks for) and the rest: `("A1B2C3D4", "-1234-…-DEF012345678")`. An id not in the
/// form is ("", id).
pub fn key_id_parts(id: &str) -> (String, String) {
    if valid_key_id(id) { (id[1..9].to_string(), id[9..37].to_string()) } else { (String::new(), id.to_string()) }
}

/// A volume GUID path as Windows writes it: `\\?\Volume{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}\`
/// (VibeKey keeps them lower-case; either case is one).
pub fn valid_volume_path(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    let Some(rest) = l.strip_prefix(r"\\?\volume{") else { return false };
    let b = rest.as_bytes();
    b.len() == 38 && &rest[36..] == r"}\" && (0..36).all(|i| if matches!(i, 8 | 13 | 18 | 23) { b[i] == b'-' } else { b[i].is_ascii_hexdigit() })
}

/// "1.0 TB", "500 GB", "512 MB": decimal units, as Explorer's drive sizes on the box.
pub fn size_text(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["bytes", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 1000.0 && u < UNITS.len() - 1 {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 {
        format!("{bytes} bytes")
    } else if v < 10.0 {
        format!("{v:.1} {}", UNITS[u])
    } else {
        format!("{v:.0} {}", UNITS[u])
    }
}

/// Days since 1970 as (year, month, day): Howard Hinnant's civil-from-days.
pub fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// A date the Norwegian way, "14.03.2026" (the window; the card writes "14 March 2026").
pub fn date_text(unix: i64, utc_offset_s: i64) -> String {
    let (y, m, d) = civil((unix + utc_offset_s).div_euclid(86_400));
    format!("{d:02}.{m:02}.{y:04}")
}
