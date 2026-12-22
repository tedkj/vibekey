//! The helper's jobs over a BitLocker layer (`Fve`): the real one is WMI (`wmi::Bitlocker`), the
//! tests' is `Fake`. What is read travels to the app as `VolumeInfo` (metadata, JSON, no secret)
//! and one `KeyPassword` per recovery password (helper.rs's wire).

use crate::secret::Secret;
use serde::{Deserialize, Serialize};

pub const MAX_VOLUMES: usize = 64;
pub const MAX_PROTECTORS: usize = 32;
/// Recovery passwords in one read, over all volumes (each takes a locked page in the app).
pub const MAX_PASSWORDS: usize = 16;

/// Win32_EncryptableVolume's methods VibeKey calls. Every error is a code: an HRESULT, or the
/// method's non-zero ReturnValue (an FVE_E_* HRESULT).
pub trait Fve {
    /// Every encryptable volume: (DeviceID `\\?\Volume{…}\`, DriveLetter "C:" or "").
    fn volumes(&self) -> Result<Vec<(String, String)>, u32>;
    /// GetConversionStatus: (ConversionStatus, EncryptionPercentage, EncryptionFlags).
    fn conversion(&self, dev: &str) -> Result<(u32, u32, u32), u32>;
    fn protection(&self, dev: &str) -> Result<u32, u32>;
    fn lock(&self, dev: &str) -> Result<u32, u32>;
    /// GetEncryptionMethod: (EncryptionMethod, SelfEncryptionDriveEncryptionMethod).
    fn method(&self, dev: &str) -> Result<(i32, String), u32>;
    fn suspend_count(&self, dev: &str) -> Result<u32, u32>;
    fn protectors(&self, dev: &str) -> Result<Vec<String>, u32>;
    fn protector_type(&self, dev: &str, id: &str) -> Result<u32, u32>;
    fn password(&self, dev: &str, id: &str) -> Result<Secret, u32>;
    /// DisableKeyProtectors(DisableCount).
    fn disable(&self, dev: &str, count: u32) -> Result<(), u32>;
    /// EnableKeyProtectors.
    fn enable(&self, dev: &str) -> Result<(), u32>;
}

/// Which read failed, for the window ("Not read: the protectors (0x…)").
pub mod what {
    pub const CONVERSION: u8 = 1;
    pub const PROTECTION: u8 = 2;
    pub const LOCK: u8 = 3;
    pub const METHOD: u8 = 4;
    pub const SUSPEND: u8 = 5;
    pub const PROTECTORS: u8 = 6;
    pub const TYPE: u8 = 7;
    pub const PASSWORD: u8 = 8;

    pub fn words(w: u8) -> &'static str {
        match w {
            CONVERSION => "the conversion status",
            PROTECTION => "the protection status",
            LOCK => "the lock status",
            METHOD => "the encryption method",
            SUSPEND => "the suspend count",
            PROTECTORS => "the key protectors",
            TYPE => "a protector's type",
            PASSWORD => "a recovery password",
            _ => "a value",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectorInfo {
    pub id: String,
    pub kind: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failure {
    pub what: u8,
    pub code: u32,
}

/// One volume as the helper read it (no secret in it).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeInfo {
    pub device: String,
    pub letter: String,
    /// The volume Windows runs from (the helper's own reading).
    pub os: bool,
    pub conversion: Option<u32>,
    pub percent: Option<u32>,
    pub flags: Option<u32>,
    pub protection: Option<u32>,
    pub lock: Option<u32>,
    pub method: Option<i32>,
    pub hardware: String,
    pub suspend_count: Option<u32>,
    pub protectors: Vec<ProtectorInfo>,
    pub failures: Vec<Failure>,
}

impl VolumeInfo {
    /// Device encryption waiting for activation (24H2): fully encrypted, protection off, and the
    /// protector list read and empty (a clear key; nothing suspended, nothing to resume).
    pub fn waiting(&self) -> bool {
        self.conversion == Some(1) && self.protection == Some(0) && self.protectors.is_empty() && !self.failures.iter().any(|f| f.what == what::PROTECTORS)
    }

    /// The shape the app accepts: a real volume path, a letter or none, ids that are ids, and
    /// bounded lists (anything else from the pipe breaks the stream).
    pub fn valid(&self) -> bool {
        let l = self.letter.as_bytes();
        crate::bitlocker::valid_volume_path(&self.device)
            && (l.is_empty() || (l.len() == 2 && l[0].is_ascii_uppercase() && l[1] == b':'))
            && self.protectors.len() <= MAX_PROTECTORS
            && self.protectors.iter().all(|p| crate::bitlocker::valid_key_id(&p.id))
            && self.failures.len() <= MAX_PROTECTORS + 8
            && self.hardware.chars().count() <= 120
    }

    /// The recovery-password protectors' ids.
    pub fn recovery_ids(&self) -> impl Iterator<Item = &str> {
        self.protectors.iter().filter(|p| p.kind == Some(crate::bitlocker::RECOVERY_PASSWORD)).map(|p| p.id.as_str())
    }
}

/// A recovery password and whose it is.
pub struct KeyPassword {
    /// The index of its volume in the read.
    pub volume: usize,
    pub id: String,
    pub secret: Secret,
}

impl std::fmt::Debug for KeyPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyPassword {{ volume: {}, id: {}, secret: <secret> }}", self.volume, self.id)
    }
}

/// The drive letter Windows runs from ("C:"), from the Windows folder (not an environment
/// variable the caller could set).
pub fn system_letter() -> Option<String> {
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buf = [0u16; 512];
    // SAFETY: a buffer and its length.
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let s = String::from_utf16(buf.get(..n)?).ok()?;
    let b = s.as_bytes();
    (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':').then(|| s[..2].to_ascii_uppercase())
}

/// key-read: every volume's metadata (`volume`), then each of its recovery passwords
/// (`password`, with the volume's index). A callback answering false (the pipe broke) ends it.
/// Err: the volumes could not be listed (the code).
pub fn read_all(fve: &dyn Fve, system: &str, volume: &mut dyn FnMut(VolumeInfo) -> bool, password: &mut dyn FnMut(KeyPassword) -> bool) -> Result<(), u32> {
    let list = fve.volumes()?;
    let mut sent = 0usize;
    for (i, (dev, letter)) in list.into_iter().take(MAX_VOLUMES).enumerate() {
        let mut v = VolumeInfo { os: !letter.is_empty() && letter.eq_ignore_ascii_case(system), letter: letter.to_ascii_uppercase(), device: dev.clone(), ..VolumeInfo::default() };
        let fail = |w: u8, code: u32, v: &mut VolumeInfo| v.failures.push(Failure { what: w, code });
        match fve.conversion(&dev) {
            Ok((c, p, f)) => (v.conversion, v.percent, v.flags) = (Some(c), Some(p.min(100)), Some(f)),
            Err(e) => fail(what::CONVERSION, e, &mut v),
        }
        match fve.protection(&dev) {
            Ok(p) => v.protection = Some(p),
            Err(e) => fail(what::PROTECTION, e, &mut v),
        }
        match fve.lock(&dev) {
            Ok(l) => v.lock = Some(l),
            Err(e) => fail(what::LOCK, e, &mut v),
        }
        match fve.method(&dev) {
            Ok((m, hw)) => (v.method, v.hardware) = (Some(m), crate::text::clean_max(&hw, 120)),
            Err(e) => fail(what::METHOD, e, &mut v),
        }
        match fve.protectors(&dev) {
            Ok(ids) => {
                for id in ids.into_iter().take(MAX_PROTECTORS) {
                    let id = id.trim().to_ascii_uppercase();
                    if !crate::bitlocker::valid_key_id(&id) {
                        continue;
                    }
                    let kind = match fve.protector_type(&dev, &id) {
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
        // Only the Windows volume has a suspend count (a data volume answers FVE_E_NOT_OS_VOLUME,
        // seen in Windows Sandbox); only a fully encrypted one can be suspended, and one waiting
        // for activation (no protectors) is not suspended: it is not asked.
        if v.os && v.protection == Some(0) && v.conversion == Some(1) && !v.waiting() {
            match fve.suspend_count(&dev) {
                Ok(c) => v.suspend_count = Some(c),
                Err(e) => fail(what::SUSPEND, e, &mut v),
            }
        }
        // The passwords first (their failures belong in the metadata), sent after it.
        let mut keys = Vec::new();
        for id in v.recovery_ids().map(str::to_string).collect::<Vec<_>>() {
            if sent + keys.len() >= MAX_PASSWORDS {
                break;
            }
            match fve.password(&dev, &id) {
                Ok(s) if s.valid() => keys.push(KeyPassword { volume: i, id, secret: s }),
                Ok(_) => fail(what::PASSWORD, 0x8004_1005, &mut v),
                Err(e) => fail(what::PASSWORD, e, &mut v),
            }
        }
        if !volume(v) {
            return Ok(());
        }
        for k in keys {
            sent += 1;
            if !password(k) {
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Why a suspend or resume did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The Windows volume is not among BitLocker's.
    NoSystemVolume,
    /// Suspend: protection is not on (already suspended, or not encrypted).
    NotOn,
    /// Resume: protection is not suspended.
    NotSuspended,
    /// Suspend: the volume has no recovery password, so a restart that asks for one (a firmware
    /// update that restarts twice) would leave nothing to unlock it with.
    NoRecoveryPassword,
    /// A read before the change failed.
    Read(u32),
    /// BitLocker refused the change.
    Refused(u32),
}

/// After a change: the protection status and the suspend count as read again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct After {
    pub protection: Option<u32>,
    pub suspend_count: Option<u32>,
    /// The conversion status read just before the change: protection off is "suspended" only on
    /// a fully encrypted volume (while it converts, BitLocker keeps protection off until done).
    pub conversion: u32,
}

/// The calls a suspend or a resume makes (`suspend`, `resume`), and no other: no key read is among
/// them. The window's helper reaches them through any `Fve` (`impl Switch for dyn Fve`); the
/// command line in a shell the person already elevated reaches them through `wmi::Bitlocker`
/// directly (`impl Switch for crate::wmi::Bitlocker`, static calls), so the companion's exe links
/// the two protection calls but never `Fve`'s vtable with its key read (tests/pe.rs).
pub trait Switch {
    fn volumes(&self) -> Result<Vec<(String, String)>, u32>;
    fn conversion(&self, dev: &str) -> Result<(u32, u32, u32), u32>;
    fn protection(&self, dev: &str) -> Result<u32, u32>;
    fn suspend_count(&self, dev: &str) -> Result<u32, u32>;
    fn protectors(&self, dev: &str) -> Result<Vec<String>, u32>;
    fn protector_type(&self, dev: &str, id: &str) -> Result<u32, u32>;
    fn disable(&self, dev: &str, count: u32) -> Result<(), u32>;
    fn enable(&self, dev: &str) -> Result<(), u32>;
}

/// `Switch` for a type by its `Fve` calls of the same names.
macro_rules! switch_by_fve {
    ($t:ty) => {
        impl Switch for $t {
            fn volumes(&self) -> Result<Vec<(String, String)>, u32> {
                Fve::volumes(self)
            }
            fn conversion(&self, dev: &str) -> Result<(u32, u32, u32), u32> {
                Fve::conversion(self, dev)
            }
            fn protection(&self, dev: &str) -> Result<u32, u32> {
                Fve::protection(self, dev)
            }
            fn suspend_count(&self, dev: &str) -> Result<u32, u32> {
                Fve::suspend_count(self, dev)
            }
            fn protectors(&self, dev: &str) -> Result<Vec<String>, u32> {
                Fve::protectors(self, dev)
            }
            fn protector_type(&self, dev: &str, id: &str) -> Result<u32, u32> {
                Fve::protector_type(self, dev, id)
            }
            fn disable(&self, dev: &str, count: u32) -> Result<(), u32> {
                Fve::disable(self, dev, count)
            }
            fn enable(&self, dev: &str) -> Result<(), u32> {
                Fve::enable(self, dev)
            }
        }
    };
}
switch_by_fve!(dyn Fve + '_);
switch_by_fve!(crate::wmi::Bitlocker);
switch_by_fve!(crate::fake::Fake);

fn system_device<S: Switch + ?Sized>(fve: &S, system: &str) -> Result<String, Refusal> {
    let list = fve.volumes().map_err(Refusal::Read)?;
    list.into_iter().find(|(_, l)| !l.is_empty() && l.eq_ignore_ascii_case(system)).map(|(d, _)| d).ok_or(Refusal::NoSystemVolume)
}

fn after<S: Switch + ?Sized>(fve: &S, dev: &str, conversion: u32) -> After {
    let protection = fve.protection(dev).ok();
    let suspend_count = if protection == Some(0) { fve.suspend_count(dev).ok() } else { None };
    After { protection, suspend_count, conversion }
}

/// key-suspend: `DisableKeyProtectors(1)` on the Windows volume, only when its own fresh read
/// says it is encrypted with protection on, and it has a recovery password protector.
pub fn suspend<S: Switch + ?Sized>(fve: &S, system: &str) -> Result<After, Refusal> {
    let dev = system_device(fve, system)?;
    let (conv, _, _) = fve.conversion(&dev).map_err(Refusal::Read)?;
    if fve.protection(&dev).map_err(Refusal::Read)? != 1 || conv != 1 {
        return Err(Refusal::NotOn);
    }
    let ids = fve.protectors(&dev).map_err(Refusal::Read)?;
    let types: Vec<Result<u32, u32>> = ids.iter().map(|id| fve.protector_type(&dev, id)).collect();
    if !types.contains(&Ok(crate::bitlocker::RECOVERY_PASSWORD)) {
        // A type that failed to read may be the recovery password's: "none" only when all were read.
        return Err(types.iter().find_map(|t| t.err()).map_or(Refusal::NoRecoveryPassword, Refusal::Read));
    }
    fve.disable(&dev, 1).map_err(Refusal::Refused)?;
    Ok(after(fve, &dev, conv))
}

/// key-resume: `EnableKeyProtectors` on the Windows volume, only when it is encrypted and its
/// protection is off (suspended). A volume with no key protectors at all is waiting for
/// activation (a clear key), not suspended: nothing to resume. One still converting is let
/// through (its protectors may have been turned off while it encrypts); `After::conversion` keeps
/// its answer from being called suspended.
pub fn resume<S: Switch + ?Sized>(fve: &S, system: &str) -> Result<After, Refusal> {
    let dev = system_device(fve, system)?;
    let (conv, _, _) = fve.conversion(&dev).map_err(Refusal::Read)?;
    if fve.protection(&dev).map_err(Refusal::Read)? != 0 || conv == 0 || fve.protectors(&dev).map_err(Refusal::Read)?.is_empty() {
        return Err(Refusal::NotSuspended);
    }
    fve.enable(&dev).map_err(Refusal::Refused)?;
    Ok(after(fve, &dev, conv))
}
