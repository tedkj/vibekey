//! Every volume on this PC and its BitLocker state as the shell reads it, without admin:
//! `FindFirstVolumeW` / `GetVolumePathNamesForVolumeNameW` for the volumes and their letters,
//! and the shell property `System.Volume.BitLockerProtection` (its key from
//! `PSGetPropertyKeyFromName` at run time, its value from `SHGetPropertyStoreFromParsingName` on
//! the volume's root through a hand-written `IPropertyStore` vtable).
//!
//! Runs on a worker (an empty card reader or a slow USB stick can take seconds to answer).

use crate::bitlocker::Shell;
use crate::com::{Com, Obj, hr_text};
use std::ffi::c_void;
use windows_sys::Win32::Foundation::PROPERTYKEY;
use windows_sys::core::{GUID, HRESULT};

/// One volume, as read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    /// `\\?\Volume{…}\`, lower-case (its identity across reads).
    pub id: String,
    /// Where it is mounted: `C:\`, `D:\`, `C:\mnt\data\` (exact, as Windows gives them).
    pub mounts: Vec<String>,
    /// The label, cleaned ("" for none).
    pub label: String,
    /// "NTFS", "exFAT"…; "" when there is no medium.
    pub fs: String,
    /// Total bytes; None when it could not be read (no medium, locked).
    pub size: Option<u64>,
    /// A disk is in the drive (an empty card reader is a volume without one).
    pub media: bool,
    /// `GetDriveTypeW`: 2 removable, 3 fixed, …
    pub drive_type: u32,
    /// The volume Windows runs from.
    pub system: bool,
    pub shell: Shell,
}

impl Volume {
    /// "C:" or "C:, F:"; a folder mount as its path; "No drive letter".
    pub fn letters(&self) -> String {
        if self.mounts.is_empty() {
            return "No drive letter".into();
        }
        self.mounts.iter().map(|m| if m.len() == 3 && m.ends_with(":\\") { m[..2].to_string() } else { crate::text::clean_max(m, 120) }).collect::<Vec<_>>().join(", ")
    }

    /// "C: (Windows)", "D:", "No drive letter (Recovery)".
    pub fn name(&self) -> String {
        let l = self.letters();
        if self.label.is_empty() { l } else { format!("{l} ({})", self.label) }
    }

    /// The first drive letter ("C:"), if it has one.
    pub fn letter(&self) -> Option<String> {
        self.mounts.iter().find(|m| m.len() == 3 && m.ends_with(":\\")).map(|m| m[..2].to_ascii_uppercase())
    }

    pub fn removable(&self) -> bool {
        self.drive_type == 2
    }
}

/// Volumes in the order the window shows them: the system volume, then by drive letter, then
/// those without one (a total order: rank, then the id).
pub fn order(v: &mut [Volume]) {
    let rank = |x: &Volume| -> (u8, String, String) {
        let first = if x.system { 0 } else if x.letter().is_some() { 1 } else { 2 };
        (first, x.letter().unwrap_or_default(), x.id.clone())
    };
    v.sort_by_cached_key(rank);
}

const IID_IPROPERTY_STORE: GUID = GUID::from_u128(0x886D8EEB_8CF2_4446_8D02_CDBA1DBDCF99);
pub const PROPERTY: &str = "System.Volume.BitLockerProtection";

/// The property's key on this Windows; None when Windows does not know the property (no
/// BitLocker in this edition).
pub fn property_key() -> Option<PROPERTYKEY> {
    use windows_sys::Win32::UI::Shell::PropertiesSystem::PSGetPropertyKeyFromName;
    let name = crate::host::wide(PROPERTY);
    // SAFETY: a NUL-terminated name and an out struct.
    let mut key: PROPERTYKEY = unsafe { std::mem::zeroed() };
    (unsafe { PSGetPropertyKeyFromName(name.as_ptr(), &mut key) } >= 0).then_some(key)
}

/// The property's value on `root` (`C:\`, or a volume GUID path).
pub fn shell_state(key: Option<&PROPERTYKEY>, root: &str) -> Shell {
    use windows_sys::Win32::System::Com::StructuredStorage::{PROPVARIANT, PropVariantClear};
    use windows_sys::Win32::System::Variant::{VT_EMPTY, VT_I4, VT_UI4};
    use windows_sys::Win32::UI::Shell::PropertiesSystem::{GPS_DEFAULT, SHGetPropertyStoreFromParsingName};
    let Some(key) = key else { return Shell::Missing };
    let w = crate::host::wide(root);
    let mut p: *mut c_void = std::ptr::null_mut();
    // SAFETY: a NUL-terminated path; the store is released by `Obj`.
    let hr = unsafe { SHGetPropertyStoreFromParsingName(w.as_ptr(), std::ptr::null_mut(), GPS_DEFAULT, &IID_IPROPERTY_STORE, &mut p) };
    let Some(store) = (hr >= 0).then(|| Obj::from_raw(p)).flatten() else {
        return Shell::Unreadable(format!("the shell did not open the volume: {}", hr_text(hr)));
    };
    // SAFETY: an all-zero PROPVARIANT is VT_EMPTY.
    let mut pv: PROPVARIANT = unsafe { std::mem::zeroed() };
    // SAFETY: IPropertyStore::GetValue (slot 5: QueryInterface, AddRef, Release, GetCount,
    // GetAt, GetValue).
    let hr = unsafe {
        let f: extern "system" fn(*mut c_void, *const PROPERTYKEY, *mut PROPVARIANT) -> HRESULT = std::mem::transmute(store.f(5));
        f(store.0, key, &mut pv)
    };
    if hr < 0 {
        return Shell::Unreadable(format!("the shell did not read the state: {}", hr_text(hr)));
    }
    // SAFETY: the variant's type says which member holds the value; cleared below.
    let out = unsafe {
        let vt = pv.Anonymous.Anonymous.vt;
        if vt == VT_EMPTY {
            Shell::Empty
        } else if vt == VT_I4 {
            Shell::from_value(pv.Anonymous.Anonymous.Anonymous.lVal as u32)
        } else if vt == VT_UI4 {
            Shell::from_value(pv.Anonymous.Anonymous.Anonymous.ulVal)
        } else {
            Shell::Unreadable(format!("a value of type {vt}"))
        }
    };
    // SAFETY: the variant the call filled.
    unsafe { PropVariantClear(&mut pv) };
    out
}

/// A multi-string (`a\0b\0\0`) as its parts.
fn multi_sz(w: &[u16]) -> Vec<Vec<u16>> {
    w.split(|&c| c == 0).take_while(|s| !s.is_empty()).map(<[u16]>::to_vec).collect()
}

/// The volume GUID path a mount point or folder sits on (`C:\x\y` → `\\?\Volume{…}\`), lower-case.
pub fn volume_of(path: &[u16]) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeNameForVolumeMountPointW, GetVolumePathNameW};
    let mut p = path.to_vec();
    p.push(0);
    let mut root = vec![0u16; 1024];
    // SAFETY: NUL-terminated in, a buffer and its length out.
    if unsafe { GetVolumePathNameW(p.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
        return None;
    }
    let mut name = vec![0u16; 64];
    // SAFETY: the root just read (NUL-terminated), a 50+ unit buffer as the API asks.
    if unsafe { GetVolumeNameForVolumeMountPointW(root.as_ptr(), name.as_mut_ptr(), name.len() as u32) } == 0 {
        return None;
    }
    let n = name.iter().position(|&c| c == 0)?;
    Some(String::from_utf16(&name[..n]).ok()?.to_ascii_lowercase())
}

/// The volume Windows runs from.
pub fn system_volume() -> Option<String> {
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buf = vec![0u16; 1024];
    // SAFETY: a buffer and its length.
    let n = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (n > 0 && n < buf.len()).then(|| volume_of(&buf[..n])).flatten()
}

/// Every volume, ordered (`order`). The shell's state is read for each.
pub fn read() -> Result<Vec<Volume>, String> {
    read_with(true)
}

/// Why the shell was not asked for a volume's state (`read_with(false)`): this user's local app
/// data folder is not a folder on this PC. The command line's shared word for it (`cli_core`).
pub const PROFILE_OFF_PC: &str = crate::cli_core::PROFILE_OFF_PC;

/// `read`, with the shell asked for each volume's state (`ask_shell`) or not: then each says
/// `Shell::Unreadable(PROFILE_OFF_PC)`. The shell's property store keeps a cache under this
/// user's local app data folder and makes that folder tree (seen in VibeCheckup, which reads this
/// same property), so the command line asks it only when that folder is on this PC
/// (`companion::shell_allowed`). The window always asks.
pub fn read_with(ask_shell: bool) -> Result<Vec<Volume>, String> {
    use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, MAX_PATH};
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SetThreadErrorMode};
    let _com = Com::sta();
    // No "insert a disk" box for an empty drive: an error comes back instead.
    let mut old = 0u32;
    // SAFETY: this thread's mode; put back below.
    unsafe { SetThreadErrorMode(SEM_FAILCRITICALERRORS, &mut old) };
    let key = if ask_shell { property_key() } else { None };
    let system = system_volume();
    let mut out = Vec::new();
    let mut name = vec![0u16; MAX_PATH as usize + 1];
    // SAFETY: a buffer and its length; the handle is closed below.
    let h = unsafe { FindFirstVolumeW(name.as_mut_ptr(), name.len() as u32) };
    if h == INVALID_HANDLE_VALUE {
        unsafe { SetThreadErrorMode(old, std::ptr::null_mut()) };
        return Err(format!("the volumes could not be listed ({})", std::io::Error::last_os_error()));
    }
    for _ in 0..256 {
        let n = name.iter().position(|&c| c == 0).unwrap_or(0);
        let id_units = name[..n].to_vec();
        if let Ok(id) = String::from_utf16(&id_units) {
            out.push(one(&id_units, &id.to_ascii_lowercase(), ask_shell.then_some(key.as_ref()), system.as_deref()));
        }
        // SAFETY: the find handle and a buffer.
        if unsafe { FindNextVolumeW(h, name.as_mut_ptr(), name.len() as u32) } == 0 {
            break;
        }
    }
    // SAFETY: the handle from FindFirstVolumeW, closed once; the mode as it was.
    unsafe {
        FindVolumeClose(h);
        SetThreadErrorMode(old, std::ptr::null_mut());
    }
    order(&mut out);
    Ok(out)
}

/// One volume; `key` None: the shell is not asked (`read_with(false)`).
fn one(id_units: &[u16], id: &str, key: Option<Option<&PROPERTYKEY>>, system: Option<&str>) -> Volume {
    use windows_sys::Win32::Storage::FileSystem::*;
    let mut z = id_units.to_vec();
    z.push(0);
    let mut paths = vec![0u16; 4096];
    let mut len = 0u32;
    // SAFETY: the volume's NUL-terminated name; a buffer and its length.
    let mounts: Vec<String> = if unsafe { GetVolumePathNamesForVolumeNameW(z.as_ptr(), paths.as_mut_ptr(), paths.len() as u32, &mut len) } != 0 {
        multi_sz(&paths[..(len as usize).min(paths.len())]).iter().filter_map(|m| String::from_utf16(m).ok()).collect()
    } else {
        Vec::new()
    };
    // SAFETY: the root path (NUL-terminated).
    let drive_type = unsafe { GetDriveTypeW(z.as_ptr()) };
    let mut label = vec![0u16; 261];
    let mut fs = vec![0u16; 261];
    // SAFETY: buffers and their lengths.
    let info = unsafe { GetVolumeInformationW(z.as_ptr(), label.as_mut_ptr(), label.len() as u32, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), fs.as_mut_ptr(), fs.len() as u32) } != 0;
    let not_ready = !info && std::io::Error::last_os_error().raw_os_error() == Some(21); // ERROR_NOT_READY
    let cut = |w: &[u16]| w[..w.iter().position(|&c| c == 0).unwrap_or(w.len())].to_vec();
    let mut total = 0u64;
    // SAFETY: the root path; out values.
    let sized = unsafe { GetDiskFreeSpaceExW(z.as_ptr(), std::ptr::null_mut(), &mut total, std::ptr::null_mut()) } != 0;
    // The shell takes a drive letter; a volume without one is asked by its GUID path.
    let root = mounts.first().cloned().unwrap_or_else(|| id.to_string());
    let shell = match key {
        Some(key) => shell_state(key, &root),
        None => Shell::Unreadable(PROFILE_OFF_PC.into()),
    };
    Volume {
        id: id.to_string(),
        mounts,
        label: if info { crate::text::clean_wide(&cut(&label), 80) } else { String::new() },
        fs: if info { crate::text::clean_wide(&cut(&fs), 16) } else { String::new() },
        size: sized.then_some(total),
        media: !not_ready,
        drive_type,
        system: system == Some(id),
        shell,
    }
}
