//! The card on disk: written whole or not at all where the user picked, its identity and SHA-256
//! kept (in memory only, never in prefs or a state file), and deleted on request only while both
//! still match (SPEC section 4). Also the Save dialog's warnings: the folder is on a volume the
//! card unlocks, or inside a OneDrive folder.
//!
//! The digits go from each `Secret` straight into the file and into a SHA-256 whose working
//! memory is a locked buffer of ours (`BCryptCreateHash` with our own hash object).

use crate::card::Seg;
use crate::helper::FileIdent;
use crate::secret::{Locked, Secret};
use std::io::Write;
use std::path::{Path, PathBuf};

/// SHA-256 through CNG, its state in locked memory, zeroed when dropped.
pub struct Sha256 {
    alg: windows_sys::Win32::Security::Cryptography::BCRYPT_ALG_HANDLE,
    hash: windows_sys::Win32::Security::Cryptography::BCRYPT_HASH_HANDLE,
    _state: Locked,
}

impl Sha256 {
    pub fn new() -> Option<Sha256> {
        use windows_sys::Win32::Security::Cryptography::*;
        let mut alg: BCRYPT_ALG_HANDLE = std::ptr::null_mut();
        // SAFETY: an out handle; closed in Drop.
        if unsafe { BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_SHA256_ALGORITHM, std::ptr::null(), 0) } != 0 {
            return None;
        }
        let mut size = 0u32;
        let mut got = 0u32;
        // SAFETY: a u32 property into a u32.
        let ok = unsafe { BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (&mut size as *mut u32).cast(), 4, &mut got, 0) } == 0;
        let state = ok.then(|| Locked::new(size as usize)).flatten();
        let Some(mut state) = state else {
            unsafe { BCryptCloseAlgorithmProvider(alg, 0) };
            return None;
        };
        let mut hash: BCRYPT_HASH_HANDLE = std::ptr::null_mut();
        let cap = state.capacity();
        // SAFETY: the hash object lives in `state`, which outlives the handle (Drop order).
        if unsafe { BCryptCreateHash(alg, &mut hash, state.spare().as_mut_ptr(), cap as u32, std::ptr::null(), 0, 0) } != 0 {
            unsafe { BCryptCloseAlgorithmProvider(alg, 0) };
            return None;
        }
        Some(Sha256 { alg, hash, _state: state })
    }

    /// Add `b`; an error if CNG refused it (the hash is then worthless: FA13).
    pub fn update(&mut self, b: &[u8]) -> std::io::Result<()> {
        use windows_sys::Win32::Security::Cryptography::BCryptHashData;
        let n = u32::try_from(b.len()).map_err(|_| std::io::Error::other("too much to hash at once"))?;
        // SAFETY: our hash handle; the bytes are read only.
        nt(unsafe { BCryptHashData(self.hash, b.as_ptr(), n, 0) })
    }

    /// The digest; an error if CNG refused to finish it (FA13).
    pub fn finish(self) -> std::io::Result<[u8; 32]> {
        use windows_sys::Win32::Security::Cryptography::BCryptFinishHash;
        let mut out = [0u8; 32];
        // SAFETY: a 32-byte buffer for SHA-256.
        nt(unsafe { BCryptFinishHash(self.hash, out.as_mut_ptr(), 32, 0) })?;
        Ok(out)
    }
}

/// A CNG NTSTATUS as a result: anything but success is an error that names the code.
fn nt(status: windows_sys::Win32::Foundation::NTSTATUS) -> std::io::Result<()> {
    if status == 0 { Ok(()) } else { Err(std::io::Error::other(format!("Windows could not compute the file's SHA-256 (NTSTATUS 0x{status:08X})"))) }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        use windows_sys::Win32::Security::Cryptography::{BCryptCloseAlgorithmProvider, BCryptDestroyHash};
        // SAFETY: the handles made in `new`, closed once (the state is zeroed by its own Drop).
        unsafe {
            BCryptDestroyHash(self.hash);
            BCryptCloseAlgorithmProvider(self.alg, 0);
        }
    }
}

/// A card as saved: where, its identity, its hash, and which volumes' keys are on it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    pub path: PathBuf,
    pub id: FileIdent,
    pub hash: [u8; 32],
    pub volumes: Vec<String>,
}

/// Rename the open file `h` to `to` (replacing a file there) through the handle itself, so the
/// identity read through the same handle afterwards is the renamed file's (KEY-2).
fn rename_open(h: windows_sys::Win32::Foundation::HANDLE, to: &Path) -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_RENAME_INFO, FileRenameInfo, SetFileInformationByHandle};
    let name = crate::host::wide_path(&std::path::absolute(to)?);
    let name = &name[..name.len() - 1]; // without the NUL
    let head = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let size = head + (name.len() + 1) * 2;
    // u64s: FILE_RENAME_INFO's own alignment (it holds a HANDLE).
    let mut buf = vec![0u64; size.div_ceil(8)];
    let info = buf.as_mut_ptr() as *mut FILE_RENAME_INFO;
    // SAFETY: `buf` is zeroed, aligned and large enough for the header and the name with its NUL.
    unsafe {
        (*info).Anonymous.ReplaceIfExists = true;
        (*info).RootDirectory = std::ptr::null_mut();
        (*info).FileNameLength = (name.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(name.as_ptr(), (info as *mut u8).add(head) as *mut u16, name.len());
        if SetFileInformationByHandle(h, FileRenameInfo, info as *const _, size as u32) == 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Write `segs` (holes filled from `keys`) to `path`, whole or not at all: a temp file of this
/// process's own beside it (create-new), flushed, then renamed over the target through its own
/// handle, and its identity taken through that handle after the rename (on FAT and exFAT the
/// identity is the directory entry's place, which the rename moves). A failure removes the temp
/// file (zeroed first: it holds the key).
pub fn write(path: &Path, segs: &[Seg], keys: &[&Secret], volumes: Vec<String>) -> std::io::Result<Saved> {
    let sha = Sha256::new().ok_or_else(|| std::io::Error::other("SHA-256 is not available"))?;
    // SAFETY: called with the open temp file's handle only.
    write_with(path, segs, keys, volumes, &|h| unsafe { crate::helper::handle_id(h) }, sha)
}

/// `write`, with the identity read by `id_of` (tests: a file system that gives none) and the
/// hash `sha` (tests: one that fails).
fn write_with(path: &Path, segs: &[Seg], keys: &[&Secret], volumes: Vec<String>, id_of: &dyn Fn(windows_sys::Win32::Foundation::HANDLE) -> Option<FileIdent>, mut sha: Sha256) -> std::io::Result<Saved> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows_sys::Win32::Storage::FileSystem::DELETE;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).ok_or_else(|| std::io::Error::other("no folder"))?;
    let pid = std::process::id();
    let mut n = 0;
    let (tmp, mut file) = loop {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(if n == 0 { format!(".{pid}.vktmp") } else { format!(".{pid}-{n}.vktmp") });
        let tmp = dir.join(name);
        // DELETE access: the rename goes through this handle.
        match std::fs::OpenOptions::new().write(true).read(true).access_mode(GENERIC_READ | GENERIC_WRITE | DELETE).create_new(true).open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 20 => n += 1,
            Err(e) => return Err(e),
        }
    };
    let r = (|| -> std::io::Result<(FileIdent, [u8; 32])> {
        for s in segs {
            match s {
                Seg::Text(t) => {
                    file.write_all(t.as_bytes())?;
                    sha.update(t.as_bytes())?;
                }
                Seg::Key { key, half } => {
                    let k = keys.get(*key).ok_or_else(|| std::io::Error::other("a card without its key"))?;
                    if k.digits().len() != crate::secret::DIGITS {
                        return Err(std::io::Error::other("a key that was wiped"));
                    }
                    for g in 0..4 {
                        if g > 0 {
                            file.write_all(b"-")?;
                            sha.update(b"-")?;
                        }
                        let grp = k.group(*half as usize * 4 + g);
                        file.write_all(grp)?;
                        sha.update(grp)?;
                    }
                }
            }
        }
        // The hash is finished before the rename: a card at `path` always has a true hash, so
        // `delete` can take it later (FA13).
        let hash = sha.finish()?;
        file.sync_all()?;
        use std::os::windows::io::AsRawHandle;
        let h = file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        let usable = |id: Option<FileIdent>| id.filter(|id| crate::helper::same_id(*id, *id));
        // A file system that gives no identity (all zeros: some WebDAV and cloud mounts) is
        // refused before the rename, so an older card at `path` is never replaced by a file
        // that could not be deleted as ours (R-KEY-3). The identity kept is read after it.
        if usable(id_of(h)).is_none() {
            return Err(std::io::Error::other("this folder gives files no identity Windows can read, so VibeKey could not delete the card again later. A file already there was left as it was"));
        }
        rename_open(h, path)?;
        // The open file of this function, now at `path`.
        match usable(id_of(h)) {
            Some(id) => Ok((id, hash)),
            None => {
                // Renamed already: the file at `path` holds the key, and nothing could ever
                // delete it as ours. Back to the temp name, so the failure path wipes it.
                let _ = rename_open(h, &tmp);
                Err(std::io::Error::other("the file has no identity Windows can give"))
            }
        }
    })();
    drop(file);
    match r {
        Ok((id, hash)) => Ok(Saved { path: path.to_path_buf(), id, hash, volumes }),
        Err(e) => {
            wipe_file(&tmp);
            Err(e)
        }
    }
}

/// Zero a file of ours and delete it (a temp file that holds a key).
fn wipe_file(p: &Path) {
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(p) {
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let zeros = [0u8; 4096];
        let mut left = len;
        while left > 0 {
            let n = left.min(4096) as usize;
            if f.write_all(&zeros[..n]).is_err() {
                break;
            }
            left -= n as u64;
        }
        let _ = f.sync_all();
    }
    let _ = std::fs::remove_file(p);
}

/// Why a card file was not deleted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Nothing is at that path any more: renamed, moved or deleted.
    Gone,
    /// The file at that path is another file (replaced, or renamed over).
    Replaced,
    /// Its bytes changed since it was saved (edited).
    Changed,
    /// Another program has it open.
    InUse,
    Failed(String),
}

impl Refused {
    pub fn words(&self) -> String {
        match self {
            Refused::Gone => "Card file not deleted: it is not where it was saved (renamed, moved or already deleted).".into(),
            Refused::Replaced => "Card file not deleted: the file at that path is not the one VibeKey saved.".into(),
            Refused::Changed => "Card file not deleted: it was changed since it was saved.".into(),
            Refused::InUse => "Card file not deleted: another program has it open. Close it and try again.".into(),
            Refused::Failed(e) => format!("Card file not deleted: {e}"),
        }
    }
}

/// Delete the card file permanently (no Recycle Bin, which would keep the key), only if it is
/// still the file that was saved: the same identity and the same SHA-256, both read through the
/// one handle that then deletes it. Its bytes are zeroed before the delete.
pub fn delete(s: &Saved) -> Result<(), Refused> {
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Storage::FileSystem::*;
    let w = crate::host::wide_path(&s.path);
    // SAFETY: a NUL-terminated path; no sharing (nobody changes it under us); the handle is
    // closed below. A reparse point is opened as itself, never followed.
    let h = unsafe {
        CreateFileW(w.as_ptr(), FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE, 0, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, std::ptr::null_mut())
    };
    if h == INVALID_HANDLE_VALUE {
        let e = unsafe { GetLastError() };
        return Err(match e {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Refused::Gone,
            ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION => Refused::InUse,
            e => Refused::Failed(std::io::Error::from_raw_os_error(e as i32).to_string()),
        });
    }
    struct H(HANDLE);
    impl Drop for H {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }
    let h = H(h);
    // SAFETY: the handle opened above, open until `h` drops.
    match unsafe { crate::helper::handle_id(h.0) } {
        Some(id) if crate::helper::same_id(id, s.id) => {}
        _ => return Err(Refused::Replaced),
    }
    let mut sha = Sha256::new().ok_or_else(|| Refused::Failed("SHA-256 is not available".into()))?;
    let mut buf = Locked::new(64 * 1024).ok_or_else(|| Refused::Failed("no memory".into()))?;
    let mut len = 0u64;
    loop {
        let mut n = 0u32;
        let cap = buf.capacity() as u32;
        // SAFETY: a synchronous read into our buffer.
        if unsafe { ReadFile(h.0, buf.spare().as_mut_ptr(), cap, &mut n, std::ptr::null_mut()) } == 0 {
            return Err(Refused::Failed(std::io::Error::last_os_error().to_string()));
        }
        if n == 0 {
            break;
        }
        buf.set_len(n as usize);
        let r = sha.update(buf.as_slice());
        buf.wipe();
        r.map_err(|e| Refused::Failed(format!("VibeKey could not check that it is still the card it saved. {e}")))?;
        len += u64::from(n);
    }
    let hash = sha.finish().map_err(|e| Refused::Failed(format!("VibeKey could not check that it is still the card it saved. {e}")))?;
    if hash != s.hash {
        return Err(Refused::Changed);
    }
    // Zero it where it lies, then delete it through the same handle. A failed seek or write
    // leaves the file in place with an error: never zeros after its end and a delete that
    // looks like a wipe (FA13).
    {
        use std::os::windows::io::FromRawHandle;
        // SAFETY: borrows our open handle as a File for its checked seek and writes; ManuallyDrop
        // keeps the File from closing it (`h` does that).
        let mut f = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_handle(h.0 as std::os::windows::io::RawHandle) });
        zero_over(&mut *f, len)
            .and_then(|()| f.sync_all())
            .map_err(|e| Refused::Failed(format!("its contents could not be overwritten before the delete, so it was left in place. {e}")))?;
    }
    // SAFETY: our handle, open until `h` drops.
    unsafe {
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        if SetFileInformationByHandle(h.0, FileDispositionInfo, (&info as *const FILE_DISPOSITION_INFO).cast(), size_of::<FILE_DISPOSITION_INFO>() as u32) == 0 {
            return Err(Refused::Failed(std::io::Error::last_os_error().to_string()));
        }
    }
    Ok(())
}

/// Overwrite the first `len` bytes of `f` with zeros from its start, every seek and write
/// checked (FA13).
fn zero_over<F: std::io::Write + std::io::Seek>(f: &mut F, len: u64) -> std::io::Result<()> {
    f.seek(std::io::SeekFrom::Start(0))?;
    let zeros = [0u8; 4096];
    let mut left = len;
    while left > 0 {
        let n = left.min(4096) as usize;
        f.write_all(&zeros[..n])?;
        left -= n as u64;
    }
    f.flush()
}

// ---------- the Save dialog's warnings ----------

/// Every OneDrive folder of this user, from `HKCU\Software\Microsoft\OneDrive\Accounts`.
pub fn onedrive_folders() -> Vec<PathBuf> {
    use windows_sys::Win32::System::Registry::*;
    let key = crate::host::wide(r"Software\Microsoft\OneDrive\Accounts");
    let mut hk: HKEY = std::ptr::null_mut();
    // SAFETY: open for reading; closed below.
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, key.as_ptr(), 0, KEY_READ, &mut hk) } != 0 {
        return Vec::new();
    }
    let out = onedrive_folders_in(hk);
    // SAFETY: the key opened above.
    unsafe { RegCloseKey(hk) };
    out
}

/// The subkey names of `hk` (at most 64).
fn subkeys(hk: windows_sys::Win32::System::Registry::HKEY) -> Vec<Vec<u16>> {
    use windows_sys::Win32::System::Registry::RegEnumKeyExW;
    let mut out = Vec::new();
    for i in 0..64u32 {
        let mut name = [0u16; 256];
        let mut n = name.len() as u32;
        // SAFETY: a buffer and its length.
        if unsafe { RegEnumKeyExW(hk, i, name.as_mut_ptr(), &mut n, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) } != 0 {
            break;
        }
        out.push(name[..n as usize].to_vec());
    }
    out
}

/// The OneDrive folders under an open `Accounts` key: each account's `UserFolder`, and the
/// SharePoint and Teams libraries it syncs, which live outside that folder (KEY-5): the value
/// names under `<account>\Tenants\<tenant>` are their local folders.
fn onedrive_folders_in(accounts: windows_sys::Win32::System::Registry::HKEY) -> Vec<PathBuf> {
    use windows_sys::Win32::System::Registry::*;
    let mut out = Vec::new();
    for account in subkeys(accounts) {
        let mut sub = account.clone();
        sub.push(0);
        let value = crate::host::wide("UserFolder");
        let mut data = vec![0u16; 1024];
        let mut size = (data.len() * 2) as u32;
        // SAFETY: a REG_SZ into a buffer of `size` bytes.
        if unsafe { RegGetValueW(accounts, sub.as_ptr(), value.as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), data.as_mut_ptr().cast(), &mut size) } == 0 {
            let units = (size as usize / 2).saturating_sub(1).min(data.len());
            if units > 3 {
                out.push(crate::host::path_from_wide(&data[..units]));
            }
        }
        let mut tenants_name = account;
        tenants_name.extend("\\Tenants".encode_utf16());
        tenants_name.push(0);
        let mut tenants: HKEY = std::ptr::null_mut();
        // SAFETY: open for reading; closed below.
        if unsafe { RegOpenKeyExW(accounts, tenants_name.as_ptr(), 0, KEY_READ, &mut tenants) } != 0 {
            continue;
        }
        for t in subkeys(tenants) {
            let mut t = t;
            t.push(0);
            let mut tk: HKEY = std::ptr::null_mut();
            // SAFETY: open for reading; closed below.
            if unsafe { RegOpenKeyExW(tenants, t.as_ptr(), 0, KEY_READ, &mut tk) } != 0 {
                continue;
            }
            for i in 0..256u32 {
                let mut name = vec![0u16; 1024];
                let mut n = name.len() as u32;
                // SAFETY: a name buffer and its length; the data is not asked for.
                if unsafe { RegEnumValueW(tk, i, name.as_mut_ptr(), &mut n, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) } != 0 {
                    break;
                }
                let p = crate::host::path_from_wide(&name[..n as usize]);
                if n > 3 && p.is_absolute() {
                    out.push(p);
                }
            }
            // SAFETY: the key opened above.
            unsafe { RegCloseKey(tk) };
        }
        // SAFETY: the key opened above.
        unsafe { RegCloseKey(tenants) };
    }
    out
}

/// `path` is `root` or inside it: compared component by component, without case (as Windows
/// names compare), never by a string prefix ("OneDrive2" is not inside "OneDrive").
pub fn inside(path: &Path, root: &Path) -> bool {
    let norm = |p: &Path| -> Vec<String> { p.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).filter(|c| c != "\\").collect() };
    let (p, r) = (norm(path), norm(root));
    !r.is_empty() && p.len() >= r.len() && p[..r.len()] == r[..]
}

/// What the Save dialog warns about a folder (not blocks).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Warnings {
    /// The folder is on a volume whose key is on the card.
    pub same_volume: bool,
    /// The folder is inside OneDrive.
    pub onedrive: bool,
    /// The folder's volume could not be told (unknown, not "elsewhere").
    pub volume_unknown: bool,
}

impl Warnings {
    pub fn lines(&self) -> Vec<String> {
        let mut v = Vec::new();
        if self.same_volume {
            v.push("This folder is on the disk this key unlocks. A key saved on the disk it unlocks does not help when the PC asks for it.".into());
        }
        if self.onedrive {
            v.push("This folder is inside OneDrive: OneDrive will upload this file.".into());
        }
        if self.volume_unknown {
            v.push("Which disk this folder is on could not be read.".into());
        }
        v
    }
}

/// The warnings for saving into `folder` a card with the keys of `volumes`.
pub fn warnings(folder: &Path, volumes: &[String], onedrive: &[PathBuf], volume_of: &dyn Fn(&Path) -> Option<String>) -> Warnings {
    let vol = volume_of(folder);
    Warnings {
        same_volume: vol.as_ref().is_some_and(|v| volumes.iter().any(|x| x.eq_ignore_ascii_case(v))),
        onedrive: onedrive.iter().any(|r| inside(folder, r)),
        volume_unknown: vol.is_none(),
    }
}

/// The volume a folder is on (`\\?\Volume{…}\`, lower-case).
pub fn volume_of(folder: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    let w: Vec<u16> = folder.as_os_str().encode_wide().collect();
    crate::volumes::volume_of(&w)
}
