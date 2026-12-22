//! Scripted stand-ins for BitLocker and this PC, so the helper's jobs and the whole window run
//! in tests without BitLocker, admin rights or a UAC prompt. Not used by the shipped app (the
//! linker drops it from the exe).

use crate::accounts::{Accounts, Entra, Linked};
use crate::bitlocker::Shell;
use crate::events::{BackupEvent, ReadError};
use crate::fve::{Fve, KeyPassword, ProtectorInfo, VolumeInfo};
use crate::helper::{Job, Outcome};
use crate::secret::Secret;
use crate::smbios::SystemInfo;
use crate::volumes::Volume;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

/// The tests' recovery password: every group a multiple of 11 below 720 896. Not a real key.
pub const TEST_PASSWORD: &str = "013574-062458-099132-380237-624679-047531-715000-000462";
/// A second one.
pub const TEST_PASSWORD_2: &str = "000000-000011-000022-000033-000044-000055-000066-000077";

// ---------- a BitLocker layer from a script ----------

#[derive(Clone)]
pub struct FakeVol {
    pub dev: String,
    pub letter: String,
    pub conversion: Result<(u32, u32, u32), u32>,
    pub protection: u32,
    pub lock: u32,
    pub method: (i32, String),
    pub suspend: u32,
    /// (id, type, password)
    pub protectors: Vec<(String, u32, Option<String>)>,
}

impl Default for FakeVol {
    fn default() -> Self {
        FakeVol { dev: String::new(), letter: String::new(), conversion: Ok((1, 100, 0)), protection: 0, lock: 0, method: (0, String::new()), suspend: 0, protectors: Vec::new() }
    }
}

/// Win32_EncryptableVolume from a script; calls that change something are recorded.
#[derive(Default)]
pub struct Fake {
    pub vols: RefCell<Vec<FakeVol>>,
    pub list_error: Option<u32>,
    pub calls: RefCell<Vec<String>>,
    pub refuse_change: Option<u32>,
    /// What `suspend_count` answers instead of the volume's count (a volume that cannot say).
    pub suspend_error: Option<u32>,
    /// The protector whose type fails to read, with the code.
    pub type_error: Option<(String, u32)>,
}

impl Fake {
    fn v(&self, dev: &str) -> Result<FakeVol, u32> {
        self.vols.borrow().iter().find(|v| v.dev == dev).cloned().ok_or(0x8004_1002)
    }
}

impl Fve for Fake {
    fn volumes(&self) -> Result<Vec<(String, String)>, u32> {
        match self.list_error {
            Some(e) => Err(e),
            None => Ok(self.vols.borrow().iter().map(|v| (v.dev.clone(), v.letter.clone())).collect()),
        }
    }
    fn conversion(&self, dev: &str) -> Result<(u32, u32, u32), u32> {
        self.v(dev)?.conversion
    }
    fn protection(&self, dev: &str) -> Result<u32, u32> {
        Ok(self.v(dev)?.protection)
    }
    fn lock(&self, dev: &str) -> Result<u32, u32> {
        Ok(self.v(dev)?.lock)
    }
    fn method(&self, dev: &str) -> Result<(i32, String), u32> {
        Ok(self.v(dev)?.method)
    }
    fn suspend_count(&self, dev: &str) -> Result<u32, u32> {
        let v = self.v(dev)?;
        self.suspend_error.map_or(Ok(v.suspend), Err)
    }
    fn protectors(&self, dev: &str) -> Result<Vec<String>, u32> {
        Ok(self.v(dev)?.protectors.iter().map(|p| p.0.clone()).collect())
    }
    fn protector_type(&self, dev: &str, id: &str) -> Result<u32, u32> {
        if let Some((_, code)) = self.type_error.as_ref().filter(|t| t.0 == id) {
            return Err(*code);
        }
        self.v(dev)?.protectors.iter().find(|p| p.0 == id).map(|p| p.1).ok_or(0x8031_0008)
    }
    fn password(&self, dev: &str, id: &str) -> Result<Secret, u32> {
        let v = self.v(dev)?;
        let p = v.protectors.iter().find(|p| p.0 == id).ok_or(0x8031_0008u32)?;
        p.2.as_ref().and_then(|s| Secret::from_ascii(s.as_bytes())).ok_or(0x8031_0000)
    }
    fn disable(&self, dev: &str, count: u32) -> Result<(), u32> {
        self.calls.borrow_mut().push(format!("disable {dev} {count}"));
        if let Some(e) = self.refuse_change {
            return Err(e);
        }
        for v in self.vols.borrow_mut().iter_mut().filter(|v| v.dev == dev) {
            v.protection = 0;
            v.suspend = count;
        }
        Ok(())
    }
    fn enable(&self, dev: &str) -> Result<(), u32> {
        self.calls.borrow_mut().push(format!("enable {dev}"));
        if let Some(e) = self.refuse_change {
            return Err(e);
        }
        // BitLocker keeps protection off while the volume converts (seen in Windows Sandbox).
        for v in self.vols.borrow_mut().iter_mut().filter(|v| v.dev == dev) {
            v.protection = u32::from(matches!(v.conversion, Ok((1, _, _))));
            v.suspend = 0;
        }
        Ok(())
    }
}

pub const OS: &str = r"\\?\volume{11111111-0000-0000-0000-000000000001}\";
pub const DATA: &str = r"\\?\volume{11111111-0000-0000-0000-000000000002}\";
pub const STICK: &str = r"\\?\volume{11111111-0000-0000-0000-000000000003}\";
pub const ID_TPM: &str = "{00000000-AAAA-0000-0000-000000000001}";
pub const ID_RP1: &str = "{A1B2C3D4-1234-5678-9ABC-DEF012345678}";
pub const ID_RP2: &str = "{B2C3D4E5-1234-5678-9ABC-DEF012345678}";
pub const ID_DATA: &str = "{C3D4E5F6-1234-5678-9ABC-DEF012345678}";
pub const ID_STICK: &str = "{D4E5F6A7-1234-5678-9ABC-DEF012345678}";

/// A laptop: C: (TPM and two recovery passwords), D: (TPM only, no recovery password), a
/// locked stick E: (password protector).
pub fn laptop() -> Fake {
    Fake {
        vols: RefCell::new(vec![
            FakeVol { dev: OS.into(), letter: "C:".into(), protection: 1, method: (7, String::new()), protectors: vec![(ID_TPM.into(), 1, None), (ID_RP1.into(), 3, Some(TEST_PASSWORD.into())), (ID_RP2.into(), 3, Some(TEST_PASSWORD_2.into()))], ..FakeVol::default() },
            FakeVol { dev: DATA.into(), letter: "D:".into(), protection: 1, method: (6, String::new()), protectors: vec![(ID_DATA.into(), 1, None)], ..FakeVol::default() },
            FakeVol { dev: STICK.into(), letter: "E:".into(), protection: 2, lock: 1, method: (4, String::new()), protectors: vec![(ID_STICK.into(), 8, None)], ..FakeVol::default() },
        ]),
        ..Fake::default()
    }
}

// ---------- this PC from a script ----------

/// What the next admin step answers.
pub enum FakeJob {
    Declined,
    Gone,
    Failed(String),
    NeverConnected(String),
    /// key-read: the volumes, and (volume index, protector id, password) for each key.
    Read(Vec<VolumeInfo>, Vec<(usize, String, String)>, Option<Vec<BackupEvent>>),
    /// key-suspend / key-resume: what it answers, and the system volume's shell state after.
    Changed(Option<u32>, Option<u32>, Shell),
}

pub struct FakeSystem {
    pub volumes: Mutex<Result<Vec<Volume>, String>>,
    /// Answers for the next reads of the volumes, in order, before `volumes` (an epoch test).
    pub script: Mutex<VecDeque<Result<Vec<Volume>, String>>>,
    pub accounts: Mutex<Accounts>,
    pub events: Mutex<Result<Vec<BackupEvent>, ReadError>>,
    pub jobs: Mutex<VecDeque<FakeJob>>,
    /// Every admin step asked for, in order, with its flags.
    pub asked: Mutex<Vec<(Job, u8)>>,
    /// Per admin step, whether it was told to stop by the time it answered (it answers anyway,
    /// as a helper whose Done was already in).
    pub stopped: Mutex<Vec<bool>>,
    pub pc: (String, SystemInfo),
    pub onedrive: Vec<PathBuf>,
    /// What `volume_of` answers for any folder (None: unknown).
    pub folder_volume: Mutex<Option<String>>,
}

pub fn vol(n: u8, letter: &str, label: &str, shell: Shell) -> Volume {
    Volume {
        id: format!(r"\\?\volume{{11111111-0000-0000-0000-0000000000{n:02x}}}\"),
        mounts: if letter.is_empty() { vec![] } else { vec![format!("{letter}\\")] },
        label: label.into(),
        fs: "NTFS".into(),
        size: Some(512_110_190_592),
        media: true,
        drive_type: 3,
        system: false,
        shell,
    }
}

/// The laptop's volumes as the shell reads them (ids as in `laptop()`).
pub fn laptop_volumes() -> Vec<Volume> {
    let mut c = vol(1, "C:", "Windows", Shell::On);
    c.system = true;
    c.size = Some(1_022_870_000_000);
    let d = vol(2, "D:", "Data", Shell::On);
    let mut e = vol(3, "E:", "KUNDE-USB", Shell::Locked);
    e.drive_type = 2;
    e.fs = String::new();
    e.size = None;
    vec![c, d, e]
}

/// What key-read says of the laptop (built by the helper's own `read_all` over `laptop()`).
pub fn laptop_read() -> FakeJob {
    let f = laptop();
    let mut vols = Vec::new();
    let mut keys = Vec::new();
    crate::fve::read_all(
        &f,
        "C:",
        &mut |v| {
            vols.push(v);
            true
        },
        &mut |k: KeyPassword| {
            let d = k.secret.dashed().map(|l| String::from_utf8_lossy(l.as_slice()).into_owned()).unwrap_or_default();
            keys.push((k.volume, k.id.clone(), d));
            true
        },
    )
    .unwrap();
    FakeJob::Read(vols, keys, None)
}

impl FakeSystem {
    pub fn laptop() -> FakeSystem {
        FakeSystem {
            volumes: Mutex::new(Ok(laptop_volumes())),
            script: Mutex::new(VecDeque::new()),
            accounts: Mutex::new(Accounts { linked: Ok(vec![Linked { email: "ola@hotmail.com".into(), user: "Ola".into() }, Linked { email: "kari@outlook.com".into(), user: "Kari".into() }]), entra: Entra::None, domain: Ok(None) }),
            events: Mutex::new(Ok(Vec::new())),
            jobs: Mutex::new(VecDeque::new()),
            asked: Mutex::new(Vec::new()),
            stopped: Mutex::new(Vec::new()),
            pc: ("DESKTOP-OLA".into(), SystemInfo { maker: "LENOVO".into(), model: "20XW005QMX".into(), serial: "PF2ABCDE".into() }),
            onedrive: vec![PathBuf::from(r"C:\Users\ola\OneDrive")],
            folder_volume: Mutex::new(Some(r"\\?\volume{22222222-0000-0000-0000-000000000001}\".into())),
        }
    }

    pub fn push_job(&self, j: FakeJob) {
        self.jobs.lock().unwrap().push_back(j);
    }

    pub fn set_shell(&self, id: &str, s: Shell) {
        if let Ok(v) = self.volumes.lock().unwrap().as_mut() {
            for x in v.iter_mut().filter(|x| x.id == id) {
                x.shell = s.clone();
            }
        }
    }
}

impl crate::controller::System for FakeSystem {
    fn volumes(&self) -> Result<Vec<Volume>, String> {
        if let Some(v) = self.script.lock().unwrap().pop_front() {
            return v;
        }
        self.volumes.lock().unwrap().clone()
    }
    fn accounts(&self) -> Accounts {
        self.accounts.lock().unwrap().clone()
    }
    fn events(&self) -> Result<Vec<BackupEvent>, ReadError> {
        self.events.lock().unwrap().clone()
    }
    fn job(&self, job: Job, flags: u8, _hwnd: isize, stop: &AtomicBool) -> Outcome {
        self.asked.lock().unwrap().push((job, flags));
        self.stopped.lock().unwrap().push(stop.load(std::sync::atomic::Ordering::SeqCst));
        let next = self.jobs.lock().unwrap().pop_front();
        match next {
            None | Some(FakeJob::Declined) => Outcome::Declined,
            Some(FakeJob::Gone) => Outcome::Gone,
            Some(FakeJob::Failed(e)) => Outcome::Failed(e),
            Some(FakeJob::NeverConnected(e)) => Outcome::NeverConnected(e),
            Some(FakeJob::Read(volumes, keys, events)) => {
                let passwords = keys.into_iter().filter_map(|(volume, id, d)| Secret::from_ascii(d.as_bytes()).map(|secret| KeyPassword { volume, id, secret })).collect();
                Outcome::Read { volumes, passwords, events }
            }
            Some(FakeJob::Changed(protection, suspend_count, shell)) => {
                let sys = self.volumes.lock().unwrap().as_ref().ok().and_then(|v| v.iter().find(|x| x.system).map(|x| x.id.clone()));
                if let Some(id) = sys {
                    self.set_shell(&id, shell);
                }
                Outcome::Changed { protection, suspend_count }
            }
        }
    }
    fn pc(&self) -> (String, SystemInfo) {
        self.pc.clone()
    }
    fn onedrive(&self) -> Vec<PathBuf> {
        self.onedrive.clone()
    }
    fn volume_of(&self, _folder: &Path) -> Option<String> {
        self.folder_volume.lock().unwrap().clone()
    }
}

/// A volume's metadata as key-read gives it (for scripted reads).
pub fn info(device: &str, letter: &str, protection: u32, protectors: &[(&str, u32)]) -> VolumeInfo {
    VolumeInfo {
        device: device.into(),
        letter: letter.into(),
        os: letter == "C:",
        conversion: Some(1),
        percent: Some(100),
        flags: Some(0),
        protection: Some(protection),
        lock: Some(0),
        method: Some(7),
        protectors: protectors.iter().map(|(id, k)| ProtectorInfo { id: (*id).into(), kind: Some(*k) }).collect(),
        ..VolumeInfo::default()
    }
}
