//! WMI with hand-written vtables (`IWbemLocator`, `IWbemServices`, `IEnumWbemClassObject`,
//! `IWbemClassObject`; slot numbers from wbemcli.h), for the elevated helper only: the BitLocker
//! namespace `ROOT\CIMV2\Security\MicrosoftVolumeEncryption` answers administrators alone.
//! `ConnectServer`, then `CoSetProxyBlanket` with packet privacy (the namespace requires it);
//! BSTRs and VARIANTs through OleAut32.
//!
//! The recovery password comes back as a BSTR inside the method's out-parameters object. It is
//! read straight into a `Secret`, and the BSTR's units are zeroed before `VariantClear` frees
//! them. The out-parameters object keeps a copy of its own inside WMI, which VibeKey cannot reach;
//! it is released at once and the helper exits right after sending (DECISIONS.md).
//!
//! Only `Bitlocker` and its `Fve` calls leave this file: `Wmi`, `Var` and `Arg` are private, so
//! no other code (the command line's above all) can call a WMI method by a name of its own making
//! (review KEY-N-1; tests/pe.rs `wmi_calls_by_name_stay_inside_wmi_rs`).

use crate::com::{Bstr, Com, Obj, bstr_units};
use crate::secret::Secret;
use std::ffi::c_void;
use windows_sys::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, CoInitializeSecurity, CoSetProxyBlanket, SAFEARRAY};
use windows_sys::Win32::System::Ole::{SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound};
use windows_sys::Win32::System::Variant::{VARIANT, VT_ARRAY, VT_BOOL, VT_BSTR, VT_EMPTY, VT_I2, VT_I4, VT_NULL, VT_UI1, VT_UI2, VT_UI4, VariantClear};
use windows_sys::core::{BSTR, GUID, HRESULT};

const CLSID_WBEM_LOCATOR: GUID = GUID::from_u128(0x4590F811_1D3A_11D0_891F_00AA004B2E24);
const IID_IWBEM_LOCATOR: GUID = GUID::from_u128(0xDC12A687_737F_11CF_884D_00AA004B2E24);

/// The BitLocker namespace.
pub const BITLOCKER_NS: &str = r"ROOT\CIMV2\Security\MicrosoftVolumeEncryption";

/// WBEM_E_INVALID_NAMESPACE: the namespace is not there (BitLocker removed from this Windows).
pub const WBEM_E_INVALID_NAMESPACE: u32 = 0x8004_100E;
/// WBEM_E_ACCESS_DENIED.
pub const WBEM_E_ACCESS_DENIED: u32 = 0x8004_1003;
pub const E_ACCESSDENIED: u32 = 0x8007_0005;

mod slot {
    // IWbemLocator
    pub const CONNECT_SERVER: usize = 3;
    // IWbemServices
    pub const GET_OBJECT: usize = 6;
    pub const EXEC_QUERY: usize = 20;
    pub const EXEC_METHOD: usize = 24;
    // IEnumWbemClassObject
    pub const NEXT: usize = 4;
    // IWbemClassObject
    pub const GET: usize = 4;
    pub const PUT: usize = 5;
    pub const SPAWN_INSTANCE: usize = 15;
    pub const GET_METHOD: usize = 19;
}

const WBEM_FLAG_RETURN_IMMEDIATELY: i32 = 0x10;
const WBEM_FLAG_FORWARD_ONLY: i32 = 0x20;
const WBEM_INFINITE: i32 = -1;
const RPC_C_AUTHN_WINNT: u32 = 10;
const RPC_C_AUTHN_LEVEL_PKT_PRIVACY: u32 = 6;
const RPC_C_IMP_LEVEL_IMPERSONATE: u32 = 3;

fn check(hr: HRESULT) -> Result<(), u32> {
    if hr >= 0 { Ok(()) } else { Err(hr as u32) }
}

/// A VARIANT we clear.
struct Var(VARIANT);

impl Var {
    fn empty() -> Var {
        // SAFETY: an all-zero VARIANT is VT_EMPTY.
        Var(unsafe { std::mem::zeroed() })
    }

    fn vt(&self) -> u16 {
        // SAFETY: the tag is always readable.
        unsafe { self.0.Anonymous.Anonymous.vt }
    }

    /// An integer of any of WMI's integer shapes (uint32 comes as VT_I4).
    fn int(&self) -> Option<i64> {
        // SAFETY: the tag says which member holds the value.
        unsafe {
            let v = &self.0.Anonymous.Anonymous.Anonymous;
            match self.vt() {
                VT_I4 => Some(i64::from(v.lVal)),
                VT_UI4 => Some(i64::from(v.ulVal)),
                VT_I2 => Some(i64::from(v.iVal)),
                VT_UI2 => Some(i64::from(v.uiVal)),
                VT_UI1 => Some(i64::from(v.bVal)),
                VT_BOOL => Some(i64::from(v.boolVal != 0)),
                _ => None,
            }
        }
    }

    fn u32(&self) -> Option<u32> {
        self.int().map(|i| i as u32)
    }

    fn bstr(&self) -> Option<Vec<u16>> {
        // SAFETY: a VT_BSTR's member is a BSTR (or null).
        (self.vt() == VT_BSTR).then(|| unsafe { bstr_units(self.0.Anonymous.Anonymous.Anonymous.bstrVal) }.to_vec())
    }

    /// A string array (VT_ARRAY | VT_BSTR), at most `max` entries.
    fn bstr_array(&self, max: usize) -> Option<Vec<Vec<u16>>> {
        if self.vt() != (VT_ARRAY | VT_BSTR) {
            return None;
        }
        // SAFETY: a VT_ARRAY's member is a SAFEARRAY of BSTRs; each element is copied out and
        // freed.
        unsafe {
            let psa: *const SAFEARRAY = self.0.Anonymous.Anonymous.Anonymous.parray;
            if psa.is_null() {
                return Some(Vec::new());
            }
            let (mut lo, mut hi) = (0i32, -1i32);
            if SafeArrayGetLBound(psa, 1, &mut lo) < 0 || SafeArrayGetUBound(psa, 1, &mut hi) < 0 {
                return None;
            }
            let mut out = Vec::new();
            for i in lo..=hi {
                if out.len() >= max {
                    break;
                }
                let mut b: BSTR = std::ptr::null_mut();
                if SafeArrayGetElement(psa, &i, (&mut b as *mut BSTR).cast()) >= 0 {
                    out.push(Bstr(b).units());
                }
            }
            Some(out)
        }
    }

    /// The recovery password out of a VT_BSTR, straight into locked memory; the BSTR's units are
    /// zeroed right after (the variant still frees them).
    fn take_secret(&mut self) -> Option<Secret> {
        if self.vt() != VT_BSTR {
            return None;
        }
        // SAFETY: a live BSTR owned by this variant; we write zeros over its own units only.
        unsafe {
            let b = self.0.Anonymous.Anonymous.Anonymous.bstrVal;
            let units = bstr_units(b);
            let s = Secret::from_utf16(units);
            let p = b as *mut u16;
            for i in 0..units.len() {
                std::ptr::write_volatile(p.add(i), 0);
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            s
        }
    }

    fn i4(v: i32) -> Var {
        let mut x = Var::empty();
        // Setting the tag and its member together.
        x.0.Anonymous.Anonymous.vt = VT_I4;
        x.0.Anonymous.Anonymous.Anonymous.lVal = v;
        x
    }

    fn bstr_of(s: &str) -> Var {
        let mut x = Var::empty();
        let b = Bstr::new(s);
        // The variant takes the BSTR (VariantClear frees it).
        x.0.Anonymous.Anonymous.vt = VT_BSTR;
        x.0.Anonymous.Anonymous.Anonymous.bstrVal = b.0;
        std::mem::forget(b);
        x
    }

    fn is_null(&self) -> bool {
        matches!(self.vt(), VT_EMPTY | VT_NULL)
    }
}

impl Drop for Var {
    fn drop(&mut self) {
        // SAFETY: a variant we own.
        unsafe { VariantClear(&mut self.0) };
    }
}

/// An argument to a method.
enum Arg<'a> {
    U32(u32),
    Str(&'a str),
}

/// A connection to one namespace.
struct Wmi {
    svc: Obj,
    _com: Com,
}

impl Wmi {
    /// Connect to `namespace` on this computer, with packet privacy.
    fn connect(namespace: &str) -> Result<Wmi, u32> {
        let com = Com::mta();
        // SAFETY: process-wide defaults; a second call (RPC_E_TOO_LATE) changes nothing.
        unsafe {
            CoInitializeSecurity(std::ptr::null_mut(), -1, std::ptr::null(), std::ptr::null(), RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, std::ptr::null(), 0, std::ptr::null());
        }
        let mut p: *mut c_void = std::ptr::null_mut();
        // SAFETY: an out pointer for the interface asked for.
        check(unsafe { CoCreateInstance(&CLSID_WBEM_LOCATOR, std::ptr::null_mut(), CLSCTX_INPROC_SERVER, &IID_IWBEM_LOCATOR, &mut p) })?;
        let locator = Obj::from_raw(p).ok_or(crate::com::E_POINTER as u32)?;
        let ns = Bstr::new(namespace);
        let mut s: *mut c_void = std::ptr::null_mut();
        // SAFETY: IWbemLocator::ConnectServer(ns, user, password, locale, flags, authority,
        // context, services**): the current user, no context.
        check(unsafe {
            let f: extern "system" fn(*mut c_void, BSTR, BSTR, BSTR, BSTR, i32, BSTR, *mut c_void, *mut *mut c_void) -> HRESULT = std::mem::transmute(locator.f(slot::CONNECT_SERVER));
            f(locator.0, ns.0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), &mut s)
        })?;
        let svc = Obj::from_raw(s).ok_or(crate::com::E_POINTER as u32)?;
        blanket(&svc)?;
        Ok(Wmi { svc, _com: com })
    }

    /// Every object a WQL query returns (at most `max`).
    fn query(&self, wql: &str, max: usize) -> Result<Vec<Obj>, u32> {
        let (lang, q) = (Bstr::new("WQL"), Bstr::new(wql));
        let mut e: *mut c_void = std::ptr::null_mut();
        // SAFETY: IWbemServices::ExecQuery(lang, query, flags, context, enum**).
        check(unsafe {
            let f: extern "system" fn(*mut c_void, BSTR, BSTR, i32, *mut c_void, *mut *mut c_void) -> HRESULT = std::mem::transmute(self.svc.f(slot::EXEC_QUERY));
            f(self.svc.0, lang.0, q.0, WBEM_FLAG_RETURN_IMMEDIATELY | WBEM_FLAG_FORWARD_ONLY, std::ptr::null_mut(), &mut e)
        })?;
        let en = Obj::from_raw(e).ok_or(crate::com::E_POINTER as u32)?;
        blanket(&en)?;
        let mut out = Vec::new();
        while out.len() < max {
            let mut o: *mut c_void = std::ptr::null_mut();
            let mut got = 0u32;
            // SAFETY: IEnumWbemClassObject::Next(timeout, count, objects*, returned*).
            let hr = unsafe {
                let f: extern "system" fn(*mut c_void, i32, u32, *mut *mut c_void, *mut u32) -> HRESULT = std::mem::transmute(en.f(slot::NEXT));
                f(en.0, WBEM_INFINITE, 1, &mut o, &mut got)
            };
            check(hr)?;
            match (got, Obj::from_raw(o)) {
                (1, Some(obj)) => out.push(obj),
                _ => break, // WBEM_S_FALSE: the end
            }
        }
        Ok(out)
    }

    /// A property of an object (or an out-parameter of a method's result).
    fn get(obj: &Obj, name: &str) -> Result<Var, u32> {
        let n = crate::host::wide(name);
        let mut v = Var::empty();
        // SAFETY: IWbemClassObject::Get(name, flags, VARIANT*, type*, flavor*).
        check(unsafe {
            let f: extern "system" fn(*mut c_void, *const u16, i32, *mut VARIANT, *mut i32, *mut i32) -> HRESULT = std::mem::transmute(obj.f(slot::GET));
            f(obj.0, n.as_ptr(), 0, &mut v.0, std::ptr::null_mut(), std::ptr::null_mut())
        })?;
        Ok(v)
    }

    /// Run `method` of `class` on the object at `path` (an instance's `__PATH`, or the class
    /// name for a static method) with `args`: the out-parameters object.
    fn call(&self, path: &str, class: &str, method: &str, args: &[(&str, Arg)]) -> Result<Obj, u32> {
        let cls = Bstr::new(class);
        let mut c: *mut c_void = std::ptr::null_mut();
        // SAFETY: IWbemServices::GetObject(path, flags, context, object**, callresult**).
        check(unsafe {
            let f: extern "system" fn(*mut c_void, BSTR, i32, *mut c_void, *mut *mut c_void, *mut *mut c_void) -> HRESULT = std::mem::transmute(self.svc.f(slot::GET_OBJECT));
            f(self.svc.0, cls.0, 0, std::ptr::null_mut(), &mut c, std::ptr::null_mut())
        })?;
        let class_obj = Obj::from_raw(c).ok_or(crate::com::E_POINTER as u32)?;
        let m = crate::host::wide(method);
        let mut sig: *mut c_void = std::ptr::null_mut();
        // SAFETY: IWbemClassObject::GetMethod(name, flags, in-signature**, out-signature**).
        check(unsafe {
            let f: extern "system" fn(*mut c_void, *const u16, i32, *mut *mut c_void, *mut *mut c_void) -> HRESULT = std::mem::transmute(class_obj.f(slot::GET_METHOD));
            f(class_obj.0, m.as_ptr(), 0, &mut sig, std::ptr::null_mut())
        })?;
        let input = match Obj::from_raw(sig) {
            None => None, // the method takes nothing
            Some(sig) => {
                let mut i: *mut c_void = std::ptr::null_mut();
                // SAFETY: IWbemClassObject::SpawnInstance(flags, instance**).
                check(unsafe {
                    let f: extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT = std::mem::transmute(sig.f(slot::SPAWN_INSTANCE));
                    f(sig.0, 0, &mut i)
                })?;
                let inst = Obj::from_raw(i).ok_or(crate::com::E_POINTER as u32)?;
                for (name, a) in args {
                    let mut v = match a {
                        Arg::U32(n) => Var::i4(*n as i32),
                        Arg::Str(s) => Var::bstr_of(s),
                    };
                    let n = crate::host::wide(name);
                    // SAFETY: IWbemClassObject::Put(name, flags, VARIANT*, type 0 = the
                    // property's own); the value is copied by the callee.
                    let hr = unsafe {
                        let f: extern "system" fn(*mut c_void, *const u16, i32, *mut VARIANT, i32) -> HRESULT = std::mem::transmute(inst.f(slot::PUT));
                        f(inst.0, n.as_ptr(), 0, &mut v.0, 0)
                    };
                    check(hr)?;
                }
                Some(inst)
            }
        };
        let (p, mname) = (Bstr::new(path), Bstr::new(method));
        let mut out: *mut c_void = std::ptr::null_mut();
        // SAFETY: IWbemServices::ExecMethod(path, method, flags, context, in, out**, callresult**).
        check(unsafe {
            let f: extern "system" fn(*mut c_void, BSTR, BSTR, i32, *mut c_void, *mut c_void, *mut *mut c_void, *mut *mut c_void) -> HRESULT = std::mem::transmute(self.svc.f(slot::EXEC_METHOD));
            f(self.svc.0, p.0, mname.0, 0, std::ptr::null_mut(), input.as_ref().map_or(std::ptr::null_mut(), |o| o.0), &mut out, std::ptr::null_mut())
        })?;
        Obj::from_raw(out).ok_or(crate::com::E_POINTER as u32)
    }
}

/// Packet privacy on a proxy (the BitLocker namespace refuses less).
fn blanket(o: &Obj) -> Result<(), u32> {
    // SAFETY: a proxy we hold; default principal and identity.
    check(unsafe { CoSetProxyBlanket(o.0, RPC_C_AUTHN_WINNT, 0, std::ptr::null(), RPC_C_AUTHN_LEVEL_PKT_PRIVACY, RPC_C_IMP_LEVEL_IMPERSONATE, std::ptr::null(), 0) })
}

// ---------- BitLocker through Win32_EncryptableVolume ----------

const CLASS: &str = "Win32_EncryptableVolume";

/// The real BitLocker layer (the helper's; the tests use `fve::Fake`).
pub struct Bitlocker {
    wmi: Wmi,
    /// device id → `__PATH`
    paths: std::cell::RefCell<Vec<(String, String)>>,
}

impl Bitlocker {
    pub fn connect() -> Result<Bitlocker, u32> {
        Ok(Bitlocker { wmi: Wmi::connect(BITLOCKER_NS)?, paths: Default::default() })
    }

    fn path(&self, dev: &str) -> Result<String, u32> {
        self.paths.borrow().iter().find(|(d, _)| d.eq_ignore_ascii_case(dev)).map(|(_, p)| p.clone()).ok_or(0x8004_1002) // WBEM_E_NOT_FOUND
    }

    /// Run a method; its ReturnValue must be 0 (else that is the failure's code).
    fn run(&self, dev: &str, method: &str, args: &[(&str, Arg)]) -> Result<Obj, u32> {
        let out = self.wmi.call(&self.path(dev)?, CLASS, method, args)?;
        match Wmi::get(&out, "ReturnValue")?.u32() {
            Some(0) => Ok(out),
            Some(rv) => Err(rv),
            None => Err(0x8004_1005), // WBEM_E_TYPE_MISMATCH
        }
    }

    fn out_u32(&self, dev: &str, method: &str, name: &str) -> Result<u32, u32> {
        let out = self.run(dev, method, &[])?;
        Wmi::get(&out, name)?.u32().ok_or(0x8004_1005)
    }
}

fn text(units: &[u16]) -> String {
    String::from_utf16_lossy(units)
}

impl crate::fve::Fve for Bitlocker {
    fn volumes(&self) -> Result<Vec<(String, String)>, u32> {
        let objs = self.wmi.query(&format!("SELECT * FROM {CLASS}"), crate::fve::MAX_VOLUMES)?;
        let mut out = Vec::new();
        let mut paths = Vec::new();
        for o in &objs {
            let dev = Wmi::get(o, "DeviceID")?.bstr().map(|u| text(&u)).unwrap_or_default();
            let letter = Wmi::get(o, "DriveLetter").ok().and_then(|v| v.bstr()).map(|u| text(&u)).unwrap_or_default();
            let path = Wmi::get(o, "__PATH")?.bstr().map(|u| text(&u)).unwrap_or_default();
            if crate::bitlocker::valid_volume_path(&dev) && !path.is_empty() {
                paths.push((dev.clone(), path));
                out.push((dev, letter));
            }
        }
        *self.paths.borrow_mut() = paths;
        Ok(out)
    }

    fn conversion(&self, dev: &str) -> Result<(u32, u32, u32), u32> {
        let out = self.run(dev, "GetConversionStatus", &[])?;
        let g = |n: &str| Wmi::get(&out, n).ok().and_then(|v| v.u32());
        Ok((g("ConversionStatus").ok_or(0x8004_1005u32)?, g("EncryptionPercentage").unwrap_or(0), g("EncryptionFlags").unwrap_or(0)))
    }

    fn protection(&self, dev: &str) -> Result<u32, u32> {
        self.out_u32(dev, "GetProtectionStatus", "ProtectionStatus")
    }

    fn lock(&self, dev: &str) -> Result<u32, u32> {
        self.out_u32(dev, "GetLockStatus", "LockStatus")
    }

    fn method(&self, dev: &str) -> Result<(i32, String), u32> {
        let out = self.run(dev, "GetEncryptionMethod", &[])?;
        let m = Wmi::get(&out, "EncryptionMethod")?.int().ok_or(0x8004_1005u32)? as i32;
        let hw = Wmi::get(&out, "SelfEncryptionDriveEncryptionMethod").ok().and_then(|v| v.bstr()).map(|u| text(&u)).unwrap_or_default();
        Ok((m, hw))
    }

    fn suspend_count(&self, dev: &str) -> Result<u32, u32> {
        self.out_u32(dev, "GetSuspendCount", "SuspendCount")
    }

    fn protectors(&self, dev: &str) -> Result<Vec<String>, u32> {
        let out = self.run(dev, "GetKeyProtectors", &[("KeyProtectorType", Arg::U32(0))])?;
        let v = Wmi::get(&out, "VolumeKeyProtectorID")?;
        if v.is_null() {
            return Ok(Vec::new());
        }
        Ok(v.bstr_array(crate::fve::MAX_PROTECTORS).ok_or(0x8004_1005u32)?.iter().map(|u| text(u)).collect())
    }

    fn protector_type(&self, dev: &str, id: &str) -> Result<u32, u32> {
        let out = self.run(dev, "GetKeyProtectorType", &[("VolumeKeyProtectorID", Arg::Str(id))])?;
        Wmi::get(&out, "KeyProtectorType")?.u32().ok_or(0x8004_1005)
    }

    fn password(&self, dev: &str, id: &str) -> Result<Secret, u32> {
        let out = self.run(dev, "GetKeyProtectorNumericalPassword", &[("VolumeKeyProtectorID", Arg::Str(id))])?;
        let mut v = Wmi::get(&out, "NumericalPassword")?;
        let s = v.take_secret();
        drop(v);
        drop(out);
        s.ok_or(0x8004_1005)
    }

    fn disable(&self, dev: &str, count: u32) -> Result<(), u32> {
        self.run(dev, "DisableKeyProtectors", &[("DisableCount", Arg::U32(count))]).map(|_| ())
    }

    fn enable(&self, dev: &str) -> Result<(), u32> {
        self.run(dev, "EnableKeyProtectors", &[]).map(|_| ())
    }
}
