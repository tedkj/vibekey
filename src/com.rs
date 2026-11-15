//! Hand-written COM over windows-sys (VibeServe's `firewall.rs` pattern): an owned interface
//! pointer with calls by vtable slot, COM for a thread, and BSTRs we free. The slot numbers are
//! the SDK headers' (propsys.h, wbemcli.h), noted where they are used.

use std::ffi::c_void;
use windows_sys::Win32::Foundation::{SysAllocString, SysFreeString};
use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_MULTITHREADED, CoInitializeEx, CoUninitialize};
use windows_sys::core::{BSTR, GUID, HRESULT};

/// A COM interface pointer we own one reference to.
pub struct Obj(pub *mut c_void);

impl Obj {
    /// The function in vtable slot `n`.
    ///
    /// # Safety
    /// `n` is a slot this object's interface has, and the caller casts it to that slot's type.
    pub unsafe fn f(&self, n: usize) -> *const c_void {
        // SAFETY: a live COM object starts with its vtable pointer.
        unsafe { *(*(self.0 as *const *const *const c_void)).add(n) }
    }

    /// IUnknown::QueryInterface (slot 0).
    pub fn query(&self, iid: &GUID) -> Result<Obj, HRESULT> {
        let mut p: *mut c_void = std::ptr::null_mut();
        // SAFETY: slot 0 of every interface.
        let hr = unsafe {
            let f: extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT = std::mem::transmute(self.f(0));
            f(self.0, iid, &mut p)
        };
        if hr < 0 || p.is_null() { Err(if hr < 0 { hr } else { E_POINTER }) } else { Ok(Obj(p)) }
    }

    /// From an out pointer a call filled: None for null.
    pub fn from_raw(p: *mut c_void) -> Option<Obj> {
        (!p.is_null()).then_some(Obj(p))
    }
}

impl Drop for Obj {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: IUnknown::Release in slot 2 of every COM interface.
            unsafe {
                let f: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(self.f(2));
                f(self.0);
            }
        }
    }
}

pub const E_POINTER: HRESULT = 0x8000_4003_u32 as i32;

/// COM for this thread while it lives; an apartment already there is used as it is.
pub struct Com(bool);

impl Com {
    /// Multithreaded (WMI in the helper).
    pub fn mta() -> Com {
        // SAFETY: no reserved argument; balanced in Drop when it succeeded.
        Com(unsafe { CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32) } >= 0)
    }

    /// Single-threaded (the shell's property store on a worker).
    pub fn sta() -> Com {
        // SAFETY: as above.
        Com(unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) } >= 0)
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: this thread's successful CoInitializeEx.
            unsafe { CoUninitialize() };
        }
    }
}

/// A BSTR we free.
pub struct Bstr(pub BSTR);

impl Bstr {
    pub fn new(s: &str) -> Bstr {
        let w = crate::host::wide(s);
        // SAFETY: a NUL-terminated string; the copy is ours to free.
        Bstr(unsafe { SysAllocString(w.as_ptr()) })
    }

    /// Its UTF-16 units (exact).
    pub fn units(&self) -> Vec<u16> {
        // SAFETY: a BSTR's length prefix gives its units.
        unsafe { bstr_units(self.0) }.to_vec()
    }
}

impl Drop for Bstr {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: allocated by SysAllocString or handed to us by the API.
            unsafe { SysFreeString(self.0) };
        }
    }
}

/// A BSTR's units, by its length prefix (an empty slice for null).
///
/// # Safety
/// `b` is null or a live BSTR.
pub unsafe fn bstr_units<'a>(b: BSTR) -> &'a [u16] {
    if b.is_null() {
        return &[];
    }
    // SAFETY: a BSTR is preceded by its byte length (u32).
    unsafe {
        let n = windows_sys::Win32::Foundation::SysStringLen(b) as usize;
        std::slice::from_raw_parts(b, n)
    }
}

/// "0x8004100E".
pub fn hr_text(hr: HRESULT) -> String {
    format!("0x{:08X}", hr as u32)
}
