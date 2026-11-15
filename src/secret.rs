//! The recovery password's only home (SPEC section 5, binding).
//!
//! `Locked` is a buffer of whole pages from `VirtualAlloc`, pinned with `VirtualLock` (not
//! written to the page file), left out of Windows Error Reporting's dumps
//! (`WerRegisterExcludedMemoryBlock`), and zeroed with volatile writes when it is wiped and when
//! it is dropped. It never grows: a write past its capacity is refused, so no copy is left behind
//! by a reallocation. `Secret` is a validated recovery password (48 ASCII digits) in one.
//!
//! Neither has `Clone`; `Debug` and `Display` print `<secret>`. The bytes leave only through
//! `digits()` / `group()` (the card writer, the shown text, the pipe's encoder), each of which
//! writes them straight into a file handle, a pipe or Slint's property, never into a `String`.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering, compiler_fence};

/// A pinned, zeroed-on-drop byte buffer of fixed capacity.
pub struct Locked {
    ptr: *mut u8,
    cap: usize,
    len: usize,
    pinned: bool,
}

// SAFETY: the buffer is owned by this value alone (no aliasing pointers are handed out beyond
// borrows of `self`), so moving it to another thread is moving a Box.
unsafe impl Send for Locked {}

const PAGE: usize = 4096;

/// Set for good once a `Locked` could not be pinned (`VirtualLock`: the process's lock quota ran
/// out) or left out of crash reports (`WerRegisterExcludedMemoryBlock`: its table is full). The
/// window says so once (KEY-9); the buffer still works and is still wiped.
static UNGUARDED: AtomicBool = AtomicBool::new(false);

/// Whether any `Locked` so far went without its page-file or crash-report guard.
pub fn unguarded() -> bool {
    UNGUARDED.load(Ordering::SeqCst)
}

/// Tests (their own process): start over, to see the other guard fail too.
#[doc(hidden)]
pub fn reset_unguarded() {
    UNGUARDED.store(false, Ordering::SeqCst);
}

/// Zero `n` bytes at `p` with writes the compiler may not drop.
///
/// # Safety
/// `p..p+n` is writable memory of ours.
unsafe fn zero(p: *mut u8, n: usize) {
    for i in 0..n {
        // SAFETY: inside the range the caller vouches for.
        unsafe { std::ptr::write_volatile(p.add(i), 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

impl Locked {
    /// A buffer of at least `cap` bytes (whole pages). None when Windows gives no memory.
    pub fn new(cap: usize) -> Option<Locked> {
        use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualLock};
        let cap = cap.max(1).div_ceil(PAGE) * PAGE;
        // SAFETY: a fresh private allocation; freed in Drop.
        let ptr = unsafe { VirtualAlloc(std::ptr::null(), cap, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) } as *mut u8;
        if ptr.is_null() {
            return None;
        }
        // SAFETY: the range just allocated.
        let pinned = unsafe { VirtualLock(ptr as *const _, cap) } != 0;
        // Out of crash reports (WER): a dump of this process must not carry the key.
        // SAFETY: the range just allocated; unregistered in Drop.
        let excluded = unsafe { windows_sys::Win32::System::ErrorReporting::WerRegisterExcludedMemoryBlock(ptr as *const _, cap as u32) } == 0;
        if !pinned || !excluded {
            UNGUARDED.store(true, Ordering::SeqCst);
        }
        Some(Locked { ptr, cap, len: 0, pinned })
    }

    /// Whether `VirtualLock` took (the process's lock quota can run out).
    pub fn pinned(&self) -> bool {
        self.pinned
    }

    pub fn capacity(&self) -> usize {
        self.cap
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: the first `len` bytes are initialized (the whole allocation is, by VirtualAlloc).
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// The whole capacity, to read into (then `set_len`).
    pub fn spare(&mut self) -> &mut [u8] {
        // SAFETY: the allocation is `cap` bytes, ours, zero-initialized by VirtualAlloc.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.cap) }
    }

    pub fn set_len(&mut self, n: usize) {
        self.len = n.min(self.cap);
    }

    /// Append `b`; false (nothing written) when it does not fit.
    pub fn push(&mut self, b: &[u8]) -> bool {
        if b.len() > self.cap - self.len {
            return false;
        }
        // SAFETY: room checked above; `b` cannot overlap our private pages unless it is a borrow
        // of `self`, which `&mut self` rules out.
        unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), self.ptr.add(self.len), b.len()) };
        self.len += b.len();
        true
    }

    /// Drop the first `n` bytes: the rest moves to the front and the freed tail is zeroed.
    pub fn consume(&mut self, n: usize) {
        let n = n.min(self.len);
        // SAFETY: both ranges inside the allocation; `copy` allows overlap.
        unsafe {
            std::ptr::copy(self.ptr.add(n), self.ptr, self.len - n);
            zero(self.ptr.add(self.len - n), n);
        }
        self.len -= n;
    }

    /// Zero the whole buffer (not only what is in use) and empty it.
    pub fn wipe(&mut self) {
        // SAFETY: the whole allocation is ours.
        unsafe { zero(self.ptr, self.cap) };
        self.len = 0;
    }

    /// Tests: the raw pointer, to read the memory after a wipe.
    #[doc(hidden)]
    pub fn raw(&self) -> *const u8 {
        self.ptr
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree, VirtualUnlock};
        self.wipe();
        // SAFETY: the allocation made in `new`, released once.
        unsafe {
            windows_sys::Win32::System::ErrorReporting::WerUnregisterExcludedMemoryBlock(self.ptr as *const _);
            if self.pinned {
                VirtualUnlock(self.ptr as *const _, self.cap);
            }
            VirtualFree(self.ptr as *mut _, 0, MEM_RELEASE);
        }
    }
}

impl fmt::Debug for Locked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<secret>")
    }
}

/// The number of digits in a recovery password.
pub const DIGITS: usize = 48;

/// A BitLocker recovery password: 48 ASCII digits (8 groups of 6), in locked memory.
pub struct Secret(Locked);

impl Secret {
    /// From 48 ASCII digits, or the 55-character dashed form ("123456-…"). The digits are copied
    /// straight into locked memory; anything else (a wrong length, a stray character) is None.
    pub fn from_ascii(b: &[u8]) -> Option<Secret> {
        let dashed = b.len() == 55 && (0..55).all(|i| if i % 7 == 6 { b[i] == b'-' } else { b[i].is_ascii_digit() });
        let plain = b.len() == DIGITS && b.iter().all(u8::is_ascii_digit);
        if !dashed && !plain {
            return None;
        }
        let mut l = Locked::new(DIGITS)?;
        for (i, &c) in b.iter().enumerate() {
            if !(dashed && i % 7 == 6) {
                l.push(&[c]);
            }
        }
        Some(Secret(l))
    }

    /// From UTF-16 as WMI hands it over (the dashed form). The units are read one by one into
    /// locked memory; nothing is converted through a `String`.
    pub fn from_utf16(w: &[u16]) -> Option<Secret> {
        if w.len() != 55 && w.len() != DIGITS {
            return None;
        }
        let mut b = Locked::new(64)?;
        for &u in w {
            if u > 0x7F {
                return None;
            }
            b.push(&[u as u8]);
        }
        Secret::from_ascii(b.as_slice())
    }

    /// The 48 digits.
    pub fn digits(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Group `i` (0..8) of 6 digits.
    pub fn group(&self, i: usize) -> &[u8] {
        self.0.as_slice().get(i * 6..i * 6 + 6).unwrap_or(&[])
    }

    /// BitLocker's own check: every group of 6 is a multiple of 11 below 720 896 (11 x 65 536).
    /// A password that fails it was mangled on its way (it would not unlock the disk).
    pub fn valid(&self) -> bool {
        self.digits().len() == DIGITS
            && (0..8).all(|i| {
            let n = self.group(i).iter().fold(0u32, |a, d| a * 10 + u32::from(d - b'0'));
            n % 11 == 0 && n < 720_896
        })
    }

    pub fn pinned(&self) -> bool {
        self.0.pinned()
    }

    /// A second copy in locked memory of its own (no `Clone`: every copy is asked for by name).
    /// The card writer takes one so it never holds the window's keys while it writes.
    pub fn copy_locked(&self) -> Option<Secret> {
        Secret::from_ascii(self.digits())
    }

    /// Zero it now (it stays a Secret of no digits).
    pub fn wipe(&mut self) {
        self.0.wipe();
    }

    #[doc(hidden)]
    pub fn raw(&self) -> *const u8 {
        self.0.raw()
    }

    /// The dashed form for the screen, in a locked buffer of its own ("123456-…", 55 bytes).
    pub fn dashed(&self) -> Option<Locked> {
        let mut l = Locked::new(64)?;
        for i in 0..8 {
            if i > 0 {
                l.push(b"-");
            }
            l.push(self.group(i));
        }
        Some(l)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<secret>")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<secret>")
    }
}
