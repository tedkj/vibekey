//! Where Windows could have put the key, read without admin: the local accounts linked to a
//! Microsoft account (`NetUserEnum` level 0, `NetUserGetInfo` level 24), the Entra ID join
//! (`NetGetAadJoinInformation`) and the Active Directory domain (`NetGetJoinInformation`).

use serde::{Deserialize, Serialize};

/// A local account linked to a Microsoft account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Linked {
    /// The Microsoft account's name ("ola@hotmail.com"), cleaned.
    pub email: String,
    /// The local account's name ("Ola"), cleaned.
    pub user: String,
}

/// How this PC is tied to a work account.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Entra {
    #[default]
    None,
    /// Entra ID joined (the key can be backed up there): the tenant's name, the joining user.
    Joined { tenant: String, user: String },
    /// A work account added to Windows ("registered"), not joined: keys are not backed up there.
    Registered { tenant: String },
    Unknown(String),
}

/// What the window says about accounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Accounts {
    /// Linked Microsoft accounts; Err: the list could not be read (why).
    pub linked: Result<Vec<Linked>, String>,
    pub entra: Entra,
    /// The Active Directory domain this PC is joined to; Err: unknown (why).
    pub domain: Result<Option<String>, String>,
}

impl Default for Accounts {
    fn default() -> Self {
        Accounts { linked: Ok(Vec::new()), entra: Entra::None, domain: Ok(None) }
    }
}

/// "ola@hotmail.com (Ola), kari@outlook.com (Kari)".
pub fn linked_text(v: &[Linked]) -> String {
    v.iter().map(|l| if l.user.is_empty() { l.email.clone() } else { format!("{} ({})", l.email, l.user) }).collect::<Vec<_>>().join(", ")
}

/// The domain part of an email address, if it has one.
pub fn email_domain(e: &str) -> Option<&str> {
    e.rsplit_once('@').map(|(_, d)| d).filter(|d| !d.is_empty())
}

/// A wide C string from the API, as UTF-16 units (None for a null pointer).
///
/// # Safety
/// `p` is null or points at a NUL-terminated UTF-16 string.
unsafe fn units(p: *const u16) -> Option<Vec<u16>> {
    if p.is_null() {
        return None;
    }
    // SAFETY: NUL-terminated per the caller; bounded at 32 K units.
    let n = (0..32_768).take_while(|&i| unsafe { *p.add(i) } != 0).count();
    Some(unsafe { std::slice::from_raw_parts(p, n) }.to_vec())
}

fn shown(p: *const u16, max: usize) -> String {
    // SAFETY: the API hands NUL-terminated strings or null.
    unsafe { units(p) }.map(|u| crate::text::clean_wide(&u, max)).unwrap_or_default()
}

/// Every local account linked to a Microsoft account.
pub fn linked() -> Result<Vec<Linked>, String> {
    use windows_sys::Win32::NetworkManagement::NetManagement::*;
    let mut out = Vec::new();
    let mut resume = 0u32;
    for _ in 0..64 {
        let mut buf: *mut u8 = std::ptr::null_mut();
        let (mut read, mut total) = (0u32, 0u32);
        // SAFETY: level 0 into a buffer the API allocates (freed below).
        let r = unsafe { NetUserEnum(std::ptr::null(), 0, FILTER_NORMAL_ACCOUNT, &mut buf, MAX_PREFERRED_LENGTH, &mut read, &mut total, &mut resume) };
        if r != NERR_Success && r != 234 /* ERROR_MORE_DATA */ {
            if !buf.is_null() {
                unsafe { NetApiBufferFree(buf.cast()) };
            }
            return Err(format!("the account list could not be read (error {r})"));
        }
        let names: Vec<Vec<u16>> = (0..read as usize)
            .filter_map(|i| {
                // SAFETY: `read` USER_INFO_0 records in the buffer.
                unsafe { units((*(buf as *const USER_INFO_0).add(i)).usri0_name) }
            })
            .collect();
        if !buf.is_null() {
            // SAFETY: the API's buffer, freed once.
            unsafe { NetApiBufferFree(buf.cast()) };
        }
        for name in names {
            let mut z = name.clone();
            z.push(0);
            let mut info: *mut u8 = std::ptr::null_mut();
            // SAFETY: a NUL-terminated name; level 24 into the API's buffer (freed below).
            let r = unsafe { NetUserGetInfo(std::ptr::null(), z.as_ptr(), 24, &mut info) };
            if r == NERR_Success && !info.is_null() {
                // SAFETY: a USER_INFO_24 written by the call.
                let i24 = unsafe { &*(info as *const USER_INFO_24) };
                if i24.usri24_internet_identity != 0 {
                    let email = shown(i24.usri24_internet_principal_name, 120);
                    if !email.is_empty() {
                        out.push(Linked { email, user: crate::text::clean_wide(&name, 60) });
                    }
                }
            }
            if !info.is_null() {
                unsafe { NetApiBufferFree(info.cast()) };
            }
        }
        if r != 234 {
            break;
        }
    }
    sort(&mut out);
    Ok(out)
}

/// A total order: by email, then the account name, compared as UTF-16 units (no locale rules).
pub fn sort(v: &mut [Linked]) {
    v.sort_by(|a, b| a.email.encode_utf16().cmp(b.email.encode_utf16()).then_with(|| a.user.encode_utf16().cmp(b.user.encode_utf16())));
}

/// The Entra ID join of this device.
pub fn entra() -> Entra {
    use windows_sys::Win32::NetworkManagement::NetManagement::*;
    let mut info: *mut DSREG_JOIN_INFO = std::ptr::null_mut();
    // SAFETY: the device's own join (no tenant id); freed below.
    let hr = unsafe { NetGetAadJoinInformation(std::ptr::null(), &mut info) };
    if hr < 0 {
        return Entra::Unknown(format!("0x{:08X}", hr as u32));
    }
    if info.is_null() {
        return Entra::None;
    }
    // SAFETY: a DSREG_JOIN_INFO the call allocated.
    let j = unsafe { &*info };
    let tenant = {
        let name = shown(j.pszTenantDisplayName, 120);
        if name.is_empty() { shown(j.pszIdpDomain, 120) } else { name }
    };
    let user = shown(j.pszJoinUserEmail, 120);
    let out = match j.joinType {
        DSREG_DEVICE_JOIN => Entra::Joined { tenant, user },
        DSREG_WORKPLACE_JOIN => Entra::Registered { tenant },
        _ => Entra::None,
    };
    // SAFETY: the pointer the call gave, freed once.
    unsafe { NetFreeAadJoinInformation(info) };
    out
}

/// The Active Directory domain, None when the PC is not in one.
pub fn domain() -> Result<Option<String>, String> {
    use windows_sys::Win32::NetworkManagement::NetManagement::*;
    let mut name: windows_sys::core::PWSTR = std::ptr::null_mut();
    let mut status: NETSETUP_JOIN_STATUS = 0;
    // SAFETY: the local computer; the name buffer is the API's (freed below).
    let r = unsafe { NetGetJoinInformation(std::ptr::null(), &mut name, &mut status) };
    if r != NERR_Success {
        return Err(format!("error {r}"));
    }
    let n = shown(name, 120);
    if !name.is_null() {
        unsafe { NetApiBufferFree(name.cast()) };
    }
    Ok((status == NetSetupDomainName).then_some(n))
}

pub fn read() -> Accounts {
    Accounts { linked: linked(), entra: entra(), domain: domain() }
}
