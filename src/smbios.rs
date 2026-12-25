//! Which PC this is, for the card: SMBIOS type 1 (System Information) from the firmware table
//! Windows keeps (`GetSystemFirmwareTable('RSMB')`, no admin): maker, model and serial number.
//! The parser is strict and bounded; every string is outside text (cleaned at display).

/// Type 1's strings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemInfo {
    pub maker: String,
    pub model: String,
    pub serial: String,
}

/// Placeholders makers leave in: shown as nothing rather than as a serial.
fn placeholder(s: &str) -> bool {
    let s = s.trim();
    s.is_empty()
        || s.bytes().all(|c| matches!(c, b'0' | b' ' | b'.'))
        || ["to be filled by o.e.m.", "default string", "system serial number", "system product name", "system manufacturer", "not specified", "none", "n/a", "123456789"]
            .iter()
            .any(|p| s.eq_ignore_ascii_case(p))
}

/// The strings after a structure's formatted area: `n` (1-based) of the set that starts at
/// `at`, None when the set ends first or runs past the table.
fn string_at(d: &[u8], at: usize, n: u8) -> Option<String> {
    if n == 0 {
        return None;
    }
    let mut i = at;
    let mut k = 1u8;
    loop {
        let end = i + d.get(i..)?.iter().position(|&b| b == 0)?;
        if end == i {
            return None; // the double NUL: the set ended
        }
        if k == n {
            let s = String::from_utf8_lossy(&d[i..end]);
            return Some(crate::text::clean_max(&s, 64));
        }
        k = k.checked_add(1)?;
        i = end + 1;
    }
}

/// Type 1 out of the raw table (`RawSMBIOSData`: 8 bytes of header, then the structures).
/// None when there is no type 1 or the table is malformed before it.
pub fn parse(raw: &[u8]) -> Option<SystemInfo> {
    let len = u32::from_le_bytes(raw.get(4..8)?.try_into().ok()?) as usize;
    let d = raw.get(8..8 + len.min(raw.len().saturating_sub(8)))?;
    let mut p = 0usize;
    // A table has tens of structures; the bound stops a loop on a malformed one.
    for _ in 0..4096 {
        let kind = *d.get(p)?;
        let flen = *d.get(p + 1)? as usize;
        if flen < 4 || p + flen > d.len() {
            return None;
        }
        // The string set: up to its double NUL.
        let strings = p + flen;
        let mut q = strings;
        loop {
            match (d.get(q), d.get(q + 1)) {
                (Some(0), Some(0)) => break,
                (Some(_), Some(_)) => q += 1,
                _ => return None,
            }
        }
        if kind == 1 && flen >= 8 {
            let s = |off: usize| string_at(d, strings, d[p + off]).filter(|s| !placeholder(s)).unwrap_or_default();
            return Some(SystemInfo { maker: s(4), model: s(5), serial: s(7) });
        }
        if kind == 127 {
            return None; // end of table
        }
        p = q + 2;
    }
    None
}

/// This PC's type 1, None when Windows gives no table or it has none.
pub fn read() -> Option<SystemInfo> {
    use windows_sys::Win32::System::SystemInformation::GetSystemFirmwareTable;
    const RSMB: u32 = u32::from_be_bytes(*b"RSMB");
    // SAFETY: a size query with no buffer.
    let n = unsafe { GetSystemFirmwareTable(RSMB, 0, std::ptr::null_mut(), 0) } as usize;
    if n == 0 || n > 1 << 20 {
        return None;
    }
    let mut buf = vec![0u8; n];
    // SAFETY: a buffer of the size asked for.
    let got = unsafe { GetSystemFirmwareTable(RSMB, 0, buf.as_mut_ptr().cast(), n as u32) } as usize;
    if got == 0 || got > n {
        return None;
    }
    parse(&buf[..got])
}
