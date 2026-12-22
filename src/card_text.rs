//! Every word on the recovery card, in one file. The card is English only (Ted, 2026-11-04).
//! `{}`-style holes are filled by `card.rs` with `fill` (named holes, never positional).

use crate::events::Dest;

// ---- the file and the page ----
pub const FILE_NAME: &str = "BitLocker key {pc}.html";
pub const PAGE_TITLE: &str = "BitLocker key {pc}";

// ---- the card ----
pub const CARD_TITLE: &str = "BitLocker recovery key";
pub const PC: &str = "PC";
pub const MAKE_MODEL: &str = "Make and model";
pub const SERIAL: &str = "Serial number";
pub const DRIVE: &str = "Drive";
pub const KEY_ID: &str = "Key ID";
pub const KEY: &str = "Recovery key (48 digits)";
pub const DATE: &str = "Date";
pub const CUT: &str = "Cut along the dashed line.";
pub const UNKNOWN: &str = "unknown";

// ---- under the card ----
pub const WHAT_H: &str = "What is this?";
pub const WHAT: &str = "The disk in this PC is encrypted with BitLocker. Normally it unlocks by itself when the PC starts. The recovery key is the spare key: without it, nobody can read the disk if that automatic unlock ever fails.";
pub const WHEN_H: &str = "When will the PC ask for it?";
pub const WHEN: &str = "After a BIOS update, when a part was replaced (motherboard, disk or other), after a repair, or after too many wrong PIN tries. A blue screen then asks for the recovery key.";
pub const HOW_H: &str = "How to type it in";
pub const HOW: &str = "Check that the key ID on the screen starts with the same 8 characters as on the card: {id8}. Then type the 48 digits; the dashes appear by themselves. If the number keys do not work, F1 to F10 type 1 to 9 and 0.";
pub const WHERE_H: &str = "Where else is the key kept?";
pub const BACKED_ENTRA: &str = "Windows backed the key up to the work account {where} ({date}).";
pub const BACKED_AD: &str = "Windows backed the key up to the domain {where} ({date}).";
pub const BACKED_MSA: &str = "Windows backed the key up to a Microsoft account ({date}). Find it at aka.ms/myrecoverykey, signed in as that account.";
pub const OLDER: &str = "Note: what was backed up is an older key, not this one.";
pub const BACKED_LETTER: &str = "That was for the drive that was {letter} on that date, which may be another drive.";
pub const BACKED_WHICH: &str = "That backup is of the key with ID {id8} only; Windows cannot show a backup of any other key of this drive.";
pub const BACKED_WHICH_UNKNOWN: &str = "Which of this drive's keys was backed up is not known.";
pub const NO_BACKUP: &str = "Windows cannot show any backup of this key. This card may be the only copy.";
pub const NO_BACKUP_KNOWN: &str = "Whether the key is backed up anywhere else was not known when this card was made.";
pub const LINKED: &str = "Accounts on this PC linked to a Microsoft account: {list}. If the key was saved there, it is at aka.ms/myrecoverykey.";
pub const KEEP: &str = "Keep this card away from the PC: anyone with the card and the PC can read the disk.";

// ---- the technician's section ----
pub const TECH_H: &str = "Details for the technician";
pub const METHOD: &str = "Encryption method";
pub const PROTECTOR: &str = "Protector";
pub const THIS_ONE: &str = "(this card)";
pub const MADE_WITH: &str = "Made with VibeKey {version}.";

/// A protector type in words (`GetKeyProtectorType`).
pub fn protector(kind: Option<u32>) -> &'static str {
    match kind {
        Some(1) => "TPM",
        // Type 2 is also a data drive's automatic unlock key, and a key saved as a .BEK file.
        Some(2) => "External key (startup key, key file or automatic unlock)",
        Some(3) => "Recovery password (48 digits)",
        Some(4) => "TPM and PIN",
        Some(5) => "TPM and startup key",
        Some(6) => "TPM, PIN and startup key",
        Some(7) => "Public key (smart card)",
        Some(8) => "Password",
        Some(9) => "TPM certificate",
        Some(10) => "Active Directory account",
        _ => "Unknown protector",
    }
}

/// The backup sentence for a destination.
pub fn backed(dest: Dest) -> &'static str {
    match dest {
        Dest::Entra => BACKED_ENTRA,
        Dest::Ad => BACKED_AD,
        Dest::Msa => BACKED_MSA,
    }
}

const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

/// A date on the card: "22 October 2026" (no dd/mm doubt).
pub fn date(unix: i64, utc_offset_s: i64) -> String {
    let (y, m, d) = crate::bitlocker::civil((unix + utc_offset_s).div_euclid(86_400));
    format!("{d} {} {y}", MONTHS[(m - 1) as usize])
}

/// `text` with each `{name}` replaced by its value (values are inserted as given: escape first).
pub fn fill(text: &str, holes: &[(&str, &str)]) -> String {
    let mut out = text.to_string();
    for (k, v) in holes {
        out = out.replace(&format!("{{{k}}}"), v);
    }
    out
}

/// Every text, for the tests.
pub const ALL: [&str; 35] = [
    FILE_NAME, PAGE_TITLE, CARD_TITLE, PC, MAKE_MODEL, SERIAL, DRIVE, KEY_ID, KEY, DATE, CUT, UNKNOWN, WHAT_H, WHAT, WHEN_H, WHEN, HOW_H, HOW, WHERE_H, BACKED_ENTRA, BACKED_AD, BACKED_MSA, OLDER, BACKED_LETTER, BACKED_WHICH, BACKED_WHICH_UNKNOWN, NO_BACKUP, NO_BACKUP_KNOWN, LINKED,
    KEEP, TECH_H, METHOD, PROTECTOR, THIS_ONE, MADE_WITH,
];
