//! The printable recovery card: a self-contained HTML page, A4 portrait, black
//! on white, inline CSS, no script, nothing loaded from anywhere. One card (about A6, a dashed
//! cut line) per recovery password, then what the key is, when the PC asks for it, how to type
//! it, where else it is kept, and the technician's details (never a second copy of a password).
//!
//! The page is built as segments: text, and holes where a password's digits go. Only the writer
//! (`cardfile::write`) fills the holes, straight from each `Secret` into the file, so the digits
//! are never in a `String`.

use crate::accounts::Linked;
use crate::backup::{Evidence, Known};
use crate::card_text::{self as ct, fill};
use crate::smbios::SystemInfo;
use crate::text::{clean_max, html};

/// One card: a recovery password of a volume.
#[derive(Clone, Debug)]
pub struct CardKey {
    /// "C: (Windows)".
    pub volume: String,
    /// `\\?\Volume{…}\` (the save dialog warns when the card would land on it).
    pub volume_id: String,
    /// The recovery password protector's id `{…}`.
    pub key_id: String,
    /// Index into the secrets the writer is given.
    pub key: usize,
    /// "XTS-AES 128", if read.
    pub method: Option<String>,
    /// Every protector of the volume: (type, id).
    pub protectors: Vec<(Option<u32>, String)>,
    pub evidence: Evidence,
    /// The Entra tenant or AD domain the evidence names.
    pub tenant: Option<String>,
    pub domain: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Input {
    /// This PC's name.
    pub pc: String,
    pub system: SystemInfo,
    /// Unix seconds, and the local offset from UTC.
    pub now: i64,
    pub utc_offset: i64,
    pub version: String,
    pub linked: Vec<Linked>,
    pub cards: Vec<CardKey>,
}

/// A piece of the page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seg {
    Text(String),
    /// The digits of secret `key`, groups 1-4 (`half` 0) or 5-8 (`half` 1), dash-separated.
    Key { key: usize, half: u8 },
}

/// The file name the Save dialog suggests.
pub fn file_name(pc: &str) -> String {
    fill(ct::FILE_NAME, &[("pc", &crate::text::file_part(pc))])
}

const STYLE: &str = "@page{size:A4 portrait;margin:14mm}\
*{box-sizing:border-box}\
html,body{background:#fff;color:#000}\
body{margin:0 auto;max-width:182mm;padding:6mm 0;font:10pt/1.45 \"Segoe UI\",Arial,sans-serif}\
.card{width:148mm;min-height:105mm;border:0.5mm dashed #000;padding:6mm 7mm;margin:0 0 2mm;break-inside:avoid;page-break-inside:avoid}\
.card h1{font-size:14pt;margin:0 0 3mm;font-weight:700}\
table{border-collapse:collapse}\
.card table{width:100%;font-size:9.5pt}\
.card td{padding:0.5mm 0;vertical-align:top}\
.card td.k{width:36mm}\
.mono{font-family:Consolas,\"Cascadia Mono\",\"Courier New\",monospace}\
.label{margin:4mm 0 0;font-size:9.5pt}\
.key{font-family:Consolas,\"Cascadia Mono\",\"Courier New\",monospace;font-size:19pt;font-weight:700;line-height:1.35;letter-spacing:0.3pt}\
.cut{font-size:8pt;margin:0 0 7mm}\
h2{font-size:11pt;margin:5mm 0 1mm}\
h3{font-size:10pt;margin:3mm 0 1mm}\
p{margin:0 0 2mm;max-width:170mm}\
.tech{break-before:auto}\
.tech td,.tech th{border:0.3mm solid #000;padding:1mm 2mm;text-align:left;font-size:9pt;font-weight:400}\
.foot{font-size:8pt;margin-top:6mm}";

/// Outside text as it may stand in the page.
fn h(s: &str, max: usize) -> String {
    html(&clean_max(s, max))
}

/// The page as segments.
pub fn render(i: &Input) -> Vec<Seg> {
    let mut out: Vec<Seg> = Vec::new();
    let mut s = String::new();
    let push = |out: &mut Vec<Seg>, s: &mut String| {
        if !s.is_empty() {
            out.push(Seg::Text(std::mem::take(s)));
        }
    };
    let pc = {
        let p = h(&i.pc, 64);
        if p.is_empty() { ct::UNKNOWN.to_string() } else { p }
    };
    let date = ct::date(i.now, i.utc_offset);
    s.push_str(&format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>{}</title><style>{STYLE}</style></head><body>\n",
        fill(ct::PAGE_TITLE, &[("pc", &pc)])
    ));
    let maker_model = [h(&i.system.maker, 64), h(&i.system.model, 64)].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" ");
    let unknown = ct::UNKNOWN;
    for c in &i.cards {
        let (first, rest) = crate::bitlocker::key_id_parts(&c.key_id);
        let row = |k: &str, v: &str, mono: bool| format!("<tr><td class=\"k\">{k}</td><td{}>{v}</td></tr>", if mono { " class=\"mono\"" } else { "" });
        s.push_str("<div class=\"card\">");
        s.push_str(&format!("<h1>{}</h1><table>", ct::CARD_TITLE));
        s.push_str(&row(ct::PC, &pc, false));
        s.push_str(&row(ct::MAKE_MODEL, if maker_model.is_empty() { unknown } else { &maker_model }, false));
        let serial = h(&i.system.serial, 64);
        s.push_str(&row(ct::SERIAL, if serial.is_empty() { unknown } else { &serial }, !serial.is_empty()));
        s.push_str(&row(ct::DRIVE, &h(&c.volume, 120), false));
        s.push_str(&row(ct::KEY_ID, &format!("<b>{}</b>{}", html(&first), html(&rest)), true));
        s.push_str(&row(ct::DATE, &date, false));
        s.push_str(&format!("</table><div class=\"label\">{}</div><div class=\"key\">", ct::KEY));
        push(&mut out, &mut s);
        out.push(Seg::Key { key: c.key, half: 0 });
        s.push_str("<br>");
        push(&mut out, &mut s);
        out.push(Seg::Key { key: c.key, half: 1 });
        s.push_str(&format!("</div></div>\n<p class=\"cut\">&#9986; {}</p>\n", ct::CUT));
    }
    // What it is, when it is asked for, how to type it.
    let id8: Vec<String> = i.cards.iter().map(|c| {
        let (first, _) = crate::bitlocker::key_id_parts(&c.key_id);
        if i.cards.len() > 1 { format!("<b>{}</b> ({})", html(&first), h(&c.volume, 60)) } else { format!("<b>{}</b>", html(&first)) }
    }).collect();
    s.push_str(&format!("<h2>{}</h2><p>{}</p>", ct::WHAT_H, ct::WHAT));
    s.push_str(&format!("<h2>{}</h2><p>{}</p>", ct::WHEN_H, ct::WHEN));
    s.push_str(&format!("<h2>{}</h2><p>{}</p>", ct::HOW_H, fill(ct::HOW, &[("id8", &id8.join(", "))])));
    // Where else.
    s.push_str(&format!("<h2>{}</h2>", ct::WHERE_H));
    let mut seen: Vec<&str> = Vec::new();
    for c in &i.cards {
        if seen.contains(&c.volume_id.as_str()) {
            continue;
        }
        seen.push(&c.volume_id);
        let lead = if i.cards.len() > 1 { format!("{}: ", h(&c.volume, 60)) } else { String::new() };
        let on_cards: Vec<&str> = i.cards.iter().filter(|o| o.volume_id == c.volume_id).map(|o| o.key_id.as_str()).collect();
        s.push_str(&format!("<p>{lead}{}</p>", where_text(&c.evidence, c.tenant.as_deref(), c.domain.as_deref(), i.utc_offset, &on_cards)));
    }
    if !i.linked.is_empty() {
        s.push_str(&format!("<p>{}</p>", fill(ct::LINKED, &[("list", &h(&crate::accounts::linked_text(&i.linked), 400))])));
    }
    s.push_str(&format!("<p><b>{}</b></p>", ct::KEEP));
    // The technician's details: every protector and key id, never a password.
    s.push_str(&format!("<div class=\"tech\"><h2>{}</h2>", ct::TECH_H));
    let mut seen: Vec<&str> = Vec::new();
    for c in &i.cards {
        if seen.contains(&c.volume_id.as_str()) {
            continue;
        }
        seen.push(&c.volume_id);
        let on_cards: Vec<&str> = i.cards.iter().filter(|o| o.volume_id == c.volume_id).map(|o| o.key_id.as_str()).collect();
        s.push_str(&format!("<h3>{}</h3>", h(&c.volume, 120)));
        if let Some(m) = &c.method {
            s.push_str(&format!("<p>{}: {}</p>", ct::METHOD, h(m, 80)));
        }
        s.push_str(&format!("<table><tr><th>{}</th><th>{}</th></tr>", ct::PROTECTOR, ct::KEY_ID));
        for (kind, id) in &c.protectors {
            let (first, rest) = crate::bitlocker::key_id_parts(id);
            let mark = if on_cards.contains(&id.as_str()) { format!(" {}", ct::THIS_ONE) } else { String::new() };
            s.push_str(&format!("<tr><td>{}{mark}</td><td class=\"mono\"><b>{}</b>{}</td></tr>", html(ct::protector(*kind)), html(&first), html(&rest)));
        }
        s.push_str("</table>");
    }
    s.push_str(&format!("</div><p class=\"foot\">{}</p>\n</body></html>\n", fill(ct::MADE_WITH, &[("version", &html(&i.version))])));
    push(&mut out, &mut s);
    out
}

/// The "where else" sentence of one volume, whose keys on this page are `on_cards`. When the
/// backup is of a current key and the page holds another key of the volume (or not that one),
/// it says which key was backed up, so a card for a key that never was does not read as backed
/// up.
fn where_text(ev: &Evidence, tenant: Option<&str>, domain: Option<&str>, off: i64, on_cards: &[&str]) -> String {
    if ev.known != Known::Read {
        return ct::NO_BACKUP_KNOWN.to_string();
    }
    match &ev.backed {
        Some(b) => {
            let place = match b.dest {
                crate::events::Dest::Entra => tenant.unwrap_or("Entra ID"),
                crate::events::Dest::Ad => domain.unwrap_or("Active Directory"),
                crate::events::Dest::Msa => "",
            };
            let mut t = fill(ct::backed(b.dest), &[("where", &h(place, 120)), ("date", &ct::date(b.time, off))]);
            if let Some(l) = b.by_letter.as_deref().filter(|_| !on_cards.iter().any(|k| k.eq_ignore_ascii_case(&b.protector))) {
                t.push(' ');
                t.push_str(&fill(ct::BACKED_LETTER, &[("letter", &h(l, 8))]));
            }
            if b.older {
                t.push(' ');
                t.push_str(ct::OLDER);
            } else if b.protector.is_empty() {
                if on_cards.len() > 1 {
                    t.push(' ');
                    t.push_str(ct::BACKED_WHICH_UNKNOWN);
                }
            } else if on_cards.len() > 1 || !on_cards.iter().any(|k| k.eq_ignore_ascii_case(&b.protector)) {
                t.push(' ');
                t.push_str(&fill(ct::BACKED_WHICH, &[("id8", &format!("<b>{}</b>", html(&crate::bitlocker::key_id_parts(&b.protector).0)))]));
            }
            t
        }
        None => ct::NO_BACKUP.to_string(),
    }
}

/// The page with every hole filled by `digits(key)` (48 ASCII digits): for tests and the
/// preview of a page with fake keys only. The real card is written by `cardfile::write`.
pub fn assemble(segs: &[Seg], digits: &dyn Fn(usize) -> String) -> String {
    let mut out = String::new();
    for s in segs {
        match s {
            Seg::Text(t) => out.push_str(t),
            Seg::Key { key, half } => {
                let d = digits(*key);
                let groups: Vec<&str> = (0..8).map(|g| d.get(g * 6..g * 6 + 6).unwrap_or("")).collect();
                let h = *half as usize * 4;
                out.push_str(&groups[h..h + 4].join("-"));
            }
        }
    }
    out
}
