//! Live checks for the developer, in a dev-hooks build only (never shipped): the real BitLocker
//! layer and the whole helper exchange, run inside Windows Sandbox on a throwaway volume (never
//! on Ted's own BitLocker). Nothing here writes a password: each one is reported as its key id,
//! whether it passes BitLocker's own check, and the SHA-256 of its 48 digits, so a script can
//! compare it with what `manage-bde` says without the digits ever reaching a file.

use crate::fve::{Fve, KeyPassword, VolumeInfo};
use crate::helper::{Job, Outcome};
use std::fmt::Write as _;

fn hash(k: &KeyPassword) -> String {
    let mut h = crate::cardfile::Sha256::new().expect("SHA-256");
    h.update(k.secret.digits()).expect("SHA-256");
    h.finish().expect("SHA-256").iter().map(|b| format!("{b:02x}")).collect()
}

fn volumes(out: &mut String, vols: &[VolumeInfo]) {
    for v in vols {
        let _ = writeln!(out, "volume {}", serde_json::to_string(v).unwrap_or_default());
    }
}

fn keys(out: &mut String, keys: &[KeyPassword]) {
    for k in keys {
        let _ = writeln!(out, "key volume={} id={} valid={} pinned={} sha256={}", k.volume, k.id, k.secret.valid(), k.secret.pinned(), hash(k));
    }
}

/// `--dev-probe <out>`: this (elevated) process reads BitLocker through WMI itself, as the
/// helper would. The exit code: 0 read, 1 not.
pub fn probe(out_path: &str) -> i32 {
    let mut out = format!("elevated={}\nsystem={:?}\n", crate::helper::elevated(), crate::fve::system_letter());
    let code = match crate::wmi::Bitlocker::connect() {
        Err(e) => {
            let _ = writeln!(out, "connect failed 0x{e:08X}: {}", crate::helper::stage_words(crate::helper::stage::CONNECT, e));
            1
        }
        Ok(b) => {
            let _ = writeln!(out, "listed {:?}", b.volumes());
            let (mut vs, mut ks) = (Vec::new(), Vec::new());
            let r = crate::fve::read_all(
                &b,
                &crate::fve::system_letter().unwrap_or_default(),
                &mut |v| {
                    vs.push(v);
                    true
                },
                &mut |k| {
                    ks.push(k);
                    true
                },
            );
            let _ = writeln!(out, "read_all {r:?}");
            volumes(&mut out, &vs);
            keys(&mut out, &ks);
            0
        }
    };
    let _ = std::fs::write(out_path, out);
    code
}

/// `--dev-shell <out> <tag>`: what the shell property says of every volume (no admin needed),
/// appended to `out` under `tag`.
pub fn shell(out_path: &str, tag: &str) -> i32 {
    let mut out = format!("== {tag}\n");
    match crate::volumes::read() {
        Ok(v) => {
            for x in v {
                let _ = writeln!(out, "{} fs={} type={} media={} shell={:?}", x.name(), x.fs, x.drive_type, x.media, x.shell);
            }
        }
        Err(e) => {
            let _ = writeln!(out, "failed: {e}");
        }
    }
    use std::io::Write as _;
    let _ = std::fs::OpenOptions::new().append(true).create(true).open(out_path).and_then(|mut f| f.write_all(out.as_bytes()));
    0
}

/// `--dev-job <key-read|key-suspend|key-resume> <out>`: the app's side of an admin step, end to
/// end (pipe, relaunch, identity checks, decoder), as Read keys runs it.
pub fn job(name: &str, out_path: &str) -> i32 {
    let Some(job) = Job::from_name(name) else { return 2 };
    let stop = std::sync::atomic::AtomicBool::new(false);
    let t0 = std::time::Instant::now();
    let o = crate::helper::run(job, crate::helper::WANT_EVENTS, 0, &stop);
    let mut out = format!("job {name} took {} ms\n", t0.elapsed().as_millis());
    match &o {
        Outcome::Read { volumes: v, passwords, events } => {
            let _ = writeln!(out, "outcome Read: {} volumes, {} passwords, events {:?}", v.len(), passwords.len(), events.as_ref().map(Vec::len));
            volumes(&mut out, v);
            keys(&mut out, passwords);
        }
        Outcome::Changed { protection, suspend_count } => {
            let _ = writeln!(out, "outcome Changed protection={protection:?} suspend_count={suspend_count:?}");
        }
        other => {
            let _ = writeln!(out, "outcome {other:?}");
        }
    }
    let _ = std::fs::write(out_path, out);
    0
}
