# VibeKey

Whether each disk is encrypted with BitLocker, where its recovery key is, and a printable card to
keep it on.

Windows 11 turns device encryption on by itself on many new laptops, so plenty of people don't
know their disk is encrypted until the PC asks for a 48-digit key after a BIOS update or a
repair. VibeKey answers two questions in a few seconds: is this disk encrypted, and could you get
the key if the PC asked for it?

## What it does

- **Every disk, one row each:** encrypted and protected, protection suspended, not encrypted, or
  encrypted but not protected yet (device encryption still waiting to be finished, so anyone with
  the disk can read it). No admin rights needed for this.
- **Where the key is backed up,** as far as Windows can prove it: the Microsoft accounts linked on
  this PC (with a button to aka.ms/myrecoverykey), a work account or a domain, and the backup
  events Windows logged. What Windows can't know (a printout, a file, a USB stick) it says plainly.
- **Read keys** (one Windows prompt) shows how each disk is protected (TPM, PIN, recovery
  password and so on) with each key id, and the 48-digit recovery password on screen when you ask,
  for 60 seconds.
- **A printable recovery card:** a plain HTML page, saved where you choose and opened in your
  browser for printing, with the key, the PC it belongs to and how to type it in. It warns you if
  you save it on the disk it unlocks or in a OneDrive folder, and can delete the file again
  afterwards.
- **Suspend for one restart** before a BIOS update, and resume.

The recovery passwords are held in locked memory for 10 minutes after Read keys, then wiped.
Forget keys wipes them at once, and so do closing the window and the PC going to sleep. VibeKey
never writes them anywhere except into the card file you save: not to the clipboard (there is no
Copy button), not to a log, a report or the settings. Three copies are out of its reach, so it
cannot wipe them: Windows' management service (WMI), which hands the key over, keeps its own
copy for a while; while a key is shown, Windows' screen reader interface is given its digits, so
a screen reader can read them out; and when you print the card, your browser and the print queue
hold the page like any other. While a key is shown, its digits also sit in an ordinary text
string in the window's own memory, outside the locked memory, so in that time Windows may write
them to the page file. VibeKey zeroes that string when the key is hidden.

## What it touches on your PC

- Reading keys, suspending and resuming need administrator rights: VibeKey asks once each time
  through the normal Windows prompt and runs that one job in a short helper, then the helper
  exits. Everything else runs as you. The helper is this same program, started again with
  administrator rights. The Windows prompt shows its publisher. Check it before you agree. It
  also works when a standard user types an administrator's name and password (or PIN) at that
  prompt.
- It keeps only the theme, in `%APPDATA%\com.tedkj.vibekey`. Started from a USB stick (or with a
  file named `portable` beside the exe) it keeps that beside the exe instead, in `VibeKey-data`.
  A copy on the drive that holds Windows or your AppData folder is never taken for a stick: only
  a file named portable makes it portable.
- It changes nothing on the disks except when you press Suspend or Resume.

## What it connects to

Nothing, unless you press About's "Check this install": then it fetches the published release
list from getvibeware.com to compare your copy with it. VibeKey doesn't update itself; new
versions come from Releases or getvibeware.com.

The check of this copy's own files stays offline, so it does not ask whether the signing
certificate was revoked. It compares each file with the signed release list instead. An old copy
of that list can hide that a newer version exists. It cannot make a changed file pass.

## From a script or an AI agent

`VibeKey-cli.exe`, installed beside `VibeKey.exe` (by default in
`%LOCALAPPDATA%\Programs\VibeKey`), is VibeKey for scripts and AI agents: a console program that
answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command line), so
`$x = & VibeKey-cli.exe status` in PowerShell waits for it and captures the answer.
`VibeKey-cli.exe help` describes every command, option, field and error code, so an agent that
has never seen VibeKey can use it from that alone. Every answer says whether the command line ran
`elevated` (it never elevates itself). `--out <file.json>` also writes the document to a file, on
every outcome but a wrong command line; it is refused before any work when its name does not end
in `.json`, when its folder does not exist, when it would land in VibeKey's own folders (or,
elevated, in Windows, Program Files or a Startup folder), or when a file is already there (unless
`--overwrite`). A refusal carries a word in `error.state` (`exists`, `own_folder`, ...), never
advice.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `status [<volume>...] [--private] [--limit N]` | Each volume (or the ones named: `C:`, or a volume id): encrypted or not, its key's backup (where, when, a later failure), the accounts the key could be in, and from an elevated shell how it is protected (the protector types, whether a recovery password exists, whether the key backed up is an older one) |
| `suspend [--private]` | From a shell you already started as administrator: the window's **Suspend for one restart** on the Windows volume (for a BIOS update or a hardware change); protection comes back by itself after one restart |
| `resume [--private]` | From a shell you already started as administrator: the window's **Resume now** |

`suspend` and `resume` do what the window's buttons do, with the same checks first: only the
Windows volume, only when BitLocker itself says it is protected (or suspended), and a suspend only
when the disk has a recovery password and only for one restart. Have that password at hand before
the restart (the window's Show key or Save card). From an ordinary shell they say `needs_admin`
and change nothing; they never ask for administrator rights.

It never reads, shows or saves a recovery password, not even a part, a hash or the length of one,
and holds no code that could: the 48 digits and the printable card stay in the window. Other tools print the recovery password beside the protectors; `status` gives an agent
what it needs to advise instead (`recovery_password: true` on the Windows volume before a BIOS
update, and where the key was backed up). Not elevated, Windows lets no one read BitLocker's own
records, so each volume says `protection_state: needs_admin` and the command still succeeds; run
from an elevated shell, the same command reads them. Volume arguments only pick from the volumes
Windows lists in that same run; nothing typed is handed to Windows.

Personal data beside the point is left out unless you add `--private`, and `withheld` names what
was left out: the volume ids, the profile folder's name in a folder a volume is mounted in, the
protectors' key ids, the PC's serial number, the linked Microsoft accounts' mail domains,
addresses and account names, the work account's user, and the organisation of a work account
that is only registered (keys are never backed up there). Refs (`v1`, `k1`) stand in for the ids
within one answer. The PC's name, maker and model, a joined work account's organisation and the
domain are always given: the recovery key page lists keys by the device's name, and an
organisation's IT looks a key up.

A real run (not elevated), trimmed where it says `...`:

```text
> VibeKey-cli.exe status C:
{
  "app": "vibekey",
  "version": "0.3.0",
  "contract": 2,
  "elevated": false,
  "command": "status",
  "ok": true,
  "result": {
    "summary": "1 volume, not encrypted. C: (the Windows volume) is not encrypted.",
    "pc": { ... },
    "bitlocker_available": true,
    "volumes": [
      {
        "ref": "v1",
        "mounts": [
          "C:\\"
        ],
        "letter": "C:",
        "label": "",
        "file_system": "NTFS",
        "size_bytes": 999089500160,
        "removable": false,
        "system": true,
        "media": true,
        "state": "not_encrypted",
        "encrypted": false,
        "protection_state": "needs_admin",
        "protection": null,
        "backup": null
      }
    ],
    "volumes_total": 1,
    "more": false,
    "hidden_volumes": 2,
    "accounts": { ... },
    "recovery_page": null,
    "withheld": [
      "volumes.id",
      "protectors.key_id",
      "backup.key_id",
      "pc.serial",
      "accounts.microsoft.domains",
      "accounts.microsoft.linked",
      "accounts.work.user",
      "accounts.work.tenant"
    ]
  }
}
```

It never opens a window, a dialog or a UAC prompt, never changes the window's settings, keeps
nothing, reads none of VibeKey's files and sends nothing over the network: everything it reads is
Windows' own local records. `VibeKey.exe` itself still takes no options of the command line's.

The command line's shared plumbing (`cli_guard` and `cli_core`) is the [`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library,
the same for every VibeWare app. Not every app uses every part of it.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibekey/releases) or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeKey.exe, VibeKey-cli.exe and the uninstaller are code signed by "Open Source
Developer Ted Kenneth Johansen" (right-click the file, Properties › Digital Signatures). You
can also compare the installer's SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibeKey_0.3.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibeKey_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it into a
folder only you can change, such as one inside your own user folder or on your own USB stick, and
start `VibeKey.exe`; it keeps what it saves in `VibeKey-data` next to the exe. Why that folder:
Read keys, Suspend and Resume start the exe there with administrator rights, so another account
that can change files in the folder (as any account can in a new folder such as `C:\Tools`) could
put its own program in place of `VibeKey.exe`. The installer refuses a folder outside your user
folder for the same reason. The zip's SHA-256 is in `SHA256SUMS.txt` as well.

The uninstaller removes both exes, the uninstaller itself, the licence files, the Start menu
shortcut, the install folder when nothing else is left in it, and the uninstall entry in the
registry (`HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\VibeKey`). It leaves the theme
setting in `%APPDATA%\com.tedkj.vibekey`, so a reinstall finds it. Delete that folder yourself to
remove everything. A recovery card you saved stays where you saved it.

## Building from source

You need Rust on Windows (the MSVC target). `rust-toolchain.toml` pins Rust 1.99.1, and rustup
picks it up by itself.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibekey.exe`, its command line at
`target\release\vibekey-cli.exe`.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published.

`cargo audit` reports 0 vulnerabilities, and a handful of "unmaintained" notices for crates that
the UI toolkit (Slint) pulls in. Those have no fixed version upstream yet.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app, its command line and their installer,
`target\release\bundle\VibeKey_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

`vendor\` holds Slint's `i-slint-core` 1.19.1 with one small addition for
wiping a shown key; `vendor\README.md` says what changed and why.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license. Slint is used under
its GPLv3 option.

Made in Norway by Ted K. Johansen.
