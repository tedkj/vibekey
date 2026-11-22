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
Forget keys wipes them at once, and so do closing the window and the PC going to sleep. They are
never written anywhere except into the card file you save: not to the clipboard (there is no Copy
button), not to a log, a report or the settings.

## What it touches on your PC

- Reading keys, suspending and resuming need administrator rights: VibeKey asks once each time
  through the normal Windows prompt and runs that one job in a short helper, then the helper
  exits. Everything else runs as you.
- It keeps only the theme, in `%APPDATA%\com.tedkj.vibekey`. Started from a USB stick (or with a
  file named `portable` beside the exe) it keeps that beside the exe instead, in `VibeKey-data`.
- It changes nothing on the disks except when you press Suspend or Resume.

## What it connects to

Nothing, unless you press About's "Check this install": then it fetches the published release
list from getvibeware.com to compare your copy with it. VibeKey doesn't update itself; new
versions come from Releases or getvibeware.com.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibekey/releases) or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeKey.exe and its uninstaller are code signed by "Open Source Developer Ted
Kenneth Johansen" (right-click the file, Properties › Digital Signatures). The certificate is
new, so Windows SmartScreen may still warn until it has built up reputation. You can also compare
the installer's SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibeKey_0.1.0-preview_x64-setup.exe
```

## Building from source

You need a current stable Rust toolchain on Windows (the MSVC target).

```sh
cargo build --release --locked
```

The app is then at `target\release\vibekey.exe`.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibeKey_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

`vendor\` holds Slint's `i-slint-core` 1.18.1 with a repaint fix and one small addition for
wiping a shown key; `vendor\README.md` says what changed and why.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license. Slint is used under
its GPLv3 option.

Made in Norway by Ted K. Johansen.
