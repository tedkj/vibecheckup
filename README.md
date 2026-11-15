# VibeCheckup

What this PC is and what shape it is in, on one printable page.

Start it and it looks the PC over in a few seconds: the maker, model and serial, processor,
memory (slot by slot), graphics and BIOS; every disk with its health; the battery's wear; which
Windows it runs, whether it is activated, when it last installed an update and whether it still
gets security fixes; devices with problems; BitLocker, backup and antivirus; and whether the PC
can run Windows 11. Each section gets a plain verdict (good, worth a look, important) with the raw
value beside it, and **Save report** turns it all into one HTML page you can print for the owner:
plain words first, the technician's details after.

It is made for anyone who looks after other people's PCs, and runs from a USB stick as well as
installed. It is written in Rust with a native Slint interface, with no browser engine inside.

## What it does and doesn't do

- **It only reads.** It changes nothing on the PC: no cleaning, no "optimising", no driver
  downloads. It opens disks with no access rights at all, and never uses WMI.
- **One admin step, only when you ask.** **Check disk health** (the shield button) asks Windows
  for administrator rights once to read the disks' SMART and NVMe health data. The app itself
  never runs as administrator; it starts a small helper of itself for that one job, which reads,
  answers and exits. Saying no to the prompt changes nothing.
- **Verdicts are careful.** A false alarm in front of a customer costs trust, so a disk is only
  called failing on clear signs, and anything it couldn't read says "unknown", never "fine".
- **No temperatures.** Reading the processor's or graphics card's temperature needs a kernel
  driver, which Windows Defender now blocks, so VibeCheckup doesn't.
- **The report** is one self-contained HTML file: no scripts, nothing loaded from the internet,
  readable in black and white. It opens in your browser, where you print it.

## What it touches on your PC

- **Installed:** the app goes into your user folder, and its settings (the theme and the
  technician line for reports) live in `%APPDATA%\com.tedkj.vibecheckup`.
- **Portable:** put a file named `portable` next to the exe, or run it from a USB stick or SD
  card, and it keeps its settings in a `VibeCheckup-data` folder next to the exe and writes
  nothing to the PC, apart from the reports you save. Windows itself still records that a
  program ran and which folders its file dialogs visited; VibeCheckup doesn't try to clean that.
- **Reports** go only where you save them.

## What it connects to

Nothing, unless you press About's **Check this install**. That fetches VibeWare's signed release
list from getvibeware.com to check that your copy's files match the published release. The PC's
details never leave it, except in a report you save and hand over yourself.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibecheckup/releases), or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, the app and its uninstaller are code signed by "Open Source Developer Ted Kenneth
Johansen" (right-click the file, Properties › Digital Signatures). The certificate is new, so
Windows SmartScreen may still warn before it runs. Compare the installer's SHA-256 with the one in
`SHA256SUMS.txt` on the release page:

```powershell
Get-FileHash .\VibeCheckup_0.1.0-preview_x64-setup.exe
```

## Building from source

You need a current stable Rust toolchain on Windows (the MSVC target).

```sh
cargo build --release --locked
```

The app is then at `target\release\vibecheckup.exe`.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibeCheckup_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE) (AGPL-3.0-only). Use it, change it, share it. If you hand out a changed
version, or run one as a service for other people, you share your changes under the same license.
Slint is used under its GPLv3 option.

Made in Norway by Ted K. Johansen.
