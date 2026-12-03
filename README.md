# NSExtract

A small Windows-friendly Python/tkinter tool that extracts **RomFS** and **ExeFS** from Nintendo Switch
`.nsp`, `.xci` and `.nca` files (and from `.nup` packages), with a layout like Ryujinx / Eden dumps.
It decrypts straight out of the package: **no temp folder, no external tools** (no `nstool`, no `hactool`).

> You must supply your own `prod.keys`, dumped from your own console, and your own game files.
> This repository contains no keys and no game data, and never will. Use it for backups you are entitled to make.

## Features
- Output layout: `<game>\exefs` and `<game>\romfs`
- **Base + update merge**: pick the base game and an update `.nsp` in the **Update file** field; output = update ExeFS + base RomFS patched by the update (see below)
- DLC packages (`.nsp` add-ons) are detected automatically and extracted to `<game>\dlc\<title id>\`
  (see also the separate **DLCExtract** repo, a reduced DLC-only UI)
- Package info for `.nsp` / `.xci`: name, publisher, type (Application / Update / DLC), title ID, version, supported languages
- Native multi-core engine (auto, max 4 threads: more gave no speed-up in my measurements; disk is the bottleneck)
- File sizes, free-space check with a warning, per-file + total progress bars, timer, Reset
- Optional verification: NCA ID (SHA-256 of the whole NCA), output vs file table, and the RomFS/ExeFS SHA-256 hash trees
  (proves integrity, **not** authenticity: NCA RSA signatures are not checked)
- `.nup` support (already-decrypted Switch 1 / Switch 2 dumps; no keys needed)
- Dark / light theme (remembered)

## About "region"
**Switch packages do not contain a region field**, so the tool cannot tell you "this is the US version".
What it shows instead, read from the package's own metadata (CNMT + NACP): title, publisher, type, title ID,
version and the **list of supported languages** (the closest hint). Region words in file names such as `USA`
come from whoever packaged the file and are not part of the data.

## Requirements (new users start here)
| What | Details |
|---|---|
| Operating system | Windows 10 / 11 (main target). Linux and macOS should also work if Tk is installed (untested by me on macOS). |
| Python | **3.9 or newer** from https://www.python.org/downloads/ . In the installer tick **"Add python.exe to PATH"** and keep **tcl/tk and IDLE** selected (that is tkinter, the GUI library). Developed and tested on Python 3.13; older versions are probably fine but untested. |
| Python libraries | `cryptography` (>=41) and `zstandard` (>=0.22, only needed for `.nup`) . Installed automatically by the `.bat` on first run (needs internet once), or `python -m pip install -r requirements.txt`. |
| Your own `prod.keys` | Dumped from **your own** Switch (for example with Lockpick_RCM). Not included, not downloadable from here. Not needed for `.nup` files. |
| Disk space | Free space on the output drive for the extracted files. No temp folder is used. The app shows an estimate and warns you. |
| RAM / CPU | Small: a few 8 MB chunks in memory per thread (max 4 threads). Any normal PC works. |
| Linux only | Install Tk first, for example `sudo apt install python3-tk`. Then `python3 -m pip install -r requirements.txt` and run the `.py` file. |

If double-clicking the `.bat` closes immediately or says Python is missing, install Python as above and try again.
If antivirus blocks a freshly downloaded `.bat`, read it first (it only checks Python and runs `pip install`) and allow it.

## Run
1. Double-click `NSExtract.bat` (or `python nsextract_gui.py`).
2. Pick your `prod.keys`, the game file(s) and an output folder, then **Start extraction**.

## Using the engine from Python
```python
import nsnative
ex = nsnative.NativeExtractor("prod.keys", log=print, threads=4, verify=True)
ex.extract("game.nsp", "out", "both")                       # "both" | "romfs" | "exefs"
ex.extract("game.nsp", "out", "both", update="update.nsp")  # base + update merged (see below)
info = nsnative.package_info("game.nsp", "prod.keys")      # dict: name, kind, title_id, version, languages ...
```

### Base + update merge
In the GUI: select **one** base game, then the update in **Update file (optional)**. Output = ExeFS from the update, RomFS = base RomFS
patched by the update (BKTR), in the normal `exefs` / `romfs` folders. The update's base title ID must equal the base game's title ID
(shown in the GUI; a mismatch or a non-update file is blocked). Switch has no region field, so the title ID is the pairing check.
Turn on **Verify** to check the IVFC hash tree of the merged RomFS.
Tested on one real base + update pair (Battle Kid): the merged RomFS passed the hash-tree verification.
Not supported: several stacked updates, `.nup` + update, several base games with one update.

## `.nup` packages (`nupread.py`)
Reads the NUP container (spec: https://github.com/a55uka/nup) of already-decrypted dumps. A single-base NUP extracts like
an NSP; with several packages you get `base\`, `updates\<version>\`, `dlc\<title id>\<index>\`. TOC and per-file SHA-256
are always checked; "Verify" also checks the UUID. Unknown codecs / flags, directory loops and truncated files are rejected.
It does **not** decrypt Switch 2 NSP/XCI files.

## Limits
- Not supported: NSZ / XCZ (compressed), personalized tickets, NCA0 / NCA2
- XCI support is **untested**
- Tested on real files: one base-game NSP (hash tree verified), one base + update merge (hash tree verified), one DLC NSP (hash tree verified).
  Other games may behave differently. Please open an issue with the log if something fails.
- The GUI was written and tested mostly through its engine; report layout problems you see on your screen.

## Credits
- `.nup` format: https://github.com/a55uka/nup (clean-room reader written from the public spec)
- Layout conventions follow Ryujinx / Eden dumps

## License
MIT, see `LICENSE`.
