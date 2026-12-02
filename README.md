# NSExtract

A small Windows-friendly Python/tkinter tool that extracts **RomFS** and **ExeFS** from Nintendo Switch
`.nsp`, `.xci` and `.nca` files (and from `.nup` packages), with a layout like Ryujinx / Eden dumps.
It decrypts straight out of the package: **no temp folder, no external tools** (no `nstool`, no `hactool`).

> You must supply your own `prod.keys`, dumped from your own console, and your own game files.
> This repository contains no keys and no game data, and never will. Use it for backups you are entitled to make.

## Features
- Output layout: `<game>\exefs` and `<game>\romfs`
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

## Setup
1. Install Python 3.8+ (tkinter is included on Windows).
2. Double-click `NSExtract.bat` (installs `cryptography` and `zstandard` on first run), or:
   ```
   python -m pip install -r requirements.txt
   python nsextract_gui.py
   ```
3. Pick your `prod.keys`, the game file(s) and an output folder, then **Start extraction**.

## Using the engine from Python
```python
import nsnative
ex = nsnative.NativeExtractor("prod.keys", log=print, threads=4, verify=True)
ex.extract("game.nsp", "out", "both")                       # "both" | "romfs" | "exefs"
ex.extract("game.nsp", "out", "both", update="update.nsp")  # base + update merged (see below)
info = nsnative.package_info("game.nsp", "prod.keys")      # dict: name, kind, title_id, version, languages ...
```

### Base + update merge (engine only, not in the GUI)
Output = ExeFS from the update, RomFS = base RomFS patched by the update (BKTR). Checked for the same title ID.
Tested on one real base + update pair (Battle Kid): the merged RomFS passed the IVFC hash-tree verification.
Not supported: several stacked updates, `.nup` + update.

## `.nup` packages (`nupread.py`)
Reads the NUP container (spec: https://github.com/a55uka/nup) of already-decrypted dumps. A single-base NUP extracts like
an NSP; with several packages you get `base\`, `updates\<version>\`, `dlc\<title id>\<index>\`. TOC and per-file SHA-256
are always checked; "Verify" also checks the UUID. Unknown codecs / flags, directory loops and truncated files are rejected.
It does **not** decrypt Switch 2 NSP/XCI files.

## Limits
- Not supported: NSZ / XCZ (compressed), personalized tickets, NCA0 / NCA2
- XCI support is **untested**
- Tested on real files: one base-game NSP (hash tree verified), one update NSP merge, one DLC NSP (hash tree verified).
  Other games may behave differently. Please open an issue with the log if something fails.
- The GUI was written and tested mostly through its engine; report layout problems you see on your screen.

## Credits
- `.nup` format: https://github.com/a55uka/nup (clean-room reader written from the public spec)
- Layout conventions follow Ryujinx / Eden dumps

## License
MIT, see `LICENSE`.
