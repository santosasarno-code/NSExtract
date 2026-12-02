# NSExtract

Extract **RomFS** and **ExeFS** from Nintendo Switch `.nsp`, `.xci`, `.nca` (or a folder of NCAs) and from `.nup` packages.

## Setup
1. Install Python 3.8+ (tkinter is included on Windows).
2. Double-click `NSExtract.bat` (installs `cryptography` and `zstandard` on first run), or:
   ```
   python -m pip install -r requirements.txt
   python nsextract_gui.py
   ```
3. Pick your `prod.keys`, the game file(s) and an output folder, then **Start extraction**.

## Features
- RomFS + ExeFS, RomFS only, or ExeFS only
- Output layout like Ryujinx / Eden dumps: `<game>\romfs`, `<game>\exefs`
- No temp folder: the NCA is read straight from the NSP/XCI and decrypted on the fly
- Multi-core: large files are split into chunks and decrypted on up to 4 threads automatically (measured: more gives no gain)
- Optional verification: NCA ID (SHA-256 of the whole NCA), output vs RomFS/ExeFS file tables, and the SHA-256 hash trees.
  Proves integrity, not authenticity (NCA RSA signatures are not checked)
- File sizes, free-space check with warning, per-file and total progress, timer, Reset (files are processed one by one)
- Dark / light theme toggle (remembered)

## NUP packages (`nupread.py`)
`.nup` is a container for **already decrypted** Switch 1 / Switch 2 dumps (ExeFS + RomFS trees, zstd per file;
format spec: `SPEC.md` of the nup project, https://github.com/a55uka/nup). No keys are needed for it.
- Layout: a NUP with a single base package extracts like an NSP (`<game>\exefs`, `<game>\romfs`).
  With several packages: `base\`, `updates\<version>\`, `dlc\<title id>\<index>\`, each with `exefs`/`romfs`
  (the same directory layout `nup pack` consumes).
- Always checked: TOC SHA-256, bounds of every offset, SHA-256 of every extracted file. With "Verify": also the UUID.
- Rejected on purpose: unknown codecs / kinds / flags, directory loops, truncated files.
- Note: the reference packer writes metadata TLV types starting at 0x0000 while SPEC.md numbers them from 0x0001;
  the reader accepts both (only affects the title / version shown in the log).
- This does **not** decrypt Switch 2 NSP/XCI files - it only reads NUPs that someone has already decrypted and packed.

## Limits
- Base-game NSP/NCA only: **update/patch (BKTR)**, personalized tickets, NSZ/XCZ are not supported
- XCI support is untested
- Tested on one base-game NSP with a common ticket (hash tree verified)

## Base + update merge (NSP/XCI)

Select the base game as the main file and the update NSP in **Update file (optional)**.
Output = ExeFS from the update, RomFS = base RomFS patched by the update (BKTR relocation + subsection
tables, AES-CTR-Ex), in the usual `exefs` / `romfs` folders.

* One base file at a time; the update must be for the same title (matches base + 0x800, or the same title ID).
* Tickets of both packages are used (common tickets only).
* Turn on **Verify**: the IVFC hash tree is checked over the *merged* RomFS, which proves the merge is right.
* Status: tested with a synthetic update built from a real base (patch regions, subsections, ExeFS replacement).
  **Not yet tested against a real-world update NSP** - report the log if it fails.
* Not supported: .nup + update, multiple stacked updates, DLC.

## Package info (title / type / version / languages)
For .nsp/.xci the GUI reads the CNMT and NACP and shows name, type (Application / Update / DLC), title ID,
display version and supported languages. **Switch packages have no region field**; the languages are the closest
hint. The base/update pairing is checked by title ID (an update's base ID must equal the base game's title ID);
a mismatch is blocked in the GUI and in the engine. Needs prod.keys (the same ones used for extraction).
