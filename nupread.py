#!/usr/bin/env python3
"""nupread - extractor for NUP (NX Package) containers, written from SPEC.md v1.0-draft.

A NUP holds *already decrypted* Switch 1 / Switch 2 dumps (ExeFS + RomFS trees, zstd-compressed per file),
so no keys are involved. Needs:  python -m pip install zstandard

Reader rules followed (SPEC section 6.1): validate superblock, verify the TOC SHA-256 before trusting it,
bounds-check every offset, reject unknown codecs / kinds / flags, and never use stored names as paths
without sanitising them.
"""
import hashlib
import os
import re
import struct
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MAGIC = b"NUP\x01"
TOC_MAGIC = b"TOC\x01"
HEADER_SIZE, PKG_SIZE, DIR_SIZE, FILE_SIZE, ALIGN = 0x80, 0x40, 0x18, 0x50, 16
NO_DIR = 0xFFFFFFFF
KIND_NAMES = {0: "base", 1: "update", 2: "addon", 3: "addon_update", 4: "system"}
CODEC_RAW, CODEC_ZSTD = 0, 1
READ_CHUNK = 4 * 1024 * 1024
MAX_DEPTH = 256

_SUPER = struct.Struct("<4sHHQQ32sQQII16s32s")
_TOC = struct.Struct("<4sIQQQQQ")
_PKG = struct.Struct("<QIIIIBBHIQI20s")
_DIR = struct.Struct("<IIIIQ")
_FILE = struct.Struct("<IIQQQ32sBBH12s")
assert (_SUPER.size, _TOC.size, _PKG.size, _DIR.size, _FILE.size) == (HEADER_SIZE, 0x30, PKG_SIZE, DIR_SIZE, FILE_SIZE)


class NupError(Exception):
    pass


class Cancelled(Exception):
    pass


def fmt_size(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024


def lp(path):
    p = os.path.abspath(str(path))
    if os.name == "nt" and not p.startswith("\\\\?\\"):
        p = "\\\\?\\" + p
    return p


def safe_name(n):
    n = n.replace("\\", "_").replace("/", "_").replace("\x00", "_")
    if os.name == "nt":
        n = re.sub(r'[<>:"|?*\x00-\x1f]', "_", n).rstrip(" .")
    if n in ("", ".", ".."):
        n = "_" + n
    return n


def _zstd():
    try:
        import zstandard
        return zstandard
    except ImportError as e:
        raise NupError("The 'zstandard' library is missing. Install it with: python -m pip install zstandard") from e


# ----------------------------------------------------------------------------- parsing
class Package:
    def __init__(self, index, raw):
        (self.title_id, self.root_dir, self.exefs_dir, self.romfs_dir, self.version, self.kind, self.flags,
         _r, _r2, self.meta_offset, self.meta_size, _r3) = _PKG.unpack(raw)
        self.index = index

    @property
    def kind_name(self):
        return KIND_NAMES.get(self.kind, f"kind{self.kind}")

    @property
    def version_str(self):
        return f"{self.version >> 16}.{(self.version >> 8) & 0xFF}.{self.version & 0xFF}"


class Nup:
    """Validated, read-only view of a NUP file."""

    def __init__(self, path):
        self.path = str(path)
        size = os.path.getsize(self.path)
        with open(self.path, "rb") as f:
            head = f.read(HEADER_SIZE)
            if len(head) < HEADER_SIZE:
                raise NupError("File too small to be a NUP.")
            (magic, hsize, hver, toc_off, toc_size, toc_sha, blob_off, file_size, pkg_count, flags, uuid,
             _res) = _SUPER.unpack(head)
            if magic != MAGIC:
                raise NupError(f"Bad magic {magic!r} (expected {MAGIC!r}) - not a NUP v1 file.")
            if hsize < HEADER_SIZE:
                raise NupError("header_size < 0x80.")
            if flags != 0:
                raise NupError(f"Unknown superblock flags {flags:#x}.")
            if toc_off != hsize:
                raise NupError("toc_offset != header_size.")
            if blob_off % ALIGN or blob_off < toc_off + toc_size:
                raise NupError("blob_offset is misaligned or overlaps the TOC.")
            if file_size != size:
                raise NupError(f"file_size says {file_size} but the file is {size} bytes (truncated?).")
            if pkg_count < 1:
                raise NupError("package_count is 0.")
            if toc_off + toc_size > size:
                raise NupError("TOC extends past the end of the file.")
            f.seek(toc_off)
            toc = f.read(toc_size)
        if len(toc) != toc_size or hashlib.sha256(toc).digest() != toc_sha:
            raise NupError("TOC SHA-256 mismatch - the file is corrupt or has been modified.")
        self.file_size, self.blob_offset, self.uuid, self.package_count = file_size, blob_off, uuid, pkg_count
        self._parse_toc(toc)

    def _parse_toc(self, toc):
        magic, pkg_count, dir_count, file_count, pool_off, pool_size, _r = _TOC.unpack_from(toc, 0)
        if magic != TOC_MAGIC:
            raise NupError(f"Bad TOC magic {magic!r}.")
        if pkg_count != self.package_count:
            raise NupError("package_count differs between superblock and TOC.")
        pos = _TOC.size
        need = pos + pkg_count * PKG_SIZE + dir_count * DIR_SIZE + file_count * FILE_SIZE
        if len(toc) < need or pool_off < need or pool_off + pool_size > len(toc):
            raise NupError("TOC is truncated or its string pool is out of bounds.")
        pool = toc[pool_off:pool_off + pool_size]

        def name_at(off, ln):
            if off + ln > len(pool):
                raise NupError("String reference outside the string pool.")
            return pool[off:off + ln].decode("utf-8", "replace")

        self.packages = []
        for i in range(pkg_count):
            p = Package(i, toc[pos:pos + PKG_SIZE])
            pos += PKG_SIZE
            if p.kind >= 5:
                raise NupError(f"Package {i}: unknown kind {p.kind}.")
            if p.flags & ~1:
                raise NupError(f"Package {i}: unknown flags {p.flags:#x}.")
            self.packages.append(p)
        self.dirs = []          # (name, first_child, child_count)
        for _ in range(dir_count):
            off, ln, first, cnt, _r2 = _DIR.unpack_from(toc, pos)
            pos += DIR_SIZE
            self.dirs.append((name_at(off, ln), first, cnt))
        self.files = []         # (name, size, extent_off, extent_size, sha256, codec)
        for _ in range(file_count):
            off, ln, size, eoff, esz, sha, codec, _cf, _r3, _r4 = _FILE.unpack_from(toc, pos)
            pos += FILE_SIZE
            if codec not in (CODEC_RAW, CODEC_ZSTD):
                raise NupError(f"Unsupported codec {codec} (only raw and zstd are defined in v1).")
            self.files.append((name_at(off, ln), size, eoff, esz, sha, codec))
        slots = sum(d[2] for d in self.dirs)
        if pos + 4 * slots > pool_off:
            raise NupError("Children array does not fit before the string pool.")
        self.children = list(struct.unpack_from(f"<{slots}I", toc, pos))
        for name, first, cnt in self.dirs:
            if first + cnt > slots:
                raise NupError(f"Directory {name!r}: child range out of bounds.")
        for c in self.children:
            if c >= dir_count + file_count:
                raise NupError("A child slot refers to a node that does not exist.")
        for name, size, eoff, esz, sha, codec in self.files:
            if size == 0:
                if esz != 0:
                    raise NupError(f"{name!r}: zero-length file with a non-empty extent.")
                continue
            if eoff < self.blob_offset or eoff + esz > self.file_size or eoff % ALIGN:
                raise NupError(f"{name!r}: extent is out of bounds or misaligned.")
            if codec == CODEC_RAW and esz != size:
                raise NupError(f"{name!r}: raw extent size differs from file size.")
        for p in self.packages:
            for d in (p.root_dir, p.exefs_dir, p.romfs_dir):
                if d != NO_DIR and d >= dir_count:
                    raise NupError(f"Package {p.index}: directory index out of bounds.")
            if p.root_dir == NO_DIR:
                raise NupError(f"Package {p.index}: no root directory.")
            if p.meta_size and p.meta_offset + p.meta_size > self.file_size:
                raise NupError(f"Package {p.index}: meta block out of bounds.")
        has_base = any(p.kind == 0 for p in self.packages)
        for p in self.packages:
            if p.kind == 1 and not has_base and not (p.flags & 1):
                raise NupError(f"Package {p.index}: update without a base and without the standalone flag.")

    # ---- helpers
    def walk(self, dir_index):
        """Yield ('dir', relpath) and ('file', relpath, file_index) below dir_index. Cycle- and depth-safe."""
        seen = {dir_index}
        stack = [(dir_index, "", 0)]
        while stack:
            di, rel, depth = stack.pop()
            if depth > MAX_DEPTH:
                raise NupError("Directory tree is too deep (corrupt or malicious file).")
            _name, first, cnt = self.dirs[di]
            used = set()
            for slot in self.children[first:first + cnt]:
                if slot < len(self.dirs):
                    name, _f, _c = self.dirs[slot]
                else:
                    name = self.files[slot - len(self.dirs)][0]
                clean = safe_name(name)
                base, n = clean, 1
                while clean.lower() in used:          # case-insensitive clash after sanitising
                    clean, n = f"{base}_dup{n}", n + 1
                used.add(clean.lower())
                path = f"{rel}/{clean}" if rel else clean
                if slot < len(self.dirs):
                    if slot in seen:
                        raise NupError("A directory appears twice in the tree (loop / shared dir) - rejected.")
                    seen.add(slot)
                    yield ("dir", path)
                    stack.append((slot, path, depth + 1))
                else:
                    yield ("file", path, slot - len(self.dirs))

    def metadata(self, pkg):
        """Return {tlv_type: payload} of a package meta block (unknown types kept)."""
        out = {}
        if not pkg.meta_size:
            return out
        with open(self.path, "rb") as f:
            f.seek(pkg.meta_offset)
            blob = f.read(pkg.meta_size)
        pos = 0
        while pos + 8 <= len(blob):
            t, _r, sz = struct.unpack_from("<HHI", blob, pos)
            pos += 8
            if pos + sz > len(blob):
                break
            out.setdefault(t, blob[pos:pos + sz])
            pos += sz
        return out

    def expected_uuid(self):
        h = hashlib.sha256()
        for p in self.packages:
            h.update(struct.pack("<QIB", p.title_id, p.version, p.kind))
        return h.digest()[:16]

    def package_files(self, pkg, mode):
        """-> [(subdir 'exefs'/'romfs', [dirs], [(relpath, file_index)])] honouring mode."""
        out = []
        for sub, root, wanted in (("exefs", pkg.exefs_dir, mode in ("both", "exefs")),
                                  ("romfs", pkg.romfs_dir, mode in ("both", "romfs"))):
            if not wanted or root == NO_DIR:
                continue
            dirs, files = [], []
            for item in self.walk(root):
                if item[0] == "dir":
                    dirs.append(item[1])
                else:
                    files.append((item[1], item[2]))
            out.append((sub, dirs, files))
        return out

    def unpacked_size(self, mode="both"):
        total = 0
        for pkg in self.packages:
            for _sub, _d, files in self.package_files(pkg, mode):
                total += sum(self.files[i][1] for _r, i in files)
        return total


def unpacked_size(path, mode="both"):
    """Total uncompressed size of the wanted content (reads only the TOC). None if unreadable."""
    try:
        return Nup(path).unpacked_size(mode)
    except Exception:
        return None


# ----------------------------------------------------------------------------- extraction
class _Limited:
    """File-like view of `n` bytes of an open file starting at its current position."""

    def __init__(self, fh, n):
        self.fh, self.left = fh, n

    def read(self, size=-1):
        if self.left <= 0:
            return b""
        size = self.left if size is None or size < 0 else min(size, self.left)
        b = self.fh.read(size)
        self.left -= len(b)
        return b


class NupExtractor:
    """Same interface as nsnative.NativeExtractor."""

    def __init__(self, log=print, stage=None, progress=None, threads=1, verify=False):
        self.log = log
        self.stage = stage or (lambda s: None)
        self.progress = progress or (lambda f, d="": None)
        self.threads = max(1, int(threads))
        self.verify = verify
        self.cancelled = False
        self._done = 0
        self._total = 1
        self._lock = threading.Lock()

    def cancel(self):
        self.cancelled = True

    def _chk(self):
        if self.cancelled:
            raise Cancelled()

    def _bump(self, n):
        with self._lock:
            self._done += n
            done, total = self._done, self._total
        self.progress(min(done / max(total, 1), 0.999), f"{fmt_size(done)} / {fmt_size(total)}")

    def _extract_file(self, nup, idx, target, zstd):
        """Decompress one file to `target`; returns after size (and, if verifying, SHA-256) checks."""
        name, size, eoff, esz, sha, codec = nup.files[idx]
        h = hashlib.sha256()        # always on: cheap, and stops silently corrupt data from being extracted
        written = 0
        with open(lp(target), "wb") as out:
            if size:
                with open(nup.path, "rb") as fh:
                    fh.seek(eoff)
                    src = _Limited(fh, esz)
                    reader = zstd.ZstdDecompressor().stream_reader(src) if codec == CODEC_ZSTD else src
                    while True:
                        self._chk()
                        chunk = reader.read(READ_CHUNK)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > size:
                            raise NupError(f"{name}: decompresses to more than the declared {size} bytes.")
                        out.write(chunk)
                        h.update(chunk)
                        self._bump(len(chunk))
        if written != size:
            raise NupError(f"{name}: got {written} bytes, expected {size} (corrupt extent).")
        if h.digest() != sha:
            raise NupError(f"SHA-256 mismatch for {name} - the data is corrupt or has been modified.")

    def extract(self, src, out_dir, mode="both"):
        out_dir = Path(out_dir)
        self.progress(0, "")
        self.stage("Reading NUP header and table of contents ...")
        zstd = _zstd()
        nup = Nup(src)
        if self.verify and nup.uuid != nup.expected_uuid():
            raise NupError("VERIFICATION FAILED: superblock UUID does not match the package records.")
        self.log(f"NUP: {len(nup.packages)} package(s), {len(nup.files)} files, "
                 f"TOC hash OK" + (", UUID OK" if self.verify else ""))

        # plan: which packages go where
        plans, addon_idx = [], {}
        single_base = len(nup.packages) == 1 and nup.packages[0].kind == 0
        for pkg in nup.packages:
            if single_base:
                rel = ""
            elif pkg.kind == 0:
                rel = "base"
            elif pkg.kind == 1:
                rel = f"updates/{pkg.version}"
            elif pkg.kind == 2:
                k = addon_idx.get(pkg.title_id, 0)
                addon_idx[pkg.title_id] = k + 1
                rel = f"dlc/{pkg.title_id:016x}/{k}"
            else:
                rel = f"other/{pkg.kind_name}_{pkg.index}"
            meta = nup.metadata(pkg)
            # SPEC.md numbers TLV types from 0x0001 (NPDM) but the reference packer writes them from 0x0000.
            # Type 0x0000 is unregistered in the spec, so its presence identifies the 0-based numbering.
            shift = 1 if 0x0000 in meta else 0
            title = meta.get(0x0005 - shift, b"").decode("utf-8", "replace")
            dv = meta.get(0x0004 - shift, b"").decode("utf-8", "replace") or pkg.version_str
            self.log(f"Package {pkg.index}: {pkg.kind_name}, title {pkg.title_id:016x}, version {dv}"
                     + (f', "{title}"' if title else "") + (f"  ->  {rel or '.'}"))
            groups = nup.package_files(pkg, mode)
            if not groups:
                self.log("  (nothing to extract for the selected mode)")
            plans.append((rel, groups))

        self._done = 0
        self._total = sum(nup.files[i][1] for _rel, groups in plans for _s, _d, fl in groups for _r, i in fl) or 1
        self.stage("Extracting ...")
        tasks, created = [], []
        for rel, groups in plans:
            for sub, dirs, files in groups:
                root = out_dir / rel / sub if rel else out_dir / sub
                os.makedirs(lp(root), exist_ok=True)
                for d in dirs:
                    os.makedirs(lp(root / d), exist_ok=True)
                for path, idx in files:
                    target = root / path
                    os.makedirs(lp(target.parent), exist_ok=True)
                    tasks.append((idx, target))
                created.append(root)
                self.log(f"  -> {root}  ({len(files)} files)")
        if not tasks and not created:
            raise NupError("Nothing to extract: the container has no ExeFS/RomFS for the selected mode.")

        def run(t):
            self._chk()
            self._extract_file(nup, t[0], t[1], zstd)

        with ThreadPoolExecutor(self.threads) as pool:
            list(pool.map(run, tasks))
        self.log(f"  verified: SHA-256 of all {len(tasks)} extracted files matches the table of contents")
        self.progress(1.0, "")
        return created
