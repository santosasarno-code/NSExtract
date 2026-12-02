#!/usr/bin/env python3
"""nsnative - native RomFS / ExeFS extractor for NSP / XCI / NCA (no external tools, no temp files).

Reads NCAs straight out of the container, decrypts on the fly (AES-CTR, multi-threaded) and writes
RomFS / ExeFS files directly to the output folder - like emulators do.

Needs:  pip install cryptography
Supports: NCA3, AES-CTR / unencrypted sections, standard (common) tickets, base-game Program NCAs.
Update merge: base + update NSP -> patched RomFS (BKTR) + update ExeFS.
NOT supported: personalized tickets, NCA0/NCA2, compressed NSZ/XCZ.
"""
import bisect
import hashlib
import math
import os
import re
import struct
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

CHUNK = 8 * 1024 * 1024
SIG_SIZES = {0x10000: (0x200, 0x3C), 0x10001: (0x100, 0x3C), 0x10002: (0x3C, 0x40),
             0x10003: (0x200, 0x3C), 0x10004: (0x100, 0x3C), 0x10005: (0x3C, 0x40)}


class NativeError(Exception):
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
    """Long-path safe path on Windows."""
    p = os.path.abspath(str(path))
    if os.name == "nt" and not p.startswith("\\\\?\\"):
        p = "\\\\?\\" + p
    return p


def safe_name(n):
    n = n.replace("\\", "_").replace("/", "_")
    if os.name == "nt":
        n = re.sub(r'[<>:"|?*\x00-\x1f]', "_", n).rstrip(" .")
    if n in ("", ".", ".."):
        n = "_" + n
    return n


# ----------------------------------------------------------------------------- crypto helpers
def ecb_decrypt(key, data):
    d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return d.update(data) + d.finalize()


def xts_decrypt(key32, data, first_sector=0):
    """Nintendo AES-XTS: 0x200-byte sectors, big-endian sector number as tweak."""
    out = bytearray()
    for i in range(len(data) // 0x200):
        d = Cipher(algorithms.AES(key32), modes.XTS((first_sector + i).to_bytes(16, "big"))).decryptor()
        out += d.update(data[i * 0x200:(i + 1) * 0x200]) + d.finalize()
    return bytes(out)


class Keys:
    def __init__(self, path):
        self.k = {}
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "=" not in line or line.lstrip().startswith(("#", ";")):
                    continue
                name, val = line.split("=", 1)
                try:
                    self.k[name.strip().lower()] = bytes.fromhex(val.strip())
                except ValueError:
                    pass

    def get(self, name):
        if name not in self.k:
            raise NativeError(f"Key '{name}' is missing from prod.keys (keys too old or incomplete).")
        return self.k[name]


# ----------------------------------------------------------------------------- containers
def parse_pfs(fh, base, hfs=False):
    """PFS0 / HFS0 -> [(name, absolute_offset, size)]"""
    fh.seek(base)
    magic, n, strsz, _ = struct.unpack("<4sIII", fh.read(16))
    if magic != (b"HFS0" if hfs else b"PFS0"):
        raise NativeError(f"Not a {'HFS0' if hfs else 'PFS0'} container (magic {magic!r}).")
    esz = 0x40 if hfs else 0x18
    raw = fh.read(esz * n)
    strs = fh.read(strsz)
    data0 = base + 16 + esz * n + strsz
    out = []
    for i in range(n):
        off, size, soff = struct.unpack_from("<QQI", raw, i * esz)
        name = strs[soff:strs.index(b"\0", soff)].decode("utf-8", "replace")
        out.append((name, data0 + off, size))
    return out


def list_container(src):
    """Return [(name, path, abs_base, size)] of files inside NSP / XCI / folder / single NCA."""
    src = Path(src)
    if src.is_dir():
        return [(p.name, str(p), 0, p.stat().st_size) for p in sorted(src.iterdir()) if p.is_file()]
    ext = src.suffix.lower()
    if ext == ".nca":
        return [(src.name, str(src), 0, src.stat().st_size)]
    with open(src, "rb") as fh:
        if ext == ".nsp":
            return [(n, str(src), o, s) for n, o, s in parse_pfs(fh, 0)]
        if ext == ".xci":
            head = fh.read(0x20000)
            root = head.find(b"HFS0", 0x1000)
            if root < 0:
                raise NativeError("Root HFS0 not found in XCI.")
            parts = {n: o for n, o, _ in parse_pfs(fh, root, hfs=True)}
            key = "secure" if "secure" in parts else ("normal" if "normal" in parts else None)
            if not key:
                raise NativeError(f"No secure/normal partition in XCI (found: {list(parts)}).")
            return [(n, str(src), o, s) for n, o, s in parse_pfs(fh, parts[key], hfs=True)]
    raise NativeError(f"Unsupported file type: {ext} (use .nsp / .xci / .nca / folder)")


# ----------------------------------------------------------------------------- tickets
def parse_ticket(data):
    sig_type = struct.unpack_from("<I", data, 0)[0]
    if sig_type not in SIG_SIZES:
        raise NativeError(f"Unknown ticket signature type: {sig_type:#x}")
    sz, pad = SIG_SIZES[sig_type]
    body = 4 + sz + pad
    tk_type = data[body + 0x141]          # 0 = common, 1 = personalized
    rights_id = data[body + 0x160:body + 0x170]
    return rights_id, data[body + 0x40:body + 0x40 + 0x100], tk_type


# ----------------------------------------------------------------------------- NCA
class Section:
    def __init__(self, idx, start, end, fsh):
        self.idx, self.start, self.end, self.fsh = idx, start, end, fsh
        self.fs_type, self.hash_type, self.enc_type = fsh[2], fsh[3], fsh[4]
        self.ctr_hi = bytes(reversed(fsh[0x140:0x148]))
        self.bktr = None   # set by NCA.attach_base() for update (BKTR) RomFS sections


# ----------------------------------------------------------------------------- BKTR (update RomFS)
class Bktr:
    """Virtual RomFS section = base section patched by an update (relocation + subsection bucket trees)."""
    NODE = 0x4000

    def __init__(self, nca, sec, base_nca, base_sec):
        self.nca, self.sec, self.base_nca, self.base_sec = nca, sec, base_nca, base_sec
        f = sec.fsh
        reloc_off, reloc_size = struct.unpack_from("<QQ", f, 0x100)
        enc_off, enc_size = struct.unpack_from("<QQ", f, 0x120)
        rh, eh = f[0x110:0x120], f[0x130:0x140]
        if rh[:4] != b"BKTR" or eh[:4] != b"BKTR":
            raise NativeError(f"{nca.name}: update section has no BKTR tables (unsupported update layout).")
        rcount, ecount = struct.unpack_from("<I", rh, 8)[0], struct.unpack_from("<I", eh, 8)[0]
        err = None
        for variant in ("A", "B"):
            try:
                self.reloc, rtot = self._tree(reloc_off, reloc_size, "<QQI", 0x14, rcount, variant)
                self.subs, stot = self._tree(enc_off, enc_size, "<QII", 0x10, ecount, variant)
                self.vsize = rtot
                break
            except NativeError as e:
                err = e
        else:
            raise NativeError(f"{nca.name}: cannot parse update tables ({err}).")
        for e in self.reloc:
            if e[2] not in (0, 1):
                raise NativeError(f"{nca.name}: bad relocation storage index.")
        self.rv = [e[0] for e in self.reloc]
        self.sv = [e[0] for e in self.subs]

    def _raw(self, off, size, variant):
        sec, nca = self.sec, self.nca
        hi = sec.ctr_hi if variant == "A" else sec.ctr_hi[:4] + b"\0\0\0\0"
        absr = sec.start + off
        align = absr & ~0xF
        with open(nca.path, "rb") as fh:
            fh.seek(nca.base + align)
            data = fh.read(size + absr - align)
        d = Cipher(algorithms.AES(nca.content_key()), modes.CTR(hi + (align >> 4).to_bytes(8, "big"))).decryptor()
        return (d.update(data) + d.finalize())[absr - align:]

    def _tree(self, off, size, fmt, esize, count, variant):
        buf = self._raw(off, size, variant)
        if len(buf) < 2 * self.NODE:
            raise NativeError("table too small")
        nb = struct.unpack_from("<I", buf, 4)[0]
        total = struct.unpack_from("<Q", buf, 8)[0]
        if nb == 0 or (nb + 1) * self.NODE > len(buf):
            raise NativeError("bad bucket count")
        out = []
        for b in range(nb):
            node = buf[(b + 1) * self.NODE:(b + 2) * self.NODE]
            cnt = struct.unpack_from("<I", node, 4)[0]
            if cnt > (self.NODE - 0x10) // esize:
                raise NativeError("bad entry count")
            out += [struct.unpack_from(fmt, node, 0x10 + i * esize) for i in range(cnt)]
        if len(out) != count or not out or out[0][0] != 0:
            raise NativeError("entry count / first offset mismatch")
        if any(a[0] >= b[0] for a, b in zip(out, out[1:])) or out[-1][0] >= total:
            raise NativeError("offsets not ascending")
        return out, total

    def _patch_read(self, phys, n):
        sec, nca = self.sec, self.nca
        out = []
        with open(nca.path, "rb") as fh:
            while n > 0:
                i = bisect.bisect_right(self.sv, phys) - 1
                end = self.sv[i + 1] if i + 1 < len(self.sv) else phys + n
                m = min(n, end - phys)
                ctr_val = self.subs[i][2]
                absr = sec.start + phys
                align = absr & ~0xF
                fh.seek(nca.base + align)
                data = fh.read(m + absr - align)
                ctr = sec.ctr_hi[:4] + ctr_val.to_bytes(4, "big") + (align >> 4).to_bytes(8, "big")
                d = Cipher(algorithms.AES(nca.content_key()), modes.CTR(ctr)).decryptor()
                out.append((d.update(data) + d.finalize())[absr - align:])
                phys += m
                n -= m
        return b"".join(out)

    def read(self, rel, size):
        size = max(0, min(size, self.vsize - rel))
        out = []
        while size > 0:
            i = bisect.bisect_right(self.rv, rel) - 1
            end = self.rv[i + 1] if i + 1 < len(self.rv) else self.vsize
            m = min(size, end - rel)
            _v, phys0, idx = self.reloc[i]
            phys = phys0 + (rel - self.rv[i])
            if idx == 0:
                with open(self.base_nca.path, "rb") as bf:
                    chunk = self.base_nca.read_section(bf, self.base_sec, phys, m)
            else:
                chunk = self._patch_read(phys, m)
            if len(chunk) != m:
                raise NativeError("Truncated data while reading the merged RomFS (base or update corrupt?).")
            out.append(chunk)
            rel += m
            size -= m
        return b"".join(out)


class NCA:
    def __init__(self, path, base, size, name, keys, tickets):
        self.path, self.base, self.size, self.name, self.keys = path, base, size, name, keys
        with open(path, "rb") as f:
            f.seek(base)
            raw = f.read(0xC00)
        if len(raw) < 0xC00:
            raise NativeError(f"{name}: file too small to be an NCA.")
        self.hdr = hdr = xts_decrypt(keys.get("header_key"), raw)
        magic = hdr[0x200:0x204]
        if magic != b"NCA3":
            raise NativeError(f"{name}: NCA magic is {magic!r}, not NCA3 - wrong header_key or unsupported format.")
        self.content_type = hdr[0x205]
        self.kaek_index = hdr[0x207]
        self.title_id = struct.unpack_from("<Q", hdr, 0x210)[0]
        self.key_gen = max(hdr[0x206], hdr[0x220])
        self.rev = max(self.key_gen, 1) - 1
        self.rights_id = hdr[0x230:0x240]
        self.tickets = tickets
        self.sections = []
        for i in range(4):
            s, e = struct.unpack_from("<II", hdr, 0x240 + i * 0x10)
            if e > s:
                self.sections.append(Section(i, s * 0x200, e * 0x200, hdr[0x400 + i * 0x200:0x400 + (i + 1) * 0x200]))
        self._key = None

    @property
    def is_program(self):
        return self.content_type == 0

    def content_key(self):
        if self._key:
            return self._key
        if any(self.rights_id):
            t = self.tickets.get(bytes(self.rights_id))
            if not t:
                raise NativeError(f"{self.name}: no ticket for rights ID {self.rights_id.hex()} in this package.")
            enc, tk_type = t
            if tk_type != 0:
                raise NativeError("Personalized tickets (non-common) are not supported.")
            self._key = ecb_decrypt(self.keys.get(f"titlekek_{self.rev:02x}"), enc[:16])
        else:
            kind = {0: "application", 1: "ocean", 2: "system"}.get(self.kaek_index)
            if not kind:
                raise NativeError(f"{self.name}: unknown key area encryption key index {self.kaek_index}.")
            kaek = self.keys.get(f"key_area_key_{kind}_{self.rev:02x}")
            self._key = ecb_decrypt(kaek, self.hdr[0x300:0x340][0x20:0x30])
        return self._key

    def check_supported(self, sec):
        if sec.enc_type in (4, 6):
            if sec.bktr is not None:
                return
            raise NativeError("This NCA is a patch/update (BKTR). Select its base game as the main file and "
                              "this file in the 'Update file' field.")
        if sec.enc_type not in (0, 1, 3, 5):
            raise NativeError(f"Section encryption type {sec.enc_type} is not supported (XTS/other).")

    def attach_base(self, sec, base_nca, base_sec):
        """Make `sec` (update RomFS, BKTR) readable as the merged base+update virtual RomFS."""
        sec.bktr = Bktr(self, sec, base_nca, base_sec)

    def read_section(self, fh, sec, rel, size):
        """Read `size` decrypted bytes at `rel` (relative to section start)."""
        if sec.bktr is not None:
            return sec.bktr.read(rel, size)
        absr = sec.start + rel
        if sec.enc_type == 1:
            fh.seek(self.base + absr)
            return fh.read(size)
        align = absr & ~0xF
        pre = absr - align
        fh.seek(self.base + align)
        data = fh.read(size + pre)
        ctr = sec.ctr_hi + (align >> 4).to_bytes(8, "big")
        d = Cipher(algorithms.AES(self.content_key()), modes.CTR(ctr)).decryptor()
        return (d.update(data) + d.finalize())[pre:]

    # ---- layouts
    def romfs_base(self, sec):
        if sec.hash_type == 3 or sec.fsh[8:12] == b"IVFC":
            n = struct.unpack_from("<I", sec.fsh, 8 + 12)[0]
            return struct.unpack_from("<Q", sec.fsh, 8 + 0x10 + (n - 2) * 0x18)[0]
        raise NativeError(f"Unknown RomFS hash layout (hash_type={sec.hash_type}).")

    def pfs_base(self, sec):
        off, size = struct.unpack_from("<QQ", sec.fsh, 0x40)
        return off, size

    def pfs_files(self, fh, sec):
        """-> [(name, rel_off_in_section, size)] of a PFS0 section."""
        pbase, _ = self.pfs_base(sec)
        head = self.read_section(fh, sec, pbase, 16)
        magic, n, strsz, _ = struct.unpack("<4sIII", head)
        if magic != b"PFS0":
            raise NativeError(f"{self.name}: bad PFS0 magic ({magic!r}) - key or decryption problem.")
        tbl = self.read_section(fh, sec, pbase + 16, 0x18 * n + strsz)
        strs = tbl[0x18 * n:]
        data0 = pbase + 16 + 0x18 * n + strsz
        out = []
        for i in range(n):
            off, size, soff = struct.unpack_from("<QQI", tbl, i * 0x18)
            out.append((strs[soff:strs.index(b"\0", soff)].decode("utf-8", "replace"), data0 + off, size))
        return out

    def romfs_files(self, fh, sec):
        """-> (base_rel, [(relpath, rel_off_in_romfs, size)], [dirs])"""
        base = self.romfs_base(sec)
        h = struct.unpack("<10Q", self.read_section(fh, sec, base, 0x50))
        _hs, _dho, _dhs, dmo, dms, _fho, _fhs, fmo, fms, data_off = h
        dmeta = self.read_section(fh, sec, base + dmo, dms)
        fmeta = self.read_section(fh, sec, base + fmo, fms)
        if dms < 0x18 or not dmeta:
            raise NativeError("RomFS is empty or corrupt (decryption failed?).")
        files, dirs = [], []
        stack = [(0, "")]
        while stack:
            doff, dpath = stack.pop()
            parent, sib, child_dir, child_file, _hn, nlen = struct.unpack_from("<6I", dmeta, doff)
            if dpath:
                dirs.append(dpath)
            f = child_file
            while f != 0xFFFFFFFF:
                _p, fsib, foff, fsize, _fh, fnlen = struct.unpack_from("<IIQQII", fmeta, f)
                name = safe_name(fmeta[f + 0x20:f + 0x20 + fnlen].decode("utf-8", "replace"))
                files.append((f"{dpath}/{name}" if dpath else name, data_off + foff, fsize))
                f = fsib
            d = child_dir
            while d != 0xFFFFFFFF:
                _p, dsib, cd, cf, _hn, dnlen = struct.unpack_from("<6I", dmeta, d)
                dname = safe_name(dmeta[d + 0x18:d + 0x18 + dnlen].decode("utf-8", "replace"))
                stack.append((d, f"{dpath}/{dname}" if dpath else dname))
                d = dsib
        return base, files, dirs

    def romfs_level_size(self, sec):
        n = struct.unpack_from("<I", sec.fsh, 8 + 12)[0]
        return struct.unpack_from("<Q", sec.fsh, 8 + 0x10 + (n - 2) * 0x18 + 8)[0]

    def verify_nca_id(self, cancel=lambda: None):
        """NCA ID = first 16 bytes of SHA-256 over the whole NCA file (and is the file name).
        Returns (status, id_hex): status 'ok', 'skipped' (file name is not an NCA ID) or 'mismatch'."""
        stem = self.name.lower()
        for suffix in (".nca",):
            if stem.endswith(suffix):
                stem = stem[:-len(suffix)]
        h = hashlib.sha256()
        left = self.size
        with open(self.path, "rb") as f:
            f.seek(self.base)
            while left:
                cancel()
                b = f.read(min(left, 4 * 1024 * 1024))
                if not b:
                    break
                h.update(b)
                left -= len(b)
        calc = h.hexdigest()[:32]
        if left:
            return "mismatch", calc
        if not re.fullmatch(r"[0-9a-f]{32}", stem):
            return "skipped", calc
        return ("ok" if calc == stem else "mismatch"), calc

    # ---- verification (cryptographic proof that decryption is right)
    def verify_section(self, fh, sec, is_romfs, cancel=lambda: None):
        problems = []
        if is_romfs:
            ivfc = sec.fsh[8:]
            n = struct.unpack_from("<I", ivfc, 12)[0]
            levels = [struct.unpack_from("<QQI", ivfc, 0x10 + i * 0x18) for i in range(n - 1)]
            for k in range(1, n - 1):
                off, size, l2 = levels[k]
                boff, bsize, _ = levels[k - 1]
                bs = 1 << l2
                hashes = self.read_section(fh, sec, boff, bsize)
                pos = i = 0
                step = max(bs, (4 * 1024 * 1024 // bs) * bs)
                while pos < size:
                    cancel()
                    blob = self.read_section(fh, sec, off + pos, min(step, size - pos))
                    for j in range(0, len(blob), bs):
                        blk = blob[j:j + bs]
                        if len(blk) < bs:
                            blk += b"\0" * (bs - len(blk))
                        if hashlib.sha256(blk).digest() != hashes[i * 32:(i + 1) * 32]:
                            problems.append(f"level {k} blok {i}")
                        i += 1
                    pos += len(blob)
            off0, size0, l20 = levels[0]
            lvl0 = self.read_section(fh, sec, off0, size0)
            bs0 = 1 << l20
            lvl0 += b"\0" * (-len(lvl0) % bs0)
            if hashlib.sha256(lvl0).digest() != sec.fsh[0xC8:0xE8]:
                problems.append("master hash")
        else:
            bsz, = struct.unpack_from("<I", sec.fsh, 0x28)
            hoff, hsize, poff, psize = struct.unpack_from("<QQQQ", sec.fsh, 0x30)
            table = self.read_section(fh, sec, hoff, hsize)
            if hashlib.sha256(table).digest() != sec.fsh[8:0x28]:
                problems.append("master hash")
            data = self.read_section(fh, sec, poff, psize)
            for i in range(math.ceil(psize / bsz)):
                if hashlib.sha256(data[i * bsz:(i + 1) * bsz]).digest() != table[i * 32:(i + 1) * 32]:
                    problems.append(f"blok {i}")
        return problems


# ----------------------------------------------------------------------------- extractor
class NativeExtractor:
    """Same interface as the nstool-based Extractor in nsextract_gui.py."""

    def __init__(self, keys_path, log=print, stage=None, progress=None, threads=1, verify=False):
        self.keys_path = str(keys_path)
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

    def _write_files(self, nca, sec, base_rel, files, dirs, out_root):
        out_root = Path(out_root)
        os.makedirs(lp(out_root), exist_ok=True)
        for d in dirs:
            os.makedirs(lp(out_root / d), exist_ok=True)
        tasks = []
        for rel, off, size in files:
            target = out_root / rel
            os.makedirs(lp(target.parent), exist_ok=True)
            with open(lp(target), "wb") as f:
                f.truncate(size)
            pos = 0
            while pos < size:
                n = min(CHUNK, size - pos)
                tasks.append((target, base_rel + off + pos, pos, n))
                pos += n

        def run(t):
            self._chk()
            target, roff, woff, n = t
            with open(nca.path, "rb") as fh:
                data = nca.read_section(fh, sec, roff, n)
            if len(data) != n:
                raise NativeError(f"Truncated data while reading {target.name} (corrupt file?).")
            with open(lp(target), "r+b") as fo:
                fo.seek(woff)
                fo.write(data)
            self._bump(n)

        with ThreadPoolExecutor(self.threads) as pool:
            list(pool.map(run, tasks))

    @staticmethod
    def check_output(kind, nca, sec, files, target):
        """Compare the file table with what was really written. Returns a list of problems."""
        problems = []
        limit = nca.romfs_level_size(sec) if kind == "romfs" else nca.pfs_base(sec)[0] + nca.pfs_base(sec)[1]
        # 1) table sanity: every file inside the data region, no overlaps
        spans = sorted((off, off + size, rel) for rel, off, size in files if size)
        for off, end, rel in spans:
            if end > limit:
                problems.append(f"{rel}: extends past the end of the data region")
        for (o1, e1, r1), (o2, e2, r2) in zip(spans, spans[1:]):
            if o2 < e1:
                problems.append(f"{r1} overlaps {r2}")
        # 2) what is on disk == table (names, count, sizes, total)
        expected = {rel: size for rel, _o, size in files}
        if len(expected) != len(files):
            problems.append("duplicate file names in table (name collision after sanitising?)")
        on_disk = {}
        root = os.path.abspath(str(target))
        for dp, _dn, fn in os.walk(lp(target)):
            for name in fn:
                full = os.path.join(dp, name)
                rel = os.path.relpath(full, lp(root) if os.name == "nt" else root).replace("\\", "/")
                on_disk[rel] = os.path.getsize(full)
        for rel, size in expected.items():
            if rel not in on_disk:
                problems.append(f"{rel}: missing on disk")
            elif on_disk[rel] != size:
                problems.append(f"{rel}: size {on_disk[rel]} on disk, table says {size}")
        extra = set(on_disk) - set(expected)
        if extra:
            problems.append(f"{len(extra)} unexpected file(s) on disk, e.g. {sorted(extra)[0]}")
        total_disk, total_tbl = sum(on_disk.get(r, 0) for r in expected), sum(expected.values())
        if total_disk != total_tbl:
            problems.append(f"total size {total_disk} on disk vs {total_tbl} in table")
        return problems

    @staticmethod
    def _tickets(entries):
        tickets = {}
        for name, path, base, size in entries:
            if name.lower().endswith(".tik"):
                with open(path, "rb") as f:
                    f.seek(base)
                    rid, enc, tt = parse_ticket(f.read(size))
                tickets[bytes(rid)] = (enc, tt)
        return tickets

    def _programs(self, entries, keys, tickets, ctype=0):
        progs = []
        for name, path, base, size in entries:
            if name.lower().endswith(".nca") and not name.lower().endswith(".cnmt.nca"):
                self._chk()
                nca = NCA(path, base, size, name, keys, tickets)
                if nca.content_type == ctype:
                    progs.append(nca)
        return progs

    def _extract_dlc(self, data_ncas, out_dir, mode):
        """DLC / add-on package: Data NCAs hold RomFS only. Output: <out>/dlc/<DLC title ID>/..."""
        if mode == "exefs":
            raise NativeError("This package is DLC (add-on content): it has a RomFS but no ExeFS. "
                              "Choose 'RomFS only' or 'RomFS + ExeFS'.")
        jobs = []
        for nca in data_ncas:
            nca.content_key()
            self.log(f"DLC ({'Public' if nca.content_type == 5 else ''}Data NCA): {nca.name}  (title {nca.title_id:016x}, key gen {nca.key_gen})")
            with open(nca.path, "rb") as fh:
                for sec in nca.sections:
                    if sec.fs_type != 0:
                        continue
                    nca.check_supported(sec)
                    b, files, dirs = nca.romfs_files(fh, sec)
                    jobs.append((nca, sec, b, files, dirs, out_dir / "dlc" / f"{nca.title_id:016x}"))
        if not jobs:
            raise NativeError("The DLC package has no RomFS section to extract.")
        self._done = 0
        self._total = sum(f[2] for j in jobs for f in j[3]) or 1
        created = []
        for nca, sec, b, files, dirs, target in jobs:
            self.stage(f"Extracting DLC {nca.title_id:016x} ({len(files)} files) ...")
            self._write_files(nca, sec, b, files, dirs, target)
            if target not in created:
                created.append(target)
            self.log(f"  -> {target}  ({len(files)} files, {fmt_size(sum(f[2] for f in files))})")
        if self.verify:
            for nca in dict.fromkeys(j[0] for j in jobs):
                self.stage(f"Verifying NCA ID of {nca.name} ...")
                status, calc = nca.verify_nca_id(self._chk)
                if status == "mismatch":
                    raise NativeError(f"VERIFICATION FAILED: NCA ID mismatch for {nca.name} (SHA-256 starts with "
                                      f"{calc}). The NCA is corrupt, truncated or modified.")
                self.log(f"  verified NCA ID: {calc}" if status == "ok" else
                         f"  NCA ID check skipped (file name is not an NCA ID; SHA-256 prefix {calc})")
            for nca, sec, b, files, dirs, target in jobs:
                self.stage("Verifying output against the file table ...")
                bad = self.check_output("romfs", nca, sec, files, target)
                if bad:
                    raise NativeError(f"VERIFICATION FAILED (DLC output): {len(bad)} problem(s), e.g. {bad[0]}")
                self.stage("Verifying hash tree ...")
                with open(nca.path, "rb") as fh:
                    bad = nca.verify_section(fh, sec, True, self._chk)
                if bad:
                    raise NativeError(f"VERIFICATION FAILED (DLC RomFS): {len(bad)} bad block(s), e.g. {bad[:3]}")
                self.log(f"  verified DLC {nca.title_id:016x}: {len(files)} files match the table, hash tree OK")
        self.progress(1.0, "")
        return created

    def extract(self, src, out_dir, mode="both", update=None):
        out_dir = Path(out_dir)
        self.progress(0, "")
        self.stage("Reading container ...")
        keys = Keys(self.keys_path)
        entries = list_container(src)
        upd_entries = list_container(update) if update else []

        if update:
            try:
                bi, ui = package_info(src, self.keys_path), package_info(update, self.keys_path)
            except NativeError:
                bi = ui = {}
            if bi.get("title_id") and ui.get("title_id"):
                if ui.get("kind") != "Update (patch)":
                    raise NativeError(f"The update file is not an update (it is a '{ui.get('kind')}').")
                if ui["base_id"] != bi["title_id"]:
                    raise NativeError(f"GAME MISMATCH: the update is for title {ui['base_id']:016X}, the base game "
                                      f"is {bi['title_id']:016X}.")
                self.log(f"Update matches the base game ({bi['title_id']:016X}): "
                         f"v{bi.get('display_version', '?')} -> v{ui.get('display_version', '?')}")
        tickets = self._tickets(entries)
        tickets.update(self._tickets(upd_entries))   # shared dict, filled before any NCA uses it
        if not any(e[0].lower().endswith(".nca") for e in entries):
            raise NativeError("No NCA files found.")
        want_rom, want_exe = mode in ("both", "romfs"), mode in ("both", "exefs")

        self.stage("Looking for Program NCA ...")
        programs = self._programs(entries, keys, tickets)
        if not programs:
            data = (self._programs(entries, keys, tickets, ctype=5)       # PublicData = eShop DLC
                    + self._programs(entries, keys, tickets, ctype=4))   # Data
            if data:
                if update:
                    raise NativeError("An update cannot be merged into a DLC package (leave the update field empty).")
                self.log("No Program NCA - this looks like a DLC / add-on package.")
                return self._extract_dlc(data, out_dir, mode)
            raise NativeError("No Program NCA or DLC (Data NCA) found - wrong keys or unsupported package.")
        upd_programs = self._programs(upd_entries, keys, tickets) if update else []
        if update and not upd_programs:
            raise NativeError("The update file contains no Program NCA (is it really an update NSP?).")

        created = []
        for pi, nca in enumerate(programs):
            suffix = f"_{pi}" if pi else ""
            self.log(f"Program NCA: {nca.name}  (title {nca.title_id:016x}, key gen {nca.key_gen}, mode: {mode})")
            nca.content_key()
            upd = None
            if update:
                for u in upd_programs:
                    if (u.title_id ^ nca.title_id) == 0x800 or (u.title_id >> 12) == (nca.title_id >> 12):
                        upd = u
                        break
                if upd is None:
                    raise NativeError(f"The update does not match this game: update title(s) "
                                      f"{', '.join(f'{u.title_id:016x}' for u in upd_programs)} vs base "
                                      f"{nca.title_id:016x} (an update's title ID is base + 0x800).")
                upd.content_key()
                self.log(f"Applying update: {upd.name}  (title {upd.title_id:016x}, key gen {upd.key_gen})")
            jobs = []   # (kind, nca, sec, base_rel, files, dirs)
            with open(nca.path, "rb") as fh:
                base_rom = None
                for sec in nca.sections:
                    nca.check_supported(sec)
                    if sec.fs_type == 0:
                        base_rom = sec
                        if want_rom and upd is None:
                            b, files, dirs = nca.romfs_files(fh, sec)
                            jobs.append(("romfs", nca, sec, b, files, dirs))
                    elif sec.fs_type == 1 and not (upd and want_exe):
                        files = nca.pfs_files(fh, sec)
                        if any(f[0] == "main.npdm" for f in files) and want_exe:
                            jobs.append(("exefs", nca, sec, 0, files, []))
            if upd is not None:
                got_exe = got_rom = False
                with open(upd.path, "rb") as fh:
                    for sec in upd.sections:
                        if sec.fs_type == 1 and want_exe and not got_exe:
                            files = upd.pfs_files(fh, sec)
                            if any(f[0] == "main.npdm" for f in files):
                                jobs.append(("exefs", upd, sec, 0, files, []))
                                got_exe = True
                        elif sec.fs_type == 0 and want_rom and not got_rom:
                            if base_rom is None:
                                raise NativeError("Base game has no RomFS to apply the update to.")
                            if sec.enc_type == 4:
                                upd.attach_base(sec, nca, base_rom)
                            upd.check_supported(sec)
                            b, files, dirs = upd.romfs_files(fh, sec)
                            jobs.append(("romfs", upd, sec, b, files, dirs))
                            got_rom = True
                # fall back to the base for anything the update does not carry
                with open(nca.path, "rb") as fh:
                    for sec in nca.sections:
                        if sec.fs_type == 0 and want_rom and not got_rom:
                            b, files, dirs = nca.romfs_files(fh, sec)
                            jobs.append(("romfs", nca, sec, b, files, dirs))
                            self.log("  update has no RomFS section - using the base RomFS")
                        elif sec.fs_type == 1 and want_exe and not got_exe:
                            files = nca.pfs_files(fh, sec)
                            if any(f[0] == "main.npdm" for f in files):
                                jobs.append(("exefs", nca, sec, 0, files, []))
                                self.log("  update has no ExeFS - using the base ExeFS")
            if not jobs:
                raise NativeError(f"{nca.name}: the requested RomFS/ExeFS was not found.")

            self._done = 0
            self._total = sum(f[2] for j in jobs for f in j[4]) or 1
            targets = {}
            for kind, jn, sec, base, files, dirs in jobs:
                self.stage(f"Extracting {kind.upper()} ({len(files)} files) ...")
                target = out_dir / f"{kind}{suffix}"
                targets[kind] = target
                self._write_files(jn, sec, base, files, dirs, target)
                created.append(target)
                self.log(f"  -> {target}  ({len(files)} files)")

            if self.verify:
                ncas = [nca] if upd is not None else []
                for j in jobs:
                    if j[1] not in ncas:
                        ncas.append(j[1])
                for vn in ncas:
                    self.stage(f"Verifying NCA ID of {vn.name} ...")
                    status, calc = vn.verify_nca_id(self._chk)
                    if status == "mismatch":
                        raise NativeError(f"VERIFICATION FAILED: NCA ID mismatch - SHA-256 of {vn.name} starts "
                                          f"with {calc}. The NCA is corrupt, truncated or modified.")
                    self.log(f"  verified NCA ID: {calc}" if status == "ok" else
                             f"  NCA ID check skipped (file name is not an NCA ID; SHA-256 prefix {calc})")
                self.stage("Verifying output against the file tables ...")
                for kind, jn, sec, base, files, dirs in jobs:
                    bad = self.check_output(kind, jn, sec, files, targets[kind])
                    if bad:
                        raise NativeError(f"VERIFICATION FAILED ({kind} output): {len(bad)} problem(s), "
                                          f"e.g. {bad[0]}")
                    self.log(f"  verified {kind} output: {len(files)} files, "
                             f"{fmt_size(sum(f[2] for f in files))} match the table")
                self.stage("Verifying hash trees ...")
                for kind, jn, sec, *_ in jobs:
                    with open(jn.path, "rb") as fh:
                        bad = jn.verify_section(fh, sec, kind == "romfs", self._chk)
                    if bad:
                        raise NativeError(f"VERIFICATION FAILED ({kind}): {len(bad)} bad block(s), e.g. {bad[:3]}")
                    self.log(f"  verified {kind}: hash tree OK" +
                             (" (merged base+update RomFS)" if sec.bktr is not None else ""))
        self.progress(1.0, "")
        return created


# ----------------------------------------------------------------------------- package info (cnmt + NACP)
LANGS = ["American English", "British English", "Japanese", "French", "German", "Latin American Spanish",
         "Spanish", "Italian", "Dutch", "Canadian French", "Portuguese", "Russian", "Korean",
         "Traditional Chinese", "Simplified Chinese", "Brazilian Portuguese"]
CNMT_TYPES = {0x80: "Application", 0x81: "Update (patch)", 0x82: "DLC (add-on)", 0x83: "Delta"}


def package_info(src, keys_path):
    """Info about a Switch package from its metadata: title ID, type, version, base title, NACP name /
    display version / supported languages. Switch has NO region field; languages are the closest hint.
    Returns a dict; missing parts are simply absent. Raises NativeError only if nothing can be read."""
    keys = Keys(str(keys_path))
    entries = list_container(src)
    tickets = {}
    for name, path, base, size in entries:
        if name.lower().endswith(".tik"):
            with open(path, "rb") as f:
                f.seek(base)
                rid, enc, tt = parse_ticket(f.read(size))
            tickets[bytes(rid)] = (enc, tt)
    info = {}
    for name, path, base, size in entries:
        if not name.lower().endswith(".nca"):
            continue
        nca = NCA(path, base, size, name, keys, tickets)
        sec = next((s for s in nca.sections if s.fs_type in (0, 1)), None)
        if sec is None:
            continue
        try:
            with open(path, "rb") as fh:
                if nca.content_type == 1 and sec.fs_type == 1 and "kind" not in info:        # Meta -> .cnmt
                    nca.check_supported(sec)
                    for fn, off, sz in nca.pfs_files(fh, sec):
                        if fn.endswith(".cnmt"):
                            d = nca.read_section(fh, sec, off, sz)
                            tid, ver, typ = struct.unpack_from("<QIB", d, 0)
                            ext, = struct.unpack_from("<H", d, 0x0E)
                            info.update(title_id=tid, version=ver, kind=CNMT_TYPES.get(typ, f"type 0x{typ:02x}"))
                            info["base_id"] = struct.unpack_from("<Q", d, 0x20)[0] if typ == 0x81 and ext >= 8 else tid
                            info["min_keygen"] = nca.key_gen
                elif nca.content_type == 2 and sec.fs_type == 0 and "name" not in info:      # Control -> NACP
                    nca.check_supported(sec)
                    base_rel, files, _d = nca.romfs_files(fh, sec)
                    for rel, off, sz in files:
                        if rel == "control.nacp" and sz >= 0x3070:
                            d = nca.read_section(fh, sec, base_rel + off, sz)
                            for i in range(16):
                                nm = d[i * 0x300:i * 0x300 + 0x200].split(b"\0")[0].decode("utf-8", "replace")
                                if nm:
                                    info["name"] = nm
                                    info["publisher"] = d[i * 0x300 + 0x200:i * 0x300 + 0x300].split(b"\0")[0].decode("utf-8", "replace")
                                    break
                            mask, = struct.unpack_from("<I", d, 0x302C)
                            info["languages"] = [LANGS[i] for i in range(16) if mask >> i & 1]
                            info["display_version"] = d[0x3060:0x3070].split(b"\0")[0].decode("ascii", "replace")
        except NativeError:
            continue
    if not info:
        raise NativeError("No metadata (cnmt / control) could be read from this package.")
    return info
