#!/usr/bin/env python3
"""NSExtract - RomFS / ExeFS extractor for Nintendo Switch NSP / XCI / NCA.

Native engine (see nsnative.py): no temp files, multi-core, optional SHA-256 verification.
Requires Python 3.8+ and:  python -m pip install cryptography
Run:  python nsextract_gui.py   (or double-click NSExtract_PY.bat)
"""
import json
import os
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CANCELLED = []
try:
    import nsnative
    CANCELLED.append(nsnative.Cancelled)
    HAVE_NATIVE, NATIVE_ERR = True, ""
except Exception as _e:  # cryptography missing, etc.
    HAVE_NATIVE, NATIVE_ERR = False, str(_e)

try:
    import nupread
    CANCELLED.append(nupread.Cancelled)
except Exception:  # pragma: no cover
    nupread = None
CANCELLED = tuple(CANCELLED) or (KeyboardInterrupt,)

APP_NAME = "NSExtract v15"
AUTO_THREADS = max(1, min(4, os.cpu_count() or 1))   # measured: more threads than this gives no gain
HERE = Path(__file__).resolve().parent
CONFIG = Path.home() / ".nsextract_gui.json"

PALETTES = {
    "light": dict(bg="#f3f3f3", fg="#1f1f1f", field="#ffffff", btn="#e6e6e6", btn_active="#d6d6d6",
                  border="#b5b5b5", accent="#0f6cbd", ok="#1a7f37", bad="#c01c28", muted="#666666",
                  info="#0f6cbd", logbg="#ffffff", logfg="#1f1f1f", trough="#dcdcdc"),
    "dark": dict(bg="#1e1e1e", fg="#e6e6e6", field="#2b2b2b", btn="#3a3a3a", btn_active="#4a4a4a",
                 border="#555555", accent="#4aa3ff", ok="#4cc38a", bad="#ff6b6b", muted="#9a9a9a",
                 info="#6cb6ff", logbg="#161616", logfg="#d4d4d4", trough="#2f2f2f"),
}


def fmt_size(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024


def fmt_time(sec):
    sec = int(sec)
    return f"{sec // 3600:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}"


def dir_size(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return total


def find_keys():
    for p in (HERE / "prod.keys", Path.home() / ".switch" / "prod.keys"):
        if p.exists():
            return p
    return None


def load_config():
    try:
        return json.loads(CONFIG.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_config(cfg):
    try:
        CONFIG.write_text(json.dumps(cfg), encoding="utf-8")
    except Exception:
        pass


def system_theme():
    """'dark' if Windows apps use the dark theme, otherwise 'light'."""
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as k:
            return "light" if winreg.QueryValueEx(k, "AppsUseLightTheme")[0] else "dark"
    except Exception:
        return "light"


def main():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root = tk.Tk()
    if not HAVE_NATIVE:
        root.withdraw()
        messagebox.showerror(APP_NAME, "The 'cryptography' library is missing:\n" + NATIVE_ERR +
                             "\n\nInstall it with:\n    python -m pip install cryptography\nthen start the app again.")
        return
    root.title(f"{APP_NAME} - RomFS / ExeFS extractor")
    root.geometry("820x780")
    root.minsize(720, 720)

    cfg = load_config()

    v_files = tk.StringVar()
    v_out = tk.StringVar()
    v_update = tk.StringVar()
    v_sub = tk.BooleanVar(value=True)
    v_mode = tk.StringVar(value="both")
    v_keys = tk.StringVar(value=str(find_keys() or ""))
    v_verify = tk.BooleanVar(value=False)
    v_sizes = tk.StringVar(value="No file selected.")
    v_usize = tk.StringVar(value="")
    v_space = tk.StringVar(value="Choose an output folder to see the free space.")
    v_timer = tk.StringVar(value="Time: 00:00:00")
    v_stage = tk.StringVar(value="Ready.")
    v_fpct = tk.StringVar(value="0%")
    v_tpct = tk.StringVar(value="0%")
    v_detail = tk.StringVar(value="")
    v_theme_btn = tk.StringVar(value="Dark mode")

    state = {"extractors": [], "cancel": False, "busy": False, "t0": 0.0, "sizes": [], "items": [], "theme": "light", "use_sub": True}

    frm = ttk.Frame(root, padding=12)
    frm.pack(fill="both", expand=True)
    frm.columnconfigure(0, weight=1)

    def row(r, label, var, btn_text, cmd, clearable=True):
        ttk.Label(frm, text=label).grid(row=r, column=0, columnspan=3, sticky="w", pady=(8, 0))
        ttk.Entry(frm, textvariable=var).grid(row=r + 1, column=0, sticky="ew")
        ttk.Button(frm, text=btn_text, command=cmd, width=10).grid(row=r + 1, column=1, padx=(6, 0))
        if clearable:
            ttk.Button(frm, text="Clear", width=7, command=lambda: var.set("")).grid(row=r + 1, column=2, padx=(4, 0))

    def file_list():
        return [x.strip().strip('"') for x in v_files.get().split("|") if x.strip()]

    def get_free(path):
        p = Path(path)
        while not p.exists():
            if p == p.parent:
                return None
            p = p.parent
        try:
            return shutil.disk_usage(str(p)).free, p
        except OSError:
            return None

    nup_cache = {}

    def need_for(mode):
        """Estimated bytes needed on the output drive for the current file list and mode."""
        total = 0
        for path, raw in state["items"]:
            if path.lower().endswith(".nup") and nupread:
                key = (path, mode)
                if key not in nup_cache:
                    nup_cache[key] = nupread.unpacked_size(path, mode)
                est = nup_cache[key]
                total += est if est is not None else raw * 3
            elif mode != "exefs":
                total += raw
        upd = v_update.get().strip().strip('"')
        if upd and mode != "exefs":
            try:
                total += Path(upd).stat().st_size   # patched RomFS is roughly base + update
            except OSError:
                pass
        return total

    def update_space(*_):
        """Show free space of the output drive; warn if the estimated need exceeds it -> (ok, message)."""
        out = v_out.get().strip().strip('"')
        if not out:
            v_space.set("Choose an output folder to see the free space.")
            lbl_space.configure(style="Muted.TLabel")
            return True, ""
        info = get_free(out)
        if not info:
            v_space.set("Free space: cannot be read (drive not found).")
            lbl_space.configure(style="Bad.TLabel")
            return True, ""
        free, anchor = info
        txt = f"Free space on output drive ({anchor.anchor or anchor}): {fmt_size(free)}"
        sizes = state["sizes"]
        ok, msg = True, ""
        if sizes:
            need = need_for(v_mode.get())   # NSP/XCI: RomFS ~ file size; NUP: uncompressed size from its TOC
            ok = need <= free
            txt += f"  |  estimated needed: {fmt_size(need)}" if need else "  |  estimated needed: small (ExeFS only)"
            txt += "   OK" if ok else "   WARNING: NOT ENOUGH SPACE!"
            txt += "\n(rough estimate: output is about the size of the game file; no temp folder is used)"
            if not ok:
                msg = (f"Estimated need {fmt_size(need)} exceeds the free space {fmt_size(free)} "
                       f"(short by {fmt_size(need - free)}).")
        v_space.set(txt)
        lbl_space.configure(style="Ok.TLabel" if ok else "Bad.TLabel")
        return ok, msg

    pinfo_cache = {}

    def pinfo(path):
        """Package metadata (cnmt + NACP) for .nsp/.xci, cached; {} if unreadable."""
        if not HAVE_NATIVE or Path(path).suffix.lower() not in (".nsp", ".xci"):
            return {}
        keys = v_keys.get().strip().strip('"')
        if not keys or not Path(keys).exists():
            return {}
        try:
            key = (path, os.path.getmtime(path), keys)
        except OSError:
            return {}
        if key not in pinfo_cache:
            try:
                pinfo_cache[key] = nsnative.package_info(path, keys)
            except Exception as e:
                pinfo_cache[key] = {"error": str(e)}
        return pinfo_cache[key]

    def info_lines(i):
        if not i or "error" in i:
            return ""
        parts = [i.get("name", "?"), i.get("kind", "?"), f"title {i['title_id']:016X}" if "title_id" in i else "",
                 f"v{i['display_version']}" if i.get("display_version") else "",
                 f"(version {i['version']})" if "version" in i else ""]
        s = "   " + " | ".join(p for p in parts if p)
        if i.get("languages"):
            s += "\n   Languages: " + ", ".join(i["languages"]) + "   (Switch packages carry no region field)"
        return s

    def match_problem():
        u = v_update.get().strip().strip('"')
        files = file_list()
        if not u or len(files) != 1 or not Path(u).exists():
            return ""
        b, i = pinfo(files[0]), pinfo(u)
        if not b.get("title_id") or not i.get("title_id"):
            return ""
        if i.get("kind") != "Update (patch)":
            return f"NOT AN UPDATE: the selected update file is a '{i.get('kind')}'."
        if i["base_id"] != b["title_id"]:
            return (f"GAME MISMATCH: the update is for title {i['base_id']:016X}, "
                    f"the base game is {b['title_id']:016X}.")
        return ""

    def refresh_update(*_):
        u = v_update.get().strip().strip('"')
        if not u or not Path(u).exists():
            v_usize.set("")
            return
        i = pinfo(u)
        txt = f"{Path(u).name}  -  {fmt_size(Path(u).stat().st_size)}"
        if i and "error" not in i:
            txt += "\n" + info_lines(i)
        prob = match_problem()
        if prob:
            txt += "\n   " + prob
        elif i.get("title_id") and file_list() and pinfo(file_list()[0]).get("title_id"):
            txt += "\n   Matches the base game (same title ID): OK"
        v_usize.set(txt)
        lbl_usize.configure(style="Bad.TLabel" if prob else "Info.TLabel")
        update_space()

    def refresh_sizes(*_):
        files = file_list()
        state["sizes"] = []
        state["items"] = []
        if not files:
            v_sizes.set("No file selected.")
            update_space()
            return
        lines, total, missing = [], 0, 0
        for f in files:
            p = Path(f)
            try:
                sz = dir_size(p) if p.is_dir() else p.stat().st_size
                total += sz
                state["sizes"].append(sz)
                state["items"].append((str(p), sz))
                extra = ""
                if p.suffix.lower() == ".nup" and nupread:
                    up = nupread.unpacked_size(str(p), "both")
                    extra = f"  (unpacks to ~{fmt_size(up)})" if up is not None else "  (cannot read table of contents)"
                lines.append(f"{p.name}  -  {fmt_size(sz)}{extra}")
                il = info_lines(pinfo(str(p)))
                if il:
                    lines.append(il)
            except OSError:
                missing += 1
                lines.append(f"{p.name}  -  (not found)")
        shown = lines[:6] + ([f"... +{len(lines) - 6} more"] if len(lines) > 6 else [])
        head = f"{len(files)} file(s) - total {fmt_size(total)}" + (f" ({missing} not found)" if missing else "")
        v_sizes.set(head + "\n" + "\n".join(shown))
        update_space()

    v_files.trace_add("write", refresh_sizes)
    v_files.trace_add("write", refresh_update)
    v_update.trace_add("write", refresh_update)
    v_keys.trace_add("write", refresh_sizes)
    v_keys.trace_add("write", refresh_update)
    for _v in (v_out, v_mode, v_sub):
        _v.trace_add("write", update_space)

    def pick_files():
        r = filedialog.askopenfilenames(title="Select game file(s)", filetypes=[
            ("Switch game / package", "*.nsp *.xci *.nca *.nup"), ("All files", "*.*")])
        if r:
            v_files.set("|".join(r))

    def pick_update():
        r = filedialog.askopenfilename(title="Select the UPDATE package (.nsp / .xci)", filetypes=[
            ("Switch update package", "*.nsp *.xci *.nca"), ("All files", "*.*")])
        if r:
            v_update.set(r)

    def pick_out():
        d = filedialog.askdirectory(title="Select output folder", initialdir=v_out.get() or None)
        if d:
            v_out.set(d)

    def pick_keys():
        f = filedialog.askopenfilename(title="Select prod.keys", filetypes=[
            ("Keys", "*.keys *.txt"), ("All files", "*.*")])
        if f:
            v_keys.set(f)

    # ---------------------------------------------------------------- layout
    row(0, "Game file (.nsp / .xci / .nca / .nup) - multiple files allowed:", v_files, "Browse...", pick_files)
    lbl_sizes = ttk.Label(frm, textvariable=v_sizes, style="Info.TLabel", justify="left")
    lbl_sizes.grid(row=2, column=0, columnspan=3, sticky="w", pady=(2, 0))
    row(3, "Update file (optional): output = base + update (ExeFS from update, RomFS patched):",
        v_update, "Browse...", pick_update)
    lbl_usize = ttk.Label(frm, textvariable=v_usize, style="Info.TLabel", justify="left")
    lbl_usize.grid(row=5, column=0, columnspan=3, sticky="w")
    row(6, "Output folder:", v_out, "Browse...", pick_out)
    ttk.Checkbutton(frm, text="Create a subfolder named after each game (recommended when extracting several games)",
                    variable=v_sub).grid(row=8, column=0, columnspan=3, sticky="w", pady=(4, 0))
    lbl_space = ttk.Label(frm, textvariable=v_space, style="Muted.TLabel", justify="left")
    lbl_space.grid(row=9, column=0, columnspan=3, sticky="w", pady=(2, 0))

    gb = ttk.LabelFrame(frm, text="Extraction options", padding=8)
    gb.grid(row=10, column=0, columnspan=3, sticky="ew", pady=(8, 0))
    for i, (txt, val) in enumerate([("RomFS + ExeFS", "both"), ("RomFS only", "romfs"), ("ExeFS only", "exefs")]):
        ttk.Radiobutton(gb, text=txt, value=val, variable=v_mode).grid(row=0, column=i, padx=14, sticky="w")
    ttk.Checkbutton(gb, text="Verify after extraction (slower): NCA ID + hash trees  |  NUP UUID", variable=v_verify).grid(
        row=1, column=0, columnspan=3, padx=14, sticky="w", pady=(6, 0))

    row(11, "prod.keys (not needed for .nup):", v_keys, "Browse...", pick_keys, False)

    btns = ttk.Frame(frm)
    btns.grid(row=13, column=0, columnspan=3, sticky="ew", pady=(12, 4))
    b_start = ttk.Button(btns, text="Start extraction")
    b_cancel = ttk.Button(btns, text="Cancel", state="disabled")
    b_reset = ttk.Button(btns, text="Reset")
    b_open = ttk.Button(btns, text="Open output folder")
    for b in (b_start, b_cancel, b_reset, b_open):
        b.pack(side="left", padx=(0, 6))
    ttk.Label(btns, textvariable=v_timer, style="Bold.TLabel").pack(side="right")
    b_theme = ttk.Button(btns, textvariable=v_theme_btn, width=11)
    b_theme.pack(side="right", padx=(0, 14))

    pf = ttk.LabelFrame(frm, text="Progress", padding=8)
    pf.grid(row=14, column=0, columnspan=3, sticky="ew")
    pf.columnconfigure(1, weight=1)
    ttk.Label(pf, textvariable=v_stage).grid(row=0, column=0, columnspan=3, sticky="w")
    ttk.Label(pf, text="File").grid(row=1, column=0, sticky="w", pady=(6, 0))
    bar_f = ttk.Progressbar(pf, mode="determinate", maximum=100)
    bar_f.grid(row=1, column=1, sticky="ew", padx=8, pady=(6, 0))
    ttk.Label(pf, textvariable=v_fpct, width=6).grid(row=1, column=2, pady=(6, 0))
    ttk.Label(pf, text="Total").grid(row=2, column=0, sticky="w", pady=(6, 0))
    bar_t = ttk.Progressbar(pf, mode="determinate", maximum=100)
    bar_t.grid(row=2, column=1, sticky="ew", padx=8, pady=(6, 0))
    ttk.Label(pf, textvariable=v_tpct, width=6).grid(row=2, column=2, pady=(6, 0))
    ttk.Label(pf, textvariable=v_detail, style="Muted.TLabel").grid(row=3, column=0, columnspan=3, sticky="w", pady=(4, 0))

    logf = ttk.Frame(frm)
    logf.grid(row=15, column=0, columnspan=3, sticky="nsew", pady=(8, 0))
    logf.columnconfigure(0, weight=1)
    logf.rowconfigure(0, weight=1)
    frm.rowconfigure(15, weight=1)
    logbox = tk.Text(logf, height=8, font=("Consolas", 9), state="disabled", wrap="word",
                     relief="flat", highlightthickness=1, borderwidth=0)
    logbox.grid(row=0, column=0, sticky="nsew")
    sb = ttk.Scrollbar(logf, orient="vertical", command=logbox.yview)
    sb.grid(row=0, column=1, sticky="ns")
    logbox.configure(yscrollcommand=sb.set)

    # ---------------------------------------------------------------- theme
    def apply_theme(mode):
        c = PALETTES[mode]
        state["theme"] = mode
        st = ttk.Style(root)
        st.theme_use("clam")
        root.configure(bg=c["bg"])
        st.configure(".", background=c["bg"], foreground=c["fg"], fieldbackground=c["field"],
                     bordercolor=c["border"], lightcolor=c["bg"], darkcolor=c["bg"], troughcolor=c["trough"],
                     focuscolor=c["bg"], insertcolor=c["fg"], selectbackground=c["accent"], selectforeground="#ffffff")
        st.configure("TButton", background=c["btn"], foreground=c["fg"], bordercolor=c["border"],
                     lightcolor=c["btn"], darkcolor=c["btn"], padding=(8, 4))
        st.map("TButton", background=[("disabled", c["bg"]), ("pressed", c["btn_active"]), ("active", c["btn_active"])],
               foreground=[("disabled", c["muted"])])
        st.configure("TEntry", fieldbackground=c["field"], foreground=c["fg"], insertcolor=c["fg"],
                     bordercolor=c["border"], lightcolor=c["field"], darkcolor=c["field"])
        st.map("TEntry", fieldbackground=[("disabled", c["bg"])], foreground=[("disabled", c["muted"])])
        for w in ("TCheckbutton", "TRadiobutton"):
            st.configure(w, background=c["bg"], foreground=c["fg"], indicatorbackground=c["field"],
                         indicatorforeground=c["fg"])
            st.map(w, background=[("active", c["bg"])], foreground=[("disabled", c["muted"])],
                   indicatorcolor=[("selected", c["accent"]), ("!selected", c["field"])])
        st.configure("TLabelframe", background=c["bg"], bordercolor=c["border"], lightcolor=c["bg"], darkcolor=c["bg"])
        st.configure("TLabelframe.Label", background=c["bg"], foreground=c["fg"])
        st.configure("Horizontal.TProgressbar", background=c["accent"], troughcolor=c["trough"],
                     bordercolor=c["border"], lightcolor=c["accent"], darkcolor=c["accent"])
        st.configure("TSpinbox", fieldbackground=c["field"], foreground=c["fg"], background=c["btn"],
                     arrowcolor=c["fg"], bordercolor=c["border"], insertcolor=c["fg"],
                     lightcolor=c["field"], darkcolor=c["field"])
        st.configure("TScrollbar", background=c["btn"], troughcolor=c["trough"], bordercolor=c["border"],
                     arrowcolor=c["fg"], lightcolor=c["btn"], darkcolor=c["btn"])
        st.map("TScrollbar", background=[("active", c["btn_active"])])
        st.configure("Muted.TLabel", foreground=c["muted"])
        st.configure("Info.TLabel", foreground=c["info"])
        st.configure("Ok.TLabel", foreground=c["ok"])
        st.configure("Bad.TLabel", foreground=c["bad"])
        st.configure("Bold.TLabel", font=("Segoe UI", 10, "bold"))
        logbox.configure(bg=c["logbg"], fg=c["logfg"], insertbackground=c["fg"], highlightbackground=c["border"],
                         highlightcolor=c["accent"], selectbackground=c["accent"], selectforeground="#ffffff")
        v_theme_btn.set("Light mode" if mode == "dark" else "Dark mode")

    def toggle_theme():
        new = "dark" if state["theme"] == "light" else "light"
        apply_theme(new)
        cfg["theme"] = new
        save_config(cfg)

    b_theme.configure(command=toggle_theme)

    # ---------------------------------------------------------------- runtime
    def log(msg):  # thread-safe
        def _w():
            logbox.configure(state="normal")
            logbox.insert("end", msg + "\n")
            logbox.see("end")
            logbox.configure(state="disabled")
        root.after(0, _w)

    def set_bars(file_frac, total_frac, detail=None):
        def _w():
            bar_f["value"] = file_frac * 100
            bar_t["value"] = total_frac * 100
            v_fpct.set(f"{file_frac * 100:.0f}%")
            v_tpct.set(f"{total_frac * 100:.0f}%")
            if detail is not None:
                v_detail.set(detail)
        root.after(0, _w)

    def tick():
        if state["busy"]:
            v_timer.set("Time: " + fmt_time(time.time() - state["t0"]))
            root.after(200, tick)

    def set_busy(b):
        state["busy"] = b
        b_start.configure(state="disabled" if b else "normal")
        b_reset.configure(state="disabled" if b else "normal")
        b_cancel.configure(state="normal" if b else "disabled")
        if b:
            state["t0"] = time.time()
            tick()
        else:
            v_timer.set("Time: " + fmt_time(time.time() - state["t0"]) + " (done)")

    def worker(files, out_root, mode, keys, verify, update=""):
        n = len(files)
        workers, inner = 1, AUTO_THREADS      # files one by one; chunks of each file decrypted on up to 4 threads
        use_sub = state["use_sub"]
        fracs, started, finished = [0.0] * n, [False] * n, [False] * n
        lock = threading.Lock()
        state["extractors"] = []
        state["cancel"] = False

        def push(detail=""):
            with lock:
                total = sum(fracs) / n
                active = [fracs[i] for i in range(n) if started[i] and not finished[i]]
                ffrac = sum(active) / len(active) if active else 1.0
            set_bars(ffrac, total, detail)

        def run_one(idx):
            f = files[idx]
            if state["cancel"]:
                return False
            out = Path(out_root) / Path(f).stem if use_sub else Path(out_root)
            prefix = f"[{idx + 1}/{n}] " if n > 1 else ""
            lg = (lambda m: log(prefix + m)) if n > 1 else log
            started[idx] = True
            log(f"\n=== [{idx + 1}/{n}] {f}  [{mode}] ===")
            t_file = time.time()

            def on_progress(frac, detail=""):
                fracs[idx] = frac
                push(detail if workers == 1 else "")

            def on_stage(sg):
                if workers == 1:
                    root.after(0, lambda: v_stage.set(f"[{idx + 1}/{n}] {sg}"))

            if workers == 1:
                root.after(0, lambda: v_stage.set(f"[{idx + 1}/{n}] {Path(f).name}"))
            if f.lower().endswith(".nup"):
                ex = nupread.NupExtractor(lg, stage=on_stage, progress=on_progress, threads=inner, verify=verify)
            else:
                ex = nsnative.NativeExtractor(keys, lg, stage=on_stage, progress=on_progress,
                                              threads=inner, verify=verify)
            state["extractors"].append(ex)
            try:
                if update:
                    log(f"Update file: {update}")
                    ex.extract(f, out, mode, update=update)
                else:
                    ex.extract(f, out, mode)
                lg(f"[OK] ({fmt_time(time.time() - t_file)})")
                return True
            except CANCELLED:
                lg("[CANCELLED]")
                return False
            except Exception as e:
                lg(f"[FAILED] {e}")
                return False
            finally:
                fracs[idx] = 1.0
                finished[idx] = True
                push("")

        try:
            with ThreadPoolExecutor(workers) as pool:
                ok = sum(1 for r in pool.map(run_one, range(n)) if r)
            msg = "Cancelled." if state["cancel"] else f"Done: {ok}/{n} succeeded."
            root.after(0, lambda: v_stage.set(msg))
            log(f"\n=== {msg} Time {fmt_time(time.time() - state['t0'])} ===")
        finally:
            root.after(0, lambda: set_busy(False))

    def start():
        files = file_list()
        if not files:
            return messagebox.showwarning(APP_NAME, "Select a game file first.")
        for f in files:
            if not Path(f).exists():
                return messagebox.showwarning(APP_NAME, f"File not found:\n{f}")
        if not v_out.get().strip():
            return messagebox.showwarning(APP_NAME, "Choose an output folder.")
        if v_update.get().strip() and match_problem():
            return messagebox.showerror(APP_NAME, match_problem() + "\n\nSelect the update that belongs to this base game.")
        if len(files) > 1 and not v_sub.get():
            return messagebox.showwarning(APP_NAME, "Several games would be extracted into the SAME folder and get "
                                                    "mixed. Tick the subfolder option or select one game at a time.")
        keys = v_keys.get().strip().strip('"')
        needs_keys = any(not f.lower().endswith(".nup") for f in files)
        if needs_keys and (not keys or not Path(keys).exists()):
            return messagebox.showwarning(APP_NAME, "prod.keys not found. Select your prod.keys file "
                                                    "(not needed for .nup files).")
        upd = v_update.get().strip().strip('"')
        if upd:
            if not Path(upd).exists():
                return messagebox.showwarning(APP_NAME, f"Update file not found:\n{upd}")
            if len(files) != 1:
                return messagebox.showwarning(APP_NAME, "An update can only be merged with exactly ONE base game "
                                                        "file. Select a single base file, or clear the update field.")
            if files[0].lower().endswith(".nup") or upd.lower().endswith(".nup"):
                return messagebox.showwarning(APP_NAME, "Base + update merging is supported for NSP/XCI only "
                                                        "(.nup packages already contain their own update).")
            if Path(files[0]).resolve() == Path(upd).resolve():
                return messagebox.showwarning(APP_NAME, "Base file and update file are the same file.")
        ok_space, msg_space = update_space()
        if not ok_space and not messagebox.askyesno(
                "Disk space may be insufficient", msg_space + "\n\nContinue anyway?", icon="warning"):
            return
        logbox.configure(state="normal")
        logbox.delete("1.0", "end")
        logbox.configure(state="disabled")
        set_bars(0, 0, "")
        state["use_sub"] = v_sub.get()
        set_busy(True)
        threading.Thread(target=worker, daemon=True, args=(
            files, v_out.get().strip().strip('"'), v_mode.get(), keys, v_verify.get(), upd)).start()

    def cancel():
        state["cancel"] = True
        for ex in list(state["extractors"]):
            ex.cancel()

    def reset():
        if state["busy"]:
            return
        v_files.set("")
        v_update.set("")
        v_out.set("")
        v_timer.set("Time: 00:00:00")
        v_stage.set("Ready.")
        set_bars(0, 0, "")
        logbox.configure(state="normal")
        logbox.delete("1.0", "end")
        logbox.configure(state="disabled")

    def open_out():
        p = v_out.get().strip().strip('"')
        if not p or not Path(p).exists():
            return messagebox.showinfo(APP_NAME, "The output folder does not exist yet.")
        if os.name == "nt":
            os.startfile(p)  # noqa
        else:
            subprocess.Popen(["xdg-open", p])

    def on_close():
        cancel()
        root.destroy()

    b_start.configure(command=start)
    b_cancel.configure(command=cancel)
    b_reset.configure(command=reset)
    b_open.configure(command=open_out)
    root.protocol("WM_DELETE_WINDOW", on_close)

    apply_theme(cfg.get("theme") if cfg.get("theme") in PALETTES else system_theme())
    update_space()
    root.mainloop()


if __name__ == "__main__":
    main()
