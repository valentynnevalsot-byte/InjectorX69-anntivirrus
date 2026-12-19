#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
injektorX Antivirus  -  Created by injektorX69

* Ochrana v reálném čase: souborový monitor (watchdog nebo polling) + monitor nových procesů
* Skenování: rychlé / úplné / vlastní, drag&drop, pauza, zrušení, více vláken
* Engine: hash databáze (+ aktualizace), pravidla/heuristika (PE, skripty, Office makra, PDF, LNK),
  archivy (zip/docx/jar), volitelně ClamAV (clamscan/clamdscan) a VirusTotal
* Karanténa (zašifrovaná XOR, obnova/smazání), výjimky, historie, plánovaný sken, EICAR test

    pip install psutil watchdog tkinterdnd2
    (volitelně: apt install clamav / ClamAV pro Windows)
    python3 injektorX_antivirus.py
"""
import os, sys, platform, subprocess, hashlib, math, time, json, shutil, threading, queue, re
import struct, zipfile, io, uuid, tempfile, urllib.request, csv
from concurrent.futures import ThreadPoolExecutor
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

try:
    import psutil
except ImportError:
    psutil = None
try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    HAS_WD = True
except ImportError:
    HAS_WD = False
try:
    from tkinterdnd2 import TkinterDnD, DND_FILES
    HAS_DND = True
except ImportError:
    HAS_DND = False

OS = platform.system()
HOME = os.path.expanduser("~")
DATA = os.path.join(HOME, ".injektorx_av")
QUAR = os.path.join(DATA, "quarantine")
CFG = os.path.join(DATA, "config.json")
SIGF = os.path.join(DATA, "signatures.txt")
CACHEF = os.path.join(DATA, "cache.json")
EVF = os.path.join(DATA, "events.json")
for _d in (DATA, QUAR):
    os.makedirs(_d, exist_ok=True)

BG, SIDE, CARD, CARD2, LINE = "#0a0e17", "#0e1422", "#131b2e", "#19233a", "#222e4a"
ACC, ACC2, WARN, BAD, TXT, DIM = "#22d3a6", "#4cc9f0", "#fbbf24", "#ff5d73", "#e8eef9", "#7d8ba6"
FN = "Segoe UI"
MONO = ("Consolas", 10)
V_OK, V_SUS, V_BAD = "Čistý", "Podezřelý", "Škodlivý"


# ============================================================ konfigurace
def default_cfg():
    dirs = [os.path.join(HOME, n) for n in ("Downloads", "Desktop", "Documents")] + [tempfile.gettempdir()]
    return {"realtime": True, "proc_monitor": True, "auto_quarantine": False, "scan_archives": True,
            "use_clamav": True, "sensitivity": "Střední", "vt_key": "", "abuse_key": "",
            "sig_url": "https://bazaar.abuse.ch/export/txt/sha256/recent/",
            "watch_dirs": [d for d in dirs if os.path.isdir(d)], "exclusions": [],
            "schedule": "Vypnuto", "schedule_time": "03:00", "max_mb": 300, "workers": 4,
            "last_scan": "", "last_sched": "", "stats": {"scanned": 0, "threats": 0}}


def load_cfg():
    c = default_cfg()
    try:
        with open(CFG, encoding="utf-8") as f:
            c.update(json.load(f))
    except Exception:
        pass
    return c


def save_cfg(c):
    try:
        with open(CFG, "w", encoding="utf-8") as f:
            json.dump(c, f, indent=2, ensure_ascii=False)
    except OSError:
        pass


# ============================================================ helpery
def human(n):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} PB"


def blend(a, b, t):
    ar, ag, ab = int(a[1:3], 16), int(a[3:5], 16), int(a[5:7], 16)
    br, bg, bb = int(b[1:3], 16), int(b[3:5], 16), int(b[5:7], 16)
    return "#%02x%02x%02x" % (int(ar + (br - ar) * t), int(ag + (bg - ag) * t), int(ab + (bb - ab) * t))


def rrect(c, x1, y1, x2, y2, r=14, **kw):
    pts = [x1 + r, y1, x2 - r, y1, x2, y1, x2, y1 + r, x2, y2 - r, x2, y2,
           x2 - r, y2, x1 + r, y2, x1, y2, x1, y2 - r, x1, y1 + r, x1, y1]
    return c.create_polygon(pts, smooth=True, **kw)


def draw_shield(c, cx, cy, s, fill=ACC, text="iX"):
    pts = [cx, cy - s, cx + s * .85, cy - s * .6, cx + s * .85, cy + s * .1,
           cx, cy + s, cx - s * .85, cy + s * .1, cx - s * .85, cy - s * .6]
    c.create_polygon(pts, fill=blend(BG, fill, .14), outline=fill, width=3)
    c.create_text(cx, cy - s * .05, text=text, fill=fill, font=("Consolas", max(8, int(s * .55)), "bold"))


def entropy(data):
    if not data:
        return 0.0
    cnt = [0] * 256
    for b in data:
        cnt[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in cnt if c)


def run(cmd, timeout=60):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout + r.stderr)
    except FileNotFoundError:
        return 127, f"Příkaz nenalezen: {cmd[0]}"
    except Exception as e:
        return 1, str(e)


def is_admin():
    try:
        if OS == "Windows":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def norm(p):
    return os.path.normcase(os.path.abspath(p))


# ============================================================ detekční engine
EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
BUILTIN_HASHES = {EICAR_SHA256, "44d88612fea8a8f36de82e1278abb02f", "3395856ce81f2b7382dee72602f798b642f14140"}

# (název, typy souborů nebo None, požadavky [bytes = musí být, tuple = aspoň jedno], skóre, rodina)
RULES = [
    ("Test.EICAR", None, [b"eicar-standard-antivirus-test-file"], 100, "eicar"),
    ("Trojan.Mimikatz", {"pe", "script", "elf"}, [b"mimikatz", (b"sekurlsa::", b"gentilkiwi", b"kerberos::ptt")], 85, "cred"),
    ("Ransom.ShadowCopyDelete", {"pe", "script"}, [(b"vssadmin delete shadows", b"wmic shadowcopy delete",
                                                    b"wbadmin delete catalog", b"recoveryenabled no")], 45, "shadow"),
    ("Ransom.Note", {"pe", "script"}, [(b"your files have been encrypted", b"all your files are encrypted",
                                        b"your files are encrypted", b"to decrypt your files")], 50, "ransom"),
    ("Miner.Stratum", {"pe", "elf", "script"}, [b"stratum+tcp://"], 30, "miner"),
    ("Miner.XMRig", {"pe", "elf", "script"}, [b"stratum+tcp://", (b"xmrig", b"cryptonight", b"randomx")], 70, "miner"),
    ("Heur.ProcessInjection", {"pe"}, [b"virtualallocex", b"writeprocessmemory", b"createremotethread"], 40, "inject"),
    ("Heur.ProcessHollowing", {"pe"}, [b"ntunmapviewofsection", b"writeprocessmemory", b"resumethread"], 40, "inject"),
    ("Heur.Keylogger", {"pe"}, [b"setwindowshookex", b"getasynckeystate",
                                (b"keylog", b"keystroke", b"keyboard hook")], 30, "keylog"),
    ("Heur.AV.Tamper", {"pe", "script"}, [(b"disableantispyware", b"set-mppreference -disablerealtimemonitoring",
                                           b"stop-service windefend")], 40, "tamper"),
    ("Heur.PS.EncodedCommand", {"script", "lnk", "other"}, [b"powershell", (b"-encodedcommand", b" -enc ", b" -ec ")], 35, "psenc"),
    ("Heur.PS.HiddenBypass", {"script", "lnk"}, [b"powershell", (b"-windowstyle hidden", b" -w hidden"),
                                                 (b"bypass", b"-noprofile", b" -nop ")], 30, "pshide"),
    ("Heur.PS.Downloader", {"script", "other"}, [(b"downloadstring(", b"downloadfile(", b"invoke-webrequest", b"start-bitstransfer"),
                                                 (b"| iex", b"iex(", b"iex (", b"invoke-expression")], 40, "psdl"),
    ("Heur.PS.Base64Exec", {"script", "other"}, [b"frombase64string(", (b"invoke-expression", b"iex ", b"iex(")], 35, "psb64"),
    ("Heur.Script.WScriptDropper", {"script"}, [b"wscript.shell", (b".run(", b".exec("),
                                               (b"powershell", b"cmd /c", b"cmd.exe /c")], 30, "wsh"),
    ("Heur.JS.Obfuscated", {"script"}, [(b"eval(unescape(", b"eval(function(p,a,c,k,e")], 25, "jsobf"),
    ("Heur.Python.ExecBase64", {"script"}, [(b"exec(base64.b64decode(", b"exec(__import__('base64')", b"eval(compile(base64")], 45, "pyb64"),
    ("Backdoor.ReverseShell.Bash", {"script", "elf", "other"}, [b"/dev/tcp/", (b"0>&1", b"bash -i")], 80, "revsh"),
    ("Backdoor.ReverseShell.Netcat", {"script", "elf", "other"}, [(b"nc -e /bin/", b"ncat -e /bin/", b"nc.exe -e cmd",
                                                                   b"mkfifo /tmp/f; cat /tmp/f|/bin/sh -i")], 70, "revsh"),
    ("Backdoor.ReverseShell.Python", {"script"}, [b"socket.socket", b"subprocess", (b"dup2(", b"pty.spawn(")], 60, "revsh"),
    ("Heur.Downloader.PipeShell", {"script", "other"}, [(b"curl ", b"wget "), (b"| sh", b"| bash", b"|sh", b"|bash")], 20, "pipe"),
    ("Heur.Persistence.Cron", {"script"}, [b"crontab", (b"curl ", b"wget "), (b"/tmp/", b"/dev/shm/")], 25, "persist"),
    ("Heur.Doc.Macro.AutoExec", {"ole"}, [(b"autoopen", b"auto_open", b"document_open", b"workbook_open"),
                                          (b"wscript.shell", b"shell(", b"powershell", b"urldownloadtofile")], 45, "macro"),
    ("Heur.Doc.Macro.AutoRun", {"ole"}, [b"vba", (b"autoopen", b"auto_open", b"document_open", b"workbook_open")], 20, "macro"),
    ("Heur.PDF.JavaScriptAction", {"pdf"}, [(b"/javascript", b"/js"), (b"/openaction", b"/aa")], 30, "pdf"),
    ("Heur.PDF.Launch", {"pdf"}, [b"/launch"], 40, "pdf"),
    ("Heur.PDF.EmbeddedExe", {"pdf"}, [b"/embeddedfile", (b".exe", b".scr", b".js")], 35, "pdf"),
    ("Heur.LNK.ShellExec", {"lnk"}, [(b"powershell", b"cmd.exe", b"mshta", b"wscript")], 35, "lnk"),
]
RULE_COUNT = len(RULES)
SCRIPT_EXT = {".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd", ".sh", ".py", ".pl", ".rb", ".php", ".psm1"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".gif", ".txt", ".mp3", ".mp4", ".zip"}
DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp3|mp4|zip|rar)\s*\.(exe|scr|bat|cmd|js|jse|vbs|vbe|com|pif|lnk|ps1|msi|hta)$")
PACKERS = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".petite", ".themida", ".vmp0", ".vmp1", ".mpress1", ".nsp0"}
ZIP_EXT = {".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods"}
SKIP_SUFFIX = (".part", ".crdownload", ".tmp", ".swp", ".lock", ".temp", ".download")
SENS = {"Nízká": 0.8, "Střední": 1.0, "Vysoká": 1.3}
if OS == "Windows":
    TRUST = [norm(os.environ.get("WINDIR", "C:\\Windows")), norm(os.environ.get("ProgramFiles", "C:\\Program Files")),
             norm(os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)"))]
else:
    TRUST = ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/", "/var/lib/"]


def ftype(head, name):
    ext = os.path.splitext(name.lower())[1]
    if head[:2] == b"MZ":
        return "pe"
    if head[:4] == b"\x7fELF":
        return "elf"
    if head[:4] == b"%PDF":
        return "pdf"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole"
    if head[:4] == b"L\x00\x00\x00" and head[4:8] == b"\x01\x14\x02\x00":
        return "lnk"
    if head[:4] == b"PK\x03\x04":
        return "zip"
    if ext in SCRIPT_EXT or head[:2] == b"#!":
        return "script"
    return "other"


def pe_sections(data):
    out = []
    try:
        e = struct.unpack_from("<I", data, 0x3c)[0]
        if data[e:e + 4] != b"PE\0\0":
            return out
        ns = struct.unpack_from("<H", data, e + 6)[0]
        osz = struct.unpack_from("<H", data, e + 20)[0]
        off = e + 24 + osz
        for _ in range(min(ns, 96)):
            name = data[off:off + 8].rstrip(b"\0").decode("latin1")
            _vs, _va, rsz, rptr = struct.unpack_from("<IIII", data, off + 8)
            ch = struct.unpack_from("<I", data, off + 36)[0]
            out.append((name, rsz, rptr, ch))
            off += 40
    except Exception:
        pass
    return out


def clam_parse(output):
    found = []
    for line in output.splitlines():
        if line.endswith(" FOUND") and ": " in line:
            path, sig = line[:-6].rsplit(": ", 1)
            found.append((path, sig))
    return found


class Engine:
    def __init__(self, cfg):
        self.cfg = cfg
        self.hashes = set()
        self.cache = {}
        self.lock = threading.Lock()
        self.clamscan = shutil.which("clamscan")
        self.clamd = shutil.which("clamdscan")
        self.gen = ""
        self.load_sigs()
        try:
            with open(CACHEF, encoding="utf-8") as f:
                self.cache = json.load(f)
        except Exception:
            self.cache = {}

    def load_sigs(self):
        self.hashes = set(BUILTIN_HASHES)
        try:
            with open(SIGF, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    p = line.strip().lower().split()
                    if p and re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", p[0]):
                        self.hashes.add(p[0])
        except OSError:
            pass
        self.refresh_gen()

    def refresh_gen(self):
        try:
            m = int(os.path.getmtime(SIGF))
        except OSError:
            m = 0
        self.gen = f"{m}-{self.cfg['sensitivity']}-{self.cfg['scan_archives']}-{len(self.hashes)}"

    def sig_count(self):
        return len(self.hashes) + RULE_COUNT

    def save_cache(self):
        with self.lock:
            items = dict(list(self.cache.items())[-60000:])
        try:
            with open(CACHEF, "w", encoding="utf-8") as f:
                json.dump(items, f)
        except OSError:
            pass

    # ---- analýza bajtů (soubor i člen archivu)
    def analyze(self, name, head, depth=0, forced=None):
        low = head.lower()
        t = forced or ftype(head, name)
        fam = {}

        def hit(f, score, nm):
            if score > fam.get(f, (0, ""))[0]:
                fam[f] = (score, nm)
        for nm, types, req, sc, f in RULES:
            if types and t not in types:
                continue
            ok = True
            for item in req:
                if isinstance(item, tuple):
                    if not any(p in low for p in item):
                        ok = False; break
                elif item not in low:
                    ok = False; break
            if ok:
                hit(f, sc, nm)
        base = os.path.basename(name)
        lname = base.lower()
        if "\u202e" in base:
            hit("name", 50, "Heur.RLOSpoof")
        if DOUBLE_EXT.search(lname):
            hit("name", 40, "Heur.DoubleExtension")
        ext = os.path.splitext(lname)[1]
        if t in ("pe", "elf") and ext in DOC_EXT:
            hit("name", 35, "Heur.Masquerade")
        if t == "pe":
            for sname, rsz, rptr, ch in pe_sections(head):
                if sname.lower() in PACKERS:
                    hit("pack", 15, "Heur.Packer." + sname.strip("."))
                if (ch & 0x20000000 or ch & 0x20) and rsz > 2048 and rptr + rsz <= len(head):
                    if entropy(head[rptr:rptr + rsz]) > 7.3:
                        hit("pack", 20, "Heur.PackedSection")
                if ch & 0xE0000000 == 0xE0000000:
                    hit("rwx", 10, "Heur.RWXSection")
        elif t == "elf" and len(head) < 6 * 1024 * 1024 and entropy(head[:1024 * 1024]) > 7.6:
            hit("pack", 15, "Heur.PackedELF")
        score = sum(v[0] for v in fam.values())
        top = max(fam.values(), key=lambda v: v[0])[1] if fam else ""
        notes = [v[1] for v in sorted(fam.values(), reverse=True)]
        return score, top, notes

    def scan_zip(self, path):
        score, threat, notes = 0, "", []
        try:
            z = zipfile.ZipFile(path)
        except Exception:
            return 0, "", []
        total = 0
        with z:
            for i, zi in enumerate(z.infolist()):
                if i > 300 or total > 200 * 1024 * 1024:
                    break
                if zi.is_dir() or zi.file_size > 30 * 1024 * 1024:
                    continue
                if zi.flag_bits & 1:
                    continue
                try:
                    data = z.read(zi)
                except Exception:
                    continue
                total += len(data)
                nm = zi.filename
                if hashlib.sha256(data).hexdigest() in self.hashes:
                    return 100, "Known.Signature", [f"V archivu {nm}: známý malware"]
                forced = "ole" if nm.lower().endswith("vbaproject.bin") else None
                s, t, n = self.analyze(nm, data[:8 * 1024 * 1024], 1, forced)
                if forced:
                    s = max(s, 15)
                    t = t or "Heur.Doc.Macro.Present"
                    n = n or ["Dokument obsahuje makra"]
                if s >= 15 and s > score:
                    score, threat = s, t
                if s >= 15:
                    notes.append(f"V archivu {nm}: {', '.join(n)}")
        return score, threat, notes

    def clamd_scan(self, path):
        if not self.clamd:
            return None
        rc, out = run([self.clamd, "--no-summary", "--fdpass", path], timeout=20)
        if rc == 1:
            f = clam_parse(out)
            return f[0][1] if f else "ClamAV.Detection"
        return None

    def vt_lookup(self, sha):
        try:
            req = urllib.request.Request(f"https://www.virustotal.com/api/v3/files/{sha}",
                                         headers={"x-apikey": self.cfg["vt_key"]})
            with urllib.request.urlopen(req, timeout=12) as r:
                return json.loads(r.read())["data"]["attributes"]["last_analysis_stats"]
        except Exception:
            return None

    def scan(self, path, realtime=False, manual=False):
        res = {"path": path, "verdict": V_OK, "score": 0, "threat": "", "notes": [], "sha256": "",
               "size": 0, "engine": "injektorX", "time": time.strftime("%H:%M:%S")}
        try:
            st = os.stat(path)
        except OSError as e:
            res["verdict"] = "Chyba"; res["notes"].append(str(e)); return res
        res["size"] = st.st_size
        sig = [st.st_mtime_ns, st.st_size, self.gen]
        if not manual and self.cache.get(path) == sig:
            res["notes"].append("beze změny od posledního skenu")
            return res
        if st.st_size > self.cfg["max_mb"] * 1024 * 1024:
            res["notes"].append("přeskočeno: soubor je příliš velký")
            return res
        try:
            h256, hmd = hashlib.sha256(), hashlib.md5()
            with open(path, "rb") as f:
                head = f.read(8 * 1024 * 1024)
                h256.update(head); hmd.update(head)
                while True:
                    b = f.read(2 * 1024 * 1024)
                    if not b:
                        break
                    h256.update(b); hmd.update(b)
        except (OSError, PermissionError) as e:
            res["verdict"] = "Chyba"; res["notes"].append(f"nelze číst: {e}"); return res
        res["sha256"] = h256.hexdigest()
        if res["sha256"] in self.hashes or hmd.hexdigest() in self.hashes:
            res.update(verdict=V_BAD, score=100, threat="Known.Signature")
            res["notes"].append("Hash souboru je v databázi známého malwaru")
            return res
        score, threat, notes = self.analyze(path, head)
        if self.cfg["scan_archives"] and (ftype(head, path) == "zip" or os.path.splitext(path.lower())[1] in ZIP_EXT):
            zs, zt, zn = self.scan_zip(path)
            if zs > 0:
                score = max(score, zs) if zs >= 40 else score + zs
                threat = threat if score == 0 or not zt else (zt if zs >= score else threat or zt)
                notes += zn
        mult = SENS.get(self.cfg["sensitivity"], 1.0)
        if any(norm(path).startswith(t) for t in TRUST):
            mult *= 0.5
        score = int(min(100, score * mult))
        if realtime and self.cfg["use_clamav"]:
            c = self.clamd_scan(path)
            if c:
                score, threat, res["engine"] = 100, c, "ClamAV"
                notes.insert(0, f"ClamAV: {c}")
        if self.cfg["vt_key"] and (score >= 25 or manual) and score < 80:
            vt = self.vt_lookup(res["sha256"])
            if vt:
                m = vt.get("malicious", 0)
                notes.append(f"VirusTotal: {m} škodlivých / {sum(vt.values())} enginů")
                if m >= 5:
                    score, threat = max(score, 90), threat or "VirusTotal.Detection"
                elif m >= 1:
                    score = max(score, 45)
        res.update(score=score, threat=threat or ("Heur.Suspicious" if score >= 40 else ""), notes=notes)
        res["verdict"] = V_BAD if score >= 80 else V_SUS if score >= 40 else V_OK
        if res["verdict"] == V_OK:
            with self.lock:
                self.cache[path] = sig
        return res


# ============================================================ karanténa
XT = bytes(i ^ 0x5A for i in range(256))


def quarantine_file(path, r):
    qid = uuid.uuid4().hex
    dst = os.path.join(QUAR, qid + ".quar")
    with open(path, "rb") as s, open(dst, "wb") as d:
        while True:
            b = s.read(1024 * 1024)
            if not b:
                break
            d.write(b.translate(XT))
    try:
        os.remove(path)
    except OSError:
        os.remove(dst)
        raise
    with open(os.path.join(QUAR, qid + ".json"), "w", encoding="utf-8") as f:
        json.dump({"orig": path, "threat": r.get("threat", ""), "sha256": r.get("sha256", ""),
                   "time": time.time(), "size": r.get("size", 0)}, f, ensure_ascii=False)
    return qid


def quarantine_list():
    out = []
    for f in sorted(os.listdir(QUAR)):
        if f.endswith(".json"):
            try:
                with open(os.path.join(QUAR, f), encoding="utf-8") as fh:
                    m = json.load(fh)
                m["id"] = f[:-5]
                out.append(m)
            except Exception:
                pass
    return out


def quarantine_restore(qid, dest=None):
    with open(os.path.join(QUAR, qid + ".json"), encoding="utf-8") as f:
        m = json.load(f)
    dest = dest or m["orig"]
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if os.path.exists(dest):
        dest += ".restored"
    with open(os.path.join(QUAR, qid + ".quar"), "rb") as s, open(dest, "wb") as d:
        while True:
            b = s.read(1024 * 1024)
            if not b:
                break
            d.write(b.translate(XT))
    quarantine_delete(qid)
    return dest


def quarantine_delete(qid):
    for ext in (".quar", ".json"):
        try:
            os.remove(os.path.join(QUAR, qid + ext))
        except OSError:
            pass


# ============================================================ skenovací úloha
SKIP_DIRS_LINUX = ("/proc", "/sys", "/dev", "/run", "/snap", "/var/lib/docker", "/mnt", "/media")


class ScanJob:
    def __init__(self, app, paths, kind):
        self.app, self.paths, self.kind = app, paths, kind
        self.cancel, self.pause = threading.Event(), threading.Event()
        self.lock = threading.Lock()
        self.found = self.done = self.bytes = 0
        self.threats, self.current = [], ""
        self.t0 = time.time()
        self.finished = False
        self.enum_done = False
        self.clam_state = ""

    def start(self):
        threading.Thread(target=self.run, daemon=True).start()

    def skip_dir(self, p):
        np_ = norm(p)
        if np_.startswith(norm(DATA)):
            return True
        if OS != "Windows" and any(np_ == d or np_.startswith(d + "/") for d in SKIP_DIRS_LINUX):
            return not any(norm(r).startswith(np_) for r in self.paths) and not any(np_.startswith(norm(r)) for r in self.paths)
        return self.app.is_excluded(p)

    def enum(self, q):
        def put(p):
            while not self.cancel.is_set():
                try:
                    q.put(p, timeout=0.3); self.found += 1; return
                except queue.Full:
                    pass
        for root in self.paths:
            if self.cancel.is_set():
                break
            if os.path.isfile(root):
                put(root); continue
            for dp, dn, fn in os.walk(root, topdown=True, followlinks=False):
                if self.cancel.is_set():
                    break
                dn[:] = [d for d in dn if not self.skip_dir(os.path.join(dp, d))]
                for f in fn:
                    p = os.path.join(dp, f)
                    if os.path.islink(p) or self.app.is_excluded(p):
                        continue
                    put(p)
        self.enum_done = True

    def worker(self, q):
        while True:
            p = q.get()
            if p is None:
                return
            while self.pause.is_set() and not self.cancel.is_set():
                time.sleep(0.2)
            if self.cancel.is_set():
                continue
            self.current = p
            try:
                r = self.app.engine.scan(p, manual=(self.kind == "Vlastní" and self.found <= 3))
            except Exception as e:
                r = {"path": p, "verdict": "Chyba", "notes": [str(e)], "size": 0}
            with self.lock:
                self.done += 1
                self.bytes += r.get("size", 0)
            if r["verdict"] in (V_SUS, V_BAD):
                with self.lock:
                    self.threats.append(r)
                self.app.post(self.app.on_threat_found, r)

    def clam_run(self):
        eng = self.app.engine
        if not (self.app.cfg["use_clamav"] and eng.clamscan):
            return
        self.clam_state = "ClamAV načítá databázi…"
        targets = [p for p in self.paths if os.path.exists(p)]
        try:
            proc = subprocess.Popen([eng.clamscan, "-r", "-i", "--no-summary"] + targets,
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            while proc.poll() is None:
                if self.cancel.is_set():
                    proc.kill(); return
                time.sleep(0.5)
            for path, sig in clam_parse(proc.stdout.read()):
                if not any(t["path"] == path for t in self.threats):
                    r = {"path": path, "verdict": V_BAD, "score": 100, "threat": sig, "notes": [f"ClamAV: {sig}"],
                         "sha256": "", "size": os.path.getsize(path) if os.path.exists(path) else 0,
                         "engine": "ClamAV", "time": time.strftime("%H:%M:%S")}
                    with self.lock:
                        self.threats.append(r)
                    self.app.post(self.app.on_threat_found, r)
            self.clam_state = "ClamAV hotov"
        except Exception as e:
            self.clam_state = f"ClamAV chyba: {e}"

    def run(self):
        n = max(1, int(self.app.cfg["workers"]))
        q = queue.Queue(maxsize=500)
        threads = [threading.Thread(target=self.worker, args=(q,), daemon=True) for _ in range(n)]
        for t in threads:
            t.start()
        ct = threading.Thread(target=self.clam_run, daemon=True)
        ct.start()
        self.enum(q)
        for _ in threads:
            q.put(None)
        for t in threads:
            t.join()
        ct.join()
        self.finished = True
        self.app.post(self.app.scan_finished, self)


# ============================================================ ochrana v reálném čase
if HAS_WD:
    class _Handler(FileSystemEventHandler):
        def __init__(self, rt):
            self.rt = rt

        def on_created(self, e):
            if not e.is_directory:
                self.rt.enqueue(e.src_path)

        def on_modified(self, e):
            if not e.is_directory:
                self.rt.enqueue(e.src_path)

        def on_moved(self, e):
            if not e.is_directory:
                self.rt.enqueue(e.dest_path)


class Realtime:
    def __init__(self, app):
        self.app = app
        self.q = queue.Queue()
        self.running = False
        self.observer = None
        self.mode = "—"
        self.checked = 0
        self.recent = {}

    def start(self):
        if self.running:
            return
        self.running = True
        threading.Thread(target=self.worker, daemon=True).start()
        dirs = [d for d in self.app.cfg["watch_dirs"] if os.path.isdir(d)]
        if HAS_WD and dirs:
            self.observer = Observer()
            h = _Handler(self)
            for d in dirs:
                try:
                    self.observer.schedule(h, d, recursive=True)
                except Exception:
                    pass
            self.observer.daemon = True
            self.observer.start()
            self.mode = "watchdog (události systému)"
        else:
            threading.Thread(target=self.poll_loop, args=(dirs,), daemon=True).start()
            self.mode = "polling (každé 3 s)"
        if self.app.cfg["proc_monitor"] and psutil:
            threading.Thread(target=self.proc_loop, daemon=True).start()

    def stop(self):
        self.running = False
        if self.observer:
            try:
                self.observer.stop()
            except Exception:
                pass
            self.observer = None

    def enqueue(self, path):
        if not self.running or self.app.is_excluded(path) or path.lower().endswith(SKIP_SUFFIX):
            return
        now = time.time()
        if now - self.recent.get(path, 0) < 2.0:
            return
        self.recent[path] = now
        if len(self.recent) > 5000:
            self.recent.clear()
        self.q.put(path)

    def worker(self):
        while self.running:
            try:
                p = self.q.get(timeout=1)
            except queue.Empty:
                continue
            try:
                s1 = os.path.getsize(p)
                time.sleep(0.8)
                for _ in range(20):
                    s2 = os.path.getsize(p)
                    if s1 == s2 or not self.running:
                        break
                    s1 = s2
                    time.sleep(1)
                if not os.path.isfile(p):
                    continue
                r = self.app.engine.scan(p, realtime=True)
            except OSError:
                continue
            self.checked += 1
            self.app.post(self.app.on_realtime_result, r, "Soubor", None)

    def poll_loop(self, dirs):
        snap = {}

        def walk():
            n = 0
            for d in dirs:
                for dp, dn, fn in os.walk(d):
                    if dp[len(d):].count(os.sep) >= 4:
                        dn[:] = []
                    for f in fn:
                        p = os.path.join(dp, f)
                        try:
                            yield p, os.stat(p).st_mtime_ns
                        except OSError:
                            pass
                        n += 1
                        if n > 40000:
                            return
        snap = dict(walk())
        while self.running:
            time.sleep(3)
            for p, m in walk():
                if snap.get(p) != m:
                    snap[p] = m
                    self.enqueue(p)

    def proc_loop(self):
        known = {p.pid for p in psutil.process_iter()}
        while self.running:
            time.sleep(2)
            cur = set()
            for p in psutil.process_iter(["pid", "exe"]):
                cur.add(p.info["pid"])
                if p.info["pid"] in known:
                    continue
                known.add(p.info["pid"])
                exe = p.info.get("exe")
                if exe and os.path.isfile(exe):
                    try:
                        r = self.app.engine.scan(exe, realtime=True)
                    except Exception:
                        continue
                    self.checked += 1
                    self.app.post(self.app.on_realtime_result, r, "Proces", p.info["pid"])
            known &= cur


# ============================================================ UI komponenty
class Tile(tk.Canvas):
    def __init__(self, parent, icon, title, color=ACC):
        super().__init__(parent, height=92, bg=BG, highlightthickness=0)
        self.icon, self.title, self.color, self.val, self.sub = icon, title, color, "–", ""
        self.bind("<Configure>", lambda e: self.redraw())

    def set(self, val, sub=""):
        self.val, self.sub = val, sub
        self.redraw()

    def redraw(self):
        self.delete("all")
        w = self.winfo_width()
        rrect(self, 1, 1, w - 1, 91, 16, fill=CARD, outline=LINE)
        self.create_oval(14, 18, 52, 56, fill=blend(CARD, self.color, .22), outline="")
        self.create_text(33, 37, text=self.icon, fill=self.color, font=("Segoe UI Emoji", 14))
        self.create_text(64, 26, anchor="w", text=self.title, fill=DIM, font=(FN, 9))
        self.create_text(64, 50, anchor="w", text=self.val, fill=TXT, font=(FN, 16, "bold"))
        self.create_text(64, 74, anchor="w", text=self.sub, fill=DIM, font=(FN, 8))


class Toggle(tk.Canvas):
    def __init__(self, parent, value=False, command=None, bg=BG):
        super().__init__(parent, width=50, height=26, bg=bg, highlightthickness=0, cursor="hand2")
        self.value, self.command = value, command
        self.bind("<Button-1>", self.flip)
        self.draw()

    def flip(self, _e=None):
        self.value = not self.value
        self.draw()
        if self.command:
            self.command(self.value)

    def set(self, v):
        self.value = v
        self.draw()

    def draw(self):
        self.delete("all")
        rrect(self, 1, 1, 49, 25, 12, fill=ACC if self.value else LINE, outline="")
        x = 37 if self.value else 13
        self.create_oval(x - 9, 4, x + 9, 22, fill="#ffffff", outline="")


def table(parent, cols, height=8, mode="extended"):
    f = tk.Frame(parent, bg=BG)
    tv = ttk.Treeview(f, columns=[c[0] for c in cols], show="headings", height=height, selectmode=mode)
    for cid, title, w in cols:
        tv.heading(cid, text=title)
        tv.column(cid, width=w, anchor="w")
    sb = ttk.Scrollbar(f, command=tv.yview)
    tv.configure(yscrollcommand=sb.set)
    tv.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")
    return f, tv


def btn(parent, text, cmd, style="TButton", **kw):
    return ttk.Button(parent, text=text, command=cmd, style=style, **kw)


def textbox(parent, height=10):
    t = tk.Text(parent, bg=CARD, fg=TXT, font=MONO, relief="flat", height=height, wrap="word", insertbackground=TXT,
                highlightthickness=1, highlightbackground=LINE, padx=10, pady=8)
    for tag, col in (("ok", ACC), ("warn", WARN), ("bad", BAD), ("dim", DIM), ("info", ACC2)):
        t.tag_config(tag, foreground=col)
    return t


class ThreatDialog(tk.Toplevel):
    def __init__(self, app, r, src, pid, done):
        super().__init__(app)
        self.app, self.r, self.pid, self.done = app, r, pid, done
        self.title("injektorX Antivirus – hrozba")
        self.configure(bg=BG)
        self.attributes("-topmost", True)
        self.resizable(False, False)
        bad = r["verdict"] == V_BAD
        col = BAD if bad else WARN
        hdr = tk.Canvas(self, width=560, height=96, bg=blend(BG, col, .18), highlightthickness=0)
        hdr.pack()
        draw_shield(hdr, 52, 48, 32, col, "!")
        hdr.create_text(104, 34, anchor="w", text="Nalezena hrozba" if bad else "Podezřelý soubor",
                        fill=TXT, font=(FN, 17, "bold"))
        hdr.create_text(104, 62, anchor="w", text=f"{src} · {r.get('threat') or 'Heur.Suspicious'}", fill=col, font=(FN, 10, "bold"))
        body = tk.Frame(self, bg=BG, padx=22, pady=14)
        body.pack(fill="x")
        tk.Label(body, text=r["path"], bg=BG, fg=TXT, font=MONO, wraplength=510, justify="left").pack(anchor="w")
        tk.Label(body, text=f"Skóre rizika {r['score']}/100 · {human(r.get('size', 0))}", bg=BG, fg=DIM, font=(FN, 9)).pack(anchor="w", pady=(4, 6))
        for n in r.get("notes", [])[:6]:
            tk.Label(body, text="•  " + n, bg=BG, fg=col, font=(FN, 9), anchor="w", wraplength=510, justify="left").pack(anchor="w")
        self.excl = tk.BooleanVar()
        tk.Checkbutton(body, text="Při ignorování přidat do výjimek", variable=self.excl, bg=BG, fg=DIM, selectcolor=CARD,
                       activebackground=BG, activeforeground=TXT).pack(anchor="w", pady=(10, 0))
        bar = tk.Frame(self, bg=BG, padx=22, pady=14)
        bar.pack(fill="x")
        btn(bar, "☣ Karanténa (doporučeno)", lambda: self.act("quarantine"), "Acc.TButton").pack(side="left")
        btn(bar, "🗑 Smazat", lambda: self.act("delete"), "Bad.TButton").pack(side="left", padx=8)
        btn(bar, "Ignorovat", lambda: self.act("ignore")).pack(side="left")
        self.protocol("WM_DELETE_WINDOW", lambda: self.act("ignore"))
        self.update_idletasks()
        self.geometry(f"+{app.winfo_x() + (app.winfo_width() - self.winfo_width()) // 2}+{app.winfo_y() + 120}")

    def act(self, action):
        self.destroy()
        self.app.threat_decision(action, self.r, self.pid, self.excl.get())
        self.done()


# ============================================================ aplikace
Base = TkinterDnD.Tk if HAS_DND else tk.Tk


class App(Base):
    def __init__(self):
        super().__init__()
        self.cfg = load_cfg()
        self.engine = Engine(self.cfg)
        self.rt = Realtime(self)
        self.uq = queue.Queue()
        self.job = None
        self.results = {}
        self.unresolved = set()
        self.ignored = set()
        self.pending = []
        self.dialog_open = False
        self.events = []
        self.rt_feed_n = 0
        self.t = 0
        try:
            with open(EVF, encoding="utf-8") as f:
                self.events = json.load(f)
        except Exception:
            pass
        self.title("injektorX Antivirus – Created by injektorX69")
        self.geometry("1240x800")
        self.minsize(1100, 700)
        self.configure(bg=BG)
        self.withdraw()
        self.style_setup()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.splash()

    # ---------- infrastruktura
    def post(self, fn, *a):
        self.uq.put((fn, a))

    def pump(self):
        try:
            for _ in range(300):
                fn, a = self.uq.get_nowait()
                try:
                    fn(*a)
                except Exception as e:
                    print("UI chyba:", e, file=sys.stderr)
        except queue.Empty:
            pass
        self.after(100, self.pump)

    def is_excluded(self, p):
        n = norm(p)
        if n.startswith(norm(DATA)):
            return True
        return any(n == norm(x) or n.startswith(norm(x) + os.sep) for x in self.cfg["exclusions"])

    def on_close(self):
        self.rt.stop()
        self.engine.save_cache()
        save_cfg(self.cfg)
        self.destroy()

    def style_setup(self):
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=TXT, font=(FN, 10))
        s.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TXT, rowheight=28, borderwidth=0)
        s.configure("Treeview.Heading", background=CARD2, foreground=ACC, font=(FN, 10, "bold"), borderwidth=0, relief="flat", padding=6)
        s.map("Treeview", background=[("selected", blend(CARD, ACC, .3))])
        s.configure("TButton", background=CARD2, foreground=TXT, padding=(14, 8), borderwidth=0, focuscolor=CARD2)
        s.map("TButton", background=[("active", LINE)])
        s.configure("Acc.TButton", background=ACC, foreground="#03130e", font=(FN, 10, "bold"))
        s.map("Acc.TButton", background=[("active", blend(ACC, "#ffffff", .25))])
        s.configure("Bad.TButton", background=BAD, foreground="#1a0409", font=(FN, 10, "bold"))
        s.map("Bad.TButton", background=[("active", blend(BAD, "#ffffff", .25))])
        s.configure("TEntry", fieldbackground=CARD, foreground=TXT, bordercolor=LINE, padding=6)
        s.configure("TCombobox", fieldbackground=CARD, background=CARD2, foreground=TXT, padding=4)
        s.configure("Horizontal.TProgressbar", troughcolor=CARD, background=ACC, thickness=10, borderwidth=0)
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=CARD, foreground=DIM, padding=(16, 9), borderwidth=0)
        s.map("TNotebook.Tab", background=[("selected", CARD2)], foreground=[("selected", ACC)])
        s.configure("Vertical.TScrollbar", background=CARD2, troughcolor=CARD, bordercolor=CARD, arrowcolor=DIM,
                    lightcolor=CARD2, darkcolor=CARD2)

    # ---------- loading screen
    def splash(self):
        sp = tk.Toplevel(self)
        sp.overrideredirect(True)
        w, h = 600, 400
        sp.geometry(f"{w}x{h}+{(self.winfo_screenwidth() - w) // 2}+{(self.winfo_screenheight() - h) // 2}")
        c = tk.Canvas(sp, width=w, height=h, bg=BG, highlightthickness=1, highlightbackground=LINE)
        c.pack()
        for r, a in ((125, .04), (98, .07)):
            c.create_oval(w // 2 - r, 130 - r, w // 2 + r, 130 + r, fill=blend(BG, ACC, a), outline="")
        draw_shield(c, w // 2, 130, 52, ACC, "✓")
        arc = c.create_arc(w // 2 - 85, 45, w // 2 + 85, 215, start=0, extent=80, style="arc", outline=ACC, width=4)
        arc2 = c.create_arc(w // 2 - 98, 32, w // 2 + 98, 228, start=180, extent=50, style="arc", outline=ACC2, width=3)
        c.create_text(w // 2, 258, text="injektorX Antivirus", fill=TXT, font=(FN, 26, "bold"))
        c.create_text(w // 2, 290, text="Created by injektorX69", fill=ACC, font=("Consolas", 12))
        bar = ttk.Progressbar(sp, length=440, maximum=100)
        c.create_window(w // 2, 330, window=bar)
        st = c.create_text(w // 2, 358, text="", fill=DIM, font=MONO)
        steps = ["Načítám engine…", f"Načítám signatury ({self.engine.sig_count():,})…", "Kontroluji ClamAV…",
                 "Načítám pravidla výjimek…", "Startuji ochranu v reálném čase…", "Hotovo ✔"]
        state = {"a": 0, "alive": True}

        def spin():
            if state["alive"]:
                state["a"] = (state["a"] + 8) % 360
                c.itemconfig(arc, start=state["a"]); c.itemconfig(arc2, start=(-state["a"] * 1.4) % 360)
                sp.after(25, spin)

        def tick(i=0):
            if i >= len(steps):
                state["alive"] = False
                sp.destroy()
                self.build_ui()
                self.deiconify()
                return
            c.itemconfig(st, text=steps[i])
            bar["value"] = (i + 1) / len(steps) * 100
            self.after(450, tick, i + 1)
        spin(); tick()

    # ---------- hlavní okno
    def build_ui(self):
        side = tk.Frame(self, bg=SIDE, width=230)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        logo = tk.Canvas(side, width=230, height=150, bg=SIDE, highlightthickness=0)
        logo.pack()
        draw_shield(logo, 115, 68, 44, ACC, "✓")
        logo.create_text(115, 128, text="injektorX69", fill=ACC, font=("Consolas", 13, "bold"))
        self.content = tk.Frame(self, bg=BG)
        self.content.pack(side="right", fill="both", expand=True)
        self.pages, self.navs, self.cur = {}, {}, None
        items = [("🏠", "Přehled", self.page_dash), ("🔍", "Skenování", self.page_scan), ("⚡", "Ochrana", self.page_rt),
                 ("☣", "Karanténa", self.page_quar), ("📜", "Historie", self.page_hist), ("🧰", "Nástroje", self.page_tools),
                 ("⚙", "Nastavení", self.page_set)]
        for icon, name, builder in items:
            f = tk.Frame(self.content, bg=BG)
            self.pages[name] = f
            builder(f)
            row = tk.Frame(side, bg=SIDE, cursor="hand2")
            row.pack(fill="x", pady=1)
            bar = tk.Frame(row, width=4, bg=SIDE); bar.pack(side="left", fill="y")
            lbl = tk.Label(row, text=f"  {icon}   {name}", bg=SIDE, fg=DIM, font=(FN, 11), anchor="w", padx=12, pady=11)
            lbl.pack(fill="x")
            for wd in (row, lbl):
                wd.bind("<Button-1>", lambda e, n=name: self.show(n))
                wd.bind("<Enter>", lambda e, n=name: self.nav_hover(n, True))
                wd.bind("<Leave>", lambda e, n=name: self.nav_hover(n, False))
            self.navs[name] = (row, bar, lbl)
        self.lbl_side = tk.Label(side, text="", bg=SIDE, fg=DIM, font=("Consolas", 9), justify="center")
        self.lbl_side.pack(side="bottom", pady=14)
        tk.Label(side, text="Created by injektorX69", bg=SIDE, fg=DIM, font=("Consolas", 9)).pack(side="bottom")
        self.show("Přehled")
        self.pump()
        self.refresh_all()
        if self.cfg["realtime"]:
            self.rt.start()
        self.anim()
        self.tick_slow()
        self.add_log("Antivirus spuštěn" + (" · ochrana v reálném čase ZAPNUTA" if self.cfg["realtime"] else ""))

    def nav_hover(self, name, on):
        if name == self.cur:
            return
        row, _b, lbl = self.navs[name]
        col = CARD if on else SIDE
        row.config(bg=col); lbl.config(bg=col, fg=TXT if on else DIM)

    def show(self, name):
        for n, f in self.pages.items():
            f.pack_forget()
            row, bar, lbl = self.navs[n]
            row.config(bg=SIDE); bar.config(bg=SIDE); lbl.config(bg=SIDE, fg=DIM)
        self.pages[name].pack(fill="both", expand=True, padx=22, pady=16)
        row, bar, lbl = self.navs[name]
        row.config(bg=CARD2); bar.config(bg=ACC); lbl.config(bg=CARD2, fg=TXT)
        self.cur = name
        self.refresh_all()

    def heading(self, p, text, sub=""):
        tk.Label(p, text=text, bg=BG, fg=TXT, font=(FN, 20, "bold")).pack(anchor="w")
        if sub:
            tk.Label(p, text=sub, bg=BG, fg=DIM, font=(FN, 10)).pack(anchor="w", pady=(0, 10))

    def toast(self, msg, color=ACC):
        t = tk.Toplevel(self)
        t.overrideredirect(True)
        t.attributes("-topmost", True)
        tk.Label(t, text=msg, bg=CARD2, fg=color, font=(FN, 10, "bold"), padx=20, pady=14,
                 highlightthickness=1, highlightbackground=color).pack()
        t.update_idletasks()
        t.geometry(f"+{self.winfo_x() + self.winfo_width() - t.winfo_width() - 26}+{self.winfo_y() + self.winfo_height() - t.winfo_height() - 46}")
        t.after(4000, t.destroy)

    # ---------- události a log
    def add_event(self, src, path, threat, action):
        ev = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "src": src, "path": path, "threat": threat, "action": action}
        self.events.append(ev)
        self.events = self.events[-1000:]
        try:
            with open(EVF, "w", encoding="utf-8") as f:
                json.dump(self.events, f, ensure_ascii=False)
        except OSError:
            pass
        if hasattr(self, "tv_hist"):
            self.tv_hist.insert("", 0, values=(ev["time"], src, path, threat, action))
        self.feed(f"{'☣' if 'Karant' in action else '⚠'} {threat or 'hrozba'} – {os.path.basename(path)} → {action}",
                  "bad" if "Nalez" in action else "warn")

    def add_log(self, msg, tag="dim"):
        if hasattr(self, "log_txt"):
            self.log_txt.insert("end", f"[{time.strftime('%H:%M:%S')}] {msg}\n", tag)
            self.log_txt.see("end")
        self.feed(msg, tag)

    def feed(self, msg, tag="dim"):
        if hasattr(self, "feed_txt"):
            self.feed_txt.insert("1.0", f"{time.strftime('%H:%M')}  {msg}\n", tag)
            self.feed_txt.delete("60.0", "end")

    # ============================================================ PŘEHLED
    def page_dash(self, p):
        self.heading(p, "🏠  Přehled", "Stav ochrany vašeho počítače")
        top = tk.Frame(p, bg=BG); top.pack(fill="x")
        left = tk.Frame(top, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        left.pack(side="left", fill="y")
        self.shield = tk.Canvas(left, width=300, height=290, bg=CARD, highlightthickness=0)
        self.shield.pack(padx=14, pady=6)
        self.lbl_state = tk.Label(left, text="", bg=CARD, fg=TXT, font=(FN, 15, "bold")); self.lbl_state.pack()
        self.lbl_state2 = tk.Label(left, text="", bg=CARD, fg=DIM, font=(FN, 9)); self.lbl_state2.pack(pady=(0, 6))
        r = tk.Frame(left, bg=CARD); r.pack(pady=(4, 14))
        tk.Label(r, text="Ochrana v reálném čase", bg=CARD, fg=TXT, font=(FN, 10)).pack(side="left", padx=8)
        self.tg_rt = Toggle(r, self.cfg["realtime"], self.set_realtime, CARD); self.tg_rt.pack(side="left")
        right = tk.Frame(top, bg=BG); right.pack(side="left", fill="both", expand=True, padx=(14, 0))
        grid = tk.Frame(right, bg=BG); grid.pack(fill="x")
        self.tiles = {}
        spec = (("scanned", "📁", "Zkontrolováno souborů", ACC2), ("threats", "☣", "Nalezeno hrozeb", BAD),
                ("quar", "🔒", "V karanténě", WARN), ("sigs", "🧬", "Signatury a pravidla", ACC),
                ("last", "🕒", "Poslední sken", ACC2), ("rt", "⚡", "Zkontrolováno live", ACC))
        for i, (k, ic, t, col) in enumerate(spec):
            tile = Tile(grid, ic, t, col)
            tile.grid(row=i // 2, column=i % 2, sticky="ew", padx=(0 if i % 2 == 0 else 10, 0), pady=(0 if i < 2 else 10, 0))
            self.tiles[k] = tile
        grid.columnconfigure(0, weight=1); grid.columnconfigure(1, weight=1)
        act = tk.Frame(right, bg=BG); act.pack(fill="x", pady=14)
        btn(act, "⚡ Rychlý sken", lambda: self.quick_scan(), "Acc.TButton").pack(side="left")
        btn(act, "🛡 Úplný sken", self.full_scan).pack(side="left", padx=8)
        btn(act, "🔄 Aktualizovat signatury", self.update_sigs).pack(side="left")
        tk.Label(right, text="Poslední aktivita", bg=BG, fg=TXT, font=(FN, 12, "bold")).pack(anchor="w")
        self.feed_txt = textbox(right, 9); self.feed_txt.pack(fill="both", expand=True, pady=(6, 0))

    def status(self):
        if self.unresolved:
            return BAD, "!", "Nalezeny hrozby", f"Nevyřešených hrozeb: {len(self.unresolved)}"
        if self.cfg["realtime"] and self.rt.running:
            return ACC, "✓", "Jste chráněni", f"Reálný čas: {self.rt.mode}"
        return WARN, "✖", "Ochrana je vypnutá", "Zapněte ochranu v reálném čase"

    def anim(self):
        self.t += 1
        if self.cur == "Přehled":
            c = self.shield
            c.delete("all")
            col, sym, title, sub = self.status()
            ph = (self.t % 36) / 36
            for k in range(3):
                f = (ph + k / 3) % 1
                rad = 78 + f * 62
                c.create_oval(150 - rad, 135 - rad, 150 + rad, 135 + rad, outline=blend(CARD, col, .55 * (1 - f)), width=2)
            draw_shield(c, 150, 135, 74, col, sym)
            self.lbl_state.config(text=title, fg=col)
            self.lbl_state2.config(text=sub)
        self.after(60, self.anim)

    def refresh_all(self):
        st = self.cfg["stats"]
        nq = len(quarantine_list()) if os.path.isdir(QUAR) else 0
        self.tiles["scanned"].set(f"{st['scanned']:,}", "celkem za dobu používání")
        self.tiles["threats"].set(str(st["threats"]), "od instalace")
        self.tiles["quar"].set(str(nq), "izolovaných souborů")
        extra = " + ClamAV" if (self.engine.clamscan or self.engine.clamd) else ""
        self.tiles["sigs"].set(f"{self.engine.sig_count():,}", f"hash DB + heuristika{extra}")
        self.tiles["last"].set(self.cfg["last_scan"] or "nikdy", "")
        self.tiles["rt"].set(f"{self.rt.checked:,}", "soubory a procesy")
        self.lbl_side.config(text=f"RT: {'ON' if self.rt.running else 'OFF'}  ·  signatur {self.engine.sig_count():,}")
        if hasattr(self, "lbl_rt_stat"):
            self.lbl_rt_stat.config(text=f"Režim: {self.rt.mode if self.rt.running else 'vypnuto'}   ·   zkontrolováno: {self.rt.checked:,}")
        if hasattr(self, "tv_q") and self.cur == "Karanténa":
            self.q_reload()

    def tick_slow(self):
        self.refresh_all()
        sch = self.cfg["schedule"]
        if sch != "Vypnuto" and not (self.job and not self.job.finished):
            now = time.localtime()
            key = time.strftime("%Y-%m-%d")
            due = time.strftime("%H:%M") >= self.cfg["schedule_time"]
            day_ok = sch == "Denně" or now.tm_wday == 0
            if due and day_ok and self.cfg["last_sched"] != key:
                self.cfg["last_sched"] = key
                save_cfg(self.cfg)
                self.add_log("Spouštím plánovaný sken", "info")
                self.quick_scan()
        self.after(15000, self.tick_slow)

    def set_realtime(self, on):
        self.cfg["realtime"] = on
        save_cfg(self.cfg)
        if on:
            self.rt.start()
            self.toast("⚡ Ochrana v reálném čase zapnuta", ACC)
        else:
            self.rt.stop()
            self.toast("Ochrana v reálném čase VYPNUTA", WARN)
        self.add_log("Ochrana v reálném čase " + ("zapnuta" if on else "vypnuta"), "ok" if on else "warn")
        for tg in (getattr(self, "tg_rt", None), getattr(self, "tg_rt2", None)):
            if tg:
                tg.set(on)
        self.refresh_all()

    # ============================================================ SKENOVÁNÍ
    def page_scan(self, p):
        self.heading(p, "🔍  Skenování", "Rychlý, úplný nebo vlastní sken – nebo přetáhni soubor do okna")
        row = tk.Frame(p, bg=BG); row.pack(fill="x")
        cards = (("⚡ Rychlý sken", "Stažené soubory, plocha, temp a autostart", "Spustit", self.quick_scan, "Acc.TButton"),
                 ("🛡 Úplný sken", "Celý počítač (může trvat dlouho)", "Spustit", self.full_scan, "TButton"),
                 ("📁 Vlastní sken", "Vyber složku nebo soubory", "Vybrat…", self.custom_scan, "TButton"))
        for i, (t, d, b, cmd, st) in enumerate(cards):
            f = tk.Frame(row, bg=CARD, highlightthickness=1, highlightbackground=LINE, padx=16, pady=14)
            f.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 10, 0))
            row.columnconfigure(i, weight=1)
            tk.Label(f, text=t, bg=CARD, fg=TXT, font=(FN, 12, "bold")).pack(anchor="w")
            tk.Label(f, text=d, bg=CARD, fg=DIM, font=(FN, 9)).pack(anchor="w", pady=(2, 8))
            btn(f, b, cmd, st).pack(anchor="w")
        self.drop = tk.Label(p, text="⬇  PŘETÁHNI SEM SOUBORY NEBO SLOŽKY", bg=CARD, fg=ACC, font=(FN, 11, "bold"),
                             height=3, cursor="hand2", highlightthickness=2, highlightbackground=blend(BG, ACC, .5))
        self.drop.pack(fill="x", pady=12)
        self.drop.bind("<Button-1>", lambda e: self.custom_scan())
        if HAS_DND:
            self.drop.drop_target_register(DND_FILES)
            self.drop.dnd_bind("<<Drop>>", lambda e: self.start_scan("Vlastní", list(self.tk.splitlist(e.data))))
        pr = tk.Frame(p, bg=CARD, highlightthickness=1, highlightbackground=LINE, padx=16, pady=12)
        pr.pack(fill="x")
        self.lbl_cur = tk.Label(pr, text="Žádný sken neběží", bg=CARD, fg=TXT, font=(FN, 10, "bold"), anchor="w")
        self.lbl_cur.pack(fill="x")
        self.bar = ttk.Progressbar(pr, mode="determinate"); self.bar.pack(fill="x", pady=6)
        self.lbl_st = tk.Label(pr, text="", bg=CARD, fg=DIM, font=MONO, anchor="w"); self.lbl_st.pack(fill="x")
        cb = tk.Frame(pr, bg=CARD); cb.pack(anchor="w", pady=(8, 0))
        self.btn_pause = btn(cb, "⏸ Pauza", self.toggle_pause, state="disabled"); self.btn_pause.pack(side="left")
        self.btn_cancel = btn(cb, "⏹ Zrušit", self.cancel_scan, "Bad.TButton", state="disabled"); self.btn_cancel.pack(side="left", padx=8)
        tk.Label(p, text="Nalezené hrozby", bg=BG, fg=TXT, font=(FN, 12, "bold")).pack(anchor="w", pady=(12, 4))
        f, self.tv_res = table(p, (("v", "Verdikt", 90), ("t", "Hrozba", 190), ("s", "Skóre", 60), ("p", "Soubor", 560), ("e", "Detail", 250)), 7)
        self.tv_res.tag_configure("bad", foreground=BAD)
        self.tv_res.tag_configure("sus", foreground=WARN)
        f.pack(fill="both", expand=True)
        ab = tk.Frame(p, bg=BG); ab.pack(fill="x", pady=8)
        btn(ab, "☣ Karanténa vybraných", self.res_quarantine, "Acc.TButton").pack(side="left")
        btn(ab, "☣ Karanténa všech škodlivých", self.res_quarantine_all).pack(side="left", padx=8)
        btn(ab, "🗑 Smazat", self.res_delete, "Bad.TButton").pack(side="left")
        btn(ab, "Ignorovat (výjimka)", self.res_ignore).pack(side="left", padx=8)

    def quick_scan(self):
        dirs = [os.path.join(HOME, "Downloads"), os.path.join(HOME, "Desktop"), tempfile.gettempdir(),
                os.path.join(HOME, ".config", "autostart")]
        if OS == "Windows":
            for k in ("APPDATA", "LOCALAPPDATA"):
                if os.environ.get(k):
                    dirs.append(os.path.join(os.environ[k], "Microsoft", "Windows", "Start Menu", "Programs", "Startup"))
        self.start_scan("Rychlý", [d for d in dirs if os.path.exists(d)])

    def full_scan(self):
        if not messagebox.askyesno("Úplný sken", "Úplný sken projde celý počítač a může trvat dlouho. Spustit?"):
            return
        roots = [f"{d}:\\" for d in "CDEFGH" if os.path.exists(f"{d}:\\")] if OS == "Windows" else ["/"]
        self.start_scan("Úplný", roots)

    def custom_scan(self):
        d = filedialog.askdirectory(title="Vyber složku (Storno = vybrat soubory)")
        if d:
            self.start_scan("Vlastní", [d])
        else:
            fs = filedialog.askopenfilenames()
            if fs:
                self.start_scan("Vlastní", list(fs))

    def start_scan(self, kind, paths):
        if self.job and not self.job.finished:
            self.toast("Sken už běží", WARN); return
        paths = [p for p in paths if os.path.exists(p)]
        if not paths:
            return
        self.show("Skenování")
        self.tv_res.delete(*self.tv_res.get_children())
        self.results = {}
        self.job = ScanJob(self, paths, kind)
        self.job.start()
        self.btn_pause.config(state="normal", text="⏸ Pauza"); self.btn_cancel.config(state="normal")
        self.add_log(f"Spuštěn {kind.lower()} sken: {', '.join(paths)[:120]}", "info")
        self.update_scan()

    def update_scan(self):
        j = self.job
        if not j or j.finished:
            return
        el = max(0.1, time.time() - j.t0)
        cur = j.current
        self.lbl_cur.config(text=("⏸ POZASTAVENO – " if j.pause.is_set() else "Skenuji: ") + (cur if len(cur) < 95 else "…" + cur[-92:]))
        self.bar.config(maximum=max(1, j.found), value=j.done)
        self.lbl_st.config(text=f"{j.done:,}/{j.found:,} souborů · {j.done / el:.0f} souborů/s · {human(j.bytes)} · hrozeb {len(j.threats)} · {int(el)} s"
                                + (f" · {j.clam_state}" if j.clam_state else ""))
        self.after(200, self.update_scan)

    def toggle_pause(self):
        j = self.job
        if j and not j.finished:
            if j.pause.is_set():
                j.pause.clear(); self.btn_pause.config(text="⏸ Pauza")
            else:
                j.pause.set(); self.btn_pause.config(text="▶ Pokračovat")

    def cancel_scan(self):
        if self.job and not self.job.finished:
            self.job.cancel.set()
            self.job.pause.clear()

    def on_threat_found(self, r):
        self.results[r["path"]] = r
        self.unresolved.add(r["path"])
        tag = "bad" if r["verdict"] == V_BAD else "sus"
        if not self.tv_res.exists(r["path"]):
            self.tv_res.insert("", "end", iid=r["path"], tags=(tag,),
                               values=(r["verdict"], r["threat"], r["score"], r["path"], "; ".join(r["notes"])[:120]))
        self.add_event("Sken", r["path"], r["threat"], "Nalezeno")

    def scan_finished(self, job):
        self.btn_pause.config(state="disabled"); self.btn_cancel.config(state="disabled")
        st = self.cfg["stats"]
        st["scanned"] += job.done
        st["threats"] += len(job.threats)
        self.cfg["last_scan"] = time.strftime("%d.%m.%Y %H:%M")
        save_cfg(self.cfg)
        self.engine.save_cache()
        cancelled = job.cancel.is_set()
        el = int(time.time() - job.t0)
        self.lbl_cur.config(text=("Sken zrušen" if cancelled else "Sken dokončen") + f" · {el} s")
        self.bar.config(maximum=max(1, job.found), value=job.done)
        self.lbl_st.config(text=f"Zkontrolováno {job.done:,} souborů, nalezeno hrozeb: {len(job.threats)}")
        self.add_log(f"{job.kind} sken {'zrušen' if cancelled else 'dokončen'}: {job.done} souborů, hrozeb {len(job.threats)}",
                     "bad" if job.threats else "ok")
        if job.threats and self.cfg["auto_quarantine"]:
            self.res_quarantine_all()
        if job.threats:
            self.toast(f"⚠ Nalezeno hrozeb: {len(job.threats)}", BAD)
        elif not cancelled:
            self.toast("✔ Počítač je čistý", ACC)
        self.refresh_all()

    # ---- akce nad výsledky
    def _selected_results(self):
        return [self.results[i] for i in self.tv_res.selection() if i in self.results]

    def do_quarantine(self, r, action="Karanténa"):
        try:
            quarantine_file(r["path"], r)
        except OSError as e:
            messagebox.showerror("Karanténa", f"{r['path']}\n{e}")
            return False
        self.unresolved.discard(r["path"])
        self.add_event("Akce", r["path"], r["threat"], action)
        if self.tv_res.exists(r["path"]):
            self.tv_res.delete(r["path"])
        return True

    def res_quarantine(self):
        n = sum(self.do_quarantine(r) for r in self._selected_results())
        if n:
            self.toast(f"☣ V karanténě: {n}", WARN)
        self.refresh_all()

    def res_quarantine_all(self):
        n = sum(self.do_quarantine(r, "Karanténa (auto)" if self.cfg["auto_quarantine"] else "Karanténa")
                for r in list(self.results.values()) if r["verdict"] == V_BAD and r["path"] in self.unresolved)
        if n:
            self.toast(f"☣ V karanténě: {n} škodlivých souborů", WARN)
        self.refresh_all()

    def res_delete(self):
        sel = self._selected_results()
        if sel and messagebox.askyesno("Smazat", f"Nenávratně smazat {len(sel)} souborů?"):
            for r in sel:
                try:
                    os.remove(r["path"])
                    self.unresolved.discard(r["path"])
                    self.add_event("Akce", r["path"], r["threat"], "Smazáno")
                    self.tv_res.delete(r["path"])
                except OSError as e:
                    messagebox.showerror("Chyba", str(e))
            self.refresh_all()

    def res_ignore(self):
        for r in self._selected_results():
            if r["path"] not in self.cfg["exclusions"]:
                self.cfg["exclusions"].append(r["path"])
            self.unresolved.discard(r["path"])
            self.tv_res.delete(r["path"])
        save_cfg(self.cfg)
        self.reload_excl()

    # ============================================================ OCHRANA V REÁLNÉM ČASE
    def page_rt(self, p):
        self.heading(p, "⚡  Ochrana v reálném čase", "Každý nový nebo změněný soubor a každý spuštěný program se zkontroluje okamžitě")
        top = tk.Frame(p, bg=CARD, highlightthickness=1, highlightbackground=LINE, padx=18, pady=14); top.pack(fill="x")
        r1 = tk.Frame(top, bg=CARD); r1.pack(fill="x")
        tk.Label(r1, text="Ochrana souborů a procesů", bg=CARD, fg=TXT, font=(FN, 12, "bold")).pack(side="left")
        self.tg_rt2 = Toggle(r1, self.cfg["realtime"], self.set_realtime, CARD); self.tg_rt2.pack(side="right")
        r2 = tk.Frame(top, bg=CARD); r2.pack(fill="x", pady=(10, 0))
        tk.Label(r2, text="Hlídat nově spuštěné programy (kontrola EXE při startu procesu)", bg=CARD, fg=DIM).pack(side="left")
        Toggle(r2, self.cfg["proc_monitor"], lambda v: self.set_cfg("proc_monitor", v, restart=True), CARD).pack(side="right")
        r3 = tk.Frame(top, bg=CARD); r3.pack(fill="x", pady=(10, 0))
        tk.Label(r3, text="Automaticky přesouvat škodlivé soubory do karantény", bg=CARD, fg=DIM).pack(side="left")
        Toggle(r3, self.cfg["auto_quarantine"], lambda v: self.set_cfg("auto_quarantine", v), CARD).pack(side="right")
        self.lbl_rt_stat = tk.Label(top, text="", bg=CARD, fg=ACC, font=MONO); self.lbl_rt_stat.pack(anchor="w", pady=(10, 0))
        if not HAS_WD:
            tk.Label(top, text="Tip: pip install watchdog – okamžité události místo pollingu", bg=CARD, fg=WARN, font=(FN, 9)).pack(anchor="w")
        if not psutil:
            tk.Label(top, text="Tip: pip install psutil – monitor procesů a nástroj procesů", bg=CARD, fg=WARN, font=(FN, 9)).pack(anchor="w")
        mid = tk.Frame(p, bg=BG); mid.pack(fill="both", expand=True, pady=12)
        left = tk.Frame(mid, bg=BG, width=380); left.pack(side="left", fill="y"); left.pack_propagate(False)
        tk.Label(left, text="Hlídané složky", bg=BG, fg=TXT, font=(FN, 12, "bold")).pack(anchor="w", pady=(0, 6))
        self.lb_watch = tk.Listbox(left, bg=CARD, fg=TXT, relief="flat", font=MONO, highlightthickness=1,
                                   highlightbackground=LINE, selectbackground=blend(CARD, ACC, .3), activestyle="none")
        self.lb_watch.pack(fill="both", expand=True)
        wb = tk.Frame(left, bg=BG); wb.pack(fill="x", pady=6)
        btn(wb, "➕ Přidat", self.add_watch, "Acc.TButton").pack(side="left")
        btn(wb, "➖ Odebrat", self.del_watch).pack(side="left", padx=6)
        self.reload_watch()
        right = tk.Frame(mid, bg=BG); right.pack(side="left", fill="both", expand=True, padx=(14, 0))
        tk.Label(right, text="Živý přehled kontrol", bg=BG, fg=TXT, font=(FN, 12, "bold")).pack(anchor="w", pady=(0, 6))
        self.rt_txt = textbox(right, 14); self.rt_txt.pack(fill="both", expand=True)

    def set_cfg(self, key, val, restart=False):
        self.cfg[key] = val
        save_cfg(self.cfg)
        self.engine.refresh_gen()
        if restart and self.rt.running:
            self.rt.stop(); time.sleep(0.2); self.rt.start()

    def reload_watch(self):
        self.lb_watch.delete(0, "end")
        for d in self.cfg["watch_dirs"]:
            self.lb_watch.insert("end", " " + d)

    def add_watch(self):
        d = filedialog.askdirectory()
        if d and d not in self.cfg["watch_dirs"]:
            self.cfg["watch_dirs"].append(d); save_cfg(self.cfg); self.reload_watch()
            if self.rt.running:
                self.rt.stop(); time.sleep(0.2); self.rt.start()

    def del_watch(self):
        s = self.lb_watch.curselection()
        if s:
            self.cfg["watch_dirs"].pop(s[0]); save_cfg(self.cfg); self.reload_watch()
            if self.rt.running:
                self.rt.stop(); time.sleep(0.2); self.rt.start()

    def on_realtime_result(self, r, src, pid):
        if hasattr(self, "rt_txt"):
            if r["verdict"] == V_OK:
                self.rt_txt.insert("end", f"✔ {src}: {r['path']}\n", "dim")
            elif r["verdict"] == "Chyba":
                return
            else:
                self.rt_txt.insert("end", f"⚠ {src}: {r['path']}  →  {r['verdict']} ({r['threat']})\n", "bad")
            if int(self.rt_txt.index("end-1c").split(".")[0]) > 400:
                self.rt_txt.delete("1.0", "50.0")
            self.rt_txt.see("end")
        if r["verdict"] in (V_SUS, V_BAD):
            if r["path"] in self.ignored or self.is_excluded(r["path"]):
                return
            self.cfg["stats"]["threats"] += 1
            self.add_event(f"Reálný čas ({src.lower()})", r["path"], r["threat"], "Nalezeno")
            self.unresolved.add(r["path"])
            if self.cfg["auto_quarantine"] and r["verdict"] == V_BAD:
                if pid and psutil:
                    try:
                        psutil.Process(pid).kill()
                    except Exception:
                        pass
                if self.do_quarantine(r, "Karanténa (auto)"):
                    self.toast(f"☣ Zablokováno: {r['threat']}", BAD)
                return
            self.pending.append((r, src, pid))
            self.next_dialog()
        else:
            self.cfg["stats"]["scanned"] += 1

    def next_dialog(self):
        if self.dialog_open or not self.pending:
            return
        r, src, pid = self.pending.pop(0)
        if not os.path.exists(r["path"]):
            self.unresolved.discard(r["path"])
            return self.next_dialog()
        self.dialog_open = True
        self.toast(f"⚠ {r['threat'] or 'Podezřelý soubor'}", BAD)
        ThreatDialog(self, r, src, pid, self._dialog_done)

    def _dialog_done(self):
        self.dialog_open = False
        self.after(300, self.next_dialog)

    def threat_decision(self, action, r, pid, excl):
        if action == "quarantine":
            if pid and psutil:
                try:
                    psutil.Process(pid).kill()
                except Exception:
                    pass
            self.do_quarantine(r)
        elif action == "delete":
            try:
                if pid and psutil:
                    psutil.Process(pid).kill()
            except Exception:
                pass
            try:
                os.remove(r["path"]); self.unresolved.discard(r["path"])
                self.add_event("Akce", r["path"], r["threat"], "Smazáno")
            except OSError as e:
                messagebox.showerror("Chyba", str(e))
        else:
            self.ignored.add(r["path"]); self.unresolved.discard(r["path"])
            if excl and r["path"] not in self.cfg["exclusions"]:
                self.cfg["exclusions"].append(r["path"]); save_cfg(self.cfg); self.reload_excl()
            self.add_event("Akce", r["path"], r["threat"], "Ignorováno")
        self.refresh_all()

    # ============================================================ KARANTÉNA
    def page_quar(self, p):
        self.heading(p, "☣  Karanténa", "Izolované soubory jsou zašifrované a nelze je spustit")
        f, self.tv_q = table(p, (("t", "Hrozba", 190), ("o", "Původní umístění", 520), ("d", "Datum", 150), ("s", "Velikost", 90)), 14)
        f.pack(fill="both", expand=True)
        b = tk.Frame(p, bg=BG); b.pack(fill="x", pady=8)
        btn(b, "↩ Obnovit", self.q_restore, "Acc.TButton").pack(side="left")
        btn(b, "🗑 Smazat natrvalo", self.q_delete, "Bad.TButton").pack(side="left", padx=8)
        btn(b, "Vyprázdnit karanténu", self.q_clear).pack(side="left")
        self.q_reload()

    def q_reload(self):
        self.tv_q.delete(*self.tv_q.get_children())
        for m in reversed(quarantine_list()):
            self.tv_q.insert("", "end", iid=m["id"], values=(m["threat"], m["orig"],
                             time.strftime("%d.%m.%Y %H:%M", time.localtime(m["time"])), human(m["size"])))

    def q_restore(self):
        for qid in self.tv_q.selection():
            if messagebox.askyesno("Obnovit", "Soubor byl označen jako hrozba. Opravdu obnovit?"):
                try:
                    dest = quarantine_restore(qid)
                    self.ignored.add(dest)
                    self.add_event("Akce", dest, "", "Obnoveno z karantény")
                except OSError as e:
                    messagebox.showerror("Chyba", str(e))
        self.q_reload(); self.refresh_all()

    def q_delete(self):
        sel = self.tv_q.selection()
        if sel and messagebox.askyesno("Smazat", f"Natrvalo smazat {len(sel)} souborů?"):
            for qid in sel:
                quarantine_delete(qid)
            self.q_reload(); self.refresh_all()

    def q_clear(self):
        if messagebox.askyesno("Vyprázdnit", "Smazat celou karanténu?"):
            for m in quarantine_list():
                quarantine_delete(m["id"])
            self.q_reload(); self.refresh_all()

    # ============================================================ HISTORIE
    def page_hist(self, p):
        self.heading(p, "📜  Historie", "Nalezené hrozby, provedené akce a log")
        nb = ttk.Notebook(p); nb.pack(fill="both", expand=True)
        t1 = tk.Frame(nb, bg=BG); nb.add(t1, text="  Události  ")
        f, self.tv_hist = table(t1, (("t", "Čas", 150), ("s", "Zdroj", 130), ("p", "Soubor", 470), ("h", "Hrozba", 170), ("a", "Akce", 170)), 16)
        f.pack(fill="both", expand=True)
        for ev in self.events[-300:]:
            self.tv_hist.insert("", 0, values=(ev["time"], ev["src"], ev["path"], ev["threat"], ev["action"]))
        bb = tk.Frame(t1, bg=BG); bb.pack(fill="x", pady=6)
        btn(bb, "📤 Export CSV", self.export_hist).pack(side="left")
        btn(bb, "🗑 Vymazat historii", self.clear_hist).pack(side="left", padx=8)
        t2 = tk.Frame(nb, bg=BG); nb.add(t2, text="  Log  ")
        self.log_txt = textbox(t2, 20); self.log_txt.pack(fill="both", expand=True)

    def export_hist(self):
        f = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="xav_historie.csv")
        if f:
            with open(f, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["čas", "zdroj", "soubor", "hrozba", "akce"])
                for e in self.events:
                    w.writerow([e["time"], e["src"], e["path"], e["threat"], e["action"]])

    def clear_hist(self):
        if messagebox.askyesno("Historie", "Vymazat historii událostí?"):
            self.events = []
            self.tv_hist.delete(*self.tv_hist.get_children())
            try:
                os.remove(EVF)
            except OSError:
                pass

    # ============================================================ NÁSTROJE
    def page_tools(self, p):
        self.heading(p, "🧰  Nástroje", "Procesy, autostart, aktualizace a test detekce")
        nb = ttk.Notebook(p); nb.pack(fill="both", expand=True)
        t1 = tk.Frame(nb, bg=BG); nb.add(t1, text="  Běžící procesy  ")
        bt = tk.Frame(t1, bg=BG); bt.pack(fill="x", pady=8)
        btn(bt, "🔍 Skenovat procesy", self.scan_procs, "Acc.TButton").pack(side="left")
        btn(bt, "💀 Ukončit vybraný", self.kill_proc, "Bad.TButton").pack(side="left", padx=8)
        f, self.tv_proc = table(t1, (("pid", "PID", 70), ("n", "Proces", 180), ("v", "Verdikt", 100), ("t", "Hrozba", 160), ("p", "Cesta", 480)), 14, "browse")
        self.tv_proc.tag_configure("bad", foreground=BAD); self.tv_proc.tag_configure("sus", foreground=WARN)
        f.pack(fill="both", expand=True)
        t2 = tk.Frame(nb, bg=BG); nb.add(t2, text="  Autostart  ")
        btn(t2, "🔍 Zkontrolovat autostart", self.scan_auto, "Acc.TButton").pack(anchor="w", pady=8)
        f, self.tv_auto = table(t2, (("n", "Název", 220), ("c", "Příkaz / cesta", 520), ("s", "Stav", 200)), 14, "browse")
        self.tv_auto.tag_configure("bad", foreground=BAD)
        f.pack(fill="both", expand=True)
        t3 = tk.Frame(nb, bg=BG, padx=6, pady=10); nb.add(t3, text="  Aktualizace a test  ")
        self.lbl_sig = tk.Label(t3, text="", bg=BG, fg=TXT, font=(FN, 11)); self.lbl_sig.pack(anchor="w")
        r = tk.Frame(t3, bg=BG); r.pack(anchor="w", pady=10)
        btn(r, "🔄 Aktualizovat signatury (URL)", self.update_sigs, "Acc.TButton").pack(side="left")
        btn(r, "📥 Importovat seznam hashů", self.import_hashes).pack(side="left", padx=8)
        r2 = tk.Frame(t3, bg=BG); r2.pack(anchor="w", pady=4)
        btn(r2, "🧬 Aktualizovat ClamAV (freshclam)", self.freshclam).pack(side="left")
        tk.Label(t3, text="", bg=BG).pack()
        tk.Label(t3, text="Test detekce", bg=BG, fg=TXT, font=(FN, 12, "bold")).pack(anchor="w", pady=(14, 2))
        tk.Label(t3, text="Vytvoří neškodný standardní testovací soubor EICAR. Pokud je ochrana v reálném čase zapnutá a složka hlídaná, antivirus ho okamžitě zachytí.",
                 bg=BG, fg=DIM, wraplength=760, justify="left").pack(anchor="w")
        btn(t3, "🧪 Vytvořit EICAR test ve složce Stažené", self.make_eicar).pack(anchor="w", pady=10)
        self.update_sig_label()

    def update_sig_label(self):
        clam = "nalezen" if (self.engine.clamscan or self.engine.clamd) else "nenalezen (volitelné)"
        self.lbl_sig.config(text=f"Hash signatury: {len(self.engine.hashes):,}  ·  pravidla: {RULE_COUNT}  ·  ClamAV: {clam}")

    def make_eicar(self):
        d = os.path.join(HOME, "Downloads")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, "eicar_test.com.txt")
        eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        with open(path, "w") as f:
            f.write(eicar)
        self.toast("🧪 EICAR vytvořen – počkej na detekci", ACC2)

    def scan_procs(self):
        if not psutil:
            messagebox.showinfo("Procesy", "Nainstaluj psutil: pip install psutil"); return
        self.tv_proc.delete(*self.tv_proc.get_children())

        def work():
            seen = {}
            for pr in psutil.process_iter(["pid", "name", "exe"]):
                exe = pr.info.get("exe")
                if not exe or not os.path.isfile(exe):
                    continue
                if exe not in seen:
                    try:
                        seen[exe] = self.engine.scan(exe, manual=True)
                    except Exception:
                        continue
                r = seen[exe]
                self.post(self._proc_row, pr.info["pid"], pr.info["name"], r, exe)
        threading.Thread(target=work, daemon=True).start()

    def _proc_row(self, pid, name, r, exe):
        tag = "bad" if r["verdict"] == V_BAD else "sus" if r["verdict"] == V_SUS else ""
        self.tv_proc.insert("", "end", iid=f"{pid}", tags=(tag,) if tag else (), values=(pid, name, r["verdict"], r["threat"], exe))

    def kill_proc(self):
        sel = self.tv_proc.selection()
        if sel and psutil and messagebox.askyesno("Ukončit", "Ukončit vybraný proces?"):
            try:
                psutil.Process(int(sel[0])).terminate()
                self.tv_proc.delete(sel[0])
            except Exception as e:
                messagebox.showerror("Chyba", str(e))

    def scan_auto(self):
        self.tv_auto.delete(*self.tv_auto.get_children())
        words = ("toolbar", "adware", "coupon", "searchprotect", "conduit", "babylon", "opencandy", "crossrider", "mysearch")
        entries = []
        if OS == "Windows":
            try:
                import winreg
                for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                    try:
                        k = winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\Run")
                        i = 0
                        while True:
                            n, v, _ = winreg.EnumValue(k, i); i += 1
                            entries.append((n, str(v)))
                    except OSError:
                        pass
            except ImportError:
                pass
        else:
            for d in (os.path.join(HOME, ".config", "autostart"), "/etc/xdg/autostart"):
                if os.path.isdir(d):
                    for f in os.listdir(d):
                        if f.endswith(".desktop"):
                            entries.append((f, os.path.join(d, f)))
        for n, cmd in entries:
            m = re.search(r'"([^"]+\.(?:exe|bat|cmd|ps1|vbs))"|(\S+\.(?:exe|bat|cmd|ps1|vbs))', cmd, re.I)
            path = (m.group(1) or m.group(2)) if m else (cmd if os.path.isfile(cmd) else "")
            state, tag = "OK", ()
            if any(w in (n + cmd).lower() for w in words):
                state, tag = "⚠ možný adware", ("bad",)
            elif path and os.path.isfile(path):
                r = self.engine.scan(path, manual=True)
                if r["verdict"] != V_OK:
                    state, tag = f"⚠ {r['verdict']}: {r['threat']}", ("bad",)
            self.tv_auto.insert("", "end", values=(n, cmd, state), tags=tag)

    def update_sigs(self):
        url, key = self.cfg["sig_url"], self.cfg["abuse_key"]
        self.toast("🔄 Stahuji signatury…", ACC2)

        def work():
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "injektorX-AV/1.0"})
                if key:
                    req.add_header("Auth-Key", key)
                with urllib.request.urlopen(req, timeout=40) as r:
                    data = r.read()
                if data[:2] == b"PK":
                    z = zipfile.ZipFile(io.BytesIO(data))
                    data = z.read(z.namelist()[0])
                hs = {l.strip().lower() for l in data.decode("utf-8", "ignore").splitlines()}
                hs = {h for h in hs if re.fullmatch(r"[0-9a-f]{64}", h)}
                if not hs:
                    raise ValueError("odpověď neobsahuje žádné hashe (zkontroluj URL / Auth-Key v Nastavení)")
                new = hs - self.engine.hashes
                with open(SIGF, "a", encoding="utf-8") as f:
                    for h in sorted(new):
                        f.write(h + "\n")
                self.engine.load_sigs()
                self.post(self._sig_done, f"✔ Přidáno {len(new):,} nových signatur", True)
            except Exception as e:
                self.post(self._sig_done, f"Aktualizace selhala: {str(e)[:120]}", False)
        threading.Thread(target=work, daemon=True).start()

    def _sig_done(self, msg, ok):
        self.toast(msg, ACC if ok else BAD)
        self.add_log(msg, "ok" if ok else "bad")
        self.update_sig_label(); self.refresh_all()

    def import_hashes(self):
        f = filedialog.askopenfilename(title="Textový soubor s hashi (MD5/SHA1/SHA256, jeden na řádek)")
        if not f:
            return
        n = 0
        with open(f, encoding="utf-8", errors="ignore") as fh, open(SIGF, "a", encoding="utf-8") as out:
            for line in fh:
                p = line.strip().lower().split()
                if p and re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", p[0]):
                    out.write(p[0] + "\n"); n += 1
        self.engine.load_sigs()
        self.update_sig_label(); self.refresh_all()
        self.toast(f"📥 Importováno {n} hashů", ACC)

    def freshclam(self):
        if not shutil.which("freshclam"):
            messagebox.showinfo("ClamAV", "freshclam nenalezen. Nainstaluj ClamAV (např. apt install clamav)."); return
        self.toast("Aktualizuji ClamAV…", ACC2)

        def work():
            rc, out = run(["freshclam"], 300)
            self.post(self._sig_done, "✔ ClamAV aktualizován" if rc == 0 else f"freshclam: {out.strip()[-120:]}", rc == 0)
        threading.Thread(target=work, daemon=True).start()

    # ============================================================ NASTAVENÍ
    def page_set(self, p):
        self.heading(p, "⚙  Nastavení")
        nb = ttk.Notebook(p); nb.pack(fill="both", expand=True)
        t1 = tk.Frame(nb, bg=BG, padx=10, pady=12); nb.add(t1, text="  Ochrana  ")

        def row(text, key, desc=""):
            r = tk.Frame(t1, bg=BG); r.pack(fill="x", pady=5)
            tk.Label(r, text=text, bg=BG, fg=TXT, font=(FN, 10, "bold")).pack(side="left")
            if desc:
                tk.Label(r, text="  " + desc, bg=BG, fg=DIM, font=(FN, 9)).pack(side="left")
            Toggle(r, self.cfg[key], lambda v, k=key: self.set_cfg(k, v)).pack(side="right")
        row("Skenovat archivy", "scan_archives", "zip, jar, docx/xlsx (včetně maker)")
        row("Použít ClamAV (pokud je nainstalován)", "use_clamav", "nejlepší detekce reálného malwaru")
        row("Automatická karanténa škodlivých souborů", "auto_quarantine")
        r = tk.Frame(t1, bg=BG); r.pack(fill="x", pady=8)
        tk.Label(r, text="Citlivost heuristiky", bg=BG, fg=TXT, font=(FN, 10, "bold")).pack(side="left")
        cb = ttk.Combobox(r, values=list(SENS), state="readonly", width=12)
        cb.set(self.cfg["sensitivity"]); cb.pack(side="right")
        cb.bind("<<ComboboxSelected>>", lambda e: self.set_cfg("sensitivity", cb.get()))
        r = tk.Frame(t1, bg=BG); r.pack(fill="x", pady=8)
        tk.Label(r, text="Plánovaný rychlý sken", bg=BG, fg=TXT, font=(FN, 10, "bold")).pack(side="left")
        self.ent_time = ttk.Entry(r, width=7); self.ent_time.insert(0, self.cfg["schedule_time"]); self.ent_time.pack(side="right", padx=(6, 0))
        self.cb_sched = ttk.Combobox(r, values=["Vypnuto", "Denně", "Týdně (po)"], state="readonly", width=12)
        self.cb_sched.set(self.cfg["schedule"] if self.cfg["schedule"] in ("Vypnuto", "Denně", "Týdně (po)") else "Vypnuto")
        self.cb_sched.pack(side="right")
        r = tk.Frame(t1, bg=BG); r.pack(fill="x", pady=8)
        tk.Label(r, text="Max. velikost souboru (MB) / vlákna skeneru", bg=BG, fg=TXT, font=(FN, 10, "bold")).pack(side="left")
        self.sp_w = ttk.Spinbox(r, from_=1, to=16, width=5); self.sp_w.set(self.cfg["workers"]); self.sp_w.pack(side="right", padx=(6, 0))
        self.sp_mb = ttk.Spinbox(r, from_=1, to=4000, width=7); self.sp_mb.set(self.cfg["max_mb"]); self.sp_mb.pack(side="right")
        tk.Label(t1, text="VirusTotal API klíč (volitelné – ověří podezřelé soubory v databázi 70+ antivirů)", bg=BG, fg=TXT).pack(anchor="w", pady=(10, 2))
        self.ent_vt = ttk.Entry(t1, width=70, show="•"); self.ent_vt.insert(0, self.cfg["vt_key"]); self.ent_vt.pack(anchor="w")
        tk.Label(t1, text="URL seznamu hashů + abuse.ch Auth-Key (volitelné)", bg=BG, fg=TXT).pack(anchor="w", pady=(10, 2))
        self.ent_url = ttk.Entry(t1, width=70); self.ent_url.insert(0, self.cfg["sig_url"]); self.ent_url.pack(anchor="w")
        self.ent_abuse = ttk.Entry(t1, width=70, show="•"); self.ent_abuse.insert(0, self.cfg["abuse_key"]); self.ent_abuse.pack(anchor="w", pady=4)
        btn(t1, "💾 Uložit nastavení", self.save_set, "Acc.TButton").pack(anchor="w", pady=14)
        t2 = tk.Frame(nb, bg=BG, padx=10, pady=12); nb.add(t2, text="  Výjimky  ")
        tk.Label(t2, text="Soubory a složky, které se nikdy neskenují", bg=BG, fg=DIM).pack(anchor="w", pady=(0, 6))
        self.lb_excl = tk.Listbox(t2, bg=CARD, fg=TXT, relief="flat", font=MONO, highlightthickness=1, highlightbackground=LINE,
                                  selectbackground=blend(CARD, ACC, .3), activestyle="none", height=14)
        self.lb_excl.pack(fill="both", expand=True)
        eb = tk.Frame(t2, bg=BG); eb.pack(fill="x", pady=8)
        btn(eb, "➕ Složka", self.add_excl_dir, "Acc.TButton").pack(side="left")
        btn(eb, "➕ Soubor", self.add_excl_file).pack(side="left", padx=6)
        btn(eb, "➖ Odebrat", self.del_excl).pack(side="left")
        self.reload_excl()
        t3 = tk.Frame(nb, bg=BG, padx=10, pady=12); nb.add(t3, text="  O programu  ")
        info = (f"injektorX Antivirus\nCreated by injektorX69\n\nSystém: {OS} {platform.release()}   správce: {'ano' if is_admin() else 'ne'}\n"
                f"psutil: {'ano' if psutil else 'ne'}   watchdog: {'ano' if HAS_WD else 'ne'}   drag&drop: {'ano' if HAS_DND else 'ne'}\n"
                f"ClamAV: {'ano' if (self.engine.clamscan or self.engine.clamd) else 'ne'}\nData: {DATA}")
        tk.Label(t3, text=info, bg=BG, fg=DIM, font=MONO, justify="left").pack(anchor="w")

    def save_set(self):
        c = self.cfg
        c["vt_key"], c["sig_url"], c["abuse_key"] = self.ent_vt.get().strip(), self.ent_url.get().strip(), self.ent_abuse.get().strip()
        c["schedule"], c["schedule_time"] = self.cb_sched.get(), self.ent_time.get().strip() or "03:00"
        try:
            c["workers"] = max(1, min(16, int(self.sp_w.get())))
            c["max_mb"] = max(1, int(self.sp_mb.get()))
        except ValueError:
            pass
        save_cfg(c)
        self.engine.refresh_gen()
        self.toast("💾 Nastavení uloženo", ACC)

    def reload_excl(self):
        if hasattr(self, "lb_excl"):
            self.lb_excl.delete(0, "end")
            for x in self.cfg["exclusions"]:
                self.lb_excl.insert("end", " " + x)

    def add_excl_dir(self):
        d = filedialog.askdirectory()
        if d and d not in self.cfg["exclusions"]:
            self.cfg["exclusions"].append(d); save_cfg(self.cfg); self.reload_excl()

    def add_excl_file(self):
        f = filedialog.askopenfilename()
        if f and f not in self.cfg["exclusions"]:
            self.cfg["exclusions"].append(f); save_cfg(self.cfg); self.reload_excl()

    def del_excl(self):
        s = self.lb_excl.curselection()
        if s:
            self.cfg["exclusions"].pop(s[0]); save_cfg(self.cfg); self.reload_excl()


if __name__ == "__main__":
    App().mainloop()
