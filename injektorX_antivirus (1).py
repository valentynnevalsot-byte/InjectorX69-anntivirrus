#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
injektorX Antivirus  -  Created by injektorX69

* Ochrana v reálném čase: souborový monitor (watchdog nebo polling) + monitor nových procesů
* Skenování: rychlé / úplné / vlastní, drag&drop, pauza, zrušení, více vláken
* Engine: hash databáze (+ aktualizace), pravidla/heuristika (PE, skripty, Office makra, PDF, LNK),
  archivy (zip/docx/jar), volitelně ClamAV (clamscan/clamdscan) a VirusTotal
* Karanténa (zašifrovaná XOR, obnova/smazání), výjimky, historie, plánovaný sken, EICAR test
* Wi-Fi sken: okolní sítě, kontrola zabezpečení, kanály, zařízení v domácí síti
* InjectVPN: klient WireGuard / OpenVPN (import, průvodce s generováním klíčů, připojit/odpojit, kontrola IP)
* Cleaner (styl AdwCleaner): nevyžádané soubory a cache prohlížečů, adware/PUP, podezřelá rozšíření, únos domovské stránky, proxy, hosts
* Síť / IP: stav online/offline, veřejná a lokální IP, brána, DNS, poloha, zda IP skrývá VPN (včetně detekce úniku)
* Web Safer: vlož adresu -> Bezpečná / Podezřelá / Nebezpečná (analýza adresy, blocklisty, HTTPS certifikát, obsah stránky,
  stahování a antivirový sken souborů, volitelně VirusTotal a URLhaus)

    pip install psutil watchdog tkinterdnd2
    (volitelně: apt install clamav / ClamAV pro Windows)
    python3 injektorX_antivirus.py
"""
import os, sys, platform, subprocess, hashlib, math, time, json, shutil, threading, queue, re
import struct, zipfile, io, uuid, tempfile, urllib.request, csv
import base64, ipaddress, shlex, socket
from concurrent.futures import ThreadPoolExecutor
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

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
VPN_DIR = os.path.join(DATA, "vpn")
for _d in (DATA, QUAR, VPN_DIR):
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
            "last_scan": "", "last_sched": "", "vpn_autodisc": False, "web_hist": [], "web_meta": None, "real_ip": "", "vpn_ipcheck": True, "stats": {"scanned": 0, "threats": 0}}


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
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, errors="replace",
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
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


# Vlastní soubor programu se neskenuje (obsahuje text pravidel a testovací řetězec EICAR)
try:
    SELF_PATH = norm(os.path.abspath(__file__))
    with open(SELF_PATH, "rb") as _f:
        SELF_SHA = hashlib.sha256(_f.read()).hexdigest()
except Exception:
    SELF_PATH, SELF_SHA = "", ""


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
            hit("name", 50, "Heur.Masquerade")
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
        if SELF_PATH and norm(path) == SELF_PATH:
            res["notes"].append("vlastní soubor programu")
            return res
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
        if SELF_SHA and res["sha256"] == SELF_SHA:
            res["notes"].append("kopie tohoto programu")
            return res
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


# ============================================================ Wi-Fi a VPN (jádro, bez GUI)
SEV_TAG = {"ok": "ok", "střední": "warn", "vysoká": "bad", "info": "info"}
SEV_COL = {"ok": ACC, "střední": WARN, "vysoká": BAD, "info": DIM}
KNOWN_F = os.path.join(DATA, "known_devices.json")


def sh(cmd, timeout=20):
    return run(cmd, timeout)[1]


def auth_text(out):
    vals = re.findall(r"(?im)^[ \t]*(?:authentication|ověřování|authentifizierung|authentification|autenticaci\w*)"
                      r"[^:\n]*:[ \t]*(\S.*?)[ \t]*$", out)
    return " ".join(vals)


def wifi_grade(text):
    t = (text or "").upper()
    if "WPA3" in t or re.search(r"\bSAE\b", t):
        return "ok", "WPA3 (nejlepší dnes)"
    if "WPA2" in t:
        return "ok", "WPA2 (v pořádku, hlavně silné heslo)"
    if re.search(r"\bWPA\b|TKIP", t):
        return "střední", "WPA/TKIP (zastaralé)"
    if "WEP" in t:
        return "vysoká", "WEP (prolomitelné za pár minut)"
    if t.strip() in ("--", "NONE", "OPEN") or re.search(r"OPEN|OTEV|OFFEN|OUVERT", t):
        return "vysoká", "Otevřená síť bez hesla"
    return "info", "zabezpečení neznámé"


def split_nm(line):
    return [x.replace("\\:", ":") for x in re.split(r"(?<!\\):", line)]


def parse_netsh_networks(out):
    nets, cur, bss = [], None, None
    for line in out.splitlines():
        m = re.match(r"\s*SSID\s+\d+\s*:\s*(.*)$", line)
        if m:
            cur, bss = {"ssid": m.group(1).strip() or "(skrytá)", "sec": ""}, None
            continue
        if cur is None:
            continue
        if re.match(r"\s*BSSID\s+\d+\s*:", line):
            bss = {"ssid": cur["ssid"], "bssid": line.split(":", 1)[1].strip().lower(), "signal": 0,
                   "channel": 0, "sec": cur["sec"], "inuse": False}
            nets.append(bss)
            continue
        if bss is None:
            m = re.match(r"\s*(?:Authentication|Ověřování|Authentifizierung|Authentification)[^:]*:\s*(.*)$", line, re.I)
            if m:
                cur["sec"] = m.group(1).strip()
            continue
        m = re.search(r":\s*(\d+)\s*%", line)
        if m:
            bss["signal"] = int(m.group(1)); continue
        m = re.match(r"\s*(?:Channel|Kanál|Kanal|Canal)\s*:\s*(\d+)", line, re.I)
        if m:
            bss["channel"] = int(m.group(1))
    return nets


def parse_nmcli_networks(out):
    nets = []
    for ln in out.splitlines():
        p = split_nm(ln)
        if len(p) < 6:
            continue
        inuse, ssid, bssid, chan, sig = p[0], p[1], p[2], p[3], p[4]
        nets.append({"ssid": ssid or "(skrytá)", "bssid": bssid.lower(), "channel": int(chan) if chan.isdigit() else 0,
                     "signal": int(sig) if sig.isdigit() else 0, "sec": ":".join(p[5:]).strip() or "--", "inuse": inuse.strip() == "*"})
    return nets


AIRPORT = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"


def parse_airport(out):
    nets = []
    rx = re.compile(r"^\s*(.+?)\s+((?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2})\s+(-\d+)\s+(\d+)\S*\s+\S+\s+\S+\s+(.*)$", re.I)
    for ln in out.splitlines():
        m = rx.match(ln)
        if m:
            ssid, mac, rssi, ch, sec = m.groups()
            nets.append({"ssid": ssid, "bssid": mac.lower(), "channel": int(ch),
                         "signal": max(0, min(100, 2 * (int(rssi) + 100))), "sec": sec, "inuse": False})
    return nets


def wifi_scan_nearby():
    """-> (seznam sítí, chybová hláška)"""
    if OS == "Windows":
        nets = parse_netsh_networks(sh(["netsh", "wlan", "show", "networks", "mode=bssid"], 30))
        return nets, ("" if nets else "Žádné sítě nenalezeny. Je zapnutá Wi-Fi? (Windows někdy vyžaduje zapnuté Služby určování polohy.)")
    if OS == "Darwin":
        if not os.path.exists(AIRPORT):
            return [], "Tenhle macOS už neumožňuje skenování okolních sítí (nástroj airport byl odstraněn)."
        nets = parse_airport(sh([AIRPORT, "-s"], 30))
        return nets, ("" if nets else "Žádné sítě nenalezeny.")
    if not shutil.which("nmcli"):
        return [], "Chybí nástroj nmcli (sudo apt install network-manager)."
    nets = parse_nmcli_networks(sh(["nmcli", "-t", "-f", "IN-USE,SSID,BSSID,CHAN,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "yes"], 40))
    return nets, ("" if nets else "Žádné sítě nenalezeny (je Wi-Fi adaptér zapnutý?).")


def analyze_nearby(nets):
    out = []
    if not nets:
        return out
    opens = sorted({n["ssid"] for n in nets if wifi_grade(n["sec"])[1].startswith("Otevřená")})
    wep = sorted({n["ssid"] for n in nets if "WEP" in n["sec"].upper()})
    tkip = sorted({n["ssid"] for n in nets if wifi_grade(n["sec"])[0] == "střední"})
    if opens:
        out.append(("bad", f"Otevřené sítě bez hesla ({len(opens)}): {', '.join(opens[:5])}. Nepřipojuj se bez VPN."))
    if wep:
        out.append(("bad", f"Síť(ě) s WEP (prolomitelné): {', '.join(wep[:5])}."))
    if tkip:
        out.append(("warn", f"Zastaralé zabezpečení WPA/TKIP: {', '.join(tkip[:5])}."))
    by = {}
    for n in nets:
        by.setdefault(n["ssid"], []).append(n)
    for ssid, lst in by.items():
        if ssid != "(skrytá)" and len({wifi_grade(x["sec"])[1] for x in lst}) > 1:
            out.append(("warn", f"Síť „{ssid}“ se vysílá s různým zabezpečením - může jít o falešný přístupový bod. Ověř před připojením."))
    ghz24 = [n for n in nets if 1 <= n["channel"] <= 14]
    if ghz24:
        score = lambda ch: sum(max(1, n["signal"]) for n in ghz24 if abs(n["channel"] - ch) <= 4)
        best = min((1, 6, 11), key=score)
        out.append(("info", f"Nejméně vytížený kanál 2,4 GHz v okolí: {best} (nastav na svém routeru)."))
    hidden = sum(1 for n in nets if n["ssid"] == "(skrytá)")
    if hidden:
        out.append(("info", f"Skrytých sítí v dosahu: {hidden}."))
    if not out:
        out.append(("ok", "V okolí nic podezřelého."))
    out.append(("dim", f"Celkem nalezeno přístupových bodů: {len(nets)}, různých sítí: {len(by)}."))
    return out


def wifi_current():
    if OS == "Windows":
        out = sh(["netsh", "wlan", "show", "interfaces"])
        m = re.search(r"(?m)^[ \t]*SSID[ \t]*:[ \t]*(\S.*?)[ \t]*$", out)
        return {"ssid": m.group(1), "sec": auth_text(out)} if m else None
    if OS == "Darwin":
        out = sh(["networksetup", "-getairportnetwork", "en0"]).strip()
        m = re.search(r":\s*(\S.*)$", out)
        return {"ssid": m.group(1), "sec": ""} if m and "not associated" not in out.lower() else None
    for ln in sh(["nmcli", "-t", "-f", "ACTIVE,SSID,SECURITY", "dev", "wifi"]).splitlines():
        p = split_nm(ln)
        if p and p[0] == "yes":
            return {"ssid": p[1] if len(p) > 1 else "?", "sec": p[2] if len(p) > 2 else ""}
    return None


def wifi_profiles():
    res = []
    if OS == "Windows":
        out = sh(["netsh", "wlan", "show", "profiles"])
        for n in re.findall(r"(?im)^[ \t]*[^:\n]*profil[^:\n]*:[ \t]*(\S.*?)[ \t]*$", out)[:30]:
            res.append((n, auth_text(sh(["netsh", "wlan", "show", "profile", f"name={n}"]))))
    elif OS == "Linux" and shutil.which("nmcli"):
        kmap = {"sae": "WPA3", "wpa-psk": "WPA2", "wpa-eap": "WPA2 Enterprise", "none": "WEP", "ieee8021x": "WEP"}
        for ln in sh(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"]).splitlines():
            p = split_nm(ln)
            if len(p) >= 2 and "wireless" in p[1]:
                o = sh(["nmcli", "-t", "-f", "802-11-wireless-security.key-mgmt", "connection", "show", p[0]])
                km = o.split(":", 1)[1].strip() if ":" in o else ""
                res.append((p[0], kmap.get(km, "--" if km in ("", "--") else km)))
    return res


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def parse_neighbors(text, net):
    found = {}
    rx = (r"(\d{1,3}(?:\.\d{1,3}){3})\)?\s+(?:at\s+|dev\s+\S+\s+lladdr\s+)?"
          r"((?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2})")
    for m in re.finditer(rx, text):
        ip, mac = m.groups()
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a not in net or a.is_multicast:
            continue
        mac = ":".join(x.zfill(2) for x in re.split(r"[:-]", mac)).lower()
        if mac == "ff:ff:ff:ff:ff:ff" or mac.startswith("01:00:5e"):
            continue
        found[mac] = ip
    return sorted(found.items(), key=lambda kv: tuple(int(x) for x in kv[1].split(".")))


def lan_devices():
    """Jen vlastní soukromá síť /24 (ping + ARP). Veřejné adresy se nikdy neskenují. -> (řádky, chyba)"""
    ip = local_ip()
    if not ip:
        return [], "Nejsi připojen/a k síti."
    net = ipaddress.ip_network(ip + "/24", strict=False)
    if not net.is_private:
        return [], "Síť není privátní - ze zásady ji neskenuji."

    def ping(h):
        cmd = (["ping", "-n", "1", "-w", "500", str(h)] if OS == "Windows" else
               ["ping", "-c", "1", "-W", "1000" if OS == "Darwin" else "1", str(h)])
        run(cmd, 4)
    with ThreadPoolExecutor(64) as ex:
        list(ex.map(ping, net.hosts()))
    return parse_neighbors(sh(["arp", "-a"]) + "\n" + sh(["ip", "neigh"]), net), ""


def load_known():
    try:
        with open(KNOWN_F, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def save_known(d):
    try:
        with open(KNOWN_F, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=2)
    except OSError:
        pass


# ---- WireGuard klíče (čistý Python, X25519 podle RFC 7748 - bez externích nástrojů)
def x25519(k, u):
    p = 2 ** 255 - 19
    kb = bytearray(k)
    kb[0] &= 248; kb[31] &= 127; kb[31] |= 64
    k = int.from_bytes(kb, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A, B = (x2 + z2) % p, (x2 - z2) % p
        AA, BB = A * A % p, B * B % p
        E = (AA - BB) % p
        C, D = (x3 + z3) % p, (x3 - z3) % p
        DA, CB = D * A % p, C * B % p
        x3, z3 = (DA + CB) ** 2 % p, x1 * (DA - CB) ** 2 % p
        x2, z2 = AA * BB % p, E * (AA + 121665 * E) % p
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


def wg_keypair():
    priv = bytearray(os.urandom(32))
    priv[0] &= 248; priv[31] &= 127; priv[31] |= 64
    pub = x25519(bytes(priv), (9).to_bytes(32, "little"))
    return base64.b64encode(bytes(priv)).decode(), base64.b64encode(pub).decode()


def b64key_ok(s):
    try:
        return len(base64.b64decode(s.strip(), validate=True)) == 32
    except Exception:
        return False


def build_wg_conf(priv, addr, dns, srv_pub, endpoint, allowed, psk="", keepalive=25):
    lines = ["[Interface]", f"PrivateKey = {priv}", f"Address = {addr}"]
    if dns:
        lines.append(f"DNS = {dns}")
    lines += ["", "[Peer]", f"PublicKey = {srv_pub}"]
    if psk:
        lines.append(f"PresharedKey = {psk}")
    lines += [f"AllowedIPs = {allowed}", f"Endpoint = {endpoint}", f"PersistentKeepalive = {keepalive}", ""]
    return "\n".join(lines)


# ---- VPN profily a backendy
def safe_name(s, maxlen=15):
    return re.sub(r"[^A-Za-z0-9_=+.-]", "_", s)[:maxlen].strip(".") or "vpn"


def write_secret(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def wg_conf_ok(t):
    return all(re.search(p, t) for p in (r"(?im)^\s*\[Interface\]", r"(?im)^\s*PrivateKey\s*=",
                                         r"(?im)^\s*\[Peer\]", r"(?im)^\s*Endpoint\s*="))


def parse_wg_conf(t):
    d = {}
    for key in ("Endpoint", "Address", "AllowedIPs", "DNS"):
        m = re.search(rf"(?im)^\s*{key}\s*=\s*(.+?)\s*$", t)
        d[key] = m.group(1) if m else ""
    return d


def vpn_profiles():
    out = []
    try:
        names = sorted(os.listdir(VPN_DIR))
    except OSError:
        return out
    for f in names:
        p = os.path.join(VPN_DIR, f)
        try:
            if f.endswith(".conf") and os.path.isfile(p):
                with open(p, encoding="utf-8", errors="ignore") as fh:
                    d = parse_wg_conf(fh.read())
                full = "0.0.0.0/0" in d["AllowedIPs"] or "::/0" in d["AllowedIPs"]
                out.append({"kind": "wg", "name": f[:-5], "path": p, "endpoint": d["Endpoint"],
                            "mode": "celý provoz" if full else "jen část provozu"})
            elif os.path.isfile(os.path.join(p, "profile.ovpn")):
                with open(os.path.join(p, "profile.ovpn"), encoding="utf-8", errors="ignore") as fh:
                    t = fh.read()
                m = re.search(r"(?im)^\s*remote\s+(\S+)(?:\s+(\d+))?", t)
                out.append({"kind": "ovpn", "name": f, "path": os.path.join(p, "profile.ovpn"),
                            "endpoint": (m.group(1) + (":" + m.group(2) if m.group(2) else "")) if m else "",
                            "mode": "OpenVPN"})
        except OSError:
            continue
    return out


def import_vpn_profile(src):
    """-> (ok, zpráva, název)"""
    try:
        with open(src, encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except OSError as e:
        return False, str(e), ""
    stem = os.path.splitext(os.path.basename(src))[0]
    low = src.lower()
    try:
        if low.endswith(".conf"):
            if not wg_conf_ok(text):
                return False, "Neplatný WireGuard soubor (chybí [Interface], PrivateKey, [Peer] nebo Endpoint).", ""
            name = safe_name(stem)
            write_secret(os.path.join(VPN_DIR, name + ".conf"), text)
            return True, f"WireGuard profil „{name}“ importován.", name
        if low.endswith(".ovpn"):
            if not re.search(r"(?im)^\s*remote\s+\S+", text):
                return False, "Neplatný OpenVPN soubor (chybí řádek „remote“).", ""
            name = safe_name(stem, 40)
            d = os.path.join(VPN_DIR, name)
            os.makedirs(d, exist_ok=True)
            write_secret(os.path.join(d, "profile.ovpn"), text)
            copied = []
            for m in re.finditer(r"(?im)^\s*(?:ca|cert|key|tls-auth|tls-crypt|tls-crypt-v2|pkcs12|crl-verify|auth-user-pass)\s+(\"[^\"]+\"|\S+)", text):
                ref = m.group(1).strip('"')
                parts = ref.replace("\\", "/").split("/")
                if os.path.isabs(ref) or ".." in parts:
                    continue
                s = os.path.join(os.path.dirname(src), ref)
                if os.path.isfile(s):
                    dst = os.path.join(d, ref)
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.copyfile(s, dst)
                    try:
                        os.chmod(dst, 0o600)
                    except OSError:
                        pass
                    copied.append(ref)
            extra = f" Zkopírované soubory: {', '.join(copied)}." if copied else ""
            return True, f"OpenVPN profil „{name}“ importován.{extra}", name
    except OSError as e:
        return False, f"Import se nepovedl: {e}", ""
    return False, "Podporované jsou jen .conf (WireGuard) a .ovpn (OpenVPN).", ""


def wg_tool():
    if OS == "Windows":
        for base in (os.environ.get("ProgramFiles", "C:\\Program Files"), os.environ.get("ProgramW6432", "C:\\Program Files")):
            p = os.path.join(base, "WireGuard", "wireguard.exe")
            if os.path.isfile(p):
                return p
        return shutil.which("wireguard")
    return shutil.which("wg-quick")


def ovpn_tool():
    p = shutil.which("openvpn")
    if p or OS != "Windows":
        return p
    for base in (os.environ.get("ProgramFiles", "C:\\Program Files"), os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)")):
        c = os.path.join(base, "OpenVPN", "bin", "openvpn.exe")
        if os.path.isfile(c):
            return c
    return None


def priv(cmd):
    """Příkaz s právy správce; None = nejde (Windows bez správce)."""
    if is_admin():
        return cmd
    if OS == "Linux":
        if shutil.which("pkexec"):
            return ["pkexec"] + cmd
        if shutil.which("sudo"):
            return ["sudo", "-n"] + cmd
    if OS == "Darwin":
        return ["osascript", "-e", 'do shell script "%s" with administrator privileges' %
                " ".join(shlex.quote(c) for c in cmd).replace("\\", "\\\\").replace('"', '\\"')]
    return None


def iface_up(name):
    if not psutil:
        return False
    try:
        st = psutil.net_if_stats().get(name)
        return bool(st and st.isup and name in psutil.net_if_addrs())
    except Exception:
        return False


def fetch_ip():
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "injectorX-VPN"}), timeout=8) as r:
                ip = r.read().decode().strip()
            if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", ip):
                return ip
        except Exception:
            continue
    return ""


# ============================================================ Síť / IP, Web Safer, Cleaner (jádro, bez GUI)
import glob, ssl, stat, http.client, unicodedata
import urllib.parse, urllib.error

WEB_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
          "Chrome/124.0 Safari/537.36 injektorX-WebSafer/1.0")
WEBDB = os.path.join(DATA, "webblock.json")
WEB_TMP = os.path.join(DATA, "websafe_tmp")          # uvnitř DATA -> ochrana v reálném čase ho ignoruje
WEB_ALLOW_PRIVATE = False                             # jen pro testy; v programu se interní adresy nestahují
WEB_SOURCES = [
    ("phish_urls", "OpenPhish (aktivní phishingové URL)", "https://openphish.com/feed.txt"),
    ("phish_domains", "Phishing.Database (aktivní phishingové domény)",
     "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt"),
    ("bad_hosts", "StevenBlack hosts (malware / adware / scam domény)",
     "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
]
V_WOK, V_WSUS, V_WBAD = "Bezpečná", "Podezřelá", "Nebezpečná"


# ---------------------------------------------------------------- síť / IP
def net_online(timeout=3):
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("9.9.9.9", 443)):
        try:
            socket.create_connection((host, port), timeout).close()
            return True
        except OSError:
            continue
    return False


def default_gateway():
    try:
        if OS == "Windows":
            m = re.search(r"(?m)^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)", sh(["route", "print", "-4", "0.0.0.0"]))
        elif OS == "Darwin":
            m = re.search(r"gateway:\s*(\S+)", sh(["route", "-n", "get", "default"]))
        else:
            m = re.search(r"default via (\S+)", sh(["ip", "route", "show", "default"]))
        return m.group(1) if m else ""
    except Exception:
        return ""


def _is_ip(s):
    try:
        ipaddress.ip_address(s.split("%")[0])
        return True
    except ValueError:
        return False


def dns_servers():
    res = []
    try:
        if OS == "Windows":
            grab = False
            for ln in sh(["ipconfig", "/all"]).splitlines():
                m = re.search(r"(?i)\bDNS\b[^:]*:\s*(\S+)\s*$", ln)
                if m and _is_ip(m.group(1)):
                    res.append(m.group(1).split("%")[0]); grab = True
                elif grab and _is_ip(ln.strip()):
                    res.append(ln.strip().split("%")[0])
                else:
                    grab = False
        elif OS == "Darwin":
            res = re.findall(r"nameserver\[\d+\]\s*:\s*(\S+)", sh(["scutil", "--dns"]))
        else:
            try:
                with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as f:
                    res = re.findall(r"(?m)^\s*nameserver\s+(\S+)", f.read())
            except OSError:
                pass
            if not res or all(x.startswith("127.") for x in res):
                extra = [x for x in re.findall(r"(\d+\.\d+\.\d+\.\d+)", sh(["resolvectl", "dns"])) if not x.startswith("127.")]
                res = extra or res
    except Exception:
        pass
    out = []
    for x in res:
        if x not in out:
            out.append(x)
    return out[:6]


def net_interfaces():
    rows = []
    if not psutil:
        return rows
    try:
        addrs, stats = psutil.net_if_addrs(), psutil.net_if_stats()
        for name, al in addrs.items():
            ip4 = next((a.address for a in al if a.family == socket.AF_INET), "")
            mac = next((a.address for a in al if a.family == getattr(psutil, "AF_LINK", -1)), "")
            st = stats.get(name)
            if not ip4 or ip4.startswith("127."):
                continue
            rows.append((name, ip4, mac.replace("-", ":").lower(), bool(st and st.isup), st.speed if st else 0))
    except Exception:
        pass
    return rows


VPN_IF_RX = re.compile(r"(?i)^(wg\d*|tun\d+|tap\d*|utun\d+|ppp\d+|ipsec\d*|nordlynx|proton\d*|mullvad.*|.*wireguard.*|.*openvpn.*|.*injectvpn.*|.*vpn.*)$")


def vpn_ifaces():
    names = []
    if not psutil:
        return names
    try:
        addrs, stats = psutil.net_if_addrs(), psutil.net_if_stats()
        for n, st in stats.items():
            if st.isup and VPN_IF_RX.match(n) and any(a.family == socket.AF_INET for a in addrs.get(n, [])):
                names.append(n)
    except Exception:
        pass
    return names


def public_info():
    """Veřejná IP + poloha + poskytovatel. {} když se nepodaří."""
    for url in ("https://ipwho.is/", "https://ipinfo.io/json"):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": WEB_UA}), timeout=8) as r:
                j = json.loads(r.read().decode("utf-8", "replace"))
            ip = j.get("ip", "")
            if not _is_ip(ip):
                continue
            conn = j.get("connection") if isinstance(j.get("connection"), dict) else {}
            return {"ip": ip, "country": j.get("country", ""), "city": j.get("city", ""),
                    "isp": conn.get("isp") or conn.get("org") or j.get("org", "")}
        except Exception:
            continue
    ip = fetch_ip()
    return {"ip": ip, "country": "", "city": "", "isp": ""} if ip else {}


# ---------------------------------------------------------------- Web Safer: pomocné
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rebrand.ly", "ow.ly", "buff.ly",
              "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "bl.ink", "lnkd.in", "s.id"}
BAD_TLDS = {"zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "link", "work", "rest", "country", "kim",
            "loan", "men", "review", "stream", "download", "win", "bid", "icu", "cyou", "cfd", "sbs", "buzz",
            "monster", "quest", "support", "party", "gdn", "racing", "accountant", "date", "faith", "science"}
RISKY_EXT = {".exe", ".msi", ".scr", ".bat", ".cmd", ".vbs", ".ps1", ".jar", ".apk", ".dmg", ".iso", ".lnk", ".hta", ".com", ".pif"}
PHISH_WORDS = ("login", "signin", "verify", "secure", "account", "update", "wallet", "confirm", "banking", "password",
               "unlock", "suspended", "billing", "recover", "validate")
# (značka, legitimní registrované domény mimo <značka>.<tld>)
BRANDS = [("paypal", set()), ("google", {"googleusercontent.com", "googleapis.com", "googlevideo.com", "googletagmanager.com",
                                          "google-analytics.com", "googlesyndication.com", "googleadservices.com"}),
          ("microsoft", {"microsoftonline.com", "microsoft365.com", "microsoftstore.com"}), ("apple", {"icloud.com"}),
          ("amazon", {"amazonaws.com", "amazon-adsystem.com", "amazonpay.com"}), ("netflix", {"nflxvideo.net"}),
          ("facebook", {"fbcdn.net"}), ("instagram", {"cdninstagram.com"}), ("binance", set()), ("coinbase", set()),
          ("metamask", {"metamask.io"}), ("steam", {"steampowered.com", "steamcommunity.com", "steamstatic.com"}),
          ("dhl", set()), ("csob", set()), ("ceskaposta", set()), ("seznam", set()), ("alza", set()),
          ("whatsapp", {"whatsapp.net"}), ("linkedin", set()), ("dropbox", set()), ("revolut", set())]
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t"})


def reg_domain(host):
    parts = host.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu", "or", "ne"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def edit_dist(a, b):
    if abs(len(a) - len(b)) > 1:
        return 9
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def normalize_url(raw):
    """-> (urlsplit, ascii_url) nebo None"""
    s = (raw or "").strip().strip("<>\"'").replace(" ", "")
    if not s:
        return None
    if "://" not in s:
        s = "https://" + s.lstrip("/")
    try:
        u = urllib.parse.urlsplit(s)
        if u.scheme.lower() not in ("http", "https") or not u.hostname:
            return None
        host_ascii = u.hostname.encode("idna").decode("ascii")
        netloc = host_ascii + (":%d" % u.port if u.port else "")
        path = urllib.parse.quote(u.path or "/", safe="/%:@!$&'()*+,;=~-._")
        query = urllib.parse.quote(u.query, safe="=&%:@!$'()*+,;/?~-._")
        return u, urllib.parse.urlunsplit((u.scheme.lower(), netloc, path, query, ""))
    except (ValueError, UnicodeError):
        return None


def is_private_host(host):
    if WEB_ALLOW_PRIVATE:
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for i in infos:
        try:
            a = ipaddress.ip_address(i[4][0].split("%")[0])
        except ValueError:
            continue
        if a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast or a.is_unspecified:
            return True
    return False


def static_url_checks(u, ascii_url):
    """Kontrola samotné adresy (funguje i offline) -> [(tag, text, skóre)]"""
    out = []
    host = (u.hostname or "").lower()
    uni = host
    try:
        uni = host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError:
        pass
    if u.scheme.lower() == "http":
        out.append(("warn", "Nešifrované spojení (HTTP) – cokoli zadáš, může někdo cestou přečíst", 10))
    if u.username or "@" in u.netloc:
        out.append(("bad", "Adresa obsahuje „@“ – klasický trik, jak skrýt skutečný cíl", 35))
    if _is_ip(host):
        out.append(("warn", "Místo názvu je v adrese holá IP – běžné weby to nedělají", 25))
    elif re.fullmatch(r"(0x[0-9a-f]+|\d+)(\.(0x[0-9a-f]+|\d+)){0,3}", host):
        out.append(("bad", "IP adresa zamaskovaná číselným zápisem", 30))
    if "xn--" in host or any(ord(c) > 127 and unicodedata.category(c).startswith("L") for c in uni):
        out.append(("warn", f"Doména s diakritikou/punycode ({uni}) – může zaměňovat podobné znaky", 25))
    labels = host.split(".")
    if len(labels) >= 5:
        out.append(("warn", "Neobvykle mnoho poddomén", 10))
    if labels[-1] in BAD_TLDS and not _is_ip(host):
        out.append(("warn", f"Koncovka .{labels[-1]} bývá často zneužívaná", 12))
    if reg_domain(host) in SHORTENERS:
        out.append(("warn", "Zkracovač odkazů – skutečný cíl je skrytý (zkontroluji ho po přesměrování)", 8))
    reg = reg_domain(host)
    sld = reg.split(".")[0]
    flat = host.translate(LEET)
    toks = re.split(r"[-.]", host) + re.split(r"[-.]", flat)
    done = False
    for brand, legit in BRANDS:
        if reg in legit or sld == brand:
            continue
        hit = brand in toks or (len(brand) >= 6 and (brand in host or brand in flat))
        typo = len(brand) >= 6 and sld != brand and edit_dist(sld.translate(LEET), brand) == 1
        if (hit or typo) and not done:
            out.append(("bad", f"Doména se tváří jako „{brand}“, ale není to jeho oficiální adresa ({reg})", 45))
            done = True
    hw = sum(1 for w in PHISH_WORDS if w in host)
    if hw >= 2 or (hw == 1 and "-" in host):
        out.append(("warn", "V názvu domény jsou slova typická pro phishing (login, verify, secure…)", 15))
    if len(ascii_url) > 150:
        out.append(("info", "Velmi dlouhá adresa", 5))
    if u.port and u.port not in (80, 443):
        out.append(("warn", f"Neobvyklý port {u.port}", 10))
    ext = os.path.splitext(u.path.lower())[1]
    if ext in RISKY_EXT:
        out.append(("warn", f"Adresa míří přímo na spustitelný soubor ({ext})", 20))
    return out


# ---------------------------------------------------------------- Web Safer: blocklisty
_WEBDB = {"mtime": 0, "d": None}
_WEBDB_LOCK = threading.Lock()


def web_db():
    try:
        mt = os.path.getmtime(WEBDB)
    except OSError:
        return None
    with _WEBDB_LOCK:
        if _WEBDB["d"] is None or _WEBDB["mtime"] != mt:
            try:
                with open(WEBDB, encoding="utf-8") as f:
                    d = json.load(f)
                _WEBDB["d"] = {"phish_urls": set(d.get("phish_urls", [])), "phish_domains": set(d.get("phish_domains", [])),
                               "bad_hosts": set(d.get("bad_hosts", []))}
                _WEBDB["mtime"] = mt
            except Exception:
                _WEBDB["d"] = None
        return _WEBDB["d"]


def _url_key(u):
    u = u.strip().lower().split("#")[0]
    return u.rstrip("/")


def web_db_update(progress=lambda m: None):
    """Stáhne blocklisty. -> (meta, [chyby])"""
    data, errs, counts = {k: set() for k, _, _ in WEB_SOURCES}, [], {}
    for key, title, url in WEB_SOURCES:
        progress(f"Stahuji: {title}…")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": WEB_UA})
            with urllib.request.urlopen(req, timeout=40) as r:
                raw = r.read(80 * 1024 * 1024)
            for ln in raw.decode("utf-8", "replace").splitlines():
                ln = ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                if key == "phish_urls":
                    if ln.lower().startswith("http"):
                        data[key].add(_url_key(ln))
                elif key == "phish_domains":
                    if re.fullmatch(r"[a-z0-9.\-_]+", ln.lower()):
                        data[key].add(ln.lower())
                else:
                    p = ln.split("#")[0].split()
                    if len(p) >= 2 and p[0] in ("0.0.0.0", "127.0.0.1") and p[1] not in ("localhost", "0.0.0.0", "broadcasthost", "local"):
                        data[key].add(p[1].lower())
            counts[key] = len(data[key])
        except Exception as e:
            errs.append(f"{title}: {e}")
    if not any(counts.values()):
        return None, errs
    meta = {"updated": time.strftime("%Y-%m-%d %H:%M"), "counts": counts}
    # když se některý zdroj nepodařil, ponech starou verzi jeho dat
    old = {}
    try:
        with open(WEBDB, encoding="utf-8") as f:
            old = json.load(f)
    except Exception:
        pass
    out = {k: sorted(data[k]) if counts.get(k) else old.get(k, []) for k in data}
    out.update(meta)
    tmp = WEBDB + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(out, f)
    os.replace(tmp, WEBDB)
    return meta, errs


def blocklist_check(host, url):
    db = web_db()
    if not db:
        return []
    out = []
    k = _url_key(url)
    if k in db["phish_urls"] or k + "/" in db["phish_urls"]:
        out.append(("bad", "Přesná adresa je na seznamu aktivního PHISHINGU (OpenPhish)", 90))
    labels = host.split(".")
    for i in range(max(1, len(labels) - 1)):
        d = ".".join(labels[i:])
        if d in db["phish_domains"]:
            out.append(("bad", f"Doména {d} je na seznamu phishingových webů", 85)); break
    for i in range(max(1, len(labels) - 1)):
        d = ".".join(labels[i:])
        if d in db["bad_hosts"]:
            out.append(("warn", f"Doména {d} je na seznamu škodlivých / reklamních / podvodných domén", 40)); break
    return out


# ---------------------------------------------------------------- Web Safer: online reputace
def vt_url(url, key):
    hdr = {"x-apikey": key}
    uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")

    def get(u):
        with urllib.request.urlopen(urllib.request.Request(u, headers=hdr), timeout=15) as r:
            return json.loads(r.read())
    try:
        return get(f"https://www.virustotal.com/api/v3/urls/{uid}")["data"]["attributes"]["last_analysis_stats"]
    except urllib.error.HTTPError as e:
        if e.code != 404:
            return None
    except Exception:
        return None
    try:
        req = urllib.request.Request("https://www.virustotal.com/api/v3/urls", headers=hdr,
                                     data=urllib.parse.urlencode({"url": url}).encode())
        aid = json.loads(urllib.request.urlopen(req, timeout=15).read())["data"]["id"]
        for _ in range(6):
            time.sleep(3)
            at = get(f"https://www.virustotal.com/api/v3/analyses/{aid}")["data"]["attributes"]
            if at.get("status") == "completed":
                return at["stats"]
    except Exception:
        pass
    return None


def urlhaus_url(url, key):
    try:
        req = urllib.request.Request("https://urlhaus-api.abuse.ch/v1/url/", headers={"Auth-Key": key, "User-Agent": WEB_UA},
                                     data=urllib.parse.urlencode({"url": url}).encode())
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read())
    except Exception:
        return None


# ---------------------------------------------------------------- Web Safer: stahování a analýza
class _Redir(urllib.request.HTTPRedirectHandler):
    def __init__(self, chain):
        super().__init__()
        self.chain = chain

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append(newurl)
        if len(self.chain) > 8:
            raise urllib.error.URLError("příliš mnoho přesměrování")
        h = urllib.parse.urlsplit(newurl).hostname or ""
        if is_private_host(h):
            raise urllib.error.URLError("PRIVATE:" + h)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def tls_info(host, port=443):
    r = {"ok": False, "err": "", "net": False, "issuer": "", "days": None, "age": None}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                c = ss.getpeercert()
        r["ok"] = True
        iss = dict(x[0] for x in c.get("issuer", ()))
        r["issuer"] = iss.get("organizationName") or iss.get("commonName", "")
        r["days"] = int((ssl.cert_time_to_seconds(c["notAfter"]) - time.time()) // 86400)
        r["age"] = int((time.time() - ssl.cert_time_to_seconds(c["notBefore"])) // 86400)
    except ssl.SSLCertVerificationError as e:
        r["err"] = getattr(e, "verify_message", "") or str(e)
    except (OSError, ssl.SSLError) as e:
        r["err"], r["net"] = str(e), True
    return r


def web_fetch(url, verify=True, want_file=True, max_html=400_000, max_file=25 * 1024 * 1024):
    chain = []
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    opener = urllib.request.build_opener(_Redir(chain), urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, headers={"User-Agent": WEB_UA, "Accept-Language": "cs,en;q=0.7",
                                               "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"})
    res = {"status": 0, "final": url, "chain": chain, "ctype": "", "disp": "", "body": b"", "file": "", "file_dir": "",
           "error": "", "blocked": "", "truncated": False, "size": 0}
    try:
        try:
            resp = opener.open(req, timeout=12)
        except urllib.error.HTTPError as e:
            resp = e
        res["status"] = getattr(resp, "status", None) or resp.getcode()
        res["final"] = resp.geturl()
        res["ctype"] = resp.headers.get("Content-Type", "").split(";")[0].strip().lower()
        res["disp"] = resp.headers.get("Content-Disposition", "") or ""
        is_page = res["ctype"] in ("text/html", "application/xhtml+xml", "") and "attachment" not in res["disp"].lower()
        if is_page:
            res["body"] = resp.read(max_html)
        elif want_file:
            os.makedirs(WEB_TMP, exist_ok=True)
            m = re.search(r"filename\*?=(?:UTF-8'')?\"?([^\";]+)", res["disp"])
            name = (m.group(1) if m else os.path.basename(urllib.parse.urlsplit(res["final"]).path)) or "download.bin"
            name = re.sub(r"[^\w.\-]", "_", urllib.parse.unquote(name))[:80] or "download.bin"
            d = tempfile.mkdtemp(dir=WEB_TMP)
            res["file_dir"], res["file"] = d, os.path.join(d, name)
            n = 0
            with open(res["file"], "wb") as f:
                while True:
                    b = resp.read(1 << 16)
                    if not b:
                        break
                    f.write(b); n += len(b)
                    if n >= max_file:
                        res["truncated"] = True
                        break
            res["size"] = n
        else:
            res["body"] = resp.read(65536)
    except urllib.error.URLError as e:
        reason = str(e.reason)
        if reason.startswith("PRIVATE:"):
            res["blocked"] = reason[8:]
        else:
            res["error"] = reason
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError) as e:
        res["error"] = str(e)
    return res


MINER_RX = re.compile(rb"coinhive|coin-hive|cryptonight|minero\.cc|webminepool|coinimp|crypto-loot|cryptoloot|xmrig|authedmine|jsecoin", re.I)
SCAM_RX = re.compile(r"(your (computer|pc|device) (is|has been) (infected|compromised|blocked)|virus (was )?detected|call (microsoft|apple) support|"
                     r"toll[- ]free.{0,30}support|windows (defender )?alert|you (have|'ve) won|congratulations.{0,40}(winner|prize|iphone))", re.I)


def analyze_html(text, page_host, engine):
    """-> [(tag, text, skóre)]"""
    out = []
    low = text.lower()
    has_pw = bool(re.search(r"<input[^>]+type\s*=\s*[\"']?password", low))
    if has_pw:
        out.append(("info", "Stránka obsahuje pole pro heslo", 0))
        for m in re.finditer(r"<form[^>]*\baction\s*=\s*[\"']?(https?://[^\"'\s>]+)", low):
            fh = urllib.parse.urlsplit(m.group(1)).hostname or ""
            if fh and reg_domain(fh) != reg_domain(page_host):
                out.append(("bad", f"Formulář s heslem odesílá data na JINÝ server ({fh})", 40)); break
    if re.search(r"<meta[^>]+http-equiv\s*=\s*[\"']?refresh[^>]+url\s*=", low):
        out.append(("warn", "Stránka tě automaticky přesměrovává jinam (meta refresh)", 10))
    if re.search(r"<iframe[^>]+(width\s*=\s*[\"']?[01][\"'\s>]|height\s*=\s*[\"']?[01][\"'\s>]|display\s*:\s*none|visibility\s*:\s*hidden)", low):
        out.append(("bad", "Skrytý iframe – typické pro drive-by útoky a skryté načítání", 25))
    if re.search(r"eval\s*\(\s*(unescape|atob|function\s*\(\s*p\s*,\s*a\s*,\s*c)|document\.write\s*\(\s*unescape", low) or \
            low.count("string.fromcharcode") > 15:
        out.append(("warn", "Silně zamaskovaný (obfuskovaný) JavaScript", 20))
    if MINER_RX.search(text.encode("utf-8", "ignore")):
        out.append(("bad", "Na stránce je skript pro těžbu kryptoměn ve tvém prohlížeči", 60))
    if SCAM_RX.search(text):
        out.append(("bad", "Obsah vypadá jako podvod (falešný virus/podpora/výhra)", 40))
    try:
        sc, top, notes = engine.analyze("page.html", text.encode("utf-8", "ignore")[:2_000_000], forced="script")
        if sc >= 25:
            out.append(("bad" if sc >= 60 else "warn", "Detekce enginu v obsahu stránky: " + ", ".join(notes[:3]), min(60, sc)))
    except Exception:
        pass
    return out


def web_check(raw, engine, cfg, online, want_file=True, status=lambda m: None):
    res = {"input": raw, "url": "", "final": "", "score": 0, "findings": [], "verdict": "", "online": online, "analyzed": False}
    F = res["findings"]

    def add(tag, msg, sc=0):
        F.append((tag, msg))
        res["score"] += sc

    norm_u = normalize_url(raw)
    if not norm_u:
        add("bad", "Neplatná adresa – podporuji jen http:// a https://")
        res["verdict"] = "Neplatná"
        return res
    u, url = norm_u
    host = (u.hostname or "").lower()
    res["url"] = url
    status("Kontroluji adresu…")
    for tag, msg, sc in static_url_checks(u, url):
        add(tag, msg, sc)
    for tag, msg, sc in blocklist_check(host, url):
        add(tag, msg, sc)
    if not web_db():
        add("info", "Blocklisty nejsou stažené (Web Safer → Aktualizovat blocklisty) – kontrola je slabší", 0)
    if not online:
        add("warn", "Jsi offline – proběhla jen místní kontrola adresy. Obsah stránky se nepodařilo ověřit.", 0)
    else:
        port = u.port or (443 if u.scheme == "https" else 80)
        verify = True
        resolved = True
        if not _is_ip(host):
            status("Překládám doménu…")
            try:
                socket.getaddrinfo(host, port)
            except OSError:
                add("warn", "Doménu se nepodařilo přeložit – neexistuje, nebo je zablokovaná", 5)
                resolved = False
        if not resolved:
            pass
        elif is_private_host(host):
            add("warn", "Adresa míří do interní/lokální sítě – ze zásady ji nestahuji", 15)
        else:
            if u.scheme == "https":
                status("Kontroluji certifikát…")
                t = tls_info(host, port)
                if t["ok"]:
                    add("ok", f"Platný HTTPS certifikát (vydal: {t['issuer'] or '?'}, zbývá {t['days']} dní)")
                    if t["days"] is not None and t["days"] < 0:
                        add("bad", "Certifikát vypršel", 25)
                    if t["age"] is not None and t["age"] < 14:
                        add("warn", f"Certifikát je úplně nový (před {t['age']} dny) – nové weby bývají rizikovější", 8)
                elif not t["net"]:
                    add("bad", f"Certifikát není důvěryhodný: {t['err']}", 40)
                    verify = False
            status("Stahuji stránku…")
            f = web_fetch(url, verify, want_file)
            res["final"] = f["final"]
            try:
                _web_analyze(res, add, f, engine, host, status)
            finally:
                if f.get("file_dir"):
                    shutil.rmtree(f["file_dir"], ignore_errors=True)
        # online reputace
        if cfg.get("abuse_key"):
            status("URLhaus…")
            j = urlhaus_url(url, cfg["abuse_key"])
            if j and j.get("query_status") == "ok":
                add("bad", f"URLhaus: adresa distribuuje malware ({j.get('threat', '')})", 90)
            elif j and j.get("query_status") == "no_results":
                add("ok", "URLhaus: adresa není v databázi malware")
        if cfg.get("vt_key"):
            status("VirusTotal…")
            st = vt_url(url, cfg["vt_key"])
            if st:
                m, s = st.get("malicious", 0), st.get("suspicious", 0)
                total = sum(st.values())
                if m >= 3:
                    add("bad", f"VirusTotal: {m} z {total} enginů hlásí škodlivé", 80)
                elif m + s >= 1:
                    add("warn", f"VirusTotal: {m} škodlivých, {s} podezřelých z {total}", 30)
                else:
                    add("ok", f"VirusTotal: {total} enginů – nic nenalezeno")
    sc = res["score"]
    if sc >= 60 and any(t == "bad" for t, _ in F):
        res["verdict"] = V_WBAD
    elif sc >= 25:
        res["verdict"] = V_WSUS
    elif not res["analyzed"]:
        res["verdict"] = "Neověřeno"
        add("info", "Obsah se nepodařilo zkontrolovat, proto nelze říct, že je stránka bezpečná – adresa sama o sobě nic podezřelého neukazuje.")
    else:
        res["verdict"] = V_WOK
    return res


def _web_analyze(res, add, f, engine, host, status):
    if f["blocked"]:
        add("bad", f"Přesměrování míří na interní adresu ({f['blocked']}) – zastaveno", 30)
        return
    if f["error"]:
        add("warn", f"Stránku se nepodařilo načíst: {f['error']}", 5)
        return
    ch = f["chain"]
    if ch:
        add("info", f"Přesměrování ({len(ch)}×) → {f['final']}")
        if len(ch) >= 5:
            add("warn", "Dlouhý řetězec přesměrování", 10)
        fh = urllib.parse.urlsplit(f["final"]).hostname or ""
        if fh and reg_domain(fh) != reg_domain(host):
            add("info", f"Cíl je na jiné doméně ({reg_domain(fh)})")
            extra = blocklist_check(fh, f["final"])
            fn = normalize_url(f["final"])
            if fn:
                extra += [x for x in static_url_checks(*fn) if x[2] >= 25]
            for tag, msg, sc in extra:
                add(tag, "Cíl přesměrování: " + msg, sc)
    if f["status"] and f["status"] >= 400:
        add("info", f"Server odpověděl kódem {f['status']}")
    elif f["status"]:
        add("ok", f"Server odpověděl (HTTP {f['status']})")
    res["analyzed"] = True
    if f["file"]:
        status("Skenuji stažený soubor…")
        r = engine.scan(f["file"], manual=True)
        nm = os.path.basename(f["file"])
        extra = " (staženo jen prvních 25 MB)" if f["truncated"] else ""
        if r["verdict"] == V_BAD:
            add("bad", f"Adresa vede na soubor {nm}{extra} a ten je ŠKODLIVÝ: {r['threat']}", 90)
        elif r["verdict"] == V_SUS:
            add("warn", f"Adresa vede na soubor {nm}{extra} a ten je podezřelý: {r['threat']}", 40)
        else:
            add("ok", f"Adresa vede na soubor {nm} ({human(f['size'])}){extra} – antivirus v něm nic nenašel")
        for n in r["notes"][:3]:
            add("info", n)
        return
    text = f["body"].decode("utf-8", "replace")
    if f["ctype"] in ("text/html", "application/xhtml+xml", ""):
        for tag, msg, sc in analyze_html(text, host, engine):
            add(tag, msg, sc)
    elif f["body"]:
        sc, top, notes = engine.analyze("content.txt", f["body"], forced="script")
        if sc >= 25:
            add("bad" if sc >= 60 else "warn", "Detekce enginu v obsahu: " + ", ".join(notes[:3]), min(90, sc))


# ---------------------------------------------------------------- Cleaner (styl AdwCleaner)
PUP_RX = re.compile(r"conduit|babylon|ask ?toolbar|search ?protect|web ?companion|mywebsearch|yontoo|wajam|genieo|spigot|"
                    r"delta (?:search|toolbar|chrome)|ilivid|mindspark|crossrider|opencandy|superfish|dealply|amonetize|installcore|"
                    r"sweet ?page|snap\.do|trovi|webdiscover|browsersafeguard|pc ?optimizer ?pro|driver ?updater|reimage|mackeeper|"
                    r"search ?assistant|browser ?assistant|relevantknowledge|couponxplorer|funmoods|iminent|vosteran|squirrelmail? ?toolbar", re.I)
HIJACK_RX = re.compile(r"trovi\.com|conduit|mywebsearch|babylon|delta-search|mindspark|myway\.com|searchassist|search\.ask\.com|"
                       r"webcompanion|snap\.do|funmoods|search-protect|isearch\.|hao123|yourmedia|vosteran|iminent", re.I)
POPULAR_HOSTS = ("google", "facebook", "microsoft", "paypal", "youtube", "amazon", "apple", "windowsupdate", "update.microsoft",
                 "bank", "seznam", "avast", "kaspersky", "eset", "norton", "mcafee", "malwarebytes", "bitdefender")
SENSITIVE_PERMS = {"webRequest", "webRequestBlocking", "cookies", "history", "tabs", "clipboardRead", "nativeMessaging",
                   "debugger", "proxy", "management", "downloads"}


def fmt_size(n):
    return human(n) if n else "0 B"


def clean_targets():
    """[{cat,label,paths,age,own,kind}] jen existující složky"""
    T = []

    def add(cat, label, pats, age=0, own=False, kind="junk"):
        paths = []
        for p in pats:
            paths += [x for x in glob.glob(p) if os.path.isdir(x)]
        if paths:
            T.append({"cat": cat, "label": label, "paths": sorted(set(paths)), "age": age, "own": own, "kind": kind})
    tmp = tempfile.gettempdir()
    chromium = ("Cache", "Code Cache", "GPUCache", "Service Worker/CacheStorage")
    if OS == "Windows":
        la, ap = os.environ.get("LOCALAPPDATA", ""), os.environ.get("APPDATA", "")
        wd = os.environ.get("SystemRoot", "C:\\Windows")
        add("Systém", "Dočasné soubory uživatele", [tmp], 3600)
        add("Systém", "Dočasné soubory Windows", [os.path.join(wd, "Temp")], 3600)
        add("Systém", "Cache internetu, hlášení chyb, výpisy pádů",
            [os.path.join(la, r"Microsoft\Windows\INetCache"), os.path.join(la, r"Microsoft\Windows\WER"), os.path.join(la, "CrashDumps")], 3600)
        for nm, root in (("Chrome", os.path.join(la, r"Google\Chrome\User Data")), ("Edge", os.path.join(la, r"Microsoft\Edge\User Data")),
                         ("Brave", os.path.join(la, r"BraveSoftware\Brave-Browser\User Data"))):
            add("Prohlížeče", f"{nm} – cache", [os.path.join(root, "*", c) for c in chromium])
        add("Prohlížeče", "Firefox – cache", [os.path.join(la, r"Mozilla\Firefox\Profiles\*\cache2")])
        T.append({"cat": "Systém", "label": "Koš", "paths": [], "age": 0, "own": False, "kind": "recycle"})
    else:
        h = HOME
        if OS == "Darwin":
            add("Systém", "Dočasné soubory uživatele", [tmp], 172800, True)
            add("Systém", "Uživatelské logy", [os.path.join(h, "Library/Logs")], 604800)
            add("Systém", "Koš", [os.path.join(h, ".Trash")])
            for nm, root in (("Chrome", "Library/Caches/Google/Chrome"), ("Edge", "Library/Caches/Microsoft Edge"),
                             ("Brave", "Library/Caches/BraveSoftware/Brave-Browser")):
                add("Prohlížeče", f"{nm} – cache", [os.path.join(h, root, "*", c) for c in chromium])
            add("Prohlížeče", "Firefox – cache", [os.path.join(h, "Library/Caches/Firefox/Profiles/*/cache2")])
        else:
            add("Systém", "Dočasné soubory uživatele (/tmp starší 2 dnů)", ["/tmp"], 172800, True)
            add("Systém", "Náhledy (thumbnails)", [os.path.join(h, ".cache/thumbnails")])
            add("Systém", "Koš", [os.path.join(h, ".local/share/Trash/files"), os.path.join(h, ".local/share/Trash/info")])
            for nm, root in (("Chrome", ".cache/google-chrome"), ("Chromium", ".cache/chromium"), ("Edge", ".cache/microsoft-edge"),
                             ("Brave", ".cache/BraveSoftware/Brave-Browser")):
                add("Prohlížeče", f"{nm} – cache", [os.path.join(h, root, "*", c) for c in chromium])
            add("Prohlížeče", "Firefox – cache", [os.path.join(h, ".cache/mozilla/firefox/*/cache2")])
    return T


def safe_root(p):
    try:
        rp = os.path.realpath(p)
    except OSError:
        return False
    home = os.path.realpath(HOME)
    if rp in (os.path.dirname(rp), home) or home.startswith(rp.rstrip(os.sep) + os.sep):
        return False
    return len(rp) > 4


def dir_stats(paths, age=0, own=False):
    size = cnt = 0
    now = time.time()
    for root in paths:
        if not safe_root(root):
            continue
        for dp, dns, fns in os.walk(root, followlinks=False):
            for fn in fns:
                try:
                    st = os.lstat(os.path.join(dp, fn))
                    if age and st.st_mtime > now - age:
                        continue
                    if own and hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                        continue
                    size += st.st_size; cnt += 1
                except OSError:
                    pass
    return size, cnt


def clean_paths(paths, age=0, own=False):
    """Smaže obsah složek (ne složky samotné). -> (uvolněno, smazáno, selhalo)"""
    freed = n = failed = 0
    now = time.time()
    for root in paths:
        if not safe_root(root):
            continue
        for dp, dns, fns in os.walk(root, topdown=False, followlinks=False):
            for fn in fns:
                fp = os.path.join(dp, fn)
                try:
                    st = os.lstat(fp)
                    if age and st.st_mtime > now - age:
                        continue
                    if own and hasattr(os, "geteuid") and st.st_uid != os.geteuid():
                        continue
                    try:
                        os.remove(fp)
                    except PermissionError:
                        os.chmod(fp, stat.S_IWRITE | stat.S_IREAD)
                        os.remove(fp)
                    freed += st.st_size; n += 1
                except OSError:
                    failed += 1
            for dn in dns:
                dp2 = os.path.join(dp, dn)
                try:
                    if not os.path.islink(dp2):
                        os.rmdir(dp2)          # povede se jen u prázdných
                except OSError:
                    pass
    return freed, n, failed


def empty_recycle_bin():
    if OS != "Windows":
        return False
    try:
        import ctypes
        return ctypes.windll.shell32.SHEmptyRecycleBinW(None, None, 7) in (0, -2147418113)
    except Exception:
        return False


def installed_programs():
    """[(název, vydavatel, příkaz k odinstalaci)]"""
    res = []
    try:
        if OS == "Windows":
            import winreg
            for hive, path in ((winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                               (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                               (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")):
                try:
                    k = winreg.OpenKey(hive, path)
                except OSError:
                    continue
                for i in range(winreg.QueryInfoKey(k)[0]):
                    try:
                        sk = winreg.OpenKey(k, winreg.EnumKey(k, i))
                        g = lambda n: winreg.QueryValueEx(sk, n)[0] if n else ""
                        try:
                            name = g("DisplayName")
                        except OSError:
                            continue
                        pub = un = ""
                        try: pub = g("Publisher")
                        except OSError: pass
                        try: un = g("UninstallString")
                        except OSError: pass
                        res.append((str(name), str(pub), str(un)))
                    except OSError:
                        continue
        elif OS == "Darwin":
            for n in os.listdir("/Applications"):
                if n.endswith(".app"):
                    res.append((n[:-4], "", ""))
        else:
            out = sh(["dpkg-query", "-W", "-f", "${Package}\\n"], 40) if shutil.which("dpkg-query") else ""
            if not out and shutil.which("rpm"):
                out = sh(["rpm", "-qa", "--qf", "%{NAME}\\n"], 40)
            res += [(x.strip(), "", "") for x in out.splitlines() if x.strip()]
            if shutil.which("flatpak"):
                res += [(x.strip(), "flatpak", "") for x in sh(["flatpak", "list", "--columns=name"], 30).splitlines() if x.strip()]
    except Exception:
        pass
    return res


def _ext_name(mf, ext_dir):
    name = str(mf.get("name", ""))
    m = re.fullmatch(r"__MSG_(.+)__", name)
    if m:
        key = m.group(1).lower()
        for loc in (mf.get("default_locale", ""), "en", "en_US", "cs"):
            try:
                with open(os.path.join(ext_dir, "_locales", loc, "messages.json"), encoding="utf-8") as f:
                    msgs = {k.lower(): v for k, v in json.load(f).items()}
                if key in msgs:
                    return msgs[key].get("message", name)
            except Exception:
                continue
    return name


def browser_extensions():
    """[(prohlížeč, název, verze, [oprávnění])]"""
    roots = []
    if OS == "Windows":
        la = os.environ.get("LOCALAPPDATA", "")
        roots = [("Chrome", os.path.join(la, r"Google\Chrome\User Data")), ("Edge", os.path.join(la, r"Microsoft\Edge\User Data")),
                 ("Brave", os.path.join(la, r"BraveSoftware\Brave-Browser\User Data"))]
    elif OS == "Darwin":
        b = os.path.join(HOME, "Library/Application Support")
        roots = [("Chrome", b + "/Google/Chrome"), ("Edge", b + "/Microsoft Edge"), ("Brave", b + "/BraveSoftware/Brave-Browser")]
    else:
        c = os.path.join(HOME, ".config")
        roots = [("Chrome", c + "/google-chrome"), ("Chromium", c + "/chromium"), ("Edge", c + "/microsoft-edge"),
                 ("Brave", c + "/BraveSoftware/Brave-Browser")]
    res, seen = [], set()
    for br, root in roots:
        for mfp in sorted(glob.glob(os.path.join(root, "*", "Extensions", "*", "*", "manifest.json"))):
            ext_dir = os.path.dirname(mfp)
            eid = (br, mfp.split(os.sep)[-3])
            try:
                with open(mfp, encoding="utf-8-sig") as f:
                    mf = json.load(f)
            except Exception:
                continue
            perms = [p for p in (mf.get("permissions", []) + mf.get("host_permissions", [])) if isinstance(p, str)]
            res = [r for r in res if r[4] != eid] + [(br, _ext_name(mf, ext_dir)[:60], str(mf.get("version", "")), perms, eid)]
    return [(a, b, c, d) for a, b, c, d, _ in res]


def hosts_entries():
    p = os.path.join(os.environ.get("SystemRoot", "C:\\Windows"), r"System32\drivers\etc\hosts") if OS == "Windows" else "/etc/hosts"
    res = []
    try:
        with open(p, encoding="utf-8", errors="replace") as f:
            for ln in f:
                ln = ln.split("#")[0].strip()
                parts = ln.split()
                if len(parts) >= 2 and parts[0] not in ("127.0.0.1", "::1", "0.0.0.0", "127.0.1.1", "255.255.255.255", "fe80::1%lo0", "ff02::1", "ff02::2"):
                    res += [(parts[0], h) for h in parts[1:]]
    except OSError:
        pass
    return res


def proxy_settings():
    """-> [(popis, hodnota, lze_opravit)]"""
    res = []
    if OS == "Windows":
        try:
            import winreg
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
            def g(n):
                try:
                    return winreg.QueryValueEx(k, n)[0]
                except OSError:
                    return None
            if g("ProxyEnable") == 1 and g("ProxyServer"):
                res.append(("Systémový proxy server", str(g("ProxyServer")), True))
            if g("AutoConfigURL"):
                res.append(("Automatický proxy skript (PAC)", str(g("AutoConfigURL")), True))
        except Exception:
            pass
    else:
        for v in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy"):
            if os.environ.get(v):
                res.append((f"Proměnná prostředí {v}", os.environ[v], False))
        if OS == "Linux" and shutil.which("gsettings"):
            if "manual" in sh(["gsettings", "get", "org.gnome.system.proxy", "mode"], 5):
                res.append(("Proxy v nastavení GNOME", "manual", False))
    return res


def fix_proxy():
    if OS != "Windows":
        return False
    try:
        import winreg
        k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        try:
            winreg.DeleteValue(k, "AutoConfigURL")
        except OSError:
            pass
        return True
    except Exception:
        return False


def browser_startpages():
    """[(prohlížeč, popis, url)] z Preferences Chromium prohlížečů"""
    res = []
    roots = []
    if OS == "Windows":
        la = os.environ.get("LOCALAPPDATA", "")
        roots = [("Chrome", os.path.join(la, r"Google\Chrome\User Data")), ("Edge", os.path.join(la, r"Microsoft\Edge\User Data")),
                 ("Brave", os.path.join(la, r"BraveSoftware\Brave-Browser\User Data"))]
    elif OS == "Darwin":
        b = os.path.join(HOME, "Library/Application Support")
        roots = [("Chrome", b + "/Google/Chrome"), ("Edge", b + "/Microsoft Edge"), ("Brave", b + "/BraveSoftware/Brave-Browser")]
    else:
        c = os.path.join(HOME, ".config")
        roots = [("Chrome", c + "/google-chrome"), ("Chromium", c + "/chromium"), ("Edge", c + "/microsoft-edge"),
                 ("Brave", c + "/BraveSoftware/Brave-Browser")]
    for br, root in roots:
        for pf in glob.glob(os.path.join(root, "*", "Preferences")):
            try:
                with open(pf, encoding="utf-8") as f:
                    pr = json.load(f)
            except Exception:
                continue
            hp = pr.get("homepage")
            if isinstance(hp, str) and hp and not pr.get("homepage_is_newtabpage", True):
                res.append((br, "Domovská stránka", hp))
            s = pr.get("session", {})
            if s.get("restore_on_startup") == 4:
                for x in s.get("startup_urls", []):
                    res.append((br, "Při spuštění otevře", str(x)))
    return res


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
        try:
            self.vpn_shutdown()
        except Exception:
            pass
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
                 ("🧹", "Cleaner", self.page_clean), ("🌐", "Síť / IP", self.page_net), ("🕸", "Web Safer", self.page_web),
                 ("📶", "Wi-Fi sken", self.page_wifi), ("🔒", "InjectVPN", self.page_vpn),
                 ("⚙", "Nastavení", self.page_set)]
        for icon, name, builder in items:
            f = tk.Frame(self.content, bg=BG)
            self.pages[name] = f
            builder(f)
            row = tk.Frame(side, bg=SIDE, cursor="hand2")
            row.pack(fill="x", pady=1)
            bar = tk.Frame(row, width=4, bg=SIDE); bar.pack(side="left", fill="y")
            lbl = tk.Label(row, text=f"  {icon}   {name}", bg=SIDE, fg=DIM, font=(FN, 11), anchor="w", padx=12, pady=7)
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
        if name == "InjectVPN":
            self.vpn_reload()
        elif name == "Síť / IP":
            self.net_refresh()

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
    # ============================================================ WI-FI SKEN
    def page_wifi(self, p):
        self.heading(p, "📶  Wi-Fi sken", "Okolní sítě, zabezpečení tvé Wi-Fi a zařízení v domácí síti")
        self.wf_nets = []
        nb = ttk.Notebook(p); nb.pack(fill="both", expand=True)
        # --- okolní sítě
        t1 = tk.Frame(nb, bg=BG); nb.add(t1, text="  Okolní sítě  ")
        bar = tk.Frame(t1, bg=BG); bar.pack(fill="x", pady=8)
        btn(bar, "📡 Skenovat okolí", self.wifi_scan, "Acc.TButton").pack(side="left")
        self.lbl_wf = tk.Label(bar, text="Klikni na Skenovat okolí.", bg=BG, fg=DIM); self.lbl_wf.pack(side="left", padx=12)
        f, self.tv_wf = table(t1, (("s", "Síť (SSID)", 210), ("sig", "Signál", 110), ("ch", "Kanál", 60), ("sec", "Zabezpečení", 200),
                                   ("v", "Verdikt", 70), ("b", "BSSID", 150)), 8, "browse")
        for tg, col in (("bad", BAD), ("warn", WARN), ("ok", ACC)):
            self.tv_wf.tag_configure(tg, foreground=col)
        f.pack(fill="both", expand=True)
        self.wf_canvas = tk.Canvas(t1, height=120, bg=CARD, highlightthickness=1, highlightbackground=LINE)
        self.wf_canvas.pack(fill="x", pady=8)
        self.wf_canvas.bind("<Configure>", lambda e: self.draw_channels())
        self.wf_txt = textbox(t1, 5); self.wf_txt.pack(fill="x")
        # --- moje wifi
        t2 = tk.Frame(nb, bg=BG, padx=6, pady=10); nb.add(t2, text="  Moje Wi-Fi  ")
        btn(t2, "🔍 Zkontrolovat mou Wi-Fi", self.my_wifi, "Acc.TButton").pack(anchor="w")
        card = tk.Frame(t2, bg=CARD, highlightthickness=1, highlightbackground=LINE, padx=16, pady=12)
        card.pack(fill="x", pady=10)
        self.lbl_my1 = tk.Label(card, text="Síť: –", bg=CARD, fg=TXT, font=(FN, 12, "bold")); self.lbl_my1.pack(anchor="w")
        self.lbl_my2 = tk.Label(card, text="Zabezpečení: –", bg=CARD, fg=DIM); self.lbl_my2.pack(anchor="w")
        self.lbl_my3 = tk.Label(card, text="", bg=CARD, fg=ACC, font=(FN, 12, "bold")); self.lbl_my3.pack(anchor="w", pady=(6, 0))
        tk.Label(t2, text="Uložené Wi-Fi sítě v tomto počítači", bg=BG, fg=TXT, font=(FN, 11, "bold")).pack(anchor="w")
        f, self.tv_prof = table(t2, (("n", "Síť", 280), ("s", "Zabezpečení", 280), ("v", "Verdikt", 100)), 9, "browse")
        for tg, col in (("bad", BAD), ("warn", WARN), ("ok", ACC)):
            self.tv_prof.tag_configure(tg, foreground=col)
        f.pack(fill="both", expand=True, pady=6)
        tk.Label(t2, text="Tip: otevřenou nebo WEP síť z uložených odeber v nastavení systému a používej WPA2/WPA3.",
                 bg=BG, fg=DIM).pack(anchor="w")
        # --- zařízení v síti
        t3 = tk.Frame(nb, bg=BG); nb.add(t3, text="  Zařízení v síti  ")
        bar = tk.Frame(t3, bg=BG); bar.pack(fill="x", pady=8)
        btn(bar, "📡 Prohledat síť", self.lan_scan, "Acc.TButton").pack(side="left")
        btn(bar, "✔ Vybraná = známá", lambda: self.mark_known(False)).pack(side="left", padx=8)
        btn(bar, "✔ Všechna = známá", lambda: self.mark_known(True)).pack(side="left")
        self.lbl_lan = tk.Label(bar, text="Skenuje jen tvou vlastní domácí (privátní) síť.", bg=BG, fg=DIM)
        self.lbl_lan.pack(side="left", padx=12)
        f, self.tv_lan = table(t3, (("ip", "IP adresa", 160), ("mac", "MAC adresa", 200), ("st", "Stav", 130)), 12, "extended")
        self.tv_lan.tag_configure("new", foreground=WARN); self.tv_lan.tag_configure("ok", foreground=ACC)
        f.pack(fill="both", expand=True)
        self.lan_rows = []

    def wifi_scan(self):
        self.lbl_wf.config(text="Skenuji okolí… (několik sekund)")

        def work():
            nets, err = wifi_scan_nearby()
            self.post(self._wifi_done, nets, err)
        threading.Thread(target=work, daemon=True).start()

    def _wifi_done(self, nets, err):
        nets = sorted(nets, key=lambda n: -n["signal"])
        self.wf_nets = nets
        self.tv_wf.delete(*self.tv_wf.get_children())
        verd = {"ok": "OK", "střední": "Pozor", "vysoká": "Riziko"}
        for i, n in enumerate(nets):
            sev, _ = wifi_grade(n["sec"])
            tag = SEV_TAG.get(sev, "")
            self.tv_wf.insert("", "end", iid=str(i), tags=(tag,) if tag in ("bad", "warn", "ok") else (),
                              values=(("★ " if n.get("inuse") else "") + n["ssid"], f"{n['signal']} %  " + "▮" * (n["signal"] // 20),
                                      n["channel"] or "–", n["sec"] or "--", verd.get(sev, "?"), n["bssid"]))
        self.lbl_wf.config(text=err or f"Nalezeno přístupových bodů: {len(nets)}")
        res = analyze_nearby(nets)
        self.wf_txt.delete("1.0", "end")
        icons = {"bad": "⛔ ", "warn": "⚠ ", "ok": "✔ ", "info": "ℹ ", "dim": ""}
        for tag, msg in res:
            self.wf_txt.insert("end", icons.get(tag, "") + msg + "\n", tag)
        self.draw_channels()
        self.add_log(f"Wi-Fi sken: {len(nets)} přístupových bodů", "bad" if any(t == "bad" for t, _ in res) else "ok")
        if any(t == "bad" for t, _ in res):
            self.toast("⚠ V okolí jsou nezabezpečené Wi-Fi sítě", WARN)

    def draw_channels(self):
        c = self.wf_canvas
        c.delete("all")
        w = max(300, c.winfo_width())
        cnt = {ch: 0 for ch in range(1, 14)}
        mine = 0
        for n in self.wf_nets:
            if 1 <= n["channel"] <= 13:
                cnt[n["channel"]] += 1
                if n.get("inuse"):
                    mine = n["channel"]
        mx = max(1, max(cnt.values()))
        c.create_text(10, 10, anchor="w", text="Vytížení kanálů 2,4 GHz (počet sítí)", fill=DIM, font=(FN, 9))
        n5 = sum(1 for n in self.wf_nets if n["channel"] > 14)
        c.create_text(w - 10, 10, anchor="e", text=f"5 GHz: {n5} sítí", fill=DIM, font=(FN, 9))
        bw = (w - 40) / 13
        for i, ch in enumerate(range(1, 14)):
            x = 20 + i * bw
            hh = 62 * cnt[ch] / mx
            col = ACC if ch == mine else blend(CARD, ACC2, .75)
            c.create_rectangle(x + 5, 92 - hh, x + bw - 5, 92, fill=col, outline="")
            if cnt[ch]:
                c.create_text(x + bw / 2, 92 - hh - 8, text=str(cnt[ch]), fill=TXT, font=(FN, 8))
            c.create_text(x + bw / 2, 108, text=str(ch), fill=ACC if ch == mine else DIM, font=(FN, 9))

    def my_wifi(self):
        def work():
            cur = wifi_current()
            profs = []
            for n, s in wifi_profiles():
                sev, label = wifi_grade(s)
                profs.append((n, label, sev))
            self.post(self._my_done, cur, profs)
        threading.Thread(target=work, daemon=True).start()

    def _my_done(self, cur, profs):
        if cur is None:
            self.lbl_my1.config(text="Síť: – (nejsi připojen/a k Wi-Fi)")
            self.lbl_my2.config(text="Zabezpečení: –")
            self.lbl_my3.config(text="")
        else:
            sev, label = wifi_grade(cur["sec"])
            self.lbl_my1.config(text=f"Síť: {cur['ssid']}")
            self.lbl_my2.config(text=f"Zabezpečení: {label}")
            txt = {"ok": "✔ V pořádku", "střední": "⚠ Pozor - zastaralé zabezpečení", "vysoká": "⛔ Nebezpečné - použij VPN nebo se odpoj"}.get(sev, "ℹ Neznámé")
            self.lbl_my3.config(text=txt, fg=SEV_COL.get(sev, DIM))
        self.tv_prof.delete(*self.tv_prof.get_children())
        for i, (n, label, sev) in enumerate(profs):
            tag = SEV_TAG.get(sev, "")
            self.tv_prof.insert("", "end", iid=str(i), tags=(tag,) if tag in ("bad", "warn", "ok") else (),
                                values=(n, label, {"ok": "OK", "střední": "Pozor", "vysoká": "Riziko"}.get(sev, "?")))
        weak = sum(1 for _, _, s in profs if s in ("vysoká", "střední"))
        if weak:
            self.toast(f"⚠ Uložených slabě zabezpečených Wi-Fi: {weak}", WARN)

    def lan_scan(self):
        self.lbl_lan.config(text="Prohledávám tvou síť (10–20 s)…")

        def work():
            rows, err = lan_devices()
            self.post(self._lan_done, rows, err)
        threading.Thread(target=work, daemon=True).start()

    def _lan_done(self, rows, err):
        if err:
            self.lbl_lan.config(text=err)
            return
        known = load_known()
        self.lan_rows = rows
        self.tv_lan.delete(*self.tv_lan.get_children())
        unknown = 0
        for mac, ip in rows:
            k = mac in known
            unknown += 0 if k else 1
            self.tv_lan.insert("", "end", iid=mac, values=(ip, mac, "známé" if k else "NOVÉ"), tags=("ok" if k else "new",))
        note = "" if known else "  První spuštění: označ zařízení, která znáš."
        self.lbl_lan.config(text=f"V síti: {len(rows)} zařízení, neznámých: {unknown}.{note}")
        if known and unknown:
            self.toast(f"⚠ V síti je {unknown} neznámých zařízení", WARN)
            self.add_log(f"Wi-Fi: v síti je {unknown} neznámých zařízení", "warn")

    def mark_known(self, everything):
        macs = [m for m, _ in self.lan_rows] if everything else list(self.tv_lan.selection())
        if not macs:
            return
        known = load_known()
        ips = dict(self.lan_rows)
        for m in macs:
            known[m] = ips.get(m, "")
        save_known(known)
        self._lan_done(self.lan_rows, "")

    # ============================================================ INJECTVPN
    def page_vpn(self, p):
        self.heading(p, "🔒  InjectVPN", "Klient pro WireGuard a OpenVPN - potřebuješ vlastní server nebo konfiguraci od poskytovatele")
        self.vpn = {"state": "Odpojeno", "kind": "", "name": "", "since": 0.0, "iface": "", "proc": None, "ip": ""}
        top = tk.Frame(p, bg=CARD, highlightthickness=1, highlightbackground=LINE); top.pack(fill="x")
        self.vpn_dot = tk.Canvas(top, width=64, height=64, bg=CARD, highlightthickness=0)
        self.vpn_dot.pack(side="left", padx=16, pady=12)
        mid = tk.Frame(top, bg=CARD); mid.pack(side="left", fill="x", expand=True)
        self.lbl_vstate = tk.Label(mid, text="Odpojeno", bg=CARD, fg=BAD, font=(FN, 18, "bold")); self.lbl_vstate.pack(anchor="w")
        self.lbl_vinfo = tk.Label(mid, text="", bg=CARD, fg=DIM); self.lbl_vinfo.pack(anchor="w")
        self.lbl_vip = tk.Label(mid, text="Veřejná IP: neznámá", bg=CARD, fg=TXT); self.lbl_vip.pack(anchor="w")
        rt = tk.Frame(top, bg=CARD); rt.pack(side="right", padx=16)
        self.btn_vcon = btn(rt, "🔌 Připojit", self.vpn_connect, "Acc.TButton"); self.btn_vcon.pack(pady=2)
        self.btn_vdis = btn(rt, "⏏ Odpojit", self.vpn_disconnect, "Bad.TButton"); self.btn_vdis.pack(pady=2)
        self.lbl_vback = tk.Label(p, text="", bg=BG, fg=DIM, font=MONO); self.lbl_vback.pack(anchor="w", pady=(8, 2))
        f, self.tv_vpn = table(p, (("t", "Typ", 100), ("n", "Profil", 180), ("e", "Server", 280), ("m", "Provoz", 160)), 6, "browse")
        f.pack(fill="x")
        row = tk.Frame(p, bg=BG); row.pack(fill="x", pady=8)
        btn(row, "📥 Importovat (.conf / .ovpn)", self.vpn_import).pack(side="left")
        btn(row, "🧙 Nový WireGuard profil", self.vpn_wizard).pack(side="left", padx=8)
        btn(row, "🌐 Zjistit veřejnou IP", self.vpn_check_ip).pack(side="left")
        btn(row, "🗑 Smazat profil", self.vpn_delete).pack(side="left", padx=8)
        opt = tk.Frame(p, bg=BG); opt.pack(fill="x")
        for text, key in (("Odpojit VPN při zavření programu", "vpn_autodisc"),
                          ("Po připojení/odpojení zjistit veřejnou IP (dotaz na api.ipify.org)", "vpn_ipcheck")):
            r = tk.Frame(opt, bg=BG); r.pack(fill="x", pady=2)
            tk.Label(r, text=text, bg=BG, fg=TXT).pack(side="left")
            Toggle(r, self.cfg[key], lambda v, k=key: self.set_cfg(k, v)).pack(side="right")
        tk.Label(p, text="Log", bg=BG, fg=TXT, font=(FN, 11, "bold")).pack(anchor="w", pady=(6, 2))
        self.vpn_log = textbox(p, 7); self.vpn_log.pack(fill="both", expand=True)
        self.vpn_reload()
        self.vpn_tick()

    def vlog(self, msg, tag="dim"):
        self.vpn_log.insert("end", f"[{time.strftime('%H:%M:%S')}] {msg}\n", tag)
        self.vpn_log.see("end")

    def vpn_paint(self):
        st = self.vpn
        col = {"Odpojeno": BAD, "Připojuji…": WARN, "Připojeno": ACC}.get(st["state"], DIM)
        c = self.vpn_dot
        c.delete("all")
        c.create_oval(6, 6, 58, 58, fill=blend(CARD, col, .2), outline=col, width=3)
        c.create_text(32, 32, text="🔒" if st["state"] == "Připojeno" else "🔓", font=("Segoe UI Emoji", 18), fill=col)
        self.lbl_vstate.config(text=st["state"] + (f" · {st['name']}" if st["name"] and st["state"] != "Odpojeno" else ""), fg=col)
        busy = st["state"] != "Odpojeno"
        self.btn_vcon.config(state="disabled" if busy else "normal")
        self.btn_vdis.config(state="normal" if busy else "disabled")

    def vpn_reload(self):
        self.tv_vpn.delete(*self.tv_vpn.get_children())
        profs = vpn_profiles()
        for pr in profs:
            self.tv_vpn.insert("", "end", iid=f"{pr['kind']}:{pr['name']}",
                               values=("WireGuard" if pr["kind"] == "wg" else "OpenVPN", pr["name"], pr["endpoint"], pr["mode"]))
        wg, ov = wg_tool(), ovpn_tool()
        self.lbl_vback.config(text=f"WireGuard: {'nalezen' if wg else 'NENALEZEN'}  ·  OpenVPN: {'nalezen' if ov else 'NENALEZEN'}  ·  práva správce: {'ano' if is_admin() else 'ne'}")
        if self.vpn["state"] == "Odpojeno":
            for pr in profs:
                if pr["kind"] == "wg" and iface_up(pr["name"]):
                    self.vpn.update(state="Připojeno", kind="wg", name=pr["name"], iface=pr["name"], since=time.time())
                    self.vlog(f"Tunel „{pr['name']}“ už běží - převzato.", "info")
                    break
        self.vpn_paint()

    def _vpn_pick(self):
        sel = self.tv_vpn.selection()
        if not sel:
            messagebox.showinfo("InjectVPN", "Vyber profil v tabulce, nebo ho nejdřív importuj / vytvoř.")
            return None
        kind, name = sel[0].split(":", 1)
        path = next((pr["path"] for pr in vpn_profiles() if pr["kind"] == kind and pr["name"] == name), None)
        return (kind, name, path) if path else None

    def need_admin(self, what="VPN"):
        if OS == "Windows":
            if messagebox.askyesno("Potřebuji práva správce", f"{what} potřebuje práva správce.\nRestartovat program jako správce?"):
                self.relaunch_admin()
        else:
            messagebox.showinfo("Potřebuji práva správce",
                                f"{what} potřebuje práva správce.\nSpusť program přes:  sudo -E python3 {os.path.basename(sys.argv[0])}\n"
                                "(WireGuard jde i bez sudo, pokud je nainstalováno pkexec/polkit.)")

    def relaunch_admin(self):
        try:
            import ctypes
            params = f'"{os.path.abspath(sys.argv[0])}"'
            if ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1) > 32:
                self.on_close()
        except Exception as e:
            messagebox.showerror("Chyba", str(e))

    def vpn_connect(self):
        if self.vpn["state"] != "Odpojeno":
            self.toast("Nejdřív se odpoj", WARN); return
        pick = self._vpn_pick()
        if not pick:
            return
        kind, name, path = pick
        (self._connect_wg if kind == "wg" else self._connect_ovpn)(name, path)

    def _connect_wg(self, name, path):
        tool = wg_tool()
        if not tool:
            messagebox.showinfo("WireGuard není nainstalovaný", "Windows: wireguard.com/install\nLinux: sudo apt install wireguard\nmacOS: brew install wireguard-tools"); return
        if OS == "Windows":
            cmd = [tool, "/installtunnelservice", path] if is_admin() else None
        else:
            cmd = priv([tool, "up", path])
        if cmd is None:
            self.need_admin("WireGuard"); return
        self.vpn.update(state="Připojuji…", kind="wg", name=name, iface=name)
        self.vpn_paint()
        self.vlog(f"Připojuji WireGuard „{name}“…", "info")

        def work():
            rc, out = run(cmd, 60)
            if rc == 0 and psutil:
                for _ in range(25):
                    if iface_up(name):
                        break
                    time.sleep(0.4)
            ok = rc == 0 and (iface_up(name) or not psutil)
            self.post(self._wg_connected, ok, out)
        threading.Thread(target=work, daemon=True).start()

    def _wg_connected(self, ok, out):
        for ln in out.strip().splitlines()[-12:]:
            self.vlog(ln, "dim")
        if ok:
            self.vpn.update(state="Připojeno", since=time.time())
            self.vlog("✔ Připojeno", "ok")
            self.toast("🔒 InjectVPN připojeno", ACC)
            self.add_log(f"VPN připojeno: {self.vpn['name']}", "ok")
            if self.cfg.get("vpn_ipcheck"):
                self.vpn_check_ip()
        else:
            self.vpn.update(state="Odpojeno", name="", iface="")
            self.vlog("✖ Připojení se nepovedlo", "bad")
            hint = "\n\nWireGuard chce nástroj resolvconf (nebo odeber ze souboru řádek DNS)." if "resolvconf" in out else ""
            messagebox.showerror("Připojení se nepovedlo", out.strip()[-700:] + hint)
        self.vpn_paint()

    def _connect_ovpn(self, name, path):
        exe = ovpn_tool()
        if not exe:
            messagebox.showinfo("OpenVPN není nainstalovaný", "Windows: openvpn.net/community-downloads\nLinux: sudo apt install openvpn\nmacOS: brew install openvpn"); return
        if not is_admin():
            self.need_admin("OpenVPN"); return
        folder = os.path.dirname(path)
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError as e:
            messagebox.showerror("Chyba", str(e)); return
        cmd, authfile = [exe, "--config", path, "--verb", "3"], None
        if re.search(r"(?im)^\s*auth-user-pass\s*$", text):
            u = simpledialog.askstring("OpenVPN", "Uživatelské jméno:", parent=self)
            if u is None:
                return
            pw = simpledialog.askstring("OpenVPN", "Heslo:", parent=self, show="•")
            if pw is None:
                return
            authfile = os.path.join(folder, ".auth.tmp")
            write_secret(authfile, u + "\n" + pw + "\n")
            cmd += ["--auth-user-pass", authfile]
        self.vpn.update(state="Připojuji…", kind="ovpn", name=name, iface="")
        self.vpn_paint()
        self.vlog(f"Připojuji OpenVPN „{name}“…", "info")

        def work():
            try:
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
                                        cwd=folder, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except OSError as e:
                self.post(self._ovpn_exit, f"{e}", authfile); return
            self.vpn["proc"] = proc
            for line in proc.stdout:
                self.post(self._ovpn_line, line.rstrip(), authfile)
            self.post(self._ovpn_exit, f"kód {proc.wait()}", authfile)
        threading.Thread(target=work, daemon=True).start()

    def _rm_auth(self, authfile):
        if authfile:
            try:
                os.remove(authfile)
            except OSError:
                pass

    def _ovpn_line(self, line, authfile):
        self.vlog(line, "bad" if "AUTH_FAILED" in line or "ERROR" in line else "dim")
        m = re.search(r"TUN/TAP device (\S+) opened", line)
        if m:
            self.vpn["iface"] = m.group(1)
        if "Initialization Sequence Completed" in line:
            self._rm_auth(authfile)
            self.vpn.update(state="Připojeno", since=time.time())
            self.vlog("✔ Připojeno", "ok")
            self.toast("🔒 InjectVPN připojeno", ACC)
            self.add_log(f"VPN připojeno: {self.vpn['name']}", "ok")
            if self.cfg.get("vpn_ipcheck"):
                self.vpn_check_ip()
            self.vpn_paint()

    def _ovpn_exit(self, why, authfile):
        self._rm_auth(authfile)
        was = self.vpn["state"]
        self.vpn.update(state="Odpojeno", name="", iface="", proc=None)
        self.vlog(f"OpenVPN ukončeno ({why})", "warn" if was == "Připojeno" else "bad")
        if was == "Připojuji…":
            messagebox.showerror("Připojení se nepovedlo", "OpenVPN skončilo dřív, než se připojilo. Podrobnosti jsou v logu.")
        self.vpn_paint()
        if self.cfg.get("vpn_ipcheck"):
            self.vpn_check_ip()

    def _vpn_disc_cmd(self):
        st = self.vpn
        if st["kind"] == "wg":
            tool = wg_tool()
            if not tool:
                return None
            if OS == "Windows":
                return [tool, "/uninstalltunnelservice", st["name"]] if is_admin() else None
            return priv([tool, "down", os.path.join(VPN_DIR, st["name"] + ".conf")])
        return None

    def vpn_disconnect(self):
        st = self.vpn
        if st["state"] == "Odpojeno":
            return
        if st["kind"] == "ovpn":
            pr = st.get("proc")
            if pr and pr.poll() is None:
                pr.terminate()
                threading.Timer(6, lambda: pr.poll() is None and pr.kill()).start()
            self.vlog("Odpojuji…", "info")
            return
        cmd = self._vpn_disc_cmd()
        if cmd is None:
            self.need_admin("WireGuard"); return
        self.vlog("Odpojuji…", "info")

        def work():
            rc, out = run(cmd, 40)
            self.post(self._wg_disconnected, rc == 0, out)
        threading.Thread(target=work, daemon=True).start()

    def _wg_disconnected(self, ok, out):
        for ln in out.strip().splitlines()[-8:]:
            self.vlog(ln, "dim")
        if ok:
            self.vpn.update(state="Odpojeno", name="", iface="")
            self.vlog("Odpojeno", "warn")
            self.toast("🔓 InjectVPN odpojeno", WARN)
            self.add_log("VPN odpojeno", "warn")
            if self.cfg.get("vpn_ipcheck"):
                self.vpn_check_ip()
        else:
            self.vlog("✖ Odpojení se nepovedlo", "bad")
            messagebox.showerror("Odpojení se nepovedlo", out.strip()[-600:])
        self.vpn_paint()

    def vpn_shutdown(self):
        st = getattr(self, "vpn", None)
        if not st or st["state"] == "Odpojeno" or not self.cfg.get("vpn_autodisc"):
            return
        if st["kind"] == "ovpn" and st.get("proc") and st["proc"].poll() is None:
            st["proc"].terminate()
        else:
            cmd = self._vpn_disc_cmd()
            if cmd:
                run(cmd, 20)

    def vpn_tick(self):
        st = self.vpn
        if st["state"] == "Připojeno":
            if st["kind"] == "wg" and psutil and not iface_up(st["iface"]):
                self.vlog("Tunel zmizel - jsi odpojen/a.", "warn")
                st.update(state="Odpojeno", name="", iface="")
            else:
                el = int(time.time() - st["since"])
                info = f"Doba: {el // 3600:02d}:{el % 3600 // 60:02d}:{el % 60:02d}"
                if psutil and st["iface"]:
                    try:
                        io = psutil.net_io_counters(pernic=True).get(st["iface"])
                        if io:
                            info += f"   ↓ {human(io.bytes_recv)}   ↑ {human(io.bytes_sent)}"
                    except Exception:
                        pass
                self.lbl_vinfo.config(text=info)
        else:
            self.lbl_vinfo.config(text="Vyber profil a klikni na Připojit." if st["state"] == "Odpojeno" else "Navazuji spojení…")
        self.vpn_paint()
        self.after(2000, self.vpn_tick)

    def vpn_check_ip(self):
        self.lbl_vip.config(text="Veřejná IP: zjišťuji…")
        threading.Thread(target=lambda: self.post(self._vpn_ip, fetch_ip()), daemon=True).start()

    def _vpn_ip(self, ip):
        self.vpn["ip"] = ip
        self.lbl_vip.config(text="Veřejná IP: " + (ip or "nepodařilo se zjistit (jsi online?)"))
        if ip:
            self.vlog(f"Veřejná IP: {ip}", "info")

    def vpn_import(self):
        paths = filedialog.askopenfilenames(title="Vyber VPN profil(y)", filetypes=[("VPN profily", "*.conf *.ovpn"), ("Vše", "*.*")])
        for pth in paths:
            ok, msg, _ = import_vpn_profile(pth)
            self.vlog(msg, "ok" if ok else "bad")
            if not ok:
                messagebox.showerror("Import", msg)
        self.vpn_reload()

    def vpn_delete(self):
        pick = self._vpn_pick()
        if not pick:
            return
        kind, name, path = pick
        if self.vpn["state"] != "Odpojeno" and self.vpn["name"] == name:
            self.toast("Nejdřív se odpoj", WARN); return
        if not messagebox.askyesno("Smazat profil", f"Smazat profil „{name}“ včetně uložených klíčů?"):
            return
        try:
            if kind == "wg":
                os.remove(path)
            else:
                shutil.rmtree(os.path.dirname(path))
        except OSError as e:
            messagebox.showerror("Chyba", str(e))
        self.vlog(f"Profil „{name}“ smazán", "warn")
        self.vpn_reload()

    def vpn_wizard(self):
        win = tk.Toplevel(self)
        win.title("Nový WireGuard profil"); win.configure(bg=BG); win.transient(self); win.grab_set()
        fields = [("name", "Název profilu", "moje-vpn"), ("addr", "Adresa klienta v tunelu (přidělená na serveru)", "10.8.0.2/32"),
                  ("dns", "DNS (volitelné)", "1.1.1.1"), ("srvpub", "Veřejný klíč serveru", ""),
                  ("endp", "Endpoint serveru (host:port)", "vpn.example.com:51820"),
                  ("allowed", "AllowedIPs (0.0.0.0/0, ::/0 = celý provoz)", "0.0.0.0/0, ::/0"), ("psk", "Preshared key (volitelné)", "")]
        ent = {}
        for i, (k, lab, dflt) in enumerate(fields):
            tk.Label(win, text=lab, bg=BG, fg=TXT).grid(row=i, column=0, sticky="w", padx=14, pady=5)
            e = ttk.Entry(win, width=50); e.insert(0, dflt); e.grid(row=i, column=1, padx=14); ent[k] = e
        tk.Label(win, text="Soukromý klíč klienta se vygeneruje sám a zůstane jen v tomto počítači.\nVeřejný klíč klienta pak přidáš na svůj WireGuard server.",
                 bg=BG, fg=DIM, justify="left").grid(row=len(fields), column=0, columnspan=2, padx=14, pady=8, sticky="w")

        def create():
            v = {k: e.get().strip() for k, e in ent.items()}

            def bad(msg):
                messagebox.showerror("Neplatný údaj", msg, parent=win)
            try:
                ipaddress.ip_interface(v["addr"].split(",")[0].strip())
                for d in filter(None, (x.strip() for x in v["dns"].split(","))):
                    ipaddress.ip_address(d)
                for a in v["allowed"].split(","):
                    ipaddress.ip_network(a.strip(), strict=False)
            except ValueError as e:
                bad(f"Adresa / DNS / AllowedIPs: {e}"); return
            if not b64key_ok(v["srvpub"]):
                bad("Veřejný klíč serveru musí být 44 znaků (base64)."); return
            if v["psk"] and not b64key_ok(v["psk"]):
                bad("Preshared key není platný."); return
            m = re.fullmatch(r"(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+):(\d{1,5})", v["endp"])
            if not m or not 1 <= int(m.group(2)) <= 65535:
                bad("Endpoint musí být ve tvaru host:port."); return
            name = safe_name(v["name"])
            priv_k, pub_k = wg_keypair()
            write_secret(os.path.join(VPN_DIR, name + ".conf"),
                         build_wg_conf(priv_k, v["addr"], v["dns"], v["srvpub"], v["endp"], v["allowed"], v["psk"]))
            self.clipboard_clear(); self.clipboard_append(pub_k)
            messagebox.showinfo("Profil vytvořen",
                                f"Profil „{name}“ je uložen.\n\nVeřejný klíč klienta (už je ve schránce):\n{pub_k}\n\n"
                                f"Na serveru přidej:\n[Peer]\nPublicKey = {pub_k}\nAllowedIPs = {v['addr']}", parent=win)
            win.destroy()
            self.vlog(f"Vytvořen WireGuard profil „{name}“", "ok")
            self.vpn_reload()
        row = tk.Frame(win, bg=BG); row.grid(row=len(fields) + 1, column=0, columnspan=2, pady=12)
        btn(row, "Vytvořit profil", create, "Acc.TButton").pack(side="left", padx=6)
        btn(row, "Zrušit", win.destroy).pack(side="left")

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


    # ============================================================ SÍŤ / IP
    def page_net(self, p):
        self.heading(p, "🌐  Síť a IP", "Stav připojení, tvoje IP adresa a to, jestli ji skrývá VPN")
        self.net_busy, self.net_pub_ip, self._net_prev = False, "", None
        self.net_banner = tk.Label(p, text="● Zjišťuji…", bg=CARD, fg=DIM, font=(FN, 14, "bold"), anchor="w", padx=18, pady=14,
                                   highlightthickness=1, highlightbackground=LINE)
        self.net_banner.pack(fill="x")
        self.net_msg = tk.Label(p, text="", bg=BG, fg=DIM, anchor="w", justify="left", wraplength=900, font=(FN, 10))
        self.net_msg.pack(fill="x", pady=(6, 0))
        bar = tk.Frame(p, bg=BG); bar.pack(fill="x", pady=8)
        btn(bar, "🔄 Obnovit", self.net_refresh, "Acc.TButton").pack(side="left")
        btn(bar, "📋 Kopírovat veřejnou IP", self.net_copy).pack(side="left", padx=8)
        btn(bar, "🔒 Otevřít InjectVPN", lambda: self.show("InjectVPN")).pack(side="left")
        grid = tk.Frame(p, bg=CARD, highlightthickness=1, highlightbackground=LINE, padx=16, pady=12)
        grid.pack(fill="x")
        self.net_lbl = {}
        for i, (k, t) in enumerate((("pub", "Veřejná IP"), ("geo", "Poloha"), ("isp", "Poskytovatel"), ("loc", "Lokální IP"),
                                    ("gw", "Brána (router)"), ("dns", "DNS servery"), ("wifi", "Wi-Fi"), ("prot", "Ochrana IP"))):
            tk.Label(grid, text=t, bg=CARD, fg=DIM, font=(FN, 10), anchor="w", width=16).grid(row=i, column=0, sticky="w", pady=3)
            lb = tk.Label(grid, text="–", bg=CARD, fg=TXT, font=("Consolas", 11), anchor="w")
            lb.grid(row=i, column=1, sticky="w")
            self.net_lbl[k] = lb
        tk.Label(p, text="Síťová rozhraní", bg=BG, fg=TXT, font=(FN, 11, "bold")).pack(anchor="w", pady=(12, 2))
        f, self.tv_if = table(p, (("n", "Rozhraní", 220), ("ip", "IPv4", 150), ("mac", "MAC", 170), ("st", "Stav", 90), ("sp", "Rychlost", 110)), 6, "browse")
        self.tv_if.tag_configure("vpn", foreground=ACC)
        f.pack(fill="both", expand=True, pady=4)
        self.after(20000, self.net_auto)

    def net_auto(self):
        if self.cur == "Síť / IP":
            self.net_refresh()
        self.after(20000, self.net_auto)

    def net_refresh(self):
        if self.net_busy:
            return
        self.net_busy = True
        self.net_banner.config(text="● Zjišťuji…", fg=DIM)

        def work():
            d = {"online": net_online(), "loc": local_ip() or "", "gw": default_gateway(), "dns": dns_servers(),
                 "ifs": net_interfaces(), "vpn": vpn_ifaces(), "wifi": None, "pub": {}}
            try:
                d["wifi"] = wifi_current()
            except Exception:
                pass
            if d["online"]:
                d["pub"] = public_info()
            self.post(self._net_done, d)
        threading.Thread(target=work, daemon=True).start()

    def _net_done(self, d):
        self.net_busy = False
        L, on, vpn, pub = self.net_lbl, d["online"], d["vpn"], d["pub"]
        ip = pub.get("ip", "")
        self.net_pub_ip = ip
        wf = d["wifi"]
        if on:
            self.net_banner.config(text="● Online" + (f"   ·   Wi-Fi: {wf['ssid']}" if wf else ""), fg=ACC)
            self.net_msg.config(text="")
        else:
            self.net_banner.config(text="● Offline – nejsi připojen/a k síti", fg=BAD)
            self.net_msg.config(text="Bez sítě dál funguje skenování souborů, Cleaner, Wi-Fi sken a místní kontrola adres ve Web Saferu. "
                                     "Zjištění veřejné IP, online kontrola webů a VPN potřebují připojení.")
        if self._net_prev is not None and self._net_prev != on:
            self.add_log("Síť: připojeno" if on else "Síť: odpojeno", "ok" if on else "warn")
        self._net_prev = on
        L["pub"].config(text=ip or ("nepodařilo se zjistit" if on else "–"))
        L["geo"].config(text=", ".join(x for x in (pub.get("city"), pub.get("country")) if x) or "–")
        L["isp"].config(text=pub.get("isp") or "–")
        L["loc"].config(text=d["loc"] or "–")
        L["gw"].config(text=d["gw"] or "–")
        L["dns"].config(text=", ".join(d["dns"]) or "–")
        L["wifi"].config(text=(wf["ssid"] + (f"  ({wf['sec']})" if wf.get("sec") else "")) if wf else "nepřipojeno k Wi-Fi")
        if ip and not vpn and ip != self.cfg.get("real_ip"):
            self.cfg["real_ip"] = ip                       # skutečná IP = ta, kterou vidíme bez VPN
            save_cfg(self.cfg)
        real = self.cfg.get("real_ip", "")
        if not on:
            txt, col = "–", DIM
        elif not ip:
            txt, col = "❔ Veřejnou IP se nepodařilo zjistit (služba není dostupná) – ochranu nelze vyhodnotit", DIM
        elif vpn and ip and real and ip != real:
            txt, col = f"🔒 SKRYTÁ – provoz jde přes VPN ({', '.join(vpn)}), tvoje původní IP není vidět", ACC
        elif vpn and ip and real and ip == real:
            txt, col = f"⚠ VPN rozhraní ({', '.join(vpn)}) běží, ale veřejná IP je pořád tvoje původní – možný únik", WARN
        elif vpn:
            txt, col = f"🔒 VPN rozhraní běží ({', '.join(vpn)})", ACC
        else:
            txt, col = "🔓 NECHRÁNĚNÁ – weby vidí tvou skutečnou IP. Zapni InjectVPN.", WARN
        L["prot"].config(text=txt, fg=col)
        self.tv_if.delete(*self.tv_if.get_children())
        for n, ip4, mac, up, sp in d["ifs"]:
            self.tv_if.insert("", "end", tags=("vpn",) if n in vpn else (),
                              values=(n + ("  🔒" if n in vpn else ""), ip4, mac or "–", "zapnuto" if up else "vypnuto", f"{sp} Mb/s" if sp else "–"))

    def net_copy(self):
        if self.net_pub_ip:
            self.clipboard_clear(); self.clipboard_append(self.net_pub_ip)
            self.toast("📋 Veřejná IP zkopírována", ACC2)
        else:
            self.toast("Veřejná IP není známa (jsi offline?)", WARN)

    # ============================================================ WEB SAFER
    def page_web(self, p):
        self.heading(p, "🕸  Web Safer", "Vlož adresu stránky – antivirus zjistí, jestli je bezpečná, podezřelá nebo nebezpečná")
        self.web_busy = False
        row = tk.Frame(p, bg=BG); row.pack(fill="x", pady=4)
        self.ent_web = ttk.Entry(row, font=(FN, 12))
        self.ent_web.pack(side="left", fill="x", expand=True, ipady=4)
        self.ent_web.bind("<Return>", lambda e: self.web_run())
        btn(row, "🛡 Zkontrolovat", self.web_run, "Acc.TButton").pack(side="left", padx=(8, 0))
        btn(row, "📋 Vložit", self.web_paste).pack(side="left", padx=6)
        opt = tk.Frame(p, bg=BG); opt.pack(fill="x", pady=(2, 6))
        self.var_webfile = tk.BooleanVar(value=True)
        tk.Checkbutton(opt, text="Pokud adresa vede na soubor, stáhnout ho (do izolované složky) a naskenovat antivirem", variable=self.var_webfile,
                       bg=BG, fg=TXT, selectcolor=CARD, activebackground=BG, activeforeground=TXT).pack(side="left")
        tk.Label(opt, text="   Test: secure.eicar.org/eicar.com.txt", bg=BG, fg=DIM, font=("Consolas", 9)).pack(side="left")
        self.web_banner = tk.Label(p, text="Zadej adresu a klikni na Zkontrolovat.", bg=CARD, fg=DIM, font=(FN, 16, "bold"), anchor="w",
                                   padx=18, pady=16, highlightthickness=1, highlightbackground=LINE)
        self.web_banner.pack(fill="x")
        self.web_pb = ttk.Progressbar(p, mode="indeterminate")
        self.lbl_web_st = tk.Label(p, text="", bg=BG, fg=DIM, anchor="w")
        self.lbl_web_st.pack(fill="x", pady=(4, 0))
        self.web_txt = textbox(p, 11); self.web_txt.pack(fill="x", pady=6)
        bl = tk.Frame(p, bg=BG); bl.pack(fill="x")
        self.lbl_wdb = tk.Label(bl, text="", bg=BG, fg=DIM, anchor="w", font=(FN, 9))
        self.lbl_wdb.pack(side="left")
        btn(bl, "🔄 Aktualizovat blocklisty", self.web_update).pack(side="right")
        tk.Label(p, text="Poslední kontroly (dvojklik = znovu)", bg=BG, fg=TXT, font=(FN, 11, "bold")).pack(anchor="w", pady=(8, 2))
        f, self.tv_wh = table(p, (("t", "Čas", 130), ("u", "Adresa", 470), ("v", "Verdikt", 110), ("s", "Skóre", 60)), 5, "browse")
        for tg, col in (("bad", BAD), ("warn", WARN), ("ok", ACC)):
            self.tv_wh.tag_configure(tg, foreground=col)
        f.pack(fill="both", expand=True)
        self.tv_wh.bind("<Double-1>", self.web_again)
        for h in reversed(self.cfg.get("web_hist", [])[-30:]):
            self.tv_wh.insert("", "end", values=(h["t"], h["u"], h["v"], h["s"]), tags=(self._web_tag(h["v"]),))
        self.web_dblabel()
        self.after(5000, self.web_autoupdate)

    @staticmethod
    def _web_tag(v):
        return {V_WBAD: "bad", V_WSUS: "warn", V_WOK: "ok"}.get(v, "")

    def web_dblabel(self):
        m = self.cfg.get("web_meta")
        if m and os.path.isfile(WEBDB):
            c = m.get("counts", {})
            self.lbl_wdb.config(text=f"Blocklisty: {c.get('phish_domains', 0) + c.get('phish_urls', 0):,} phishingových adres, "
                                     f"{c.get('bad_hosts', 0):,} škodlivých/reklamních domén · aktualizováno {m.get('updated', '?')}")
        else:
            self.lbl_wdb.config(text="Blocklisty zatím nejsou stažené – klikni na Aktualizovat (kontrola funguje i bez nich, ale je slabší).")

    def web_paste(self):
        try:
            self.ent_web.delete(0, "end"); self.ent_web.insert(0, self.clipboard_get().strip())
        except tk.TclError:
            pass

    def web_again(self, _e=None):
        s = self.tv_wh.selection()
        if s:
            self.ent_web.delete(0, "end"); self.ent_web.insert(0, self.tv_wh.item(s[0], "values")[1])
            self.web_run()

    def web_run(self):
        raw = self.ent_web.get().strip()
        if not raw:
            self.toast("Vlož adresu stránky", WARN)
            return
        if self.web_busy:
            return
        self.web_busy = True
        self.web_banner.config(text="⏳  Kontroluji…", fg=DIM)
        self.web_txt.delete("1.0", "end")
        self.web_pb.pack(fill="x", before=self.lbl_web_st); self.web_pb.start(12)
        want = self.var_webfile.get()

        def work():
            try:
                online = net_online()
                res = web_check(raw, self.engine, self.cfg, online, want, lambda m: self.post(self.lbl_web_st.config, {"text": m}))
            except Exception as e:
                res = {"input": raw, "url": raw, "score": 0, "verdict": "Chyba", "findings": [("bad", f"Neočekávaná chyba: {e}")], "online": False}
            self.post(self._web_done, res)
        threading.Thread(target=work, daemon=True).start()

    def _web_done(self, res):
        self.web_busy = False
        self.web_pb.stop(); self.web_pb.pack_forget()
        self.lbl_web_st.config(text="")
        v = res["verdict"]
        col, ico = {V_WOK: (ACC, "✅"), V_WSUS: (WARN, "⚠"), V_WBAD: (BAD, "⛔")}.get(v, (DIM, "❔"))
        shown = res.get("url") or res["input"]
        self.web_banner.config(text=f"{ico}  {v}   ·   {shown[:70]}", fg=col)
        icons = {"bad": "⛔ ", "warn": "⚠ ", "ok": "✔ ", "info": "ℹ "}
        for tag, msg in sorted(res["findings"], key=lambda x: {"bad": 0, "warn": 1, "ok": 2, "info": 3}.get(x[0], 4)):
            self.web_txt.insert("end", icons.get(tag, "") + msg + "\n", tag)
        if v == V_WOK:
            self.web_txt.insert("end", "\nŽádný nástroj nezaručí 100 %. Kontrola nenašla nic nebezpečného, ale u přihlašování a plateb buď i tak opatrný/á.\n", "dim")
        h = {"t": time.strftime("%d.%m. %H:%M"), "u": shown, "v": v, "s": res["score"]}
        self.cfg.setdefault("web_hist", []).append(h)
        self.cfg["web_hist"] = self.cfg["web_hist"][-50:]
        save_cfg(self.cfg)
        self.tv_wh.insert("", 0, values=(h["t"], h["u"], v, h["s"]), tags=(self._web_tag(v),))
        self.add_log(f"Web Safer: {shown[:60]} → {v}", {V_WBAD: "bad", V_WSUS: "warn"}.get(v, "ok"))
        if v == V_WBAD:
            self.toast("⛔ Tato stránka je NEBEZPEČNÁ", BAD)

    def web_update(self, quiet=False):
        if getattr(self, "web_upd", False):
            return
        self.web_upd = True
        self.lbl_wdb.config(text="Stahuji blocklisty… (může to chvíli trvat)")

        def work():
            if not net_online():
                self.post(self._web_upd_done, None, ["Nejsi připojen/a k síti."], quiet)
                return
            meta, errs = web_db_update(lambda m: self.post(self.lbl_wdb.config, {"text": m}))
            self.post(self._web_upd_done, meta, errs, quiet)
        threading.Thread(target=work, daemon=True).start()

    def _web_upd_done(self, meta, errs, quiet):
        self.web_upd = False
        if meta:
            self.cfg["web_meta"] = meta; save_cfg(self.cfg)
            if not quiet:
                self.toast("🔄 Blocklisty aktualizovány" + (f" (část zdrojů selhala: {len(errs)})" if errs else ""), ACC)
            self.add_log("Web Safer: blocklisty aktualizovány", "ok")
        elif not quiet:
            self.toast("Aktualizace se nepovedla: " + (errs[0][:80] if errs else "?"), WARN)
        self.web_dblabel()

    def web_autoupdate(self):
        try:
            old = (not os.path.isfile(WEBDB)) or time.time() - os.path.getmtime(WEBDB) > 3 * 86400
        except OSError:
            old = True
        if old:
            self.web_update(quiet=True)

    # ============================================================ CLEANER
    def page_clean(self, p):
        self.heading(p, "🧹  Cleaner", "Nevyžádané soubory, adware, podezřelá rozšíření a změněná nastavení prohlížeče (styl AdwCleaner)")
        self.cl_rows, self.cl_busy = {}, False
        bar = tk.Frame(p, bg=BG); bar.pack(fill="x", pady=6)
        btn(bar, "🔍 Prohledat počítač", self.cl_scan, "Acc.TButton").pack(side="left")
        btn(bar, "🧹 Vyčistit vybrané", self.cl_clean, "Bad.TButton").pack(side="left", padx=8)
        btn(bar, "☑ Vybrat všechny soubory", self.cl_select_junk).pack(side="left")
        btn(bar, "💾 Uložit protokol", self.cl_export).pack(side="left", padx=8)
        self.cl_pb = ttk.Progressbar(p, mode="indeterminate")
        self.lbl_cl = tk.Label(p, text="Klikni na Prohledat počítač. Nic se nemaže, dokud to sám nepotvrdíš.", bg=BG, fg=DIM, anchor="w")
        self.lbl_cl.pack(fill="x", pady=(0, 6))
        f, self.tv_cl = table(p, (("c", "Kategorie", 140), ("n", "Položka", 330), ("d", "Detail", 400), ("s", "Velikost", 90)), 15, "extended")
        for tg, col in (("bad", BAD), ("warn", WARN), ("ok", ACC), ("info", DIM)):
            self.tv_cl.tag_configure(tg, foreground=col)
        f.pack(fill="both", expand=True)
        tk.Label(p, text="Smazat lze jen nevyžádané soubory (cache, dočasné soubory, koš) a opravit proxy. Adware, rozšíření a hosts jen hlásím – "
                         "odinstalaci programů (Windows) potvrdíš zvlášť. Před čištěním zavři prohlížeče.", bg=BG, fg=DIM, wraplength=900, justify="left").pack(anchor="w", pady=6)

    def cl_scan(self):
        if self.cl_busy:
            return
        self.cl_busy = True
        self.tv_cl.delete(*self.tv_cl.get_children()); self.cl_rows = {}
        self.cl_pb.pack(fill="x", before=self.lbl_cl); self.cl_pb.start(12)

        def st(m):
            self.post(self.lbl_cl.config, {"text": m})

        def work():
            rows = []
            st("Hledám nevyžádané soubory…")
            for t in clean_targets():
                if t["kind"] == "recycle":
                    rows.append({"c": t["cat"], "n": t["label"], "d": "Vysypání koše", "size": 0, "kind": "recycle", "tag": "ok", "data": t})
                    continue
                size, cnt = dir_stats(t["paths"], t["age"], t["own"])
                if cnt:
                    rows.append({"c": t["cat"], "n": t["label"], "d": f"{cnt:,} souborů", "size": size, "kind": "junk", "tag": "ok", "data": t})
            st("Kontroluji nainstalované programy…")
            for name, pub, un in installed_programs():
                if PUP_RX.search(name + " " + pub):
                    rows.append({"c": "Adware / PUP", "n": name[:60], "d": "Potenciálně nechtěný program" + (f" · {pub}" if pub else ""),
                                 "size": 0, "kind": "pup", "tag": "bad", "data": (name, un)})
            st("Kontroluji rozšíření prohlížečů…")
            exts = browser_extensions()
            for br, name, ver, perms in exts:
                if PUP_RX.search(name):
                    rows.append({"c": "Rozšíření", "n": f"{br}: {name}", "d": "Podezřelé rozšíření – odstraň ho v nastavení prohlížeče", "size": 0, "kind": "ext", "tag": "bad", "data": None})
                else:
                    hosts = any(x in perms for x in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*"))
                    sens = sorted(set(perms) & SENSITIVE_PERMS)
                    if hosts and len(sens) >= 3:
                        rows.append({"c": "Rozšíření", "n": f"{br}: {name}", "d": "Široká oprávnění: " + ", ".join(sens[:4]), "size": 0, "kind": "ext", "tag": "info", "data": None})
            st("Kontroluji domovskou stránku, proxy a hosts…")
            for br, what, url in browser_startpages():
                bad = bool(HIJACK_RX.search(url))
                rows.append({"c": "Prohlížeč", "n": f"{br}: {what}", "d": url[:80] + ("  ← podezřelé (únos vyhledávání)" if bad else ""), "size": 0,
                             "kind": "start", "tag": "bad" if bad else "info", "data": None})
            for what, val, fix in proxy_settings():
                rows.append({"c": "Nastavení", "n": what, "d": val[:80], "size": 0, "kind": "proxy" if fix else "info", "tag": "warn", "data": None})
            for ip, hst in hosts_entries()[:40]:
                pop = any(x in hst.lower() for x in POPULAR_HOSTS)
                rows.append({"c": "Soubor hosts", "n": f"{hst} → {ip}", "d": "Přesměrování známého webu jinam – možný únos" if pop else "Vlastní záznam", "size": 0,
                             "kind": "hosts", "tag": "bad" if pop else "info", "data": None})
            self.post(self._cl_done, rows, len(exts))
        threading.Thread(target=work, daemon=True).start()

    def _cl_done(self, rows, n_ext):
        self.cl_busy = False
        self.cl_pb.stop(); self.cl_pb.pack_forget()
        total = 0
        for i, r in enumerate(rows):
            iid = str(i)
            self.cl_rows[iid] = r
            total += r["size"]
            self.tv_cl.insert("", "end", iid=iid, tags=(r["tag"],), values=(r["c"], r["n"], r["d"], fmt_size(r["size"]) if r["size"] else "–"))
        warns = sum(1 for r in rows if r["tag"] in ("bad", "warn"))
        last, self.cl_last = getattr(self, "cl_last", ""), ""
        self.lbl_cl.config(text=(last + " · " if last else "") + f"Zbývá ke smazání {human(total)} · upozornění: {warns} · zkontrolováno rozšíření: {n_ext}")
        self.cl_select_junk()
        self.add_log(f"Cleaner: {human(total)} ke smazání, {warns} upozornění", "warn" if warns else "ok")

    def cl_select_junk(self):
        self.tv_cl.selection_set([i for i, r in self.cl_rows.items() if r["kind"] in ("junk", "recycle")])

    def cl_clean(self):
        sel = [self.cl_rows[i] for i in self.tv_cl.selection() if i in self.cl_rows]
        junk = [r for r in sel if r["kind"] in ("junk", "recycle")]
        proxy = [r for r in sel if r["kind"] == "proxy"]
        pups = [r for r in sel if r["kind"] == "pup"]
        other = [r for r in sel if r["kind"] in ("ext", "start", "hosts", "info")]
        if not (junk or proxy or pups):
            self.toast("Vyber položky ke smazání" + (" (u rozšíření/hosts jen hlásím)" if other else ""), WARN)
            return
        if self.cl_busy:
            return
        size = sum(r["size"] for r in junk)
        if not (junk or proxy):
            self._cl_uninstall(pups)
            return
        msg = []
        if junk:
            msg.append(f"• trvale smazat nevyžádané soubory ({len(junk)} položek, cca {human(size)})")
        if proxy:
            msg.append("• vypnout proxy nastavení v systému")
        if not messagebox.askyesno("Cleaner", "Opravdu provést?\n\n" + "\n".join(msg) + "\n\nSoubory se mažou natrvalo.", parent=self):
            return
        self.cl_busy = True
        self.cl_pb.pack(fill="x", before=self.lbl_cl); self.cl_pb.start(12)

        def work():
            freed = n = failed = 0
            for r in junk:
                self.post(self.lbl_cl.config, {"text": "Čistím: " + r["n"]})
                if r["kind"] == "recycle":
                    empty_recycle_bin()
                else:
                    t = r["data"]
                    a, b, c = clean_paths(t["paths"], t["age"], t["own"])
                    freed += a; n += b; failed += c
            fixed = fix_proxy() if proxy else None
            self.post(self._cl_cleaned, freed, n, failed, fixed, pups)
        threading.Thread(target=work, daemon=True).start()

    def _cl_cleaned(self, freed, n, failed, fixed, pups):
        self.cl_busy = False
        self.cl_pb.stop(); self.cl_pb.pack_forget()
        txt = f"Uvolněno {human(freed)} ({n:,} souborů)" + (f", {failed} používaných souborů přeskočeno" if failed else "")
        if fixed is not None:
            txt += " · proxy " + ("vypnuto" if fixed else "se nepodařilo vypnout")
        self.lbl_cl.config(text="Hotovo: " + txt)
        self.cl_last = "✔ " + txt
        self.toast("🧹 " + txt, ACC)
        self.add_log("Cleaner: " + txt, "ok")
        self.add_event("Cleaner", "Čištění", "–", txt)
        if pups:
            self._cl_uninstall(pups)
        self.cl_scan()

    def _cl_uninstall(self, pups):
        if OS != "Windows":
            messagebox.showinfo("Cleaner", "Nalezený adware odinstaluj ve správci aplikací svého systému:\n\n" +
                                "\n".join("• " + r["data"][0] for r in pups), parent=self)
            return
        for r in pups:
            name, un = r["data"]
            if not un:
                messagebox.showinfo("Cleaner", f"„{name}“ nemá odinstalační příkaz – odinstaluj ho v Nastavení → Aplikace.", parent=self)
                continue
            if messagebox.askyesno("Cleaner", f"Spustit odinstalaci programu:\n\n{name}\n\nOtevře se jeho odinstalátor.", parent=self):
                try:
                    subprocess.Popen(un, shell=True)
                    self.add_log(f"Cleaner: spuštěna odinstalace {name}", "warn")
                except OSError as e:
                    messagebox.showerror("Cleaner", str(e), parent=self)

    def cl_export(self):
        if not self.cl_rows:
            self.toast("Nejdřív prohledej počítač", WARN)
            return
        path = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="injektorx_cleaner_" + time.strftime("%Y%m%d_%H%M") + ".txt", parent=self)
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write("injektorX Cleaner – protokol " + time.strftime("%Y-%m-%d %H:%M") + "\n\n")
                for r in self.cl_rows.values():
                    f.write(f"[{r['c']}] {r['n']} | {r['d']} | {fmt_size(r['size']) if r['size'] else '-'}\n")
            self.toast("💾 Protokol uložen", ACC)


if __name__ == "__main__":
    App().mainloop()
