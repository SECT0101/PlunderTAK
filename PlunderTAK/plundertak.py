#!/usr/bin/env python3
# PlunderTAK - the Hak5 Plunder Bug on TAK. Runs on the computer the Plunder Bug is plugged into
# (Linux / Raspberry Pi, Windows, macOS). Finds the bug by its MAC (00:13:37), mutes it the way Hak5's
# plunderbug scripts do, listens to the tapped wire and reports to TAK: new devices, DHCP host names,
# rogue DHCP servers, ARP spoofing, the switch and port (LLDP / CDP), tap link lost, bug unplugged.
# Optional active scan (unmutes for the scan, then mutes again). GeoChat, alerts, web console.
# Standard library only (Python 3.8+). Use only on networks you own or are authorized to monitor.
import base64, binascii, calendar, ctypes, ctypes.util, hashlib, hmac, ipaddress, json, math, os, random, re
import select, shutil, socket, ssl, struct, subprocess, sys, threading, time, traceback, uuid, zipfile, io
import urllib.request, urllib.error, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ptcrypto as ttcrypto
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from xml.sax.saxutils import escape as _xesc

VERSION = "1.0.1"
PRODUCT = "PlunderTAK"
IS_WIN = os.name == "nt"
IS_MAC = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")
IS_ANDROID = IS_LINUX and (sys.platform == "android" or os.path.exists("/system/build.prop"))   # rooted phone, Termux
OS_NAME = "Windows" if IS_WIN else ("macOS" if IS_MAC else ("Android" if IS_ANDROID else "Linux"))
APP = os.path.dirname(os.path.abspath(__file__))
BASE = os.environ.get("PT_BASE", os.path.join(APP, "data"))
CERTS = os.path.join(BASE, "certs")
LOGS = os.path.join(BASE, "logs")
QUEUE = os.path.join(BASE, "queue.jsonl")
BASELINES = os.path.join(BASE, "baselines")
SITES = os.path.join(BASE, "sites.txt")
STATEF = os.path.join(BASE, "state.json")
CFG_FILE = os.path.join(BASE, "plundertak.cfg")
LOOT = os.path.join(BASE, "loot")
NO_MUTE = os.environ.get("PT_NO_MUTE") == "1"      # test mode: log the mute commands instead of running them
SUB = {"creationflags": 0x08000000} if IS_WIN else {}   # CREATE_NO_WINDOW: no console flashes on Windows


# ---- DNS: the Hub's C library (musl) can fail a lookup that asks for IPv4 and IPv6 at once
# ("[Errno -5] Name has no usable address") while an IPv4-only lookup works - that is why ping works.
# Fall back to IPv4 only, then IPv6 only, then the system's nslookup. Covers TAK, enrollment and urllib.
_getaddrinfo = socket.getaddrinfo
DNS_CACHE = {}


def _nslookup(host):
    try:
        out = subprocess.run(["nslookup", host], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             timeout=10, **SUB).stdout.decode("utf-8", "replace")
    except Exception:
        return []
    ips, after_name = [], False
    for line in out.splitlines():
        if line.strip().lower().startswith("name:"):
            after_name = True
            continue
        m = re.search(r"Address(?:es)?(?:\s+\d+)?:\s*([0-9.]+)\s*$", line)
        if after_name and m:
            ips.append(m.group(1))
    return ips


def _gai(host, port, family=0, type=0, proto=0, flags=0):
    try:
        res = _getaddrinfo(host, port, family, type, proto, flags)
        if host:
            DNS_CACHE[host] = "system"
        return res
    except socket.gaierror as first:
        if not host or family not in (0, socket.AF_UNSPEC):
            raise
        for fam, how in ((socket.AF_INET, "IPv4 only"), (socket.AF_INET6, "IPv6 only")):
            try:
                res = _getaddrinfo(host, port, fam, type, proto, flags)
                DNS_CACHE[host] = how
                return res
            except socket.gaierror:
                pass
        ips = _nslookup(host)
        if ips:
            DNS_CACHE[host] = "nslookup %s" % ips[0]
            return _getaddrinfo(ips[0], port, socket.AF_INET, type, proto, flags | socket.AI_NUMERICHOST)
        DNS_CACHE[host] = "failed: %s" % first
        raise



# ----------------------------------------------------------------------------------------------
# settings (data/plundertak.cfg, "KEY: value", one per line; edited in the web console)
# ----------------------------------------------------------------------------------------------
DEFAULTS = [
    ("# TAK Server", None),
    ("TAK_HOST", "takserver.example.com"),
    ("TAK_PROTO", "tls"),            # tls (8089, client cert) | tcp (8087/8088) | udp (send only)
    ("TAK_PORT", "8089"),
    ("TAK_VERIFY_HOST", "0"),        # 1 = check the server name against its certificate
    ("CLIENT_PASSWORD", "atakatak"), # client certificate (.p12) password - TAK default atakatak
    ("CA_PASSWORD", "atakatak"),     # truststore / CA (.p12) password - can differ from the client one
    ("API_PORT", "8443"),
    ("ENROLL_PORT", "8446"),
    ("CERT_WARN_DAYS", "30"),        # warn this many days before the client certificate expires
    ("# Identity", None),
    ("CALLSIGN", "PLUNDER-1"),
    ("UID", ""),                     # blank = made once from this computer
    ("TEAM", "Cyan"),
    ("ROLE", "Team Member"),
    ("COT_TYPE", "a-f-G-E-S"),       # a-f-G-E-S sensor | a-f-G-I facility | a-f-G-U-C team member (team color) | custom
    ("SA_INTERVAL", "30"),           # seconds between position/status reports
    ("# Location", None),
    ("LOC_MODE", "auto"),            # primary source: auto | gps | atak | site | manual | ip (then the rest, in that order)
    ("GPS_SOURCE", "auto"),          # auto | windows (Windows location) | android (rooted phone) | gpsd | serial | off
    ("GPS_DEVICE", "auto"),          # serial GPS: auto | COM3 | /dev/ttyACM0 | /dev/cu.usbmodem1101
    ("GPS_BAUD", "9600"),
    ("GPS_MAX_AGE", "30"),           # seconds a GPS fix stays usable
    ("MY_ATAK", ""),                 # your ATAK callsign, for "anchor to my ATAK"
    ("ANCHOR_MAX_AGE", "1800"),      # seconds your ATAK position stays usable
    ("SITE", ""),
    ("MANUAL_LAT", ""),
    ("MANUAL_LON", ""),
    ("IPGEO", "1"),
    ("IPGEO_URL", "https://ipinfo.io/json"),
    ("# Plunder Bug", None),
    ("BUG_IFACE", "auto"),           # auto = the network adapter whose MAC starts with BUG_MAC_PREFIX
    ("BUG_MAC_PREFIX", "00:13:37"),
    ("MUTE", "1"),                   # 1 = quiet: this computer never sends on the tapped wire (Hak5 mute)
    ("UNMUTE_ON_EXIT", "0"),         # 1 = give the bug its network back when PlunderTAK stops
    ("# Network watch (the tapped wire)", None),
    ("WATCH", "1"),
    ("WATCH_SUBNET", ""),            # blank = learned from DHCP / ARP, or e.g. 192.168.1.0/24
    ("GATEWAY", ""),                 # blank = learned from DHCP (router option), or the gateway's IP
    ("AUTO_BASELINE", "1"),          # 1 = devices seen in the first BASELINE_LEARN seconds of a new network are its baseline
    ("BASELINE_LEARN", "300"),
    ("NEW_DEVICE_DELAY", "20"),      # seconds to wait for an IP / host name before a new-device alert
    ("ARP_WATCH", "1"),              # gateway MAC changes, one MAC claiming the gateway and other IPs, ARP floods
    ("ARP_FLOOD", "50"),             # ARP replies from one MAC in 10 seconds that count as a flood
    ("DHCP_WATCH", "1"),             # rogue DHCP server (offers from a server that is not the known one)
    ("DHCP_KNOWN", ""),              # comma list of allowed DHCP server IPs (blank = learn the first)
    ("SWITCH_WATCH", "1"),           # switch name and port from LLDP / CDP; alert when it changes
    ("LINK_WATCH", "1"),             # bug unplugged / back, and no traffic on the tap for LINK_QUIET seconds
    ("LINK_QUIET", "120"),
    ("MISSING_AFTER", "1800"),       # seconds a watched device can be silent before "Device missing"
    ("UPLINK_WATCH", "1"),           # TAK link lost for longer than UPLINK_GRACE
    ("UPLINK_GRACE", "120"),
    ("# Active scan (unmutes the bug while it runs)", None),
    ("ACTIVE_SCAN", "0"),            # 1 = allow active scans (web console, "scan" chat command, SCAN_INTERVAL)
    ("SCAN_INTERVAL", "0"),          # minutes between automatic scans, 0 = only when asked
    ("SCAN_PORTS", "0"),             # 0 = find hosts only; a number = nmap top ports per host (e.g. 100)
    ("SCAN_RATE", "50"),             # nmap --max-rate
    ("SCAN_WAIT_IP", "30"),          # seconds to wait for an address on the bug after unmuting
    ("# Alerts", None),
    ("ALERTS_ON", "new_device,missing,arp,dhcp,switch,link,mute,uplink,cert"),  # alert types that are raised
    ("ALERT_MARKER", "1"),           # alert markers on the map
    ("MARKER_MIN_LEVEL", "warning"), # info | warning | critical - lowest level that gets a map marker
    ("ALERT_CHAT", "1"),             # alert line to All Chat Rooms
    ("CHAT_MIN_LEVEL", "info"),      # lowest level that goes to chat
    ("QUIET_HOURS", ""),             # e.g. 22-06: no chat lines then (still logged + marked)
    ("QUIET_CRITICAL", "1"),         # 1 = critical alerts still go out in quiet hours
    ("ALERT_TO", ""),                # blank = everyone, or a callsign for a direct chat instead
    ("ALERT_STALE_HOURS", "12"),
    ("# Privacy", None),
    ("ID_MAC", "show"),              # MAC addresses in TAK chat, markers and survey: show | partial | hide
    ("# Map", None),
    ("MAP_SOURCE", "usgs_topo"),     # usgs_topo | usgs_imagery | usgs_hybrid | osm (osm: live only, never bulk-saved)
    ("TILE_CACHE_MB", "500"),        # map tile cache limit
    ("TILE_MAX_DOWNLOAD", "20000"),  # most tiles one "Save this area" may fetch
    ("# Console", None),
    ("CHAT_COMMANDS", "1"),          # answer "status", "where", "alerts", "scan", "help" sent to this callsign
    ("CHAT_COMMANDS_FROM", ""),      # blank = anyone on the server, or a comma list of callsigns
    ("WEB", "1"),
    ("WEB_PORT", "8484"),
    ("WEB_BIND", "0.0.0.0"),         # every interface, so it is reachable by hostname or IP
    ("WEB_TLS", "0"),
    ("WEB_PASS_HASH", ""),
]
CFG = {}
CFG_LOCK = threading.Lock()

CFG = {}
CFG_LOCK = threading.Lock()


def cfg_load():
    vals = {k: v for k, v in DEFAULTS if v is not None}
    if os.path.exists(CFG_FILE):
        for line in open(CFG_FILE, encoding="utf-8", errors="replace"):
            if ":" in line and not line.lstrip().startswith("#"):
                k, v = line.split(":", 1)
                vals[k.strip()] = v.strip()
    with CFG_LOCK:
        CFG.clear()
        CFG.update(vals)
    cfg_write()


def cfg_write():
    out = ["# PlunderTAK settings - KEY: value. Changed in the web console or in this file (stop PlunderTAK first)."]
    known = set()
    with CFG_LOCK:
        for k, v in DEFAULTS:
            if v is None:
                out.append("")
                out.append(k)
            else:
                out.append("%s: %s" % (k, CFG.get(k, v)))
                known.add(k)
        extra = [k for k in CFG if k not in known]
        if extra:
            out.append("")
            out.append("# Other")
            out += ["%s: %s" % (k, CFG[k]) for k in extra]
    tmp = "%s.%d.%d.tmp" % (CFG_FILE, os.getpid(), threading.get_ident())
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(out) + "\n")
    os.replace(tmp, CFG_FILE)


def cfg(k, default=""):
    with CFG_LOCK:
        return CFG.get(k, default)


def cfgi(k, default=0):
    try:
        return int(float(cfg(k, default)))
    except (TypeError, ValueError):
        return default


def cfgb(k):
    return cfg(k, "0").strip().lower() in ("1", "yes", "true", "on")


def cfg_set(changes):
    with CFG_LOCK:
        for k, v in changes.items():
            CFG[k] = str(v).replace("\n", " ").strip()
    cfg_write()


LOGQ = []
LOG_LOCK = threading.Lock()


def log(msg, level="info"):
    line = "%s [%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), level, msg)
    with LOG_LOCK:
        LOGQ.append(line)
        del LOGQ[:-400]
        try:
            with open(os.path.join(LOGS, "plundertak.log"), "a") as fh:
                fh.write(line + "\n")
            p = os.path.join(LOGS, "plundertak.log")
            if os.path.getsize(p) > 512 * 1024:
                os.replace(p, p + ".1")
        except OSError:
            pass
    print(line, flush=True)
def sh_quote(s):
    if re.match(r"^[A-Za-z0-9_./:@,+=-]+$", s):
        return s
    return "'" + s.replace("'", "'\\''") + "'"


def run(cmd, timeout=10):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, **SUB)
        return p.stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def have(prog):
    return shutil.which(prog) is not None


def notify(level, msg):
    """No device notifications on a computer: important lines go to the console window and the log."""
    log(msg, {"error": "error", "warning": "warning"}.get(level, "info"))


# ----------------------------------------------------------------------------------------------
# shared state
# ----------------------------------------------------------------------------------------------
S = {
    "started": time.time(),
    "tak": {"state": "starting", "since": time.time(), "error": "", "tx": 0, "rx": 0, "last_rx": 0},
    "pos": {"lat": None, "lon": None, "ce": 9999999, "hae": 0, "src": "none", "time": 0},
    "gps": {"source": "", "device": "", "fix": False, "sats": 0, "time": 0, "lat": None, "lon": None, "error": ""},
    "contacts": {},       # uid -> {callsign, lat, lon, type, team, time, how}
    "chat": [],           # {time, dir, from, to, room, text, id}
    "alerts": [],         # {id, time, kind, level, title, detail}
    "bug": {"state": "looking", "iface": "", "mac": "", "muted": None, "mode": "quiet", "error": "", "since": time.time()},
    "tap": {"frames": 0, "bytes": 0, "last": 0, "rate": 0.0, "capture": "", "error": "", "started": 0},
    "net": {},            # subnet, gateway, dhcp servers, baseline
    "switch": {},         # LLDP / CDP: name, port, vlan, mgmt ip
    "hosts": {},          # mac -> {ip, ips, name, first, last, known, frames, vendor, ports}
    "scan": {"running": False, "last": 0, "result": ""},
    "status": {},
    "unread": 0,          # chat messages in since the Chat tab was last open
}
SL = threading.RLock()


def save_state():
    try:
        with SL:
            keep = {"pos": S["pos"], "alerts": S["alerts"][-200:], "chat": S["chat"][-300:], "unread": S["unread"],
                    "dhcp_known": S["net"].get("dhcp_known", []), "switch": S["switch"]}
        tmp = "%s.%d.%d.tmp" % (STATEF, os.getpid(), threading.get_ident())
        with open(tmp, "w") as fh:
            json.dump(keep, fh)
        os.replace(tmp, STATEF)
    except Exception as e:
        log("state save failed: %s" % e, "warning")


def load_state():
    try:
        d = json.load(open(STATEF))
        with SL:
            if d.get("pos", {}).get("lat") is not None:
                S["pos"] = d["pos"]
                S["pos"]["src"] = "last known"
            S["alerts"] = d.get("alerts", [])
            S["chat"] = d.get("chat", [])
            S["unread"] = int(d.get("unread", 0))
            S["net"]["dhcp_known"] = d.get("dhcp_known", [])
            S["switch"] = d.get("switch", {}) or {}
            if S["switch"]:
                S["switch"]["stale"] = True
    except Exception:
        pass


def idm(mac):
    """A MAC address as it may go out to TAK (ID_MAC = show | partial | hide). Local files keep the full one."""
    mode = cfg("ID_MAC", "show").lower()
    if not mac or mode == "show":
        return mac
    if mode == "partial":
        return mac[:8] + ":xx:xx:xx"
    return "(MAC hidden)"


def my_uid():
    u = cfg("UID")
    if not u:
        node = uuid.getnode()
        u = "PlunderTAK-%s" % ("%012x" % node)[-8:]
        cfg_set({"UID": u})
    return u


def sa_event():
    p = S["pos"]
    uid = my_uid()
    remarks = status_text()
    interval = max(10, cfgi("SA_INTERVAL", 30))
    return (ev_open(uid, cfg("COT_TYPE", "a-f-G-E-S"), interval * 3 + 30, "m-g" if p["src"] == "gps" else "h-e")
            + point_xml(p["lat"], p["lon"], p["ce"], p.get("hae", 0))
            + "<detail>"
            + '<contact callsign="%s" endpoint="*:-1:stcp"/>' % x(cfg("CALLSIGN"))
            + '<__group name="%s" role="%s"/>' % (x(team_name(cfg("TEAM"))), x(cfg("ROLE")))
            + '<takv device="Hak5 Plunder Bug" platform="%s" os="%s" version="%s"/>' % (PRODUCT, x(OS_NAME), VERSION)
            + '<precisionlocation geopointsrc="%s" altsrc="%s"/>' % (("GPS", "GPS") if p["src"] == "gps" else ("USER", "???"))
            + '<uid Droid="%s"/>' % x(cfg("CALLSIGN"))
            + "<remarks>%s</remarks>" % x(remarks)
            + "</detail></event>")

def x(v):
    return _xesc(str(v), {'"': "&quot;"})


def iso(t=None):
    t = time.time() if t is None else t
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%03dZ" % int((t % 1) * 1000)



def point_xml(lat, lon, ce=9999999, hae=0):
    if lat is None:
        lat, lon, ce = 0.0, 0.0, 9999999
    return '<point lat="%.7f" lon="%.7f" hae="%s" ce="%s" le="9999999"/>' % (lat, lon, hae or 0, int(ce))


def ev_open(uid, ctype, stale_s, how="h-e", t=None):
    t = time.time() if t is None else t
    return '<event version="2.0" uid="%s" type="%s" how="%s" time="%s" start="%s" stale="%s">' % (
        x(uid), x(ctype), how, iso(t), iso(t), iso(t + stale_s))



def chat_event(text, to_cs=None, to_uid=None):
    uid = my_uid()
    cs = cfg("CALLSIGN")
    mid = str(uuid.uuid4())
    if to_uid:
        room, rid = to_cs, to_uid
    else:
        room, rid = "All Chat Rooms", "All Chat Rooms"
    p = S["pos"]
    dest = '<marti><dest callsign="%s"/></marti>' % x(to_cs) if to_uid else ""
    return (ev_open("GeoChat.%s.%s.%s" % (uid, rid, mid), "b-t-f", 86400, "h-g-i-g-o")
            + point_xml(p["lat"], p["lon"], p["ce"])
            + "<detail>"
            + '<__chat parent="RootContactGroup" groupOwner="false" messageId="%s" chatroom="%s" id="%s" senderCallsign="%s">'
            % (mid, x(room), x(rid), x(cs))
            + '<chatgrp uid0="%s" uid1="%s" id="%s"/></__chat>' % (x(uid), x(rid), x(rid))
            + '<link uid="%s" type="%s" relation="p-p"/>' % (x(uid), x(cfg("COT_TYPE")))
            + '<remarks source="BAO.F.ATAK.%s" to="%s" time="%s">%s</remarks>' % (x(uid), x(rid), iso(), x(text))
            + dest + "</detail></event>"), mid, room


def marker_event(uid, ctype, title, remarks, lat, lon, ce, stale_s):
    return (ev_open(uid, ctype, stale_s, "h-e") + point_xml(lat, lon, ce)
            + "<detail>"
            + '<contact callsign="%s"/>' % x(title)
            + '<link uid="%s" production_time="%s" type="%s" parent_callsign="%s" relation="p-p"/>'
            % (x(my_uid()), iso(), x(cfg("COT_TYPE")), x(cfg("CALLSIGN")))
            + '<archive/><usericon iconsetpath="COT_MAPPING_2525B/%s/%s"/>' % (ctype[:3], ctype)
            + "<remarks>%s</remarks></detail></event>" % x(remarks))


ATTR_RE = re.compile(r'([A-Za-z_:][-\w:.]*)\s*=\s*"([^"]*)"|([A-Za-z_:][-\w:.]*)\s*=\s*\'([^\']*)\'')


def attrs(tag):
    out = {}
    for m in ATTR_RE.finditer(tag):
        if m.group(1):
            out[m.group(1)] = xml_unesc(m.group(2))
        else:
            out[m.group(3)] = xml_unesc(m.group(4))
    return out


def xml_unesc(v):
    return (v.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'")
            .replace("&#10;", "\n").replace("&amp;", "&"))


def tag(ev, name):
    m = re.search(r"<%s\b([^>]*?)/?>" % re.escape(name), ev)
    return attrs(m.group(1)) if m else None


def parse_time(s):
    try:
        base, _, frac = s.rstrip("Z").partition(".")
        return calendar.timegm(time.strptime(base, "%Y-%m-%dT%H:%M:%S")) + float("0." + (re.sub(r"\D", "", frac) or "0"))
    except Exception:
        return time.time()
def write_secret(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


def b64_cert(v):
    """Server/file value -> clean base64 DER of one certificate (strips PEM headers, whitespace, escapes)."""
    v = re.sub(r"-----[A-Z0-9 ]+-----", "", str(v)).replace("\\n", "").replace("\\r", "")
    v = re.sub(r"[^A-Za-z0-9+/=]", "", v)
    der = base64.b64decode(v + "=" * (-len(v) % 4))
    if not der or der[0] != 0x30:
        raise ValueError("not a certificate")
    return base64.b64encode(der).decode()


def cert_pem(v):
    b = b64_cert(v)
    return "-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n" % "\n".join(b[i:i + 64] for i in range(0, len(b), 64))


def pem_summary(path):
    """What is in a PEM file, without showing it: e.g. 'CERTIFICATE x1, RSA PRIVATE KEY x1'."""
    try:
        text = open(path, errors="replace").read()
    except OSError:
        return "missing"
    kinds = re.findall(r"-----BEGIN ([A-Z0-9 ]+)-----", text)
    if not kinds:
        return "no PEM blocks (%d bytes)" % len(text)
    out = []
    for k in sorted(set(kinds)):
        out.append("%s x%d" % (k, kinds.count(k)))
    if text.count("-----BEGIN") != text.count("-----END"):
        out.append("UNBALANCED begin/end")
    return ", ".join(out)


def save_cert_files(client=None, ca=None, why=""):
    """Check new client / CA PEM text loads in TLS before using it; keep the old files in certs/backup/."""
    tmp = {}
    try:
        for kind, text in (("client", client), ("ca", ca)):
            if text is None:
                continue
            t = os.path.join(CERTS, ".new-%s.pem" % kind)
            write_secret(t, text)
            tmp[kind] = t
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if "client" in tmp:
            try:
                ctx.load_cert_chain(tmp["client"])
            except (ssl.SSLError, OSError) as e:
                raise RuntimeError("the new client certificate does not load (%s; %s) - your old certificates are unchanged"
                                   % (e, pem_summary(tmp["client"])))
        if "ca" in tmp:
            try:
                ctx.load_verify_locations(tmp["ca"])
            except (ssl.SSLError, OSError) as e:
                raise RuntimeError("the new truststore does not load (%s; %s) - your old certificates are unchanged"
                                   % (e, pem_summary(tmp["ca"])))
        stamp = time.strftime("%Y%m%d-%H%M%S")
        for kind, t in tmp.items():
            cur = os.path.join(CERTS, kind + ".pem")
            if os.path.exists(cur):
                bdir = os.path.join(CERTS, "backup", stamp)
                os.makedirs(bdir, exist_ok=True)
                os.replace(cur, os.path.join(bdir, kind + ".pem"))
            os.replace(t, cur)
        if tmp:
            log("certificates updated (%s)%s" % (", ".join(sorted(tmp)), (" - " + why) if why else ""))
            threading.Thread(target=cert_check, daemon=True).start()
    finally:
        for t in tmp.values():
            if os.path.exists(t):
                os.unlink(t)


def restore_certs():
    bdir = os.path.join(CERTS, "backup")
    snaps = sorted(os.listdir(bdir)) if os.path.isdir(bdir) else []
    if not snaps:
        raise RuntimeError("no earlier certificates saved")
    last = os.path.join(bdir, snaps[-1])
    for kind in ("client", "ca"):
        f = os.path.join(last, kind + ".pem")
        if os.path.exists(f):
            os.replace(f, os.path.join(CERTS, kind + ".pem"))
    shutil.rmtree(last, ignore_errors=True)
    TAK.reconnect()
    return "restored the certificates from %s" % snaps[-1]


def p12_to_pem(p12, out, passwords, nokeys=False):
    """Convert a .p12 to PEM with the built-in reader (no openssl needed); openssl is only a fallback.
    passwords: one password or a list to try in order. Client: out gets leaf cert + key (+ CA certs go
    to ca.pem if there is none). CA: out gets every certificate."""
    if isinstance(passwords, str):
        passwords = [passwords]
    tried, errors = [], []
    data = open(p12, "rb").read()
    for pw in passwords:
        if pw is None or pw in tried:
            continue
        tried.append(pw)
        try:
            key, certs = ttcrypto.read_p12(data, pw)
        except ValueError as e:
            errors.append(str(e))
            if "wrong password" in str(e) or "padding" in str(e):
                continue
            break                                  # unsupported format: try openssl below
        kind_out = "ca" if os.path.basename(out).startswith("ca") else "client"
        if nokeys:
            if not certs:
                raise RuntimeError("%s has no certificates" % os.path.basename(p12))
            save_cert_files(**{kind_out: "".join(certs)}, why=os.path.basename(p12))
            return pw
        if not key:
            raise RuntimeError("%s has no private key - is it the truststore instead of the client cert?" % os.path.basename(p12))
        leaf, rest = ttcrypto.split_chain(key, certs)
        if not leaf:
            raise RuntimeError("%s: no certificate matches its private key" % os.path.basename(p12))
        ca = os.path.join(os.path.dirname(out), "ca.pem")
        save_cert_files(client=leaf + key, ca=("".join(rest) if rest and not os.path.exists(ca) else None),
                        why=os.path.basename(p12))
        return pw
    if have("openssl") and errors and not any("wrong password" in e for e in errors):
        for pw in tried:
            for legacy in (["-legacy"], []):
                p = subprocess.run(["openssl", "pkcs12"] + legacy + ["-in", p12, "-out", out, "-passin", "pass:" + pw]
                                   + (["-nokeys"] if nokeys else ["-nodes"]), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
                if p.returncode == 0 and os.path.getsize(out) > 0:
                    os.chmod(out, 0o600)
                    return pw
    if any("wrong password" in e or "padding" in e for e in errors):
        raise RuntimeError("wrong password for %s - type its password in Setup (client and truststore passwords are separate)"
                           % os.path.basename(p12))
    raise RuntimeError("could not read %s: %s" % (os.path.basename(p12), "; ".join(errors) or "unknown format"))


def pref(xmltext, key):
    m = re.search(r'<entry[^>]*key="%s"[^>]*>([^<]*)</entry>' % re.escape(key), xmltext)
    return xml_unesc(m.group(1).strip()) if m else ""


def import_package(path, client_pw=None, ca_pw=None):
    """ATAK connection data package -> server settings + certs/client.pem + certs/ca.pem."""
    z = zipfile.ZipFile(path)
    names = z.namelist()
    prefs = [n for n in names if n.lower().endswith(".pref")]
    if not prefs:
        raise RuntimeError("no .pref file in %s - is it an ATAK connection package?" % os.path.basename(path))
    text = "\n".join(z.read(n).decode("utf-8", "replace") for n in prefs)
    conn = pref(text, "connectString0")
    parts = conn.split(":")
    if len(parts) < 2:
        raise RuntimeError("no TAK Server (connectString0) in the package")
    changes = {"TAK_HOST": parts[0], "TAK_PORT": parts[1],
               "TAK_PROTO": {"ssl": "tls", "tcp": "tcp", "udp": "udp"}.get((parts[2] if len(parts) > 2 else "ssl").lower(), "tls")}
    by_base = {os.path.basename(n): n for n in names if n.lower().endswith(".p12")}
    for kind, key, pwkey in (("client", "certificateLocation", "clientPassword"), ("ca", "caLocation", "caPassword")):
        base = os.path.basename(pref(text, key))
        src = by_base.get(base)
        if not src:
            continue
        tmp = os.path.join(CERTS, ".%s.p12" % kind)
        with open(tmp, "wb") as fh:
            fh.write(z.read(src))
        try:
            typed = client_pw if kind == "client" else ca_pw
            setting = "CLIENT_PASSWORD" if kind == "client" else "CA_PASSWORD"
            used = p12_to_pem(tmp, os.path.join(CERTS, kind + ".pem"),
                              [typed, pref(text, pwkey), cfg(setting), "atakatak"], nokeys=(kind == "ca"))
            changes[setting] = used
        finally:
            os.unlink(tmp)
    cfg_set(changes)
    log("imported connection package %s -> %s:%s (%s)" % (os.path.basename(path), changes["TAK_HOST"],
                                                         changes["TAK_PORT"], changes["TAK_PROTO"]))
    done = os.path.join(CERTS, "imported")
    os.makedirs(done, exist_ok=True)
    os.replace(path, os.path.join(done, os.path.basename(path)))
    return changes


def cert_kind(name):
    return "ca" if re.search(r"trust|(^|[^a-z])ca([^a-z]|$)|root", name, re.I) else "client"


def scan_certs():
    """Pick up a connection package or .p12 files dropped in certs/."""
    try:
        for n in sorted(os.listdir(CERTS)):
            p = os.path.join(CERTS, n)
            if n.lower().endswith(".zip"):
                try:
                    import_package(p)
                    notify("info", "Imported TAK connection package %s" % n)
                    TAK.reconnect()
                except Exception as e:
                    log("package %s: %s" % (n, e), "error")
                    notify("error", "Connection package %s: %s" % (n, e))
                    os.replace(p, p + ".failed")
            elif n.lower().endswith(".p12"):
                kind = cert_kind(n)
                try:
                    p12_to_pem(p, os.path.join(CERTS, kind + ".pem"),
                               [cfg("CLIENT_PASSWORD" if kind == "client" else "CA_PASSWORD"), "atakatak"], nokeys=(kind == "ca"))
                    os.makedirs(os.path.join(CERTS, "imported"), exist_ok=True)
                    os.replace(p, os.path.join(CERTS, "imported", n))
                    log("converted %s -> %s.pem" % (n, kind))
                    TAK.reconnect()
                except Exception as e:
                    log(str(e), "error")
                    os.replace(p, p + ".failed")
    except FileNotFoundError:
        pass


def enroll(user, password):
    """TAK Server certificate enrollment (port 8446). Key and CSR are made in Python - no openssl needed."""
    if not user or not password:
        raise RuntimeError("enter your TAK Server username and password")
    host, port = cfg("TAK_HOST"), cfgi("ENROLL_PORT", 8446)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    auth = "Basic " + base64.b64encode(("%s:%s" % (user, password)).encode()).decode()

    def call(path, body=None, ctype="text/plain"):
        req = urllib.request.Request("https://%s:%d%s" % (host, port, path), data=body,
                                     headers={"Authorization": auth, "Content-Type": ctype, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise RuntimeError("the TAK Server rejected that username or password")
            raise RuntimeError("enrollment %s failed: HTTP %d" % (path.split("?")[0], e.code))
        except (urllib.error.URLError, OSError) as e:
            raise RuntimeError("cannot reach %s:%d for enrollment: %s" % (host, port, getattr(e, "reason", e)))

    conf = call("/Marti/api/tls/config")
    names = dict(re.findall(r'<nameEntry[^>]*name="([^"]+)"[^>]*value="([^"]*)"', conf))
    subject = [(k, v) for k, v in names.items() if k.upper() != "CN"] + [("CN", user)]
    log("enrollment: making a 2048-bit key")
    key = ttcrypto.rsa_generate(2048)
    csr = ttcrypto.pem("CERTIFICATE REQUEST", ttcrypto.csr_der(key, subject))
    body = "".join(l for l in csr.splitlines(True) if "CERTIFICATE REQUEST" not in l)
    raw = call("/Marti/api/tls/signClient/v2?clientUid=%s&version=%s" % (my_uid(), VERSION), body.encode())
    try:
        resp = json.loads(raw)
    except ValueError:   # some servers answer in XML
        resp = {m[0]: m[1] for m in re.findall(r"<(signedCert|ca\d*)>\s*([^<]+?)\s*</\1>", raw)}
        if "ca" in resp:
            resp["ca0"] = resp.pop("ca")
    log("enrollment reply fields: %s" % ", ".join("%s(%d)" % (k, len(str(v))) for k, v in sorted(resp.items())))
    if "signedCert" not in resp:
        raise RuntimeError("the TAK Server did not return a certificate (fields: %s)" % ", ".join(sorted(resp)))
    try:
        client_text = cert_pem(resp["signedCert"]) + ttcrypto.rsa_key_pem(key)
    except ValueError as e:
        raise RuntimeError("the certificate the TAK Server sent could not be read (%s) - your old certificates are unchanged" % e)
    cas = []
    for k, v in sorted(resp.items()):
        if re.match(r"^ca\d*$", k):
            try:
                cas.append(cert_pem(v))
            except ValueError:
                log("enrollment: skipped %s (not a certificate)" % k, "warning")
    save_cert_files(client=client_text, ca=("".join(cas) if cas else None), why="enrollment")
    cfg_set({"TAK_PROTO": "tls"})
    log("enrolled with %s:%d" % (host, port))
    TAK.reconnect()

class TakLink:
    def __init__(self):
        self.sock = None
        self.lock = threading.Lock()
        self.kick = threading.Event()
        self.down_since = time.time()
        self.alerted_down = False
        self.recent_down = {}          # uid -> time, events we repeated onto the mesh (loop guard)

    def connected(self):
        return self.sock is not None

    def reconnect(self):
        with self.lock:
            self._close()
        self.kick.set()

    def _close(self):
        if self.sock:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)     # wakes a read blocked in another thread (close alone does not)
            except OSError:
                pass
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None

    def set_state(self, st, err=""):
        with SL:
            if (S["tak"]["state"] == "connected") != (st == "connected"):
                S["tak"]["since"] = time.time()
            S["tak"]["state"] = st
            S["tak"]["error"] = err

    def open(self):
        host, port, proto = cfg("TAK_HOST"), cfgi("TAK_PORT", 8089), cfg("TAK_PROTO", "tls").lower()
        if not host or host.endswith("example.com"):
            raise RuntimeError("set TAK_HOST (Settings, or drop a connection package in certs/)")
        if proto == "udp":
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((host, port))
            return s
        raw = socket.create_connection((host, port), timeout=15)
        if proto != "tls":
            raw.settimeout(None)
            return raw
        client = os.path.join(CERTS, "client.pem")
        ca = os.path.join(CERTS, "ca.pem")
        if not os.path.exists(client):
            raw.close()
            raise RuntimeError("no client certificate - drop an ATAK connection package (.zip) in %s, or enroll" % CERTS)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        keyf = os.path.join(CERTS, "client.key")
        ctx.load_cert_chain(client, keyf if os.path.exists(keyf) else None)
        if os.path.exists(ca):
            ctx.load_verify_locations(ca)
            ctx.check_hostname = cfgb("TAK_VERIFY_HOST")
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            log("no ca.pem - the server certificate is not checked", "warning")
        s = ctx.wrap_socket(raw, server_hostname=host)
        s.settimeout(None)
        return s

    def send(self, xml, queue=False):
        data = xml.encode("utf-8")
        with self.lock:
            if self.sock:
                try:
                    self.sock.sendall(data)
                    with SL:
                        S["tak"]["tx"] += 1
                    return True
                except OSError as e:
                    log("TAK send failed: %s" % e, "warning")
                    self._close()
                    self.kick.set()
        if queue:
            with open(QUEUE, "a") as fh:
                fh.write(json.dumps({"t": time.time(), "xml": xml}) + "\n")
        return False

    def flush_queue(self):
        if not os.path.exists(QUEUE):
            return
        lines = open(QUEUE).read().splitlines()
        os.unlink(QUEUE)
        sent = 0
        for i, l in enumerate(lines):
            try:
                xml = json.loads(l)["xml"]
            except Exception:
                continue
            if not self.send(xml):
                with open(QUEUE, "a") as fh:
                    fh.write("\n".join(lines[i:]) + "\n")
                break
            sent += 1
        if sent:
            log("sent %d queued message(s)" % sent)

    def run(self):
        backoff = 5
        while True:
            self.kick.clear()
            try:
                self.set_state("connecting")
                s = self.open()
                with self.lock:
                    self.sock = s
                self.set_state("connected")
                log("TAK connected to %s:%s (%s)" % (cfg("TAK_HOST"), cfg("TAK_PORT"), cfg("TAK_PROTO")))
                if self.alerted_down:
                    raise_alert("uplink", "info", "TAK link restored",
                                "Back on the TAK Server after %s." % dur(time.time() - self.down_since), marker=False)
                self.alerted_down = False
                backoff = 5
                self.send(sa_event())
                self.flush_queue()
                if cfg("TAK_PROTO") == "udp":
                    while not self.kick.wait(30):
                        pass
                else:
                    self.read_loop(s)
            except Exception as e:
                err = str(e) or e.__class__.__name__
                self.set_state("down", err)
                if S["tak"]["error"] != getattr(self, "_last_err", None):
                    log("TAK: %s" % err, "warning")
                self._last_err = err
            with self.lock:
                self._close()
            if S["tak"]["state"] == "connected":
                self.set_state("down", "disconnected")
            self.kick.wait(backoff)
            backoff = min(backoff * 2, 60)

    def read_loop(self, s):
        buf = b""
        while True:
            try:
                chunk = s.recv(65536)
            except OSError as e:
                raise RuntimeError("read: %s" % e)
            if not chunk:
                raise RuntimeError("server closed the connection")
            buf += chunk
            if len(buf) > 2 * 1024 * 1024:
                buf = buf[-65536:]
            while b"</event>" in buf:
                ev, buf = buf.split(b"</event>", 1)
                start = ev.find(b"<event")
                if start < 0:
                    continue
                handle_event((ev[start:] + b"</event>").decode("utf-8", "replace"), source="server")

    def watchdog(self):
        """Raise an alert when the TAK link has been down longer than UPLINK_GRACE."""
        while True:
            time.sleep(10)
            if not cfgb("UPLINK_WATCH") or self.connected() or self.alerted_down:
                continue
            if S["tak"]["state"] in ("down", "connecting") and time.time() - S["tak"]["since"] > cfgi("UPLINK_GRACE", 120):
                if S["tak"]["error"].startswith("set TAK_HOST") or "certificate" in S["tak"]["error"]:
                    continue
                self.alerted_down = True
                self.down_since = S["tak"]["since"]
                raise_alert("uplink", "warning", "TAK link down",
                            "No TAK Server for %s: %s" % (dur(time.time() - S["tak"]["since"]), S["tak"]["error"]),
                            marker=False)


TAK = TakLink()
def handle_event(ev, source="server"):
    uid = (re.search(r'<event[^>]*\suid="([^"]*)"', ev) or [None, ""])[1]
    ctype = (re.search(r'<event[^>]*\stype="([^"]*)"', ev) or [None, ""])[1]
    if not uid or uid == my_uid():
        return
    with SL:
        S["tak"]["rx"] += 1
        S["tak"]["last_rx"] = time.time()
    if ctype.startswith("b-t-f"):
        chat_in(ev, ctype)
        return
    if ctype.startswith("t-x"):
        return
    pt = tag(ev, "point") or {}
    contact = tag(ev, "contact") or {}
    if not contact.get("callsign"):
        return
    try:
        lat, lon = float(pt.get("lat", 0)), float(pt.get("lon", 0))
    except ValueError:
        return
    grp = tag(ev, "__group") or {}
    stale = (re.search(r'<event[^>]*\sstale="([^"]*)"', ev) or [None, ""])[1]
    with SL:
        S["contacts"][uid] = {"callsign": contact["callsign"], "lat": lat, "lon": lon,
                              "ce": float(pt.get("ce", 9999999) or 9999999), "type": ctype, "team": grp.get("name", ""),
                              "role": grp.get("role", ""), "time": time.time(), "stale": parse_time(stale) if stale else 0,
                              "source": source, "endpoint": contact.get("endpoint", "")}
        if len(S["contacts"]) > 2000:
            for k in sorted(S["contacts"], key=lambda k: S["contacts"][k]["time"])[:200]:
                del S["contacts"][k]

def chat_in(ev, ctype):
    if ctype != "b-t-f":
        return
    c = tag(ev, "__chat") or {}
    m = re.search(r"<remarks[^>]*>(.*?)</remarks>", ev, re.S)
    text = xml_unesc(m.group(1)) if m else ""
    sender_uid = ((tag(ev, "link") or {}).get("uid")) or ""
    mid = c.get("messageId", "")
    with SL:
        if mid and any(cc.get("id") == mid for cc in S["chat"][-200:]):
            return
        to_me = c.get("id") == my_uid() or c.get("chatroom") == cfg("CALLSIGN")
        S["chat"].append({"time": time.time(), "dir": "in", "from": c.get("senderCallsign", "?"), "from_uid": sender_uid,
                          "room": "Direct" if to_me else c.get("chatroom", ""), "text": text, "id": mid})
        del S["chat"][:-300]
        S["unread"] += 1
    log("chat from %s: %s" % (c.get("senderCallsign", "?"), text[:120]))
    if to_me and cfgb("CHAT_COMMANDS"):
        chat_command(text.strip(), c.get("senderCallsign", ""), sender_uid)
    save_state()


def dm_targets():
    """callsign -> uid for everyone PlunderTAK can direct-message: friendly TAK contacts, chat clients (they send
    an endpoint), mesh nodes, and anyone who has messaged it (CloudTAK users, sensors) even when their
    position is stale. Same as BunnyTAK and SquirrelTAK."""
    out = {}
    with SL:
        for m in S["chat"]:
            if m.get("dir") == "in" and m.get("from_uid") and m.get("from"):
                out[m["from"]] = m["from_uid"]
        for u, c in S["contacts"].items():
            if c["type"].startswith("a-f-") or c.get("endpoint") or c.get("team") or c.get("source") == "mesh":
                out[c["callsign"]] = u
    out.pop(cfg("CALLSIGN"), None)
    return out


def chat_delete(mid=None, t=None):
    """One chat line, by its TAK message id, or by its time when it has none (same as BunnyTAK)."""
    with SL:
        n = len(S["chat"])
        if mid:
            S["chat"] = [m for m in S["chat"] if m.get("id") != mid]
        elif t is not None:
            S["chat"] = [m for m in S["chat"] if abs(float(m.get("time", 0)) - float(t)) > 0.001]
        gone = n - len(S["chat"])
    if not gone:
        raise RuntimeError("message not found")
    save_state()
    return "message deleted"


def chat_send(text, to_cs=None):
    to_uid = None
    if to_cs:
        to_uid = dm_targets().get(to_cs)
        if not to_uid:
            raise RuntimeError("no TAK contact called %s" % to_cs)
    xml, mid, room = chat_event(text, to_cs, to_uid)
    ok = TAK.send(xml, queue=True)
    with SL:
        S["chat"].append({"time": time.time(), "dir": "out", "from": cfg("CALLSIGN"), "room": room, "text": text,
                          "id": mid, "sent": ok})
        del S["chat"][:-300]
    save_state()
    return ok


def chat_command(text, cs, uid):
    allow = [a.strip() for a in cfg("CHAT_COMMANDS_FROM").split(",") if a.strip()]
    if allow and cs not in allow:
        return
    cmd = text.lower().split()[0] if text else ""
    if cmd == "status":
        reply = status_text()
    elif cmd == "where":
        p = S["pos"]
        reply = "%s at %s (%s, +/- %s m)" % (cfg("CALLSIGN"), fmt_ll(p["lat"], p["lon"]), p["src"],
                                             int(p["ce"]) if p["ce"] < 9999999 else "?")
    elif cmd == "scan":
        try:
            reply = SCAN.start("chat from %s" % cs)
        except RuntimeError as e:
            reply = "No scan: %s" % e
    elif cmd == "alerts":
        with SL:
            al = S["alerts"][-5:]
        reply = "; ".join("%s %s" % (time.strftime("%H:%M", time.localtime(a["time"])), a["title"]) for a in al) or "No alerts."
    elif cmd == "help":
        reply = "PlunderTAK commands: status, where, alerts, scan (when active scans are allowed), help"
    else:
        return
    try:
        chat_send(reply, cs)
    except RuntimeError:
        pass


# ----------------------------------------------------------------------------------------------
# alerts
# ----------------------------------------------------------------------------------------------
ALERT_TYPES = {"warning": "a-u-G", "critical": "a-h-G", "info": "a-n-G"}
LEVELS = {"info": 0, "warning": 1, "critical": 2}
ALERT_KINDS = [("new_device", "New device"), ("missing", "Watched device missing / back"), ("arp", "ARP spoofing"),
               ("dhcp", "Rogue DHCP"), ("switch", "Switch / port changed"), ("link", "Bug unplugged / tap quiet"),
               ("mute", "Computer not quiet on the tap"), ("uplink", "TAK link down / restored"),
               ("cert", "Certificate expiring")]

def in_quiet_hours(now=None):
    q = cfg("QUIET_HOURS").replace(" ", "")
    m = re.match(r"^(\d{1,2})(?::(\d\d))?-(\d{1,2})(?::(\d\d))?$", q)
    if not m:
        return False
    t = time.localtime(now or time.time())
    cur = t.tm_hour * 60 + t.tm_min
    start = int(m.group(1)) * 60 + int(m.group(2) or 0)
    end = int(m.group(3)) * 60 + int(m.group(4) or 0)
    return start <= cur < end if start < end else (cur >= start or cur < end)


def raise_alert(kind, level, title, detail, marker=True, key=None):
    """level: info | warning | critical. Goes to TAK (marker + chat), the console window and the web console -
    filtered by ALERTS_ON, MARKER_MIN_LEVEL, CHAT_MIN_LEVEL and QUIET_HOURS."""
    now = time.time()
    if kind != "test" and kind not in [k.strip() for k in cfg("ALERTS_ON").split(",")]:
        log("alert type %s is off: %s - %s" % (kind, title, detail), "debug")
        return
    with SL:
        if key and any(a.get("key") == key and now - a["time"] < 3600 for a in S["alerts"]):
            return
        aid = "%s-%d-%04d" % (kind, int(now), random.randint(0, 9999))
        a = {"id": aid, "key": key, "time": now, "kind": kind, "level": level, "title": title, "detail": detail}
        S["alerts"].append(a)
        del S["alerts"][:-200]
    rank = LEVELS.get(level, 0)
    quiet = in_quiet_hours(now) and not (level == "critical" and cfgb("QUIET_CRITICAL"))
    log("ALERT [%s] %s - %s%s" % (level, title, detail, " (quiet hours)" if quiet else ""), "warning" if level != "info" else "info")
    line = "[%s] %s %s - %s" % (cfg("CALLSIGN"), {"critical": "CRITICAL", "warning": "WARNING"}.get(level, "INFO"),
                                title, detail)
    p = S["pos"]
    if marker and cfgb("ALERT_MARKER") and p["lat"] is not None and rank >= LEVELS.get(cfg("MARKER_MIN_LEVEL"), 1):
        ang = random.uniform(0, 2 * math.pi)
        dlat = 15 * math.cos(ang) / 111111.0
        dlon = 15 * math.sin(ang) / (111111.0 * max(0.1, math.cos(math.radians(p["lat"]))))
        rem = "%s\n%s\nFrom %s (%s) at %s. Position is the computer's, offset a few meters." % (
            title, detail, cfg("CALLSIGN"), PRODUCT, time.strftime("%Y-%m-%d %H:%M:%S %Z"))
        TAK.send(marker_event("%s.alert.%s" % (my_uid(), aid), ALERT_TYPES.get(level, "a-u-G"),
                              "%s %s" % (cfg("CALLSIGN"), title), rem, p["lat"] + dlat, p["lon"] + dlon,
                              max(15, p["ce"]), cfgi("ALERT_STALE_HOURS", 12) * 3600), queue=True)
    if cfgb("ALERT_CHAT") and not quiet and rank >= LEVELS.get(cfg("CHAT_MIN_LEVEL"), 0):
        to = cfg("ALERT_TO").strip() or None
        try:
            chat_send(line, to)
        except RuntimeError:
            chat_send(line, None)
    save_state()

DEVICES_FILE = os.path.join(BASE, "devices.json")
DEV_LOCK = threading.Lock()


def devices():
    with DEV_LOCK:
        try:
            return json.load(open(DEVICES_FILE))
        except (OSError, ValueError):
            return {}


def set_device(mac, name=None, watch=None):
    mac = mac.lower()
    if not re.match(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$", mac):
        raise RuntimeError("bad MAC address")
    with DEV_LOCK:
        try:
            d = json.load(open(DEVICES_FILE))
        except (OSError, ValueError):
            d = {}
        e = d.get(mac, {})
        if name is not None:
            e["name"] = name.strip()[:40]
        if watch is not None:
            e["watch"] = bool(watch)
        if e.get("name") or e.get("watch"):
            d[mac] = e
        else:
            d.pop(mac, None)
        tmp = "%s.%d.%d.tmp" % (DEVICES_FILE, os.getpid(), threading.get_ident())
        json.dump(d, open(tmp, "w"), indent=1)
        os.replace(tmp, DEVICES_FILE)
    return e


def dev_label(mac, ip=""):
    n = devices().get((mac or "").lower(), {}).get("name")
    return "%s (%s)" % (n, ip or mac) if n else (ip or mac)



def cert_info():
    path = os.path.join(CERTS, "client.pem")
    if not os.path.exists(path):
        return {}
    try:
        d = ssl._ssl._test_decode_cert(path)
        exp = ssl.cert_time_to_seconds(d["notAfter"])
        subj = ", ".join("%s=%s" % kv for rdn in d.get("subject", ()) for kv in rdn)
        return {"subject": subj, "expires": exp, "days": int((exp - time.time()) // 86400),
                "issuer": ", ".join("%s=%s" % kv for rdn in d.get("issuer", ()) for kv in rdn)}
    except Exception as e:
        return {"error": str(e)}


def cert_check():
    c = cert_info()
    with SL:
        S["cert"] = c
    if "days" not in c:
        return
    day = time.strftime("%Y-%m-%d")
    if c["days"] < 0:
        raise_alert("cert", "critical", "Client certificate expired",
                    "Expired %s - PlunderTAK cannot connect until it is renewed (Setup > Enroll)" %
                    time.strftime("%Y-%m-%d", time.localtime(c["expires"])), marker=False, key="certexp:" + day)
    elif c["days"] <= cfgi("CERT_WARN_DAYS", 30):
        raise_alert("cert", "warning", "Client certificate expires in %d days" % c["days"],
                    "Expires %s - renew it (Setup > Enroll, or a new certificate)" %
                    time.strftime("%Y-%m-%d", time.localtime(c["expires"])), marker=False, key="certwarn:" + day)

def dur(s):
    s = int(max(0, s))
    if s < 90:
        return "%ds" % s
    if s < 5400:
        return "%dm" % (s // 60)
    if s < 172800:
        return "%dh%02dm" % (s // 3600, (s % 3600) // 60)
    return "%dd%02dh" % (s // 86400, (s % 86400) // 3600)


def fmt_ll(lat, lon):
    return "unknown" if lat is None else "%.5f, %.5f" % (lat, lon)



def sites():
    out = []
    for line in (open(SITES).read().splitlines() if os.path.exists(SITES) else []):
        p = line.split("|")
        if len(p) >= 3:
            try:
                out.append({"name": p[0], "lat": float(p[1]), "lon": float(p[2])})
            except ValueError:
                pass
    return out


def save_site(name, lat, lon):
    rows = [s for s in sites() if s["name"] != name] + [{"name": name, "lat": lat, "lon": lon}]
    with open(SITES, "w") as fh:
        fh.write("".join("%s|%.7f|%.7f\n" % (s["name"].replace("|", "/"), s["lat"], s["lon"]) for s in rows))


IPGEO = {"t": 0, "lat": None, "lon": None}


def ipgeo():
    if time.time() - IPGEO["t"] < 3600:
        return IPGEO
    IPGEO["t"] = time.time()
    try:
        with urllib.request.urlopen(cfg("IPGEO_URL"), timeout=10) as r:
            d = json.loads(r.read().decode())
        if "loc" in d:
            IPGEO["lat"], IPGEO["lon"] = [float(v) for v in d["loc"].split(",")]
        elif "lat" in d:
            IPGEO["lat"], IPGEO["lon"] = float(d["lat"]), float(d.get("lon", d.get("lng")))
        with SL:
            S["status"]["public_ip"] = d.get("ip") or d.get("query", "")
            S["status"]["isp"] = d.get("org") or d.get("isp", "")
    except Exception as e:
        log("IP geolocation failed: %s" % e, "debug")
    return IPGEO


# ----------------------------------------------------------------------------------------------
# this computer: PowerShell (Windows), admin check
# ----------------------------------------------------------------------------------------------
def ps(script, timeout=30):
    """Run a PowerShell snippet (Windows) -> (returncode, output)."""
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, **SUB)
        return p.returncode, p.stdout.decode("utf-8", "replace").strip()
    except Exception as e:
        return 1, str(e)


def ps_q(s):
    return "'" + str(s).replace("'", "''") + "'"


def is_admin():
    if IS_WIN:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def run_rc(cmd, timeout=20):
    """Run a command -> (returncode, output). In PT_NO_MUTE test mode mute commands are only logged."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, **SUB)
        return p.returncode, p.stdout.decode("utf-8", "replace").strip()
    except Exception as e:
        return 1, str(e)


# ----------------------------------------------------------------------------------------------
# the Plunder Bug: find it by MAC, mute / unmute it like Hak5's plunderbug.sh / plunderbug.ps1
# ----------------------------------------------------------------------------------------------
def norm_mac(m):
    m = re.sub(r"[^0-9a-fA-F]", "", m or "").lower()
    return ":".join(m[i:i + 2] for i in range(0, 12, 2)) if len(m) == 12 else ""


def find_bug():
    """-> {name, mac, up, guid (Windows), service (macOS), desc} or None."""
    want = cfg("BUG_IFACE", "auto").strip()
    prefix = norm_mac((cfg("BUG_MAC_PREFIX", "00:13:37") + ":00:00:00")[:17])[:8] or "00:13:37"
    found = []
    if IS_WIN:
        rc, out = ps("Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Select-Object Name,InterfaceGuid,"
                     "MacAddress,Status,InterfaceDescription | ConvertTo-Json -Compress", 20)
        rows = _json_in(out)
        if not rows:                                               # Get-NetAdapter failed: fall back to getmac
            for line in run(["getmac", "/v", "/fo", "csv", "/nh"], 15).splitlines():
                f = [x.strip().strip('"') for x in line.split('","')]
                if len(f) >= 4:
                    g = re.search(r"\{[0-9A-Fa-f-]{36}\}", f[3])
                    rows.append({"Name": f[0], "InterfaceDescription": f[1], "MacAddress": f[2],
                                 "InterfaceGuid": g.group(0) if g else "", "Status": "Up" if g else "Down"})
        for r in ([rows] if isinstance(rows, dict) else rows):
            found.append({"name": r.get("Name") or "", "mac": norm_mac(r.get("MacAddress")), "guid": r.get("InterfaceGuid") or "",
                          "up": str(r.get("Status")) in ("Up", "2"), "desc": r.get("InterfaceDescription") or ""})
    elif IS_MAC:
        cur = None
        for line in run(["ifconfig"], 10).splitlines():
            m = re.match(r"^([a-zA-Z0-9]+): flags=", line)
            if m:
                cur = {"name": m.group(1), "mac": "", "up": False, "desc": ""}
                found.append(cur)
            elif cur is not None:
                m = re.search(r"^\s+ether\s+([0-9a-fA-F:]{17})", line)
                if m:
                    cur["mac"] = norm_mac(m.group(1))
                if re.search(r"status:\s*active", line):
                    cur["up"] = True
        ports = run(["networksetup", "-listallhardwareports"], 10)
        for blk in ports.split("\n\n"):
            hp = re.search(r"Hardware Port:\s*(.+)", blk)
            dv = re.search(r"Device:\s*(\S+)", blk)
            if hp and dv:
                for f in found:
                    if f["name"] == dv.group(1):
                        f["service"] = hp.group(1).strip()
                        f["desc"] = hp.group(1).strip()
    else:
        base = "/sys/class/net"
        for n in (sorted(os.listdir(base)) if os.path.isdir(base) else []):
            found.append({"name": n, "mac": norm_mac(rd("%s/%s/address" % (base, n))),
                          "up": rd("%s/%s/operstate" % (base, n)) in ("up", "unknown") and rd("%s/%s/carrier" % (base, n)) == "1",
                          "desc": os.path.basename(os.path.realpath("%s/%s/device/driver" % (base, n))) if os.path.exists("%s/%s/device/driver" % (base, n)) else ""})
    SEEN["adapters"] = ["%s %s" % (f["name"], f["mac"][:8] or "no MAC") for f in found][:12]
    for f in found:
        if want and want != "auto":
            if f["name"] == want:
                return f
        elif f["mac"].startswith(prefix):
            return f
    return None


SEEN = {"adapters": [], "usb": ""}


def _json_in(out):
    """PowerShell output may start with warnings: take the JSON part. -> list of dicts."""
    i = min([p for p in (out.find("["), out.find("{")) if p >= 0] or [-1])
    if i < 0:
        return []
    try:
        rows = json.loads(out[i:])
    except ValueError:
        return []
    return [rows] if isinstance(rows, dict) else [r for r in rows if isinstance(r, dict)]


def bug_usb_hint():
    """Windows: is an ASIX USB network chip (the Plunder Bug's) present without a network adapter?"""
    if not IS_WIN:
        return ""
    rc, out = ps("Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'USB\\VID_0B95*' } | "
                 "Select-Object FriendlyName,Status,InstanceId | ConvertTo-Json -Compress", 20)
    rows = _json_in(out)
    if not rows:
        return ""
    r = rows[0]
    return "Windows sees a USB network chip from ASIX (%s, status %s) but no network adapter with MAC %s - its driver may be missing: " \
           "check Device Manager, or install the ASIX AX88772C driver" % (r.get("FriendlyName") or "no name", r.get("Status") or "?", cfg("BUG_MAC_PREFIX"))


def rd(p):
    try:
        return open(p).read().strip()
    except OSError:
        return ""


WIN_BINDINGS = ["ms_tcpip", "ms_tcpip6", "ms_lltdio", "ms_rspndr"]   # IPv4, IPv6 + the two link-layer discovery protocols


def mute(bug, on=True):
    """on=True: this computer stops sending on the tapped wire. Linux: iptables OUTPUT DROP (Hak5's way) and the
    interface keeps no address. Windows: IPv4 / IPv6 (and LLTD) unbound from the bug adapter (Hak5's way). macOS:
    networksetup IPv4 / IPv6 off for the bug's network service (Hak5's way). -> message."""
    name = bug["name"]
    what = "mute" if on else "unmute"
    if NO_MUTE:
        log("test mode (PT_NO_MUTE): would %s %s" % (what, name), "debug")
        return "%s skipped (test mode)" % what
    errs = []
    if IS_WIN:
        comp = ",".join(ps_q(c) for c in (WIN_BINDINGS if on else ["ms_tcpip", "ms_tcpip6"]))
        verb = "Disable" if on else "Enable"
        rc, out = ps("%s-NetAdapterBinding -Name %s -ComponentID %s -ErrorAction Continue" % (verb, ps_q(name), comp), 60)
        if rc != 0 or "Access is denied" in out or "PermissionDenied" in out:
            errs.append(out[-200:] or "PowerShell failed")
    elif IS_MAC:
        svc = bug.get("service") or name
        cmds = ([["networksetup", "-setv4off", svc], ["networksetup", "-setv6off", svc]] if on
                else [["networksetup", "-setdhcp", svc], ["networksetup", "-setv6automatic", svc]])
        for c in cmds:
            rc, out = run_rc(c)
            if rc != 0:
                errs.append("%s: %s" % (" ".join(c[:2]), out[-160:]))
    else:
        for tool in ("iptables", "ip6tables"):
            if not have(tool):
                if tool == "iptables":
                    errs.append("iptables is not installed (sudo apt install iptables)")
                continue
            exists = run_rc([tool, "-C", "OUTPUT", "-o", name, "-j", "DROP"])[0] == 0
            if on and not exists:
                rc, out = run_rc([tool, "-A", "OUTPUT", "-o", name, "-j", "DROP"])
            elif not on and exists:
                rc, out = run_rc([tool, "-D", "OUTPUT", "-o", name, "-j", "DROP"])
            else:
                rc, out = 0, ""
            if rc != 0:
                errs.append("%s: %s" % (tool, out[-160:]))
        if have("nmcli"):               # DHCP clients send through raw sockets, past iptables: keep them off the bug
            run_rc(["nmcli", "device", "set", name, "managed", "no" if on else "yes"])
        if on and have("dhcpcd"):
            run_rc(["dhcpcd", "-x", name])
        if have("ip"):
            run_rc(["ip", "link", "set", name, "up"])
            if on:
                run_rc(["ip", "-4", "addr", "flush", "dev", name])
        if have("sysctl"):
            run_rc(["sysctl", "-q", "-w", "net.ipv6.conf.%s.disable_ipv6=%d" % (name.replace(".", "/"), 1 if on else 0)])
        if IS_ANDROID:                  # Android's own DHCP client sends through raw sockets: drop every frame at the adapter
            tc_mute(name, on)
    if errs:
        raise RuntimeError("could not %s %s: %s" % (what, name, "; ".join(errs)))
    log("%s %s (%s)" % ("muted" if on else "unmuted", name, OS_NAME))
    return "%sd %s" % (what, name)


def tc_mute(name, on):
    """Android: a tc egress filter drops everything this phone would send through the bug, raw sockets included."""
    if not have("tc"):
        log("tc is not available: Android's own DHCP client may still send through the bug", "warning")
        return
    run_rc(["tc", "qdisc", "del", "dev", name, "clsact"])
    if not on:
        return
    rc, out = run_rc(["tc", "qdisc", "add", "dev", name, "clsact"])
    if rc == 0:
        rc, out = run_rc(["tc", "filter", "add", "dev", name, "egress", "matchall", "action", "drop"])
        if rc != 0:
            rc, out = run_rc(["tc", "filter", "add", "dev", name, "egress", "protocol", "all", "u32", "match", "u32", "0", "0",
                              "action", "drop"])
    if rc != 0:
        log("tc could not drop frames on %s (%s): Android's own DHCP client may still send through the bug"
            % (name, out.strip()[-120:] or "kernel has no tc drop action"), "warning")


def is_muted(bug):
    """True / False / None (cannot tell)."""
    if NO_MUTE:
        return BUG.want_muted
    try:
        if IS_WIN:
            rc, out = ps("(Get-NetAdapterBinding -Name %s -ComponentID ms_tcpip,ms_tcpip6 | Where-Object Enabled).Count"
                         % ps_q(bug["name"]), 20)
            return out.strip() == "0" if rc == 0 and out.strip().isdigit() else None
        if IS_MAC:
            out = run(["ifconfig", bug["name"]], 10)
            return not re.search(r"^\s+inet6? (?!fe80)", out, re.M)
        if not have("iptables"):
            return False
        return run_rc(["iptables", "-C", "OUTPUT", "-o", bug["name"], "-j", "DROP"])[0] == 0
    except Exception:
        return None


def bug_ipv4(bug):
    """The bug adapter's IPv4 address (active mode) or ''."""
    if IS_WIN:
        rc, out = ps("(Get-NetIPAddress -InterfaceAlias %s -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
                     "Where-Object {$_.IPAddress -notlike '169.254*'} | Select-Object -First 1 | ForEach-Object "
                     "{$_.IPAddress + '/' + $_.PrefixLength})" % ps_q(bug["name"]), 20)
        return out.strip() if re.match(r"^\d+\.\d+\.\d+\.\d+/\d+$", out.strip()) else ""
    out = run(["ip", "-o", "-4", "addr", "show", "dev", bug["name"]], 10) if have("ip") else run(["ifconfig", bug["name"]], 10)
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/(\d+)", out)
    if m and not m.group(1).startswith("169.254."):
        return "%s/%s" % m.groups()
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+) netmask 0x([0-9a-f]{8})", out)
    if m and not m.group(1).startswith("169.254."):
        return "%s/%d" % (m.group(1), bin(int(m.group(2), 16)).count("1"))
    return ""


class Bug:
    """Keeps the bug found and in the wanted mode; raises 'bug unplugged / back'."""
    def __init__(self):
        self.cur = None
        self.want_muted = True
        self.lock = threading.Lock()
        self.kick = threading.Event()
        self.alerted_gone = False
        self.gone_at = 0
        self.checked = 0
        self.last_m = None
        self.hint_t = 0
        self.settle = 0            # frames sent before this time (bug just found or mute just changed) are not leaks

    def set_state(self, **kw):
        with SL:
            S["bug"].update(kw)

    def apply(self, muted):
        with self.lock:
            b = self.cur
            if not b:
                raise RuntimeError("no Plunder Bug found")
            msg = mute(b, muted)
            self.settle = time.time() + 15
            self.last_m = muted if NO_MUTE else is_muted(b)
            self.checked = time.time()
            self.set_state(muted=self.last_m, mode="quiet" if muted else "active", error="")
            return msg

    def run(self):
        while True:
            try:
                b = find_bug()
                if b:
                    new = not self.cur or self.cur["name"] != b["name"]
                    if new:
                        self.settle = time.time() + 15
                    self.cur = b
                    self.set_state(state="found", iface=b["name"], mac=b["mac"], desc=b.get("desc", ""), up=b["up"])
                    if new:
                        self.set_state(error="", adapters=[])
                        log("Plunder Bug found: %s %s %s" % (b["name"], b["mac"], b.get("desc", "")))
                        CAP.kick.set()
                        if self.alerted_gone:
                            raise_alert("link", "info", "Plunder Bug back",
                                        "Plugged in again after %s" % dur(time.time() - self.gone_at), marker=False)
                            self.alerted_gone = False
                    if new or time.time() - self.checked > (30 if IS_WIN else 10) or self.want_muted != S["bug"].get("muted"):
                        self.checked = time.time()
                        self.last_m = is_muted(b)          # PowerShell on Windows: not every 5 seconds
                    m = self.last_m
                    if self.want_muted and not SCAN.running and m is not True:
                        try:
                            self.apply(True)
                        except RuntimeError as e:
                            self.set_state(error=str(e), muted=m)
                            if S["bug"].get("_err") != str(e):
                                log(str(e), "error")
                            S["bug"]["_err"] = str(e)
                    else:
                        self.set_state(muted=m, mode="quiet" if m else "active")
                else:
                    if self.cur is not None:
                        self.gone_at = time.time()
                        if cfgb("LINK_WATCH"):
                            self.alerted_gone = True
                            raise_alert("link", "warning", "Plunder Bug unplugged",
                                        "The bug (%s) is gone from this computer - USB-C cable pulled?" % self.cur["name"])
                        self.cur = None
                        CAP.kick.set()
                    if time.time() - self.hint_t > 60:
                        self.hint_t = time.time()
                        SEEN["usb"] = bug_usb_hint()
                    self.set_state(state="not found", up=False, muted=None, adapters=list(SEEN["adapters"]),
                                   error=SEEN["usb"] or ("no network adapter with a MAC starting %s - is the Plunder Bug plugged in?"
                                                         % cfg("BUG_MAC_PREFIX")))
            except Exception as e:
                log("bug check: %s" % e, "warning")
                traceback.print_exc()
            self.kick.wait(5)
            self.kick.clear()


BUG = Bug()

# ----------------------------------------------------------------------------------------------
# capture: Linux raw socket (nothing to install), libpcap on macOS, Npcap on Windows (ctypes, no modules)
# ----------------------------------------------------------------------------------------------
class AfPacket:
    name = "Linux raw socket"

    def __init__(self, bug):
        self.s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        self.s.bind((bug["name"], 0))
        idx = socket.if_nametoindex(bug["name"])
        self.s.setsockopt(263, 1, struct.pack("iHH8s", idx, 1, 0, b""))   # SOL_PACKET, PACKET_ADD_MEMBERSHIP, PROMISC
        self.s.settimeout(1.0)

    def next(self):
        try:
            data, addr = self.s.recvfrom(65535)
        except socket.timeout:
            return None, False
        return data, addr[2] == 4                                          # PACKET_OUTGOING: this computer sent it

    def close(self):
        self.s.close()


class _Hdr(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long), ("caplen", ctypes.c_uint32), ("len", ctypes.c_uint32)]


PCAP_LIB = {"lib": None, "error": ""}


def pcap_lib():
    if PCAP_LIB["lib"] is not None:
        return PCAP_LIB["lib"]
    names = []
    if IS_WIN:
        npcap = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap")
        if os.path.isdir(npcap):
            try:
                os.add_dll_directory(npcap)
            except (AttributeError, OSError):
                os.environ["PATH"] = npcap + os.pathsep + os.environ.get("PATH", "")
            names.append(os.path.join(npcap, "wpcap.dll"))
        names.append("wpcap.dll")
    else:
        found = ctypes.util.find_library("pcap")
        names += [n for n in (found, "libpcap.dylib", "/usr/lib/libpcap.A.dylib", "libpcap.so.1", "libpcap.so.0.8", "libpcap.so") if n]
    for n in names:
        try:
            lib = ctypes.CDLL(n)
            break
        except OSError as e:
            PCAP_LIB["error"] = str(e)
    else:
        raise RuntimeError("Npcap is not installed - get it from https://npcap.com (keep \"WinPcap API-compatible Mode\" ticked)"
                           if IS_WIN else "libpcap not found")
    lib.pcap_open_live.restype = ctypes.c_void_p
    lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
    lib.pcap_next_ex.restype = ctypes.c_int
    lib.pcap_next_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.POINTER(_Hdr)), ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
    lib.pcap_close.argtypes = [ctypes.c_void_p]
    lib.pcap_geterr.restype = ctypes.c_char_p
    lib.pcap_geterr.argtypes = [ctypes.c_void_p]
    lib.pcap_setnonblock.restype = ctypes.c_int
    lib.pcap_setnonblock.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p]
    lib.pcap_lib_version.restype = ctypes.c_char_p
    PCAP_LIB["lib"] = lib
    PCAP_LIB["version"] = lib.pcap_lib_version().decode("ascii", "replace")
    return lib


class Pcap:
    def __init__(self, bug):
        self.lib = pcap_lib()
        self.name = PCAP_LIB.get("version", "pcap").split(",")[0]
        dev = ("\\Device\\NPF_%s" % bug["guid"]) if IS_WIN else bug["name"]
        err = ctypes.create_string_buffer(512)
        self.p = self.lib.pcap_open_live(dev.encode(), 65535, 1, 500, err)
        if not self.p:
            msg = err.value.decode("utf-8", "replace")
            if IS_WIN and ("ermission" in msg or "denied" in msg.lower()):
                msg += " - run PlunderTAK as administrator, or reinstall Npcap without \"Restrict Npcap driver's access to Administrators only\""
            raise RuntimeError("cannot open %s for capture: %s" % (bug["name"], msg))
        self.lib.pcap_setnonblock(self.p, 1, err)          # read timeouts are not reliable everywhere: poll
        self.mac = bytes.fromhex(bug["mac"].replace(":", ""))

    def next(self):
        hdr = ctypes.POINTER(_Hdr)()
        data = ctypes.POINTER(ctypes.c_ubyte)()
        r = self.lib.pcap_next_ex(self.p, ctypes.byref(hdr), ctypes.byref(data))
        if r == 0:
            time.sleep(0.02)
            return None, False
        if r < 0:
            raise RuntimeError("capture stopped: %s" % self.lib.pcap_geterr(self.p).decode("utf-8", "replace"))
        n = hdr.contents.caplen
        b = ctypes.string_at(data, n)
        return b, b[6:12] == self.mac                                      # sent from the bug adapter itself

    def close(self):
        if self.p:
            self.lib.pcap_close(self.p)
            self.p = None


class Capture:
    def __init__(self):
        self.kick = threading.Event()
        self.src = None
        self.rate_n = 0
        self.rate_t = time.time()

    def open(self, bug):
        if IS_LINUX and os.environ.get("PT_PCAP") != "1":
            try:
                return AfPacket(bug)
            except (OSError, AttributeError) as e:
                if not is_admin():
                    raise RuntimeError("capture needs root - start PlunderTAK with sudo (plundertak.sh does)")
                log("raw socket capture failed (%s), trying libpcap" % e, "warning")
        if IS_MAC and not is_admin():
            raise RuntimeError("capture needs root - start PlunderTAK with sudo (plundertak.sh does)")
        return Pcap(bug)

    def run(self):
        while True:
            bug = BUG.cur
            if not bug or not cfgb("WATCH"):
                with SL:
                    S["tap"]["capture"] = ""
                self.kick.wait(5)
                self.kick.clear()
                continue
            try:
                src = self.open(bug)
            except Exception as e:
                with SL:
                    if S["tap"].get("error") != str(e):
                        log("capture: %s" % e, "error")
                    S["tap"].update({"error": str(e), "capture": ""})
                self.kick.wait(10)
                self.kick.clear()
                continue
            self.src = src
            self.kick.clear()
            with SL:
                S["tap"].update({"error": "", "capture": src.name, "iface": bug["name"], "started": time.time()})
            log("listening on %s (%s)" % (bug["name"], src.name))
            try:
                while not self.kick.is_set() and BUG.cur and BUG.cur["name"] == bug["name"]:
                    data, outgoing = src.next()
                    if data is None:
                        continue
                    with SL:
                        S["tap"]["frames"] += 1
                        S["tap"]["bytes"] += len(data)
                        S["tap"]["last"] = time.time()
                    try:
                        WATCH.frame(data, outgoing)
                    except Exception as e:
                        log("frame: %s" % e, "debug")
            except Exception as e:
                with SL:
                    S["tap"]["error"] = str(e)
                log("capture: %s" % e, "warning")
                time.sleep(3)
            finally:
                src.close()
                self.src = None


CAP = Capture()

# ----------------------------------------------------------------------------------------------
# network watch, all passive: every frame on the tapped wire comes here
# ----------------------------------------------------------------------------------------------
def mac_str(b):
    return ":".join("%02x" % c for c in b)


def ip_str(b):
    return socket.inet_ntoa(b)


ETHER_NAMES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6", 0x88CC: "LLDP", 0x888E: "802.1X"}


def ndev(n):
    return "%d device%s" % (n, "" if n == 1 else "s")


class Watch:
    def __init__(self):
        self.lock = threading.RLock()
        self.baseline = None
        self.key = None
        self.dirty = False
        self.pending = {}         # mac -> first seen, waiting NEW_DEVICE_DELAY for an IP / name
        self.ipmac = {}           # ip -> {mac: last time} from ARP
        self.macips = {}          # mac -> {ip: last time} from ARP
        self.arp_n = {}           # mac -> [window start, replies]
        self.guess = {}           # /24 -> ARP senders seen (subnet guess)
        self.quiet_alerted = False
        self.leak_t = 0

    # ---- network identity and baseline
    def subnet(self):
        n = S["net"]
        return cfg("WATCH_SUBNET").strip() or n.get("subnet", "")

    def gateway(self):
        return cfg("GATEWAY").strip() or S["net"].get("router", "")

    def set_net(self, **kw):
        with SL:
            S["net"].update(kw)
        key = "net-" + (self.subnet().replace("/", "-") or "unknown")
        if key != self.key:
            self.switch_baseline(key)

    def switch_baseline(self, key):
        with self.lock:
            path = os.path.join(BASELINES, key + ".json")
            old = self.baseline
            if os.path.exists(path):
                try:
                    self.baseline = json.load(open(path))
                except ValueError:
                    self.baseline = None
                if self.baseline is not None and not self.baseline.get("devices") and self.baseline.get("learn_until", 0) <= time.time():
                    self.baseline = None        # an empty finished baseline (saved while nothing was heard) is worthless: learn again
            elif old is not None and self.key == "net-unknown" and (old.get("devices") or old.get("learn_until", 0) > time.time()):
                self.baseline = old             # what was learned before the subnet was known belongs to this network
                self.baseline["network"] = self.subnet()
                self.dirty = True
                try:
                    os.unlink(os.path.join(BASELINES, "net-unknown.json"))
                except OSError:
                    pass
            else:
                self.baseline = None
            self.key = key
            if self.baseline is None and cfgb("AUTO_BASELINE"):
                now = time.time()
                self.baseline = {"network": self.subnet() or "unknown", "created": now,
                                 "learn_until": now + max(30, cfgi("BASELINE_LEARN", 300)), "gateway": self.gateway(),
                                 "gateway_mac": "", "devices": {}}
                log("new network %s: learning its devices for %s" % (self.subnet() or "(subnet not known yet)",
                                                                    dur(cfgi("BASELINE_LEARN", 300))))
                self.dirty = True
            known = (self.baseline or {}).get("devices", {})
            with SL:
                for m, h in S["hosts"].items():
                    h["known"] = m in known
                    if self.baseline is not None and not h["known"] and not self.learning():
                        self.pending.setdefault(m, time.time())
            self.publish()

    def learning(self):
        b = self.baseline
        return bool(b) and time.time() < b.get("learn_until", 0)

    def publish(self):
        b = self.baseline or {}
        with SL:
            S["net"].update({"key": self.key, "baseline": bool(b), "baseline_count": len(b.get("devices", {})),
                             "learning": self.learning(), "learn_until": b.get("learn_until", 0), "learn_paused": not (BUG.cur and time.time() - S["tap"].get("last", 0) < 60),
                             "gateway_mac": b.get("gateway_mac", "") or S["net"].get("gateway_mac", ""),
                             "new": len([1 for h in S["hosts"].values() if not h.get("known")])})

    def save_baseline(self):
        with self.lock:
            if not self.dirty or not self.baseline or not self.key:
                return
            self.dirty = False
            path = os.path.join(BASELINES, self.key + ".json")
            tmp = path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(self.baseline, fh, indent=1)
            os.replace(tmp, path)

    def accept_all(self):
        now = time.time()
        with self.lock:
            if self.baseline is None:
                self.baseline = {"network": self.subnet() or "unknown", "created": now, "learn_until": 0,
                                 "gateway": self.gateway(), "gateway_mac": S["net"].get("gateway_mac", ""), "devices": {}}
                self.key = self.key or "net-" + (self.subnet().replace("/", "-") or "unknown")
            with SL:
                for m, h in S["hosts"].items():
                    h["known"] = True
                    self.baseline["devices"][m] = {"ip": h.get("ip", ""), "name": h.get("name", ""), "first": h.get("first", now)}
            self.pending.clear()
            self.dirty = True
        self.save_baseline()
        self.publish()
        log("baseline updated: %s" % ndev(len(self.baseline["devices"])))
        return len(self.baseline["devices"])

    def relearn(self):
        with self.lock:
            now = time.time()
            self.baseline = {"network": self.subnet() or "unknown", "created": now,
                             "learn_until": now + max(30, cfgi("BASELINE_LEARN", 300)), "gateway": self.gateway(),
                             "gateway_mac": "", "devices": {}}
            self.dirty = True
            self.pending.clear()
            with SL:
                for h in S["hosts"].values():
                    h["known"] = False
                    h.pop("alerted", None)
        self.publish()
        return "learning this network's devices again for %s" % dur(cfgi("BASELINE_LEARN", 300))

    # ---- one frame
    def frame(self, b, outgoing):
        if len(b) < 14:
            return
        et = struct.unpack("!H", b[12:14])[0]
        off, vlan = 14, None
        while et in (0x8100, 0x88A8) and len(b) >= off + 4:
            vlan = struct.unpack("!H", b[off:off + 2])[0] & 0x0FFF
            et = struct.unpack("!H", b[off + 2:off + 4])[0]
            off += 4
        src = mac_str(b[6:12])
        bug = BUG.cur
        if outgoing or (bug and src == bug["mac"]):
            self.leak(b, et, off)
            return
        if et <= 1500:                                       # 802.3 length: CDP rides in LLC/SNAP
            if b[0:6] == b"\x01\x00\x0c\xcc\xcc\xcc" and b[off:off + 8] == b"\xaa\xaa\x03\x00\x00\x0c\x20\x00":
                self.cdp(b[off + 8:], src)
            return
        if et == 0x88CC:
            self.lldp(b[off:], src)
            return
        if not b[6] & 1:
            self.seen(src, vlan)
        if et == 0x0806:
            self.arp(b[off:])
        elif et == 0x0800:
            self.ipv4(b[off:], src)

    def seen(self, mac, vlan=None, ip=None):
        now = time.time()
        with SL:
            h = S["hosts"].get(mac)
            if h is None:
                if len(S["hosts"]) >= 4096:
                    return
                known = mac in (self.baseline or {}).get("devices", {})
                h = S["hosts"][mac] = {"ip": "", "ips": [], "name": "", "vendor": "", "first": now, "last": now, "frames": 0,
                                       "known": known, "vlan": vlan}
                if self.baseline is not None and not known:
                    if self.learning():
                        self.baseline["devices"][mac] = {"ip": "", "name": "", "first": now}
                        h["known"] = True
                        self.dirty = True
                    else:
                        self.pending.setdefault(mac, now)
            h["last"] = now
            h["frames"] += 1
            if vlan is not None:
                h["vlan"] = vlan
            if ip:
                self.host_ip(h, ip)
            miss = S["net"].get("missing", {}).pop(mac, None)
        if miss and miss.get("alerted"):
            raise_alert("missing", "info", "Device back: %s" % dev_label(mac, h.get("ip")),
                        "Heard on the tap again after %s" % dur(now - miss["since"]))

    @staticmethod
    def host_ip(h, ip, strong=False):
        """strong = from the DHCP server's ack; ARP and packet addresses only fill an empty one (a spoofer
        answering for the gateway keeps its own address in the list)."""
        if ip in ("0.0.0.0", "255.255.255.255") or ip.startswith(("169.254.", "224.", "239.")):
            return
        if strong or not h.get("ip"):
            h["ip"] = ip
        if ip not in h["ips"]:
            h["ips"] = (h["ips"] + [ip])[-4:]

    def local(self, ip):
        sn = self.subnet()
        if not sn:
            return False
        try:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(sn, strict=False)
        except ValueError:
            return False

    # ---- ARP: who has which IP, gateway MAC, spoofing
    def arp(self, p):
        if len(p) < 28 or p[0:2] != b"\x00\x01" or p[2:4] != b"\x08\x00":
            return
        op = struct.unpack("!H", p[6:8])[0]
        sha, spa = mac_str(p[8:14]), ip_str(p[14:18])
        if spa == "0.0.0.0" or sha == "00:00:00:00:00:00":
            return                                            # ARP probe (address conflict check)
        now = time.time()
        with SL:
            h = S["hosts"].get(sha)
            if h:
                self.host_ip(h, spa)
        self.ipmac.setdefault(spa, {})[sha] = now
        self.macips.setdefault(sha, {})[spa] = now
        if not self.subnet():
            self.guess_subnet(spa)
        if not cfgb("ARP_WATCH"):
            return
        gw = self.gateway()
        if op == 2:
            w = self.arp_n.setdefault(sha, [now, 0])
            if now - w[0] > 10:
                w[0], w[1] = now, 0
            w[1] += 1
            if w[1] == max(5, cfgi("ARP_FLOOD", 50)):
                raise_alert("arp", "warning", "ARP flood from %s" % dev_label(sha, spa),
                            "%d ARP replies in 10 seconds from %s - ARP poisoning tool?" % (w[1], idm(sha)),
                            key="arpflood:%s:%d" % (sha, int(now // 600)))
        if gw and spa == gw:
            with SL:
                S["net"]["gateway_mac"] = sha
            b = self.baseline
            if b is not None:
                if not b.get("gateway_mac"):
                    b["gateway_mac"] = sha
                    b["gateway"] = gw
                    self.dirty = True
                    log("gateway %s is %s" % (gw, sha))
                elif b["gateway_mac"] != sha:
                    raise_alert("arp", "critical", "Gateway MAC changed",
                                "Gateway %s now answers as %s (baseline %s) - possible ARP spoofing / MITM"
                                % (gw, idm(sha), idm(b["gateway_mac"])), key="gwmac:%s:%s" % (gw, sha))
        ips = {i for i, t in self.macips.get(sha, {}).items() if now - t < 600}
        if gw and gw in ips and len(ips) > 1:
            raise_alert("arp", "critical", "Duplicate gateway MAC",
                        "%s claims the gateway %s and %s - possible ARP spoofing" % (idm(sha), gw, ", ".join(sorted(ips - {gw}))),
                        key="dup:%s" % sha)
        macs = {m for m, t in self.ipmac.get(spa, {}).items() if now - t < 60}
        if len(macs) > 1 and spa != gw:
            raise_alert("arp", "warning", "IP address conflict %s" % spa,
                        "%s is answered by %s at the same time - spoofing or a duplicate address"
                        % (spa, " and ".join(idm(m) for m in sorted(macs))), key="ipconf:%s:%s" % (spa, ",".join(sorted(macs))))

    def guess_subnet(self, ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return
        if not a.is_private:
            return
        net = str(ipaddress.ip_network(ip + "/24", strict=False))
        s = self.guess.setdefault(net, set())
        s.add(ip)
        if len(s) >= 3:
            log("subnet guessed from ARP: %s" % net)
            self.set_net(subnet=net, subnet_src="ARP (guess, /24)")

    # ---- IPv4: DHCP, local addresses
    def ipv4(self, p, src):
        if len(p) < 20 or p[0] >> 4 != 4:
            return
        ihl = (p[0] & 15) * 4
        proto = p[9]
        sip = ip_str(p[12:16])
        if self.local(sip):
            with SL:
                h = S["hosts"].get(src)
                if h:
                    self.host_ip(h, sip)
        if proto == 17 and len(p) >= ihl + 8:
            sport, dport = struct.unpack("!HH", p[ihl:ihl + 4])
            if (sport, dport) in ((67, 68), (68, 67), (67, 67)):
                self.dhcp(p[ihl + 8:], sip, src, from_server=(sport == 67))

    def dhcp(self, d, sip, src, from_server):
        if len(d) < 240 or d[236:240] != b"\x63\x82\x53\x63":
            return
        chaddr = mac_str(d[28:34])
        yi = ip_str(d[16:20])
        opts, i = {}, 240
        while i < len(d) and d[i] != 255:
            if d[i] == 0:
                i += 1
                continue
            if i + 1 >= len(d):
                break
            o, ln = d[i], d[i + 1]
            opts[o] = d[i + 2:i + 2 + ln]
            i += 2 + ln
        mtype = opts.get(53, b"\0")[0] if opts.get(53) else 0
        txt = lambda o: opts[o].decode("utf-8", "replace").strip("\0 ") if o in opts else ""
        now = time.time()
        if not from_server:
            name = txt(12)
            if not name and 81 in opts and len(opts[81]) > 3:
                name = opts[81][3:].decode("utf-8", "replace").strip("\0 .")
            vc = txt(60)
            with SL:
                h = S["hosts"].get(chaddr)
                if h:
                    if name and h.get("name") != name:
                        h["name"] = name[:60]
                        log("DHCP host name %s = %s" % (chaddr, name))
                    if vc:
                        h["vendor"] = vc[:40]
                    if 50 in opts and len(opts[50]) == 4:
                        self.host_ip(h, ip_str(opts[50]))
            if name and self.baseline and chaddr in self.baseline.get("devices", {}):
                if self.baseline["devices"][chaddr].get("name") != name:
                    self.baseline["devices"][chaddr]["name"] = name
                    self.dirty = True
            return
        if mtype not in (2, 5, 6):
            return
        sid = ip_str(opts[54]) if len(opts.get(54, b"")) == 4 else sip
        mask = opts.get(1, b"")
        router = ip_str(opts[3][:4]) if len(opts.get(3, b"")) >= 4 else ""
        trusted = True
        if cfgb("DHCP_WATCH"):
            allowed = [a.strip() for a in cfg("DHCP_KNOWN").split(",") if a.strip()]
            with SL:
                srv = S["net"].setdefault("dhcp_servers", {})
                e = srv.setdefault(sid, {"mac": src, "first": now, "offers": 0})
                e.update({"mac": src, "last": now, "offered": yi, "router": router})
                e["offers"] += 1
                learned = S["net"].setdefault("dhcp_known", [])
                if not allowed and not learned:
                    learned.append(sid)
                    log("DHCP server learned: %s (%s)" % (sid, src))
                    save_state()
                ok = allowed or learned
                S["net"]["dhcp"] = ", ".join("%s (%d offer%s%s)" % (k, v["offers"], "" if v["offers"] == 1 else "s", "" if k in ok else ", ROGUE")
                                             for k, v in srv.items())
            trusted = sid in ok
            if not trusted:
                raise_alert("dhcp", "critical", "Rogue DHCP server %s" % sid,
                            "DHCP %s from %s (%s) offering %s%s; known server(s): %s" % (
                                {2: "offer", 5: "ack", 6: "nak"}[mtype], sid, idm(src), yi,
                                (", router " + router) if router else "", ", ".join(ok) or "none"), key="dhcp:%s" % sid)
        if not trusted or mtype not in (2, 5) or yi == "0.0.0.0":
            return                                           # a rogue server never sets the subnet or gateway
        with SL:
            h = S["hosts"].get(chaddr)
            if h:
                self.host_ip(h, yi, strong=True)
        if len(mask) == 4 and not cfg("WATCH_SUBNET").strip():
            net = str(ipaddress.ip_network("%s/%s" % (yi, ip_str(mask)), strict=False))
            if net != S["net"].get("subnet"):
                log("subnet from DHCP: %s, router %s, server %s" % (net, router or "?", sid))
            kw = {"subnet": net, "subnet_src": "DHCP"}
            if router:
                kw["router"] = router
            if 6 in opts:
                kw["dns"] = ", ".join(ip_str(opts[6][j:j + 4]) for j in range(0, len(opts[6]) - 3, 4))
            self.set_net(**kw)

    # ---- switch and port: LLDP and CDP
    def lldp(self, p, src):
        info, i = {"proto": "LLDP", "mac": src}, 0
        while i + 2 <= len(p):
            t, ln = p[i] >> 1, ((p[i] & 1) << 8) | p[i + 1]
            v = p[i + 2:i + 2 + ln]
            i += 2 + ln
            if t == 0:
                break
            s = lambda b: b.decode("utf-8", "replace").strip("\0 ")
            if t == 1 and v:
                info["chassis"] = mac_str(v[1:7]) if v[0] == 4 and len(v) == 7 else s(v[1:])
            elif t == 2 and v:
                info["port"] = mac_str(v[1:7]) if v[0] == 3 and len(v) == 7 else s(v[1:])
            elif t == 4:
                info["port_desc"] = s(v)
            elif t == 5:
                info["name"] = s(v)
            elif t == 6:
                info["desc"] = s(v)[:120]
            elif t == 8 and len(v) >= 6 and v[1] == 1:
                info["mgmt"] = ip_str(v[2:6])
            elif t == 127 and len(v) >= 6 and v[0:3] == b"\x00\x80\xc2" and v[3] == 1:
                info["vlan"] = struct.unpack("!H", v[4:6])[0]
        self.switch_update(info)

    def cdp(self, p, src):
        info, i = {"proto": "CDP", "mac": src}, 4
        while i + 4 <= len(p):
            t, ln = struct.unpack("!HH", p[i:i + 4])
            if ln < 4:
                break
            v = p[i + 4:i + ln]
            i += ln
            s = lambda b: b.decode("utf-8", "replace").strip("\0 ")
            if t == 1:
                info["name"] = s(v)
            elif t == 3:
                info["port"] = s(v)
            elif t == 6:
                info["desc"] = s(v)[:120]
            elif t == 10 and len(v) >= 2:
                info["vlan"] = struct.unpack("!H", v[:2])[0]
            elif t in (2, 0x16) and len(v) >= 9 and v[4] == 1 and v[5] == 1 and v[6] == 0xCC:
                info["mgmt"] = ip_str(v[9:13]) if len(v) >= 13 else ""
        self.switch_update(info)

    def switch_update(self, info):
        info["name"] = info.get("name") or info.get("chassis", "?")
        info["time"] = time.time()
        with SL:
            old = dict(S["switch"])
            S["switch"] = info
        label = lambda d: "%s port %s%s" % (d.get("name", "?"), d.get("port", "?"),
                                            (" (%s)" % d["port_desc"]) if d.get("port_desc") and d.get("port_desc") != d.get("port") else "")
        same = old and old.get("name") == info["name"] and old.get("port") == info.get("port")
        if same:
            return
        save_state()
        if not cfgb("SWITCH_WATCH"):
            return
        vl = (", VLAN %s" % info["vlan"]) if info.get("vlan") else ""
        if not old:
            log("switch: %s via %s" % (label(info), info["proto"]))
            raise_alert("switch", "info", "Tapped switch port: %s" % label(info),
                        "%s from %s%s%s" % (info["proto"], info["name"], vl, (", management " + info["mgmt"]) if info.get("mgmt") else ""),
                        marker=False, key="sw:%s:%s" % (info["name"], info.get("port")))
        else:
            raise_alert("switch", "warning", "Switch port changed",
                        "Now %s%s (%s), was %s%s" % (label(info), vl, info["proto"], label(old),
                                                     " before PlunderTAK restarted" if old.get("stale") else ""),
                        key="swchg:%s:%s" % (info["name"], info.get("port")))

    # ---- frames this computer sent through the bug
    def leak(self, b, et, off):
        now = time.time()
        if SCAN.running or not BUG.want_muted or now < BUG.settle:
            return
        with SL:
            S["tap"]["leaks"] = S["tap"].get("leaks", 0) + 1
        if now - self.leak_t < 3600:
            return
        self.leak_t = now
        what = ETHER_NAMES.get(et, "0x%04x" % et)
        what = ("an " if what[0] in "AEIOU" else "a ") + what
        if et == 0x0800 and len(b) >= off + 24 and b[off + 9] == 17:
            ihl = (b[off] & 15) * 4
            what += " UDP port %d" % struct.unpack("!H", b[off + ihl + 2:off + ihl + 4])[0]
        raise_alert("mute", "warning", "Computer not quiet on the tap",
                    "This computer sent %s frame through the Plunder Bug while it should be muted - another program "
                    "(network manager, DHCP client, VPN) is using the bug adapter" % what, marker=False, key="leak:%d" % int(now))

    # ---- every few seconds: new-device alerts, missing devices, quiet tap, saving
    def tick(self):
        now = time.time()
        dt, self.prev_tick = now - (getattr(self, "prev_tick", 0) or now), now
        with SL:
            live = bool(BUG.cur) and now - S["tap"].get("last", 0) < 60
        if self.baseline is not None and self.baseline.get("learn_until", 0) > now and not live:
            self.baseline["learn_until"] += dt          # learning waits while nothing is heard (no bug, cable pulled)
            self.publish()
        if self.baseline is not None and self.baseline.get("learn_until") and now >= self.baseline["learn_until"] > 0 \
                and not self.baseline.get("devices"):
            self.baseline["learn_until"] = now + max(30, cfgi("BASELINE_LEARN", 300))   # nothing learned yet: keep learning
        if self.baseline is not None and self.baseline.get("learn_until") and now >= self.baseline["learn_until"] > 0:
            self.baseline["learn_until"] = 0
            self.dirty = True
            n = len(self.baseline.get("devices", {}))
            log("baseline saved for %s: %s" % (self.baseline.get("network"), ndev(n)))
            raise_alert("new_device", "info", "Baseline saved", "%s learned on %s - new ones are alerted from now on"
                        % (ndev(n), self.baseline.get("network")), marker=False)
        delay = max(0, cfgi("NEW_DEVICE_DELAY", 20))
        for mac, t in list(self.pending.items()):
            if now - t < delay:
                continue
            self.pending.pop(mac, None)
            with SL:
                h = dict(S["hosts"].get(mac) or {})
            if not h or h.get("known") or h.get("alerted"):
                continue
            with SL:
                S["hosts"][mac]["alerted"] = True
            bits = [b for b in ((h.get("name") and "host name %s" % h["name"]), (h.get("vendor") and "DHCP class %s" % h["vendor"]),
                                (h.get("vlan") is not None and "VLAN %s" % h["vlan"])) if b]
            label = devices().get(mac, {}).get("name") or h.get("name")
            label = ("%s (%s)" % (label, h["ip"]) if h.get("ip") else label) if label else (h.get("ip") or idm(mac))
            raise_alert("new_device", "warning", "New device %s" % label,
                        "MAC %s%s%s on %s, not in the baseline" % (idm(mac), (" at " + h["ip"]) if h.get("ip") else "",
                                                                  (" (%s)" % ", ".join(bits)) if bits else "", self.subnet() or "the tap"),
                        key="new:%s:%s" % (self.key, mac))
        after = max(60, cfgi("MISSING_AFTER", 1800))
        for mac, meta in devices().items():
            if not meta.get("watch"):
                continue
            with SL:
                h = S["hosts"].get(mac)
                miss = S["net"].setdefault("missing", {})
                if not h or mac in miss or now - h["last"] < after:
                    continue
                miss[mac] = {"since": h["last"], "alerted": True}
            raise_alert("missing", "critical", "Device missing: %s" % dev_label(mac, h.get("ip")),
                        "Watched device %s not heard on the tap for %s" % (idm(mac), dur(now - h["last"])),
                        key="missing:%s:%d" % (mac, int(h["last"])))
        t = S["tap"]
        quiet = max(30, cfgi("LINK_QUIET", 120))
        if BUG.cur and t.get("capture") and cfgb("LINK_WATCH"):
            last = t.get("last") or t.get("started") or now
            if now - last > quiet and not self.quiet_alerted:
                self.quiet_alerted = True
                raise_alert("link", "warning", "No traffic on the tap",
                            "Nothing heard on the Plunder Bug for %s - Ethernet cable pulled, or the far side is off?" % dur(now - last))
            elif now - last < quiet and self.quiet_alerted:
                self.quiet_alerted = False
                raise_alert("link", "info", "Tap traffic back", "Frames on the Plunder Bug again", marker=False)
        with SL:
            for m in [m for m, h in S["hosts"].items() if now - h["last"] > 7 * 86400 and not devices().get(m)]:
                del S["hosts"][m]
            n = t.get("frames", 0)
            dt = now - t.get("_rt", now - 1)
            if dt >= 5:
                t["rate"] = round((n - t.get("_rn", n)) / dt, 1)
                t["_rt"], t["_rn"] = now, n
        self.publish()
        self.save_baseline()

    def run(self):
        while True:
            time.sleep(5)
            try:
                if self.key is None:
                    self.set_net()
                self.tick()
            except Exception as e:
                log("watch: %s" % e, "warning")
                traceback.print_exc()


WATCH = Watch()

# ----------------------------------------------------------------------------------------------
# optional active scan (ACTIVE_SCAN 1): unmute, get an address, find hosts (nmap when installed), mute again
# ----------------------------------------------------------------------------------------------
def arp_table():
    """[(ip, mac)] from this computer's ARP cache, any OS."""
    out = []
    for line in run(["arp", "-a"] if have("arp") else ["ip", "neigh"], 15).splitlines():
        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\D.*?\b([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\b", line)
        if m:
            mac = ":".join("%02x" % int(o, 16) for o in re.split("[:-]", m.group(2)))
            if mac not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") and not int(mac[:2], 16) & 1:
                out.append((m.group(1), mac))
    return out


class Scan:
    def __init__(self):
        self.running = False
        self.lock = threading.Lock()

    def start(self, why="web console"):
        if not cfgb("ACTIVE_SCAN"):
            raise RuntimeError("active scans are off (turn on ACTIVE_SCAN in Settings)")
        if not BUG.cur:
            raise RuntimeError("no Plunder Bug plugged in")
        with self.lock:
            if self.running:
                raise RuntimeError("a scan is already running")
            self.running = True
        threading.Thread(target=self._run, args=(why,), daemon=True).start()
        return "Active scan started - the bug is unmuted until it ends"

    def wait_ip(self, bug):
        t0 = time.time()
        end = t0 + max(5, cfgi("SCAN_WAIT_IP", 30))
        tried = False
        while time.time() < end:
            ip = bug_ipv4(bug)
            if ip:
                return ip
            if IS_LINUX and not tried and time.time() - t0 > 6:
                tried = True                 # no network manager took it: ask a DHCP client directly
                for c in (["dhclient", "-1", bug["name"]], ["dhcpcd", "-1", "-t", "20", bug["name"]],
                          ["udhcpc", "-i", bug["name"], "-n", "-q", "-t", "5"],
                          ["busybox", "udhcpc", "-i", bug["name"], "-n", "-q", "-t", "5"]):
                    if have(c[0]):
                        run_rc(c, 30)
                        break
            time.sleep(2)
        return ""

    def _run(self, why):
        bug = BUG.cur
        t0 = time.time()
        with SL:
            S["scan"].update({"running": True, "started": t0, "why": why, "result": "unmuting"})
        log("active scan (%s): unmuting %s" % (why, bug["name"]))
        result = ""
        try:
            BUG.apply(False)
            with SL:
                S["scan"]["result"] = "waiting for an address"
            ip = self.wait_ip(bug)
            if not ip:
                result = "no address on the tapped network (no DHCP answer in %ss)" % cfg("SCAN_WAIT_IP")
                return
            net = ipaddress.ip_interface(ip).network
            if net.num_addresses > 256:
                net = ipaddress.ip_interface(ip.split("/")[0] + "/24").network
            if not WATCH.subnet():
                WATCH.set_net(subnet=str(ipaddress.ip_interface(ip).network), subnet_src="active scan address")
            with SL:
                S["scan"]["result"] = "scanning %s from %s" % (net, ip.split("/")[0])
            found = {}
            if have("nmap"):
                ports = cfgi("SCAN_PORTS", 0)
                cmd = ["nmap", "-n", "-T3", "--max-rate", str(max(1, cfgi("SCAN_RATE", 50))), "-oX", "-"]
                cmd += ["--top-ports", str(ports)] if ports > 0 else ["-sn"]
                if not IS_WIN:
                    cmd += ["-e", bug["name"]]
                out = run(cmd + [str(net)], timeout=1800)
                for h in re.findall(r"<host\b.*?</host>", out, re.S):
                    a = re.search(r'addr="([\d.]+)" addrtype="ipv4"', h)
                    m = re.search(r'addr="([0-9A-Fa-f:]{17})" addrtype="mac"(?: vendor="([^"]*)")?', h)
                    if a and m:
                        op = ["%s/%s" % (p[1], p[0]) for p in re.findall(r'<port protocol="(\w+)" portid="(\d+)"><state state="open"', h)]
                        found[m.group(1).lower()] = {"ip": a.group(1), "vendor": m.group(2) or "", "ports": op}
                how = "nmap"
            else:
                my = ip.split("/")[0]
                # a small UDP packet to every address makes this computer ARP for it; then read the ARP cache
                us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    if IS_LINUX:
                        try:
                            us.setsockopt(socket.SOL_SOCKET, 25, (bug["name"] + "\0").encode())   # SO_BINDTODEVICE
                        except OSError:
                            pass
                    for a in net.hosts():
                        if str(a) != my:
                            try:
                                us.sendto(b"PlunderTAK", (str(a), 9))
                            except OSError:
                                pass
                            time.sleep(max(0.002, 1.0 / max(1, cfgi("SCAN_RATE", 50))))
                finally:
                    us.close()
                time.sleep(3)
                for a, m in arp_table():
                    if ipaddress.ip_address(a) in net:
                        found[m] = {"ip": a, "vendor": "", "ports": []}
                how = "ARP sweep"
            for m, d in found.items():
                if m == bug["mac"]:
                    continue
                WATCH.seen(m, ip=d["ip"])
                with SL:
                    h = S["hosts"].get(m)
                    if h is not None:
                        if d["vendor"]:
                            h["maker"] = d["vendor"]
                        if d["ports"] or cfgi("SCAN_PORTS", 0) > 0:
                            h["ports"] = d["ports"][:40]
                        h["scanned"] = time.time()
            result = "%d host%s on %s (%s, %s)" % (len(found), "" if len(found) == 1 else "s", net, how, dur(time.time() - t0))
            raise_alert("new_device", "info", "Active scan done", result, marker=False)
        except Exception as e:
            result = "failed: %s" % e
            log("active scan: %s" % e, "warning")
        finally:
            if BUG.want_muted and BUG.cur:
                try:
                    BUG.apply(True)
                except Exception as e:
                    log("could not mute the bug again after the scan: %s" % e, "error")
                    raise_alert("mute", "critical", "Bug not muted after scan", str(e), marker=False)
            with SL:
                S["scan"].update({"running": False, "last": time.time(), "result": result})
            self.running = False
            log("active scan: %s" % result)

    def loop(self):
        while True:
            time.sleep(30)
            iv = cfgi("SCAN_INTERVAL", 0)
            if iv > 0 and cfgb("ACTIVE_SCAN") and BUG.cur and not self.running and time.time() - S["scan"].get("last", 0) > iv * 60:
                try:
                    self.start("every %d min" % iv)
                except RuntimeError:
                    pass


SCAN = Scan()

# ----------------------------------------------------------------------------------------------
# location: this computer's GPS first (Windows location, Android location, gpsd, or a serial NMEA GPS), then the shared list
# ----------------------------------------------------------------------------------------------
LOC_ORDER = ["gps", "atak", "site", "manual", "ip"]

WIN_LOCATION_PS = r"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Device
$w = New-Object System.Device.Location.GeoCoordinateWatcher([System.Device.Location.GeoPositionAccuracy]::High)
$w.Start()
$inv = [System.Globalization.CultureInfo]::InvariantCulture
while ($true) {
  $c = $w.Position.Location
  if ($c -and -not $c.IsUnknown) {
    $alt = if ([double]::IsNaN($c.Altitude)) { 0 } else { $c.Altitude }
    [Console]::WriteLine('FIX ' + $c.Latitude.ToString($inv) + ' ' + $c.Longitude.ToString($inv) + ' ' + $c.HorizontalAccuracy.ToString($inv) + ' ' + ([double]$alt).ToString($inv))
  } else {
    [Console]::WriteLine('NOFIX ' + $w.Status + ' ' + $w.Permission)
  }
  [Console]::Out.Flush()
  Start-Sleep -Seconds 5
}
"""


class WinSerial:
    """A COM port with a read timeout, through kernel32 (no pyserial)."""
    def __init__(self, port, baud):
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateFileW.restype = ctypes.c_void_p
        k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
                                  ctypes.c_uint32, ctypes.c_void_p]
        for f in ("BuildCommDCBW", "SetCommState", "SetCommTimeouts", "ReadFile", "CloseHandle"):
            getattr(k, f).restype = ctypes.c_int
        k.BuildCommDCBW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p]
        k.SetCommState.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k.SetCommTimeouts.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        k.ReadFile.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p]
        k.CloseHandle.argtypes = [ctypes.c_void_p]
        self.k = k
        h = k.CreateFileW("\\\\.\\" + port, 0x80000000, 0, None, 3, 0, None)
        if h is None or h == ctypes.c_void_p(-1).value:
            raise RuntimeError("cannot open %s (error %d - in use by another program?)" % (port, ctypes.get_last_error()))
        self.h = h
        dcb = ctypes.create_string_buffer(28)
        struct.pack_into("<I", dcb, 0, 28)
        if k.BuildCommDCBW("baud=%d parity=N data=8 stop=1" % baud, dcb):
            k.SetCommState(h, dcb)
        k.SetCommTimeouts(h, struct.pack("<5I", 50, 0, 1000, 0, 0))

    def read(self):
        buf = ctypes.create_string_buffer(4096)
        n = ctypes.c_uint32(0)
        if not self.k.ReadFile(self.h, buf, 4096, ctypes.byref(n), None):
            raise RuntimeError("read failed (error %d)" % ctypes.get_last_error())
        return buf.raw[:n.value]

    def close(self):
        self.k.CloseHandle(self.h)


class PosixSerial:
    def __init__(self, dev, baud):
        if have("stty"):
            run(["stty", "-f" if IS_MAC else "-F", dev, str(baud), "raw", "-echo"], 5)
        self.fd = os.open(dev, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)

    def read(self):
        r, _, _ = select.select([self.fd], [], [], 1)
        return os.read(self.fd, 4096) if r else b""

    def close(self):
        os.close(self.fd)


def android_elapsed(t):
    """'+1d2h3m4s567ms' (dumpsys elapsed realtime) -> seconds."""
    sec = 0.0
    for v, u in re.findall(r"(\d+)(ms|d|h|m|s)", t):
        sec += int(v) * {"ms": 0.001, "d": 86400, "h": 3600, "m": 60, "s": 1}[u]
    return sec


def android_location(max_age=None):
    """The freshest location in 'dumpsys location' -> (lat, lon, ce, hae) or None."""
    max_age = max_age or max(10, cfgi("GPS_MAX_AGE", 30))
    out = run(["dumpsys", "location"], 15)
    try:
        up = float(open("/proc/uptime").read().split()[0])
    except Exception:
        up = None
    best = None
    for m in re.finditer(r"Location\[(\w+) (-?\d+\.\d+),\s*(-?\d+\.\d+)([^\]]*)\]", out):
        rest = m.group(4)
        et = re.search(r"et=(\+[0-9dhms]+)", rest)
        age = (up - android_elapsed(et.group(1))) if (et and up) else None
        if age is None or age < 0 or age > max_age:
            continue
        acc = re.search(r"(?:hAcc|acc)=([\d.]+)", rest)
        alt = re.search(r"alt=(-?[\d.]+)", rest)
        cand = (age, float(m.group(2)), float(m.group(3)), max(3, round(float(acc.group(1)))) if acc else 10,
                float(alt.group(1)) if alt else 0.0)
        if best is None or cand[0] < best[0]:
            best = cand
    return best[1:] if best else None


def serial_ports():
    if IS_WIN:
        rc, out = ps("[System.IO.Ports.SerialPort]::GetPortNames() -join ' '", 15)
        return sorted(set(re.findall(r"COM\d+", out)), key=lambda p: int(p[3:]))
    pats = ("cu.usbmodem", "cu.usbserial", "tty.usbmodem") if IS_MAC else ("ttyACM", "ttyUSB")
    return sorted("/dev/" + n for n in (os.listdir("/dev") if os.path.isdir("/dev") else []) if n.startswith(pats))


class Gps:
    def set(self, **kw):
        with SL:
            S["gps"].update(kw)

    def run(self):
        while True:
            src = cfg("GPS_SOURCE", "auto").lower()
            if src == "off":
                self.set(source="off", fix=False, error="")
                time.sleep(15)
                continue
            order = [src] if src != "auto" else (["windows", "serial"] if IS_WIN else (["android", "gpsd", "serial"] if IS_ANDROID else ["gpsd", "serial"]))
            for s in order:
                try:
                    getattr(self, "run_" + s)()
                except Exception as e:
                    self.set(error="%s: %s" % (s, e), fix=False)
                    log("GPS %s: %s" % (s, e), "debug")
            time.sleep(15)

    # Windows location (the CF-33's built-in GPS feeds it; needs Location on in Windows Settings)
    def run_windows(self):
        if not IS_WIN:
            raise RuntimeError("only on Windows")
        p = subprocess.Popen(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", WIN_LOCATION_PS],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **SUB)
        self.set(source="windows", device="Windows location")
        nofix_since = time.time()
        try:
            for line in iter(p.stdout.readline, b""):
                f = line.decode("utf-8", "replace").split()
                if f and f[0] == "FIX" and len(f) >= 5:
                    acc = float(f[3])
                    self.set(lat=float(f[1]), lon=float(f[2]), ce=max(3, round(acc)) if acc > 0 else 10, hae=float(f[4]),
                             fix=True, time=time.time(), error="")
                    nofix_since = time.time()
                elif f and f[0] == "NOFIX":
                    self.set(fix=False, error="Windows location: %s" % " ".join(f[1:]))
                    if "Denied" in line.decode("utf-8", "replace") or time.time() - nofix_since > 120:
                        break                       # try a serial GPS instead
                elif f:
                    self.set(error="Windows location: %s" % line.decode("utf-8", "replace").strip()[:160])
        finally:
            p.kill()

    # Android (rooted phone): the phone's last location from "dumpsys location" - fresh while ATAK or a map app uses the GPS
    def run_android(self):
        if not IS_ANDROID:
            raise RuntimeError("only on Android")
        self.set(source="android", device="Android location")
        fails = 0
        while cfg("GPS_SOURCE", "auto").lower() in ("auto", "android"):
            fix = android_location()
            if fix:
                fails = 0
                self.set(lat=fix[0], lon=fix[1], ce=fix[2], hae=fix[3], fix=True, time=time.time(), error="")
            else:
                fails += 1
                self.set(fix=False, error="Android location: no fresh fix (open ATAK or a map app so the phone uses its GPS)")
                if fails >= 12:
                    return                          # about 2 minutes without a fix: try gpsd / serial
            time.sleep(10)

    # gpsd on Linux / macOS / Raspberry Pi
    def run_gpsd(self):
        s = socket.create_connection(("127.0.0.1", 2947), timeout=5)
        self.set(source="gpsd", device="gpsd 127.0.0.1:2947")
        try:
            s.sendall(b'?WATCH={"enable":true,"json":true}\n')
            s.settimeout(30)
            buf = b""
            while True:
                chunk = s.recv(8192)
                if not chunk:
                    raise RuntimeError("gpsd closed")
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    try:
                        d = json.loads(line)
                    except ValueError:
                        continue
                    if d.get("class") == "TPV":
                        if d.get("mode", 0) >= 2 and "lat" in d:
                            self.set(lat=d["lat"], lon=d["lon"], hae=d.get("altHAE", d.get("alt", 0)) or 0,
                                     ce=max(3, round(d.get("eph") or ((d.get("epx", 5) + d.get("epy", 5)) / 2))), fix=True,
                                     time=time.time(), error="")
                        else:
                            self.set(fix=False)
                    elif d.get("class") == "SKY":
                        self.set(sats=len([v for v in d.get("satellites", []) if v.get("used")]))
        finally:
            s.close()

    # serial NMEA GPS (u-blox / VK-162 style, or the CF-33's GPS COM port)
    def run_serial(self):
        dev = cfg("GPS_DEVICE", "auto")
        cands = serial_ports() if dev in ("", "auto") else [dev]
        if not cands:
            raise RuntimeError("no serial GPS found")
        for d in cands:
            try:
                port = WinSerial(d, cfgi("GPS_BAUD", 9600)) if IS_WIN else PosixSerial(d, cfgi("GPS_BAUD", 9600))
            except Exception as e:
                self.set(error="%s: %s" % (d, e))
                continue
            self.set(source="serial", device=d)
            buf, last, good = b"", time.time(), False
            try:
                while time.time() - last < 20:
                    chunk = port.read()
                    if not chunk:
                        continue
                    buf += chunk
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        if self.nmea(line.decode("ascii", "replace").strip()):
                            last, good = time.time(), True
                    buf = buf[-2048:]
                    if not good and time.time() - last > 8:
                        break                         # not a GPS: try the next port
            except Exception as e:
                self.set(error="%s: %s" % (d, e))
            finally:
                port.close()
        raise RuntimeError("no NMEA data on %s" % ", ".join(cands))

    @staticmethod
    def dm(v, h):
        if not v:
            return None
        d = float(v)
        deg = int(d / 100)
        val = deg + (d - deg * 100) / 60
        return -val if h in ("S", "W") else val

    def nmea(self, line):
        """-> True for a valid NMEA sentence."""
        if not line.startswith("$") or "*" not in line:
            return False
        body, _, cks = line[1:].partition("*")
        c = 0
        for ch in body:
            c ^= ord(ch)
        if cks[:2].upper() != "%02X" % c:
            return False
        f = body.split(",")
        t = f[0][2:]
        with SL:
            g = S["gps"]
            if t == "GGA" and len(f) > 9:
                q = int(f[6] or 0)
                g["sats"] = int(f[7] or 0)
                if q > 0 and f[2]:
                    hdop = float(f[8] or 2)
                    g.update({"lat": self.dm(f[2], f[3]), "lon": self.dm(f[4], f[5]), "hae": float(f[9] or 0),
                              "ce": max(3, round(hdop * 5)), "fix": True, "time": time.time(), "error": ""})
                else:
                    g["fix"] = False
            elif t == "RMC" and len(f) > 6:
                if f[2] == "A" and f[3]:
                    g.update({"lat": self.dm(f[3], f[4]), "lon": self.dm(f[5], f[6]), "fix": True, "time": time.time(), "error": ""})
                    g.setdefault("ce", 10)
                else:
                    g["fix"] = False
        return True


def locate():
    mode = cfg("LOC_MODE", "auto").lower()
    order = LOC_ORDER if mode not in LOC_ORDER else [mode] + [m for m in LOC_ORDER if m != mode]
    for m in order:
        r = None
        if m == "gps":
            g = S["gps"]
            if g["fix"] and g.get("lat") is not None and time.time() - g["time"] < max(5, cfgi("GPS_MAX_AGE", 30)):
                r = (g["lat"], g["lon"], g.get("ce", 10), g.get("hae", 0))
        elif m == "atak" and cfg("MY_ATAK"):
            with SL:
                for c in S["contacts"].values():
                    if c["callsign"] == cfg("MY_ATAK") and time.time() - c["time"] < cfgi("ANCHOR_MAX_AGE", 1800):
                        r = (c["lat"], c["lon"], max(10, c["ce"] if c["ce"] < 9999999 else 10), 0)
        elif m == "site" and cfg("SITE"):
            for s in sites():
                if s["name"] == cfg("SITE"):
                    r = (s["lat"], s["lon"], 10, 0)
        elif m == "manual" and cfg("MANUAL_LAT") and cfg("MANUAL_LON"):
            try:
                r = (float(cfg("MANUAL_LAT")), float(cfg("MANUAL_LON")), 10, 0)
            except ValueError:
                pass
        elif m == "ip" and cfgb("IPGEO"):
            g = ipgeo()
            if g["lat"] is not None:
                r = (g["lat"], g["lon"], 25000, 0)
        if r:
            with SL:
                changed = S["pos"]["src"] != m
                S["pos"] = {"lat": r[0], "lon": r[1], "ce": r[2], "hae": r[3], "src": m, "time": time.time()}
            if changed:
                log("location from %s: %s" % (m, fmt_ll(r[0], r[1])))
                save_state()
            return
    if cfgb("IPGEO"):
        ipgeo()     # still fill in the public IP for the status


# ----------------------------------------------------------------------------------------------
# status
# ----------------------------------------------------------------------------------------------
def status_collect():
    st = {"os": OS_NAME, "host": socket.gethostname(), "python": sys.version.split()[0], "admin": is_admin(),
          "public_ip": S["status"].get("public_ip", ""), "isp": S["status"].get("isp", ""),
          "dns": DNS_CACHE.get(cfg("TAK_HOST"), ""), "pcap": PCAP_LIB.get("version", ""),
          "tools": {t: have(t) for t in ("nmap", "iptables", "ip6tables", "nmcli", "networksetup", "powershell", "openssl")}}
    with SL:
        S["status"] = st
    return st


def status_text():
    b, t, n, sw, p = S["bug"], S["tap"], S["net"], S["switch"], S["pos"]
    parts = ["%s %s on %s" % (PRODUCT, VERSION, OS_NAME),
             "Bug: %s" % ("%s, %s" % (b.get("iface"), {True: "muted (quiet)", False: "UNMUTED (active)"}.get(b.get("muted"), "mute unknown"))
                          if b.get("state") == "found" else "not plugged in")]
    if t.get("capture"):
        parts.append("Tap: %d frames, last %s" % (t.get("frames", 0), (dur(time.time() - t["last"]) + " ago") if t.get("last") else "none yet"))
    if cfgb("WATCH"):
        parts.append("Network: %s, gateway %s" % (n.get("subnet") or "learning", n.get("router") or cfg("GATEWAY") or "?"))
        parts.append("Devices: %d (%d new)%s" % (len(S["hosts"]), n.get("new", 0), ", learning baseline" if n.get("learning") else ""))
        if n.get("dhcp"):
            parts.append("DHCP: " + n["dhcp"])
    if sw.get("name"):
        parts.append("Switch: %s port %s%s" % (sw["name"], sw.get("port", "?"), (" VLAN %s" % sw["vlan"]) if sw.get("vlan") else ""))
    if S["scan"].get("last"):
        parts.append("Last scan: %s" % S["scan"].get("result", ""))
    parts.append("Location: %s, +/- %s m" % (p["src"], int(p["ce"]) if p["ce"] < 9999999 else "?"))
    return "\n".join(parts)


def sa_loop():
    while True:
        try:
            status_collect()
            locate()
            if TAK.connected():
                TAK.send(sa_event())
        except Exception as e:
            log("SA: %s" % e, "warning")
            traceback.print_exc()
        time.sleep(max(10, cfgi("SA_INTERVAL", 30)))


def housekeeping():
    last_cert = 0
    while True:
        time.sleep(15)
        scan_certs()
        if time.time() - last_cert > 3600:
            last_cert = time.time()
            cert_check()
        now = time.time()
        with SL:
            for k in [k for k, c in S["contacts"].items() if (c.get("stale") or c["time"] + 900) < now - 3600]:
                del S["contacts"][k]

def survey_build():
    now = time.time()
    sid = uuid.uuid4().hex[:8]
    muid = "%s.survey.%s" % (my_uid(), sid)
    name = "%s-survey-%s" % (re.sub(r"[^A-Za-z0-9_-]", "_", cfg("CALLSIGN")), time.strftime("%Y%m%d-%H%M", time.localtime(now)))
    DEVS = devices()
    with SL:
        n = dict(S["net"])
        hosts = sorted(S["hosts"].items(), key=lambda kv: host_key(kv[1]))
        sw = dict(S["switch"])
        alerts = list(S["alerts"][-50:])
        p = dict(S["pos"])
    summary = ["%s site survey - %s" % (cfg("CALLSIGN"), time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(now))), "",
               status_text(), "",
               "Network: %s (%s), gateway %s %s" % (n.get("subnet") or "?", n.get("subnet_src", ""), n.get("router") or cfg("GATEWAY") or "?",
                                                     idm(n.get("gateway_mac", ""))),
               "Switch: %s" % (("%s port %s%s (%s)" % (sw.get("name"), sw.get("port", "?"), (" VLAN %s" % sw["vlan"]) if sw.get("vlan") else "",
                                                         sw.get("proto"))) if sw.get("name") else "no LLDP / CDP heard"),
               "Devices: %d seen, %d new (not in the baseline), baseline %d" % (len(hosts), n.get("new", 0), n.get("baseline_count", 0)),
               "DHCP servers: %s" % (n.get("dhcp") or "none heard"), ""]
    cl = lambda v: str(v or "").replace(",", " ")
    summary += ["%-15s %-17s %-6s %s" % (h.get("ip") or "-", idm(m), "known" if h.get("known") else "NEW",
                                          " ".join(v for v in (DEVS.get(m, {}).get("name"), h.get("name"), h.get("maker") or h.get("vendor"),
                                                               ("ports " + " ".join(h["ports"])) if h.get("ports") else "") if v))
                for m, h in hosts]
    csv = ["ip,mac,status,label,dhcp_name,dhcp_class,maker,open_ports,watched,first_seen,last_seen"]
    for m, h in hosts:
        csv.append(",".join([cl(h.get("ip")), idm(m), "known" if h.get("known") else "new", cl(DEVS.get(m, {}).get("name")), cl(h.get("name")),
                             cl(h.get("vendor")), cl(h.get("maker")), " ".join(h.get("ports") or []), "yes" if DEVS.get(m, {}).get("watch") else "",
                             iso(h.get("first", now)), iso(h.get("last", now))]))
    altxt = ["%s [%s] %s - %s" % (time.strftime("%Y-%m-%d %H:%M", time.localtime(a["time"])), a["level"], a["title"], a["detail"]) for a in alerts]
    rem = "Site survey by %s\n%s devices (%s new) on %s\nSee the attached data package for the device list." % (
        cfg("CALLSIGN"), len(hosts), n.get("new", 0), n.get("subnet", "?"))
    marker = marker_event(muid, "b-m-p-s-m", "%s survey %s" % (cfg("CALLSIGN"), time.strftime("%m-%d %H:%M", time.localtime(now))),
                          rem, p["lat"], p["lon"], p["ce"], 7 * 86400)
    files = {"survey/summary.txt": "\n".join(summary) + "\n", "survey/devices.csv": "\n".join(csv) + "\n",
             "survey/alerts.txt": "\n".join(altxt) + "\n", "survey/survey.cot": '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' + marker}
    if WATCH.baseline and cfg("ID_MAC", "show").lower() == "show":
        files["survey/baseline.json"] = json.dumps(WATCH.baseline, indent=1)
    manifest = ['<MissionPackageManifest version="2">', " <Configuration>",
                '  <Parameter name="uid" value="%s"/>' % uuid.uuid4(), '  <Parameter name="name" value="%s"/>' % x(name),
                '  <Parameter name="onReceiveDelete" value="false"/>', " </Configuration>", " <Contents>"]
    for f in sorted(files):
        manifest.append('  <Content ignore="false" zipEntry="%s"><Parameter name="uid" value="%s"/></Content>' % (f, muid))
    manifest += [" </Contents>", "</MissionPackageManifest>"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("MANIFEST/manifest.xml", "\n".join(manifest) + "\n")
        for f, t in sorted(files.items()):
            z.writestr(f, t)
    data = buf.getvalue()
    os.makedirs(LOOT, exist_ok=True)
    with open(os.path.join(LOOT, name + ".zip"), "wb") as fh:
        fh.write(data)
    return name + ".zip", data, marker


def marti_upload(name, data):
    """Upload a data package to the TAK Server (Marti API) -> download URL."""
    tls = cfg("TAK_PROTO") == "tls"
    base = "%s://%s:%s" % ("https" if tls else "http", cfg("TAK_HOST"), cfg("API_PORT", "8443" if tls else "8080"))
    ctx = None
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_cert_chain(os.path.join(CERTS, "client.pem"))
        ca = os.path.join(CERTS, "ca.pem")
        ctx.check_hostname = False
        if os.path.exists(ca):
            ctx.load_verify_locations(ca)
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.verify_mode = ssl.CERT_NONE
    h = hashlib.sha256(data).hexdigest()
    bnd = "----PlunderTAK" + uuid.uuid4().hex
    body = ("--%s\r\nContent-Disposition: form-data; name=\"assetfile\"; filename=\"%s\"\r\n"
            "Content-Type: application/x-zip-compressed\r\n\r\n" % (bnd, name)).encode() + data + ("\r\n--%s--\r\n" % bnd).encode()
    q = urllib.parse.urlencode({"hash": h, "filename": name, "creatorUid": my_uid()})
    req = urllib.request.Request("%s/Marti/sync/missionupload?%s" % (base, q), data=body,
                                 headers={"Content-Type": "multipart/form-data; boundary=" + bnd})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=120) as r:
            url = r.read().decode("utf-8", "replace").strip()
    except urllib.error.HTTPError as e:
        raise RuntimeError("TAK Server refused the upload: HTTP %d" % e.code)
    except (urllib.error.URLError, OSError) as e:
        raise RuntimeError("cannot reach the TAK Server API (%s): %s" % (base, getattr(e, "reason", e)))
    if not url.startswith("http"):
        url = "%s/Marti/sync/content?hash=%s" % (base, h)
    try:   # list it in the server's Data Packages
        urllib.request.urlopen(urllib.request.Request("%s/Marti/api/sync/metadata/%s/tool" % (base, h), data=b"public",
                                                      method="PUT", headers={"Content-Type": "text/plain"}), context=ctx, timeout=30).read()
    except Exception:
        pass
    return url, h


def survey_send(to):
    """to: '' = everyone, 'upload' = server only, or a callsign."""
    if to and to != "upload":
        with SL:
            if not any(c["callsign"] == to for c in S["contacts"].values()):
                raise RuntimeError("no TAK contact called %s" % to)
    name, data, marker = survey_build()
    url, h = marti_upload(name, data)
    TAK.send(marker, queue=True)
    if to == "upload":
        log("survey %s uploaded to the TAK Server" % name)
        return "%s uploaded to the TAK Server's data packages" % name
    dest, dest_uid = "", None
    if to:
        with SL:
            dest_uid = next((u for u, c in S["contacts"].items() if c["callsign"] == to), None)
        if not dest_uid:
            raise RuntimeError("no TAK contact called %s" % to)
        dest = '<marti><dest callsign="%s"/></marti>' % x(to)
    p = S["pos"]
    ev = (ev_open(str(uuid.uuid4()), "b-f-t-r", 600) + point_xml(p["lat"], p["lon"], p["ce"]) + "<detail>"
          + '<fileshare filename="%s" senderUrl="%s" sizeInBytes="%d" sha256="%s" senderUid="%s" senderCallsign="%s" name="%s"/>'
          % (x(name), x(url), len(data), h, x(my_uid()), x(cfg("CALLSIGN")), x(name[:-4]))
          + '<ackrequest uid="%s" ackrequested="true" tag="%s"/>%s</detail></event>' % (uuid.uuid4(), x(name[:-4]), dest))
    TAK.send(ev, queue=True)
    log("survey %s sent to %s" % (name, to or "everyone"))
    return "%s sent to %s" % (name, to or "everyone")
TILE_SOURCES = {
    "usgs_topo": ("USGS Topo", "https://basemap.nationalmap.gov/arcgis/rest/services/USGSTopo/MapServer/tile/{z}/{y}/{x}", 16, True),
    "usgs_imagery": ("USGS Imagery", "https://basemap.nationalmap.gov/arcgis/rest/services/USGSImageryOnly/MapServer/tile/{z}/{y}/{x}", 16, True),
    "usgs_hybrid": ("USGS Imagery + Topo", "https://basemap.nationalmap.gov/arcgis/rest/services/USGSImageryTopo/MapServer/tile/{z}/{y}/{x}", 16, True),
    "osm": ("OpenStreetMap (live only)", "https://tile.openstreetmap.org/{z}/{x}/{y}.png", 19, False),
}


class Tiles:
    def __init__(self):
        self.job = None
        self.lock = threading.Lock()
        self.size = None

    def root(self):
        return os.path.join(BASE, "tiles")

    def path(self, src, z, x_, y):
        return os.path.join(self.root(), src, str(z), str(x_), "%d.tile" % y)

    def fetch(self, src, z, x_, y):
        name, url, maxz, _ = TILE_SOURCES[src]
        req = urllib.request.Request(url.format(z=z, x=x_, y=y), headers={"User-Agent": "PlunderTAK/%s" % VERSION})
        with urllib.request.urlopen(req, timeout=10) as r:
            data = r.read()
        if len(data) < 64:
            raise ValueError("empty tile")
        fp = self.path(src, z, x_, y)
        if self.size is None or self.size < cfgi("TILE_CACHE_MB", 500) * 1048576:
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            tmp = "%s.%d.tmp" % (fp, threading.get_ident())
            with open(tmp, "wb") as fh:
                fh.write(data)
            os.replace(tmp, fp)
            if self.size is not None:
                self.size += len(data)
        return data

    def get(self, src, z, x_, y):
        if src not in TILE_SOURCES or z > TILE_SOURCES[src][2]:
            return None
        fp = self.path(src, z, x_, y)
        if os.path.exists(fp):
            return open(fp, "rb").read()
        try:
            return self.fetch(src, z, x_, y)
        except Exception:
            return None

    def measure(self):
        total = n = 0
        for d, _, fs in os.walk(self.root()):
            for f in fs:
                total += os.path.getsize(os.path.join(d, f))
                n += 1
        self.size = total
        self.count = n
        return total

    @staticmethod
    def tile_range(s_, w, n, e, z):
        def xy(lat, lon):
            lat = max(-85.05, min(85.05, lat))
            k = 2 ** z
            xt = int((lon + 180) / 360 * k)
            yt = int((1 - math.log(math.tan(math.radians(lat)) + 1 / math.cos(math.radians(lat))) / math.pi) / 2 * k)
            return min(k - 1, max(0, xt)), min(k - 1, max(0, yt))
        x0, y0 = xy(n, w)
        x1, y1 = xy(s_, e)
        return x0, x1, y0, y1

    def plan(self, b, zmin, zmax):
        total = 0
        for z in range(zmin, zmax + 1):
            x0, x1, y0, y1 = self.tile_range(b["s"], b["w"], b["n"], b["e"], z)
            total += (x1 - x0 + 1) * (y1 - y0 + 1)
        return total

    def download(self, src, b, zmin, zmax):
        if src not in TILE_SOURCES or not TILE_SOURCES[src][3]:
            raise RuntimeError("%s can't be saved for offline use - pick a USGS map" % TILE_SOURCES.get(src, ("that map",))[0])
        zmax = min(zmax, TILE_SOURCES[src][2])
        n = self.plan(b, zmin, zmax)
        if n > cfgi("TILE_MAX_DOWNLOAD", 20000):
            raise RuntimeError("that is %d tiles - zoom in, or lower the top zoom (limit TILE_MAX_DOWNLOAD %s)" % (n, cfg("TILE_MAX_DOWNLOAD")))
        with self.lock:
            if self.job and self.job.get("running"):
                raise RuntimeError("a map download is already running")
            self.job = {"running": True, "total": n, "done": 0, "saved": 0, "failed": 0, "src": src, "started": time.time()}
        self.measure()
        threading.Thread(target=self._run, args=(src, b, zmin, zmax), daemon=True).start()
        return "saving %d tiles of %s for offline use" % (n, TILE_SOURCES[src][0])

    def _run(self, src, b, zmin, zmax):
        j = self.job
        try:
            for z in range(zmin, zmax + 1):
                x0, x1, y0, y1 = self.tile_range(b["s"], b["w"], b["n"], b["e"], z)
                for x_ in range(x0, x1 + 1):
                    for y in range(y0, y1 + 1):
                        if not j.get("running"):
                            return
                        if not os.path.exists(self.path(src, z, x_, y)):
                            if self.size is not None and self.size >= cfgi("TILE_CACHE_MB", 500) * 1048576:
                                j["error"] = "tile cache is full (TILE_CACHE_MB)"
                                return
                            try:
                                self.fetch(src, z, x_, y)
                                j["saved"] += 1
                            except Exception:
                                j["failed"] += 1
                            time.sleep(0.05)
                        j["done"] += 1
        finally:
            j["running"] = False
            j["finished"] = time.time()
            log("map download: %d saved, %d failed, %d already there" % (j["saved"], j["failed"], j["done"] - j["saved"] - j["failed"]))

    def clear(self):
        shutil.rmtree(self.root(), ignore_errors=True)
        self.size = 0
        return "tile cache cleared"

    def status(self):
        if self.size is None:
            threading.Thread(target=self.measure, daemon=True).start()
            self.size = 0
        return {"root": self.root(), "mb": round((self.size or 0) / 1048576.0, 1), "limit_mb": cfgi("TILE_CACHE_MB", 500),
                "job": self.job, "sources": {k: v[0] for k, v in TILE_SOURCES.items()}, "source": cfg("MAP_SOURCE", "usgs_topo"),
                "offline_ok": {k: v[3] for k, v in TILE_SOURCES.items()}}


TILES = Tiles()
SESSIONS = {}


def hash_pw(pw, salt=None):
    salt = salt or binascii.hexlify(os.urandom(8)).decode()
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 60000)
    return "pbkdf2$%s$%s" % (salt, binascii.hexlify(h).decode())


def check_pw(pw, stored):
    try:
        _, salt, h = stored.split("$")
        return hmac.compare_digest(hash_pw(pw, salt), stored)
    except ValueError:
        return False



COT_TYPE_RE = re.compile(r"^a-[fhunpsajkox]-[A-Z](-[A-Za-z0-9]+)*$")
TEAM_COLORS = ["White", "Yellow", "Orange", "Magenta", "Red", "Maroon", "Purple", "Dark Blue", "Blue", "Cyan",
               "Teal", "Green", "Dark Green", "Brown"]


def team_name(v):
    """ATAK's spelling of a team color, whatever the case or hyphens: "dark-blue" -> "Dark Blue"."""
    v = (v or "").strip()
    key = re.sub(r"[\s_-]+", "", v).lower()
    for n in TEAM_COLORS:
        if n.replace(" ", "").lower() == key:
            return n
    return v



def queue_len():
    try:
        return sum(1 for _ in open(QUEUE))
    except OSError:
        return 0


def dist_brg(a1, o1, a2, o2):
    r = 6371000.0
    p1, p2 = math.radians(a1), math.radians(a2)
    dp, dl = p2 - p1, math.radians(o2 - o1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    d = 2 * r * math.asin(min(1, math.sqrt(a)))
    b = math.degrees(math.atan2(math.sin(dl) * math.cos(p2), math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl)))
    return round(d), round((b + 360) % 360)

def host_key(h):
    try:
        return (0, ipaddress.ip_address(h.get("ip") or "255.255.255.255"))
    except ValueError:
        return (1, ipaddress.ip_address("255.255.255.255"))


def state_json():
    DEVS = devices()
    with SL:
        now = time.time()
        p = S["pos"]
        contacts = []
        for u, c in S["contacts"].items():
            d = dict(c, uid=u, age=int(now - c["time"]))
            if p["lat"] is not None:
                d["dist"], d["brg"] = dist_brg(p["lat"], p["lon"], c["lat"], c["lon"])
            contacts.append(d)
        contacts.sort(key=lambda c: c.get("dist", 0))
        hosts = sorted(({"mac": m, **h, "name": h.get("name", ""), "label": DEVS.get(m, {}).get("name", ""),
                         "watch": DEVS.get(m, {}).get("watch", False),
                         "missing": bool(S["net"].get("missing", {}).get(m, {}).get("alerted"))}
                        for m, h in S["hosts"].items()), key=host_key)
        out = {"version": VERSION, "os": OS_NAME, "callsign": cfg("CALLSIGN"), "uid": my_uid(), "now": now,
               "uptime": now - S["started"], "tak": dict(S["tak"], host=cfg("TAK_HOST"), port=cfg("TAK_PORT"),
                                                         proto=cfg("TAK_PROTO"), queued=queue_len()),
               "pos": p, "gps": S["gps"], "status": S["status"], "contacts": contacts[:500],
               "chat": S["chat"][-150:], "unread": S["unread"], "dm_targets": sorted(dm_targets(), key=lambda n: n.lower()),
               "team_colors": TEAM_COLORS, "alerts": S["alerts"][-100:][::-1],
               "bug": {k: v for k, v in S["bug"].items() if not k.startswith("_")}, "want_muted": BUG.want_muted,
               "tap": {k: v for k, v in S["tap"].items() if not k.startswith("_")},
               "net": {k: v for k, v in S["net"].items()}, "switch": S["switch"], "scan": dict(S["scan"], allowed=cfgb("ACTIVE_SCAN")),
               "hosts": hosts[:2000], "devices": DEVS, "cert": S.get("cert", {}), "alert_kinds": ALERT_KINDS, "quiet": in_quiet_hours(),
               "tiles": TILES.status(), "sites": sites(), "status_text": status_text(),
               "certs": {f: os.path.exists(os.path.join(CERTS, f)) for f in ("client.pem", "ca.pem")}}
    return json.dumps(out, default=str).encode()


SECRET_KEYS = {"WEB_PASS_HASH", "CLIENT_PASSWORD", "CA_PASSWORD"}


def action(a, d):
    if a == "chat":
        text = (d.get("text") or "").strip()[:1000]
        if not text:
            raise RuntimeError("empty message")
        ok = chat_send(text, d.get("to") or None)
        return "sent" if ok else "queued (TAK offline)"
    if a == "chat_read":
        with SL:
            S["unread"] = 0
        return "ok"
    if a == "chat_delete":
        return chat_delete(str(d.get("id") or "") or None, d.get("time"))
    if a == "chat_clear":
        with SL:
            S["chat"] = []
            S["unread"] = 0
        save_state()
        return "chat cleared"
    if a == "scan":
        return SCAN.start("web console")
    if a == "mute":
        on = bool(d.get("on"))
        if SCAN.running:
            raise RuntimeError("an active scan is running - it mutes the bug again when it ends")
        BUG.want_muted = on
        cfg_set({"MUTE": "1" if on else "0"})
        return BUG.apply(on)
    if a == "accept":
        return "baseline now %d devices" % WATCH.accept_all()
    if a == "relearn":
        return WATCH.relearn()
    if a == "forget_switch":
        with SL:
            S["switch"] = {}
        save_state()
        return "switch info cleared"
    if a == "clear_alerts":
        with SL:
            S["alerts"] = []
        save_state()
        return "cleared"
    if a == "test_alert":
        raise_alert("test", "warning", "Test alert", "This is a PlunderTAK test alert.", key=None)
        return "sent"
    if a == "reconnect":
        TAK.reconnect()
        return "reconnecting"
    if a == "send_sa":
        locate()
        return "sent" if TAK.send(sa_event()) else "TAK offline"
    if a == "set_pos":
        lat, lon = float(d["lat"]), float(d["lon"])
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            raise RuntimeError("bad coordinates")
        ch = {"MANUAL_LAT": "%.7f" % lat, "MANUAL_LON": "%.7f" % lon}
        if d.get("site"):
            save_site(d["site"].strip()[:40], lat, lon)
            ch = {"SITE": d["site"].strip()[:40], "LOC_MODE": "site"}
        elif cfg("LOC_MODE") not in ("manual", "auto"):
            ch["LOC_MODE"] = "manual"
        cfg_set(ch)
        locate()
        TAK.send(sa_event())
        return "location set"
    if a == "enroll":
        enroll(d.get("user", ""), d.get("password", ""))
        return "enrolled"
    if a == "set_password":
        pw = d.get("password", "")
        if len(pw) < 8:
            raise RuntimeError("use at least 8 characters")
        cfg_set({"WEB_PASS_HASH": hash_pw(pw)})
        return "password changed"
    if a == "set_device":
        e = set_device(d.get("mac", ""), d.get("name"), d.get("watch"))
        return "saved %s" % (e.get("name") or d.get("mac"))
    if a == "send_survey":
        return survey_send((d.get("to") or "").strip())
    if a == "tiles_download":
        b = {k: float(d["bounds"][k]) for k in ("s", "w", "n", "e")}
        return TILES.download(d.get("src") or cfg("MAP_SOURCE"), b, int(d.get("zmin", 1)), int(d.get("zmax", 15)))
    if a == "tiles_plan":
        b = {k: float(d["bounds"][k]) for k in ("s", "w", "n", "e")}
        src = d.get("src") or cfg("MAP_SOURCE")
        return "%d tiles" % TILES.plan(b, int(d.get("zmin", 1)), min(int(d.get("zmax", 15)), TILE_SOURCES.get(src, ("", "", 16))[2]))
    if a == "tiles_stop":
        if TILES.job:
            TILES.job["running"] = False
        return "stopping"
    if a == "tiles_clear":
        return TILES.clear()
    if a == "restore_certs":
        return restore_certs()
    if a == "diagnose":
        return "\n".join(diagnose())
    raise RuntimeError("unknown action")

def diagnose():
    """Step-by-step TAK connection check for the Setup page."""
    host, port, proto = cfg("TAK_HOST"), cfgi("TAK_PORT", 8089), cfg("TAK_PROTO", "tls").lower()
    out = ["Server: %s:%d (%s)" % (host, port, proto)]
    out.append("DNS servers: %s" % (", ".join(re.findall(r"^nameserver\s+(\S+)", rd("/etc/resolv.conf"), re.M)) or "none in /etc/resolv.conf"))
    try:
        socket.inet_aton(host)
        ips = [host]
        out.append("1. DNS: %s is an IP address - no lookup needed" % host)
    except OSError:
        detail = []
        for fam, name in ((socket.AF_UNSPEC, "any"), (socket.AF_INET, "IPv4"), (socket.AF_INET6, "IPv6")):
            try:
                r = _getaddrinfo(host, port, fam, socket.SOCK_STREAM)
                detail.append("%s ok (%s)" % (name, r[0][4][0]))
            except socket.gaierror as e:
                detail.append("%s failed (%s)" % (name, e.strerror or e))
        ns = _nslookup(host)
        detail.append("nslookup %s" % (ns[0] if ns else "failed"))
        try:
            ips = [ai[4][0] for ai in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)]
            out.append("1. DNS: OK -> %s  [%s]" % (ips[0], "; ".join(detail)))
        except socket.gaierror as e:
            out.append("1. DNS: FAILED - %s  [%s]. Check the server name's spelling first, then try the server's IP address, or check this computer's DNS settings." % (e, "; ".join(detail)))
            return out
    if proto == "udp":
        out.append("2. UDP: send-only, nothing to test")
        return out
    try:
        t0 = time.time()
        raw = socket.create_connection((host, port), timeout=10)
        out.append("2. TCP %d: OK (%d ms, from %s)" % (port, (time.time() - t0) * 1000, raw.getsockname()[0]))
    except OSError as e:
        out.append("2. TCP %d: FAILED - %s. Check the port, a firewall, or the route (VPN?)." % (port, e))
        return out
    if proto != "tls":
        raw.close()
        out.append("3. TLS: not used (tcp)")
        return out
    client, ca = os.path.join(CERTS, "client.pem"), os.path.join(CERTS, "ca.pem")
    if not os.path.exists(client):
        raw.close()
        out.append("3. TLS: no client certificate loaded")
        return out
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        try:
            ctx.load_cert_chain(client)
            out.append("3a. Client certificate file: OK (%s)" % pem_summary(client))
        except (ssl.SSLError, OSError) as e:
            out.append("3a. Client certificate file: BROKEN - %s (%s). Re-import it, or Restore previous certificates." % (e, pem_summary(client)))
            raw.close()
            return out
        if os.path.exists(ca):
            try:
                ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(ca)
                out.append("3b. Truststore file: OK (%s)" % pem_summary(ca))
            except (ssl.SSLError, OSError) as e:
                out.append("3b. Truststore file: BROKEN - %s (%s). Re-import it, or Restore previous certificates." % (e, pem_summary(ca)))
                raw.close()
                return out
        if os.path.exists(ca):
            ctx.load_verify_locations(ca)
            ctx.check_hostname = cfgb("TAK_VERIFY_HOST")
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(raw, server_hostname=host)
        peer = s.getpeercert(binary_form=False) or {}
        subj = ", ".join("%s=%s" % kv for rdn in peer.get("subject", ()) for kv in rdn)
        out.append("3. TLS: OK (%s, server cert %s%s)" % (s.version(), subj or "not checked", "" if os.path.exists(ca) else ", truststore not loaded"))
        s.settimeout(3)
        try:
            data = s.recv(4096)
            out.append("4. Server accepted the client certificate%s" % (" and sent data" if data else ""))
        except socket.timeout:
            out.append("4. Server accepted the client certificate (connection held open)")
        except (ssl.SSLError, OSError) as e:
            out.append("4. Server REJECTED the client certificate: %s (wrong CA / revoked / not enrolled?)" % e)
        s.close()
    except ssl.SSLCertVerificationError as e:
        out.append("3. TLS: server certificate NOT trusted by the truststore - %s (wrong truststore, or turn TAK_VERIFY_HOST off)" % e.verify_message)
    except (ssl.SSLError, OSError) as e:
        out.append("3. TLS: FAILED - %s" % e)
    return out
class Web(BaseHTTPRequestHandler):
    server_version = "PlunderTAK"
    protocol_version = "HTTP/1.0"

    def log_message(self, *a):
        pass

    def send(self, code, body=b"", ctype="application/json", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if not any(k == "Cache-Control" for k, _ in extra):
            self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def session(self):
        m = re.search(r"pt_session=([0-9a-f]{32})", self.headers.get("Cookie", ""))
        s = m and SESSIONS.get(m.group(1))
        return bool(s and s > time.time())

    def body(self, limit=64 * 1024):
        n = int(self.headers.get("Content-Length") or 0)
        if n > limit:
            raise RuntimeError("too large")
        return self.rfile.read(n)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            return self.send(200, open(os.path.join(APP, "index.html"), "rb").read(), "text/html; charset=utf-8")
        if path == "/api/state":
            if not self.session():
                return self.send(401, b'{"login":true}')
            return self.send(200, state_json())
        if path == "/api/cfg":
            if not self.session():
                return self.send(401, b'{"login":true}')
            with CFG_LOCK:
                c = [{"key": k, "value": ("" if k in SECRET_KEYS and CFG.get(k) else CFG.get(k, v)) if v is not None else None,
                      "set": bool(CFG.get(k)), "secret": k in SECRET_KEYS, "section": v is None} for k, v in DEFAULTS]
            return self.send(200, json.dumps(c).encode())
        if path.startswith("/static/") and re.match(r"^/static/[a-z0-9_.-]+$", path):
            fp = os.path.join(APP, "static", path[8:])
            if os.path.exists(fp):
                ctype = "text/css" if fp.endswith(".css") else "application/javascript"
                return self.send(200, open(fp, "rb").read(), ctype, extra=[("Cache-Control", "max-age=86400")])
            return self.send(404, b"")
        m = re.match(r"^/tiles/([a-z_]+)/(\d+)/(\d+)/(\d+)$", path)
        if m:
            if not self.session():
                return self.send(401, b"")
            data = TILES.get(m.group(1), int(m.group(2)), int(m.group(3)), int(m.group(4)))
            if data is None:
                return self.send(404, b"")
            ctype = "image/png" if data[:4] == b"\x89PNG" else "image/jpeg"
            return self.send(200, data, ctype)
        if path == "/api/survey":
            if not self.session():
                return self.send(401, b'{"login":true}')
            fname, body, _ = survey_build()
            return self.send(200, body, "application/octet-stream",
                             extra=[("Content-Disposition", 'attachment; filename="%s"' % fname)])
        if path == "/api/log":
            if not self.session():
                return self.send(401, b'{"login":true}')
            with LOG_LOCK:
                return self.send(200, "\n".join(LOGQ[-250:]).encode(), "text/plain; charset=utf-8")
        self.send(404, b'{"error":"not found"}')

    def do_POST(self):
        path = self.path.split("?")[0]
        try:
            if path == "/api/login":
                d = json.loads(self.body() or b"{}")
                time.sleep(0.5)
                if check_pw(d.get("password", ""), cfg("WEB_PASS_HASH")):
                    sid = binascii.hexlify(os.urandom(16)).decode()
                    SESSIONS[sid] = time.time() + 12 * 3600
                    return self.send(200, b'{"ok":true}', extra=[("Set-Cookie", "pt_session=%s; HttpOnly; SameSite=Strict; Path=/" % sid)])
                log("web login failed from %s" % self.client_address[0], "warning")
                return self.send(403, b'{"error":"wrong password"}')
            if not self.session():
                return self.send(401, b'{"login":true}')
            if self.headers.get("X-PT") != "1":
                return self.send(403, b'{"error":"missing header"}')
            if path == "/api/logout":
                m = re.search(r"pt_session=([0-9a-f]{32})", self.headers.get("Cookie", ""))
                if m:
                    SESSIONS.pop(m.group(1), None)
                return self.send(200, b'{"ok":true}')
            if path == "/api/action":
                d = json.loads(self.body() or b"{}")
                return self.send(200, json.dumps({"ok": True, "msg": action(d.get("action"), d)}).encode())
            if path == "/api/cfg":
                d = json.loads(self.body() or b"{}")
                known = {k for k, v in DEFAULTS if v is not None} - {"WEB_PASS_HASH", "UID"}
                ch = {k: v for k, v in d.items() if k in known and not (k in SECRET_KEYS and v == "")}
                if "COT_TYPE" in ch:
                    ch["COT_TYPE"] = (ch["COT_TYPE"] or "").strip() or "a-f-G-E-S"
                    # only check a value that changed, so an older saved value never blocks other settings
                    if ch["COT_TYPE"] != cfg("COT_TYPE") and not COT_TYPE_RE.match(ch["COT_TYPE"]):
                        raise RuntimeError("marker type: a CoT type like a-f-G-E-S (a-, affiliation, -G or another dimension, then the rest)")
                if "TEAM" in ch:
                    ch["TEAM"] = team_name(ch["TEAM"])
                    if ch["TEAM"] != team_name(cfg("TEAM")) and ch["TEAM"] not in TEAM_COLORS:
                        raise RuntimeError("team color: one of " + ", ".join(TEAM_COLORS))
                cfg_set(ch)
                if set(ch) & {"TAK_HOST", "TAK_PORT", "TAK_PROTO", "TAK_VERIFY_HOST"}:
                    TAK.reconnect()
                if "MUTE" in ch and not SCAN.running:
                    BUG.want_muted = cfgb("MUTE")
                    BUG.kick.set()
                if set(ch) & {"BUG_IFACE", "BUG_MAC_PREFIX", "WATCH"}:
                    BUG.kick.set()
                    CAP.kick.set()
                if set(ch) & {"WATCH_SUBNET", "GATEWAY"}:
                    WATCH.set_net()
                if set(ch) & {"COT_TYPE", "TEAM", "ROLE", "CALLSIGN"}:
                    threading.Thread(target=lambda: TAK.send(sa_event()), daemon=True).start()
                log("settings changed in the web console: %s" % ", ".join(sorted(ch)))
                return self.send(200, json.dumps({"ok": True, "msg": "saved %d setting(s)" % len(ch)}).encode())
            if path == "/api/upload":
                name = os.path.basename(self.headers.get("X-Filename", "upload.bin"))
                name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:80]
                if not name.lower().endswith((".zip", ".p12", ".pfx", ".pem", ".key")):
                    raise RuntimeError("upload a .zip connection package, .p12, .pem or .key")
                data = self.body(limit=8 * 1024 * 1024)
                dest = os.path.join(CERTS, name)
                fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                msg = "saved %s" % os.path.basename(dest)
                def hdr(k):
                    v = self.headers.get(k) or ""
                    return urllib.request.unquote(v) if v else None
                pw = hdr("X-Cert-Password")
                kind = (self.headers.get("X-Cert-Kind") or "").lower()
                if name.lower().endswith(".zip"):
                    import_package(dest, hdr("X-Client-Password"), hdr("X-CA-Password"))
                    TAK.reconnect()
                    msg = "connection package imported"
                elif name.lower().endswith((".p12", ".pfx")):
                    kind = kind if kind in ("client", "ca") else cert_kind(name)
                    setting = "CLIENT_PASSWORD" if kind == "client" else "CA_PASSWORD"
                    try:
                        used = p12_to_pem(dest, os.path.join(CERTS, kind + ".pem"), [pw, cfg(setting), "atakatak"],
                                          nokeys=(kind == "ca"))
                    except Exception:
                        os.unlink(dest)
                        raise
                    os.makedirs(os.path.join(CERTS, "imported"), exist_ok=True)
                    os.replace(dest, os.path.join(CERTS, "imported", name))
                    cfg_set({setting: used})
                    TAK.reconnect()
                    msg = "%s imported" % ("client certificate" if kind == "client" else "truststore")
                elif name.lower().endswith((".pem", ".key")):
                    if kind in ("client", "ca") and name.lower().endswith(".pem"):
                        text = open(dest).read()
                        os.unlink(dest)
                        save_cert_files(**{kind: text}, why=name)
                        msg = "saved as %s.pem" % kind
                    TAK.reconnect()
                return self.send(200, json.dumps({"ok": True, "msg": msg}).encode())
            self.send(404, b'{"error":"not found"}')
        except Exception as e:
            log("web %s: %s" % (path, e), "warning")
            self.send(400, json.dumps({"ok": False, "error": str(e)}).encode())


class WebServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def web_run():
    if not cfgb("WEB"):
        return
    port = cfgi("WEB_PORT", 8484)
    try:
        srv = WebServer((cfg("WEB_BIND", "0.0.0.0"), port), Web)
    except OSError as e:
        log("web console could not use port %d: %s" % (port, e), "error")
        notify("error", "Web console port %d busy: %s" % (port, e))
        return
    scheme = "http"
    if cfgb("WEB_TLS") and have("openssl"):
        crt, key = os.path.join(BASE, "web.crt"), os.path.join(BASE, "web.key")
        if not os.path.exists(crt):
            run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650", "-subj", "/CN=PlunderTAK",
                 "-keyout", key, "-out", crt], 120)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        scheme = "https"
    WEB_URL["url"] = "%s://%s:%d" % (scheme, socket.gethostname(), port)
    log("web console on %s://localhost:%d and %s (all interfaces: %s)" % (scheme, port, WEB_URL["url"], cfg("WEB_BIND")))
    srv.serve_forever()
def first_run_password():
    if cfg("WEB_PASS_HASH"):
        return
    pw = "".join(random.SystemRandom().choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(10))
    cfg_set({"WEB_PASS_HASH": hash_pw(pw)})
    with open(os.path.join(BASE, "web-password.txt"), "w") as fh:
        fh.write("PlunderTAK web console first password: %s\nChange it in Setup > Web password, then delete this file.\n" % pw)
    os.chmod(os.path.join(BASE, "web-password.txt"), 0o600)
    notify("info", "Web console on port %s - first password: %s (change it in Setup)" % (cfg("WEB_PORT"), pw))
    log("web console first password written to %s/web-password.txt" % BASE)

WEB_URL = {"url": ""}


# ----------------------------------------------------------------------------------------------
def banner():
    print("=" * 66)
    print("  PlunderTAK %s - Hak5 Plunder Bug on TAK (%s, Python %s)" % (VERSION, OS_NAME, sys.version.split()[0]))
    print("  Data folder: %s" % BASE)
    print("  Stop with Ctrl+C. Use only on networks you own or are authorized to monitor.")
    print("=" * 66, flush=True)


def cli(argv):
    """plundertak.py --mute | --unmute | --find | --version. -> exit code, or None to run normally."""
    if not argv:
        return None
    a = argv[0].lower().lstrip("-")
    if a in ("version", "v"):
        print("PlunderTAK %s" % VERSION)
        return 0
    if a in ("help", "h", "?"):
        print("PlunderTAK %s\n  (no option)  run PlunderTAK (web console on port %s)\n  --find       show the Plunder Bug adapter"
              "\n  --mute       mute the bug and exit\n  --unmute     give the bug its network back and exit\n  --version" % (VERSION, cfg("WEB_PORT")))
        return 0
    if a in ("find", "mute", "unmute"):
        b = find_bug()
        if not b:
            print("No Plunder Bug found (no adapter with a MAC starting %s). Is it plugged in?" % cfg("BUG_MAC_PREFIX"))
            return 2
        print("Plunder Bug: %s  MAC %s  %s  %s" % (b["name"], b["mac"], "link up" if b["up"] else "no link", b.get("desc", "")))
        if a == "find":
            print("Muted: %s" % {True: "yes", False: "no", None: "cannot tell"}[is_muted(b)])
            return 0
        if not is_admin():
            print("Run as administrator (Windows) or with sudo (Linux / macOS) to %s the bug." % a)
            return 3
        try:
            print(mute(b, a == "mute").capitalize())
            if a == "unmute" and cfgb("MUTE"):
                print("PlunderTAK mutes the bug again the next time it starts (MUTE in Settings).")
            return 0
        except RuntimeError as e:
            print(e)
            return 1
    print("Unknown option %s - try --help" % argv[0])
    return 1


def main():
    for d in (BASE, CERTS, LOGS, BASELINES, LOOT):
        os.makedirs(d, exist_ok=True)
    try:
        os.chmod(CERTS, 0o700)
    except OSError:
        pass
    cfg_load()
    rc = cli(sys.argv[1:])
    if rc is not None:
        sys.exit(rc)
    banner()
    load_state()
    log("%s %s starting on %s %s (python %s)" % (PRODUCT, VERSION, OS_NAME, socket.gethostname(), sys.version.split()[0]))
    if not is_admin():
        log("not running as %s: PlunderTAK cannot mute the bug or listen - start it with %s" % (
            "administrator" if IS_WIN else "root", "PlunderTAK.cmd" if IS_WIN else "plundertak.sh (sudo)"), "error")
    BUG.want_muted = cfgb("MUTE")
    first_run_password()
    status_collect()
    scan_certs()
    locate()
    for target in (web_run, TAK.run, TAK.watchdog, sa_loop, housekeeping, Gps().run, BUG.run, CAP.run, WATCH.run, SCAN.loop):
        threading.Thread(target=target, daemon=True, name=target.__name__).start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        log("stopping (Ctrl+C)")
    finally:
        save_state()
        WATCH.save_baseline()
        if BUG.cur:
            try:
                if cfgb("UNMUTE_ON_EXIT"):
                    print(mute(BUG.cur, False))
                elif BUG.want_muted:
                    log("the bug stays muted (quiet) - run with --unmute to give it its network back")
            except Exception as e:
                log("on exit: %s" % e, "warning")


if __name__ == "__main__":
    main()
