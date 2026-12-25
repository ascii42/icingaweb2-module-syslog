#!/usr/bin/env python3
"""
syslog-receiver.py
==================
Standalone syslog receiver — accepts RFC 3164 and RFC 5424 messages on
UDP and TCP port 514 and forwards them to the central IcingaWeb2 syslog
module HTTP ingest API.

If CONFIG_FILE exists (written by syslog-beacon.py), filter rules from
the central server are applied before forwarding. Messages matching a
'drop' rule are discarded locally; messages matching an 'accept' rule
bypass subsequent rules.

Run as root (port 514 is privileged) or grant CAP_NET_BIND_SERVICE.

Requires: Python 3.6+, no external dependencies.
"""

# ---------------------------------------------------------------------------
# Configuration — adjust before deploying
# ---------------------------------------------------------------------------

INGEST_URL   = "https://central.example.com/icingaweb2/syslog/api/ingest"
ICINGA_USER  = "syslog-satellite"
ICINGA_PASS  = "CHANGE_ME"
SATELLITE_ID = "sat-01"

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 514

VERIFY_SSL = True
TIMEOUT    = 10
LOG_FILE   = "/var/log/syslog-receiver.log"
DEBUG      = False

# Config file written by syslog-beacon.py. Set to empty string to disable
# local pre-filtering (all messages forwarded unconditionally).
CONFIG_FILE = "/var/lib/syslog-daemon/satellite-config.json"

# ---------------------------------------------------------------------------

import sys
import os
import re
import json
import socket
import threading
import base64
import ssl
import datetime
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer
import socketserver


SEVERITY_NAMES = {
    0: "emergency", 1: "alert", 2: "critical", 3: "error",
    4: "warning",   5: "notice", 6: "info",    7: "debug",
}


def log(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with open(LOG_FILE, "a") as f:
            f.write(f"{ts} {msg}\n")
    except OSError:
        pass


# ============================================================
# Local config + pre-filtering (synced by syslog-beacon.py)
# ============================================================

def load_config() -> dict:
    if not CONFIG_FILE:
        return {}
    try:
        with open(CONFIG_FILE) as f:
            cfg = json.load(f)
        return cfg if isinstance(cfg, dict) else {}
    except Exception:
        return {}


def _test_op(op: str, actual: str, expected: str) -> bool:
    al, el = actual.lower(), expected.lower()
    if op in ("eq", "equals"): return al == el
    if op == "ne":             return al != el
    if op == "contains":       return el in al
    if op == "startswith":     return al.startswith(el)
    if op == "endswith":       return al.endswith(el)
    if op == "regex":
        try:
            return bool(re.search(expected, actual, re.IGNORECASE))
        except re.error:
            return False
    if op in ("lt", "lte", "gt", "gte"):
        try:
            a, e = float(actual), float(expected)
            if op == "lt":  return a < e
            if op == "lte": return a <= e
            if op == "gt":  return a > e
            if op == "gte": return a >= e
        except (ValueError, TypeError):
            return False
    return False


def _matches_condition(msg: dict, cond: dict) -> bool:
    field    = cond.get("field", "")
    op       = cond.get("operator", "eq")
    expected = str(cond.get("value", ""))
    actual   = str(msg.get(field, ""))
    return _test_op(op, actual, expected)


def _matches_group(msg: dict, group: list) -> bool:
    return all(_matches_condition(msg, c) for c in group)


def _matches_rule(msg: dict, rule: dict) -> bool:
    conditions = rule.get("conditions", [])
    if not conditions:
        return False
    # Support both flat [{field,operator,value}] and grouped [[...],[...]]
    if conditions and isinstance(conditions[0], dict) and "field" in conditions[0]:
        groups = [conditions]
    else:
        groups = conditions
    return any(_matches_group(msg, g) for g in groups)


def should_forward(msg: dict, cfg: dict) -> bool:
    if not cfg:
        return True
    rules = sorted(cfg.get("filter_rules", []), key=lambda r: int(r.get("priority", 100)))
    for rule in rules:
        if not _matches_rule(msg, rule):
            continue
        action = rule.get("action", "")
        if action == "drop":
            return False
        if action == "accept":
            return True
    return True


# ============================================================
# Syslog parsers
# ============================================================

# RFC 3164 — <PRI>Mmm DD HH:MM:SS HOST PROGRAM[PID]: MSG
_RE_3164 = re.compile(
    r"^<(\d{1,3})>"
    r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(\S+)\s+"                        # host
    r"(?:(\S+?)(?:\[(\d+)\])?):\s*"    # program[pid]:
    r"(.*)",
    re.DOTALL,
)

# RFC 5424 — <PRI>VER TIMESTAMP HOST APP PROCID MSGID STRUCTDATA MSG
_RE_5424 = re.compile(
    r"^<(\d{1,3})>1\s+"
    r"(\S+)\s+"   # timestamp
    r"(\S+)\s+"   # host
    r"(\S+)\s+"   # app-name
    r"(\S+)\s+"   # procid
    r"(\S+)\s+"   # msgid
    r"(\S+)\s*"   # structured-data
    r"(.*)",
    re.DOTALL,
)


def _parse_pri(pri: int):
    facility = pri >> 3
    severity = pri & 0x07
    return facility, severity


def parse_message(raw: bytes, src_ip: str) -> dict:
    try:
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n ")
    except Exception:
        line = raw.decode("latin-1", errors="replace").rstrip("\r\n ")

    base = {
        "satellite_id": SATELLITE_ID,
        "host_address": src_ip,
        "host_name":    None,
        "facility":     1,
        "severity":     6,
        "program":      None,
        "pid":          None,
        "msg_id":       None,
        "message":      line,
        "raw_message":  line,
    }

    m = _RE_5424.match(line)
    if m:
        pri      = int(m.group(1))
        host     = m.group(3) if m.group(3) != "-" else src_ip
        app      = m.group(4) if m.group(4) != "-" else None
        procid   = m.group(5) if m.group(5) != "-" else None
        msgid    = m.group(6) if m.group(6) != "-" else None
        message  = m.group(8).strip()
        fac, sev = _parse_pri(pri)
        base.update({
            "host_address": src_ip,
            "host_name":    host if host != src_ip else None,
            "facility":     fac,
            "severity":     sev,
            "program":      app,
            "pid":          int(procid) if procid and procid.isdigit() else None,
            "msg_id":       msgid,
            "message":      message or line,
        })
        return base

    m = _RE_3164.match(line)
    if m:
        pri      = int(m.group(1))
        host     = m.group(3)
        prog     = m.group(4)
        pid      = m.group(5)
        message  = m.group(6).strip()
        fac, sev = _parse_pri(pri)
        base.update({
            "host_address": src_ip,
            "host_name":    host if host != src_ip else None,
            "facility":     fac,
            "severity":     sev,
            "program":      prog,
            "pid":          int(pid) if pid and pid.isdigit() else None,
            "message":      message or line,
        })
        return base

    # No PRI at all — treat as bare message from src_ip
    return base


# ============================================================
# Satellite feature state  (populated from satellite_features in beacon config)
# ============================================================

class _Features:
    http_input_enabled: bool  = False
    http_input_port:    int   = 8514
    tls_tcp_enabled:    bool  = False
    tls_cert_file:      str   = ""
    tls_key_file:       str   = ""
    proxy_targets:      list  = []

_feat = _Features()


def _apply_satellite_features(cfg: dict) -> None:
    feat = cfg.get("satellite_features", {})
    if not isinstance(feat, dict):
        return
    _feat.http_input_enabled = bool(feat.get("http_input_enabled", False))
    _feat.http_input_port    = int(feat.get("http_input_port",    8514))
    _feat.tls_tcp_enabled    = bool(feat.get("tls_tcp_enabled",   False))
    _feat.tls_cert_file      = str(feat.get("tls_cert_file",      ""))
    _feat.tls_key_file       = str(feat.get("tls_key_file",       ""))
    raw_pt = feat.get("proxy_targets", [])
    _feat.proxy_targets = raw_pt if isinstance(raw_pt, list) else []


# ============================================================
# Input format parsers (for HTTP input server)
# ============================================================

SEVERITY_MAP_STR = {
    "emergency": 0, "emerg": 0,
    "alert": 1,
    "critical": 2, "crit": 2,
    "error": 3, "err": 3,
    "warning": 4, "warn": 4,
    "notice": 5,
    "info": 6, "information": 6, "informational": 6,
    "debug": 7, "trace": 7, "verbose": 7,
}


def _map_sev(raw) -> int:
    if raw is None:
        return 6
    if isinstance(raw, int):
        return max(0, min(7, raw))
    s = str(raw).lower().strip()
    if s.isdigit():
        return max(0, min(7, int(s)))
    return SEVERITY_MAP_STR.get(s, 6)


def _nested(data: dict, path: str):
    """Traverse a dot-separated path in a nested dict."""
    for key in path.split("."):
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def _make_msg(host_address: str = "", host_name=None, facility: int = 1,
              severity: int = 6, program=None, pid=None, message: str = "",
              raw: str = "") -> dict:
    return {
        "satellite_id": SATELLITE_ID,
        "host_address": host_address or "",
        "host_name":    host_name if host_name != host_address else None,
        "facility":     facility,
        "severity":     severity,
        "program":      program,
        "pid":          pid,
        "msg_id":       None,
        "message":      message,
        "raw_message":  raw or message,
    }


def _parse_fluent(body: bytes) -> list:
    """FluentBit/FluentD HTTP output: JSON array [{...}, ...] or single object."""
    try:
        data = json.loads(body)
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    msgs = []
    for rec in data:
        if not isinstance(rec, dict):
            continue
        host = str(rec.get("host", rec.get("hostname", rec.get("source_host", ""))))
        msgs.append(_make_msg(
            host_address = host,
            host_name    = str(rec.get("hostname", host)) or None,
            severity     = _map_sev(rec.get("level", rec.get("severity", rec.get("loglevel", 6)))),
            program      = str(rec.get("service", rec.get("program", rec.get("source", "")))) or None,
            message      = str(rec.get("log",     rec.get("message",  rec.get("msg", "")))),
            raw          = body.decode("utf-8", errors="replace")[:2000],
        ))
    return msgs


def _parse_beats(body: bytes) -> list:
    """Filebeat / Elastic Common Schema (ECS) JSON object."""
    try:
        rec = json.loads(body)
    except Exception:
        return []
    if not isinstance(rec, dict):
        return []
    # ECS uses nested host.name; also support flat host
    host = str(_nested(rec, "host.name") or rec.get("host") or "")
    ip   = str(_nested(rec, "host.ip")   or rec.get("host_ip") or host)
    sev  = _nested(rec, "log.level") or rec.get("log_level") or rec.get("level") or 6
    prog = str(_nested(rec, "process.name") or _nested(rec, "service.name") or rec.get("program") or "")
    msg  = str(rec.get("message") or _nested(rec, "event.original") or "")
    return [_make_msg(
        host_address = ip or host,
        host_name    = host or None,
        severity     = _map_sev(sev),
        program      = prog or None,
        message      = msg,
        raw          = body.decode("utf-8", errors="replace")[:2000],
    )]


def _parse_splunk_hec(body: bytes) -> list:
    """Splunk HEC: one or more JSON objects separated by newlines (not a JSON array)."""
    text = body.decode("utf-8", errors="replace")
    msgs = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except Exception:
            continue
        if not isinstance(rec, dict):
            continue
        host = str(rec.get("host", ""))
        raw_event = rec.get("event", "")
        if isinstance(raw_event, dict):
            message = str(raw_event.get("message", json.dumps(raw_event)))
        else:
            message = str(raw_event)
        msgs.append(_make_msg(
            host_address = host,
            severity     = _map_sev(rec.get("severity", 6)),
            program      = str(rec.get("source",     rec.get("sourcetype", ""))) or None,
            message      = message,
            raw          = line[:2000],
        ))
    return msgs


def _parse_gelf(body: bytes) -> list:
    """GELF (Graylog Extended Log Format) used by NXLog, Graylog, etc."""
    try:
        rec = json.loads(body)
    except Exception:
        return []
    if not isinstance(rec, dict):
        return []
    host    = str(rec.get("host", ""))
    message = str(rec.get("short_message", rec.get("message", "")))
    # GELF level is syslog severity (0-7)
    level   = rec.get("level", 6)
    prog    = str(rec.get("_program", rec.get("_source", rec.get("facility", "")))) or None
    return [_make_msg(
        host_address = host,
        severity     = _map_sev(level),
        program      = prog,
        message      = message,
        raw          = body.decode("utf-8", errors="replace")[:2000],
    )]


def _parse_nxlog(body: bytes) -> list:
    """NXLog JSON output: flat JSON object with NXLog field names."""
    try:
        rec = json.loads(body)
    except Exception:
        return []
    if not isinstance(rec, dict):
        return []
    host = str(rec.get("Hostname", rec.get("hostname", rec.get("host", ""))))
    sev  = _map_sev(rec.get("SeverityValue", rec.get("Severity", rec.get("level", 6))))
    prog = str(rec.get("SourceName", rec.get("Program", rec.get("process", "")))) or None
    msg  = str(rec.get("Message",    rec.get("message",  rec.get("EventDescription", ""))))
    return [_make_msg(
        host_address = host,
        severity     = sev,
        program      = prog,
        message      = msg,
        raw          = body.decode("utf-8", errors="replace")[:2000],
    )]


def _parse_generic(body: bytes) -> list:
    """Generic JSON: single object or array. Try common field names."""
    try:
        data = json.loads(body)
    except Exception:
        return []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return []
    msgs = []
    for rec in data:
        if not isinstance(rec, dict):
            continue
        host = str(
            rec.get("host") or rec.get("hostname") or rec.get("host_address") or
            rec.get("source") or rec.get("src_host") or ""
        )
        msg = str(
            rec.get("message") or rec.get("msg") or rec.get("log") or
            rec.get("event") or rec.get("text") or ""
        )
        sev = rec.get("severity") or rec.get("level") or rec.get("priority") or 6
        prog = str(
            rec.get("program") or rec.get("process") or rec.get("app") or
            rec.get("application") or rec.get("service") or ""
        ) or None
        msgs.append(_make_msg(
            host_address = host,
            severity     = _map_sev(sev),
            program      = prog,
            message      = msg,
            raw          = json.dumps(rec)[:2000],
        ))
    return msgs


# ============================================================
# Proxy forward (relay to external systems after central ingest)
# ============================================================

FACILITY_NAMES = [
    "kern","user","mail","daemon","auth","syslog","lpr","news",
    "uucp","cron","authpriv","ftp",
    "ntp","security","console","solaris-cron",
    "local0","local1","local2","local3","local4","local5","local6","local7",
]


def _sev_cef(sev: int) -> int:
    """Map syslog 0-7 severity to CEF 0-10."""
    return [10, 10, 9, 8, 6, 4, 2, 0][max(0, min(7, sev))]


def _to_syslog_rfc5424(msg: dict) -> str:
    pri    = (max(0, min(23, msg.get("facility", 1))) << 3) | max(0, min(7, msg.get("severity", 6)))
    ts     = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z")
    host   = msg.get("host_address") or msg.get("host_name") or "-"
    app    = msg.get("program") or "-"
    pid    = str(msg.get("pid") or "-")
    text   = (msg.get("message") or "").replace("\n", " ")
    return f"<{pri}>1 {ts} {host} {app} {pid} - - {text}"


def _to_cef(msg: dict) -> str:
    sev  = max(0, min(7, msg.get("severity", 6)))
    host = msg.get("host_address") or msg.get("host_name") or "unknown"
    prog = msg.get("program") or "syslog"
    text = (msg.get("message") or "").replace("|", r"\|").replace("\n", " ")
    ext  = f"src={host} shost={msg.get('host_name') or host} cs1Label=facility cs1={FACILITY_NAMES[min(23, msg.get('facility', 1))]}"
    return f"CEF:0|IcingaWeb2|syslog-module|1.0|{prog}|{text}|{_sev_cef(sev)}|{ext}"


def _to_leef(msg: dict) -> str:
    sev  = max(0, min(7, msg.get("severity", 6)))
    host = msg.get("host_address") or msg.get("host_name") or "unknown"
    prog = msg.get("program") or "syslog"
    text = (msg.get("message") or "").replace("\t", " ").replace("\n", " ")
    ext  = f"src={host}\tshost={msg.get('host_name') or host}\tsev={sev}\tmessage={text}"
    return f"LEEF:1.0|IcingaWeb2|syslog-module|1.0|{prog}|{ext}"


def _to_splunk_hec(msg: dict) -> str:
    epoch = datetime.datetime.utcnow().timestamp()
    return json.dumps({
        "time":       epoch,
        "host":       msg.get("host_address") or msg.get("host_name") or "unknown",
        "source":     msg.get("program") or "syslog",
        "sourcetype": "syslog",
        "event":      msg.get("message") or "",
    })


def proxy_forward(msg: dict) -> None:
    for target in _feat.proxy_targets:
        if not isinstance(target, dict):
            continue
        url = str(target.get("url", ""))
        if not url:
            continue
        fmt       = str(target.get("format", "json"))
        auth_type = str(target.get("auth_type", "none"))
        auth_val  = str(target.get("auth_value", ""))
        verify    = bool(target.get("verify_ssl", True))

        if fmt == "raw_syslog":
            payload = _to_syslog_rfc5424(msg).encode("utf-8")
            ct = "text/plain"
        elif fmt == "cef":
            payload = _to_cef(msg).encode("utf-8")
            ct = "text/plain"
        elif fmt == "leef":
            payload = _to_leef(msg).encode("utf-8")
            ct = "text/plain"
        elif fmt == "splunk_hec":
            payload = _to_splunk_hec(msg).encode("utf-8")
            ct = "application/json"
        else:
            payload = json.dumps(msg, default=str).encode("utf-8")
            ct = "application/json"

        headers = {"Content-Type": ct}
        if auth_type == "basic":
            headers["Authorization"] = "Basic " + base64.b64encode(auth_val.encode()).decode()
        elif auth_type in ("bearer", "token"):
            headers["Authorization"] = f"Bearer {auth_val}"
        elif auth_type == "apikey":
            hdr = str(target.get("auth_header", "X-API-Key"))
            headers[hdr] = auth_val

        req = urllib.request.Request(url, data=payload,
                                     headers={k: str(v) for k, v in headers.items()},
                                     method="POST")
        try:
            opener = _opener() if verify else _build_noverify_opener()
            with opener.open(req, timeout=TIMEOUT) as _:
                pass
        except Exception as e:
            log(f"WARNING proxy_forward to {url} failed: {e}")


def _build_noverify_opener():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))


# ============================================================
# HTTP input server
# ============================================================

class _ThreadingHTTPServer(socketserver.ThreadingMixIn, HTTPServer):
    daemon_threads = True


class _HttpInputHandler(BaseHTTPRequestHandler):

    def __init__(self, cfg_ref, *args, **kwargs):
        self._cfg_ref = cfg_ref
        super().__init__(*args, **kwargs)

    def log_message(self, fmt, *args):  # silence default access log
        pass

    def do_POST(self):
        try:
            clen = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(clen) if clen > 0 else b""

            path = self.path.split("?")[0].rstrip("/").lower()
            if path in ("/fluent", "/syslog/fluent", "/fluentbit"):
                msgs = _parse_fluent(body)
            elif path in ("/beats", "/syslog/beats", "/filebeat"):
                msgs = _parse_beats(body)
            elif path in ("/hec", "/syslog/hec", "/splunk", "/services/collector/event"):
                msgs = _parse_splunk_hec(body)
            elif path in ("/gelf", "/syslog/gelf"):
                msgs = _parse_gelf(body)
            elif path in ("/nxlog", "/syslog/nxlog"):
                msgs = _parse_nxlog(body)
            else:
                msgs = _parse_generic(body)

            forwarded = 0
            for msg in msgs:
                if should_forward(msg, self._cfg_ref[0]):
                    forward(msg)
                    proxy_forward(msg)
                    forwarded += 1

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True, "accepted": forwarded}).encode())
        except Exception as exc:
            log(f"ERROR http_input handler: {exc}")
            try:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b'{"ok":false}')
            except Exception:
                pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":true,"service":"syslog-receiver"}')


def _start_http_input(port: int, cfg_ref: list) -> None:
    def _handler_factory(*args, **kwargs):
        return _HttpInputHandler(cfg_ref, *args, **kwargs)
    try:
        srv = _ThreadingHTTPServer(("0.0.0.0", port), _handler_factory)
        log(f"INFO http_input listening on port {port} (paths: /fluent /beats /hec /gelf /nxlog /...generic)")
        srv.serve_forever()
    except Exception as exc:
        log(f"ERROR http_input failed to start on port {port}: {exc}")


# ============================================================
# HTTP forwarding
# ============================================================

def _opener():
    if not VERIFY_SSL:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        return urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener()


def forward(msg: dict) -> None:
    payload = json.dumps(msg).encode("utf-8")
    creds   = base64.b64encode(f"{ICINGA_USER}:{ICINGA_PASS}".encode()).decode()
    req = urllib.request.Request(
        INGEST_URL, data=payload,
        headers={
            "Content-Type":  "application/json",
            "Accept":        "application/json",
            "Authorization": f"Basic {creds}",
        },
        method="POST",
    )
    try:
        with _opener().open(req, timeout=TIMEOUT) as resp:
            if DEBUG:
                log(f"DEBUG response: {resp.read().decode()[:120]}")
    except urllib.error.URLError as e:
        log(f"ERROR POST failed: {e}")


# ============================================================
# Main — dual UDP + TCP listeners
# ============================================================

class TcpHandler(threading.Thread):
    def __init__(self, conn, addr, cfg_ref):
        super().__init__(daemon=True)
        self.conn    = conn
        self.addr    = addr
        self.cfg_ref = cfg_ref

    def run(self):
        src_ip = self.addr[0]
        buf = b""
        try:
            while True:
                chunk = self.conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    line = line.rstrip(b"\r")
                    if not line:
                        continue
                    msg = parse_message(line, src_ip)
                    if should_forward(msg, self.cfg_ref[0]):
                        forward(msg)
        except OSError:
            pass
        finally:
            try:
                self.conn.close()
            except OSError:
                pass


def main():
    # UDP socket
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        udp.bind((LISTEN_HOST, LISTEN_PORT))
    except PermissionError:
        log(f"ERROR bind UDP {LISTEN_PORT} failed — run as root or set CAP_NET_BIND_SERVICE")
        sys.exit(1)

    # TCP socket (plain — optionally wrapped in TLS below)
    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        tcp.bind((LISTEN_HOST, LISTEN_PORT))
        tcp.listen(50)
    except OSError as e:
        log(f"ERROR bind TCP {LISTEN_PORT}: {e}")
        sys.exit(1)

    # Load initial config and apply satellite features
    cfg_ref   = [load_config()]
    cfg_mtime = 0
    if CONFIG_FILE and os.path.exists(CONFIG_FILE):
        try:
            cfg_mtime = os.path.getmtime(CONFIG_FILE)
        except OSError:
            pass
    _apply_satellite_features(cfg_ref[0])

    # Optionally wrap TCP socket in TLS (if enabled by master config)
    _tcp_sock_ref = [tcp]
    if _feat.tls_tcp_enabled and os.path.exists(_feat.tls_cert_file) and os.path.exists(_feat.tls_key_file):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(_feat.tls_cert_file, _feat.tls_key_file)
            _tcp_sock_ref[0] = ctx.wrap_socket(tcp, server_side=True)
            log(f"INFO TLS TCP enabled (cert={_feat.tls_cert_file})")
        except Exception as exc:
            log(f"WARNING TLS TCP setup failed, using plain TCP: {exc}")
    else:
        if _feat.tls_tcp_enabled:
            log("WARNING TLS TCP requested but cert/key not found — using plain TCP")

    proto_label = "TLS+TCP" if _feat.tls_tcp_enabled else "TCP"
    log(f"INFO listening on UDP+{proto_label} {LISTEN_HOST}:{LISTEN_PORT}")

    def tcp_accept():
        while True:
            try:
                conn, addr = _tcp_sock_ref[0].accept()
                TcpHandler(conn, addr, cfg_ref).start()
            except OSError as e:
                log(f"ERROR TCP accept: {e}")

    threading.Thread(target=tcp_accept, daemon=True).start()

    # Start HTTP input server if enabled by master config
    if _feat.http_input_enabled:
        threading.Thread(
            target=_start_http_input,
            args=(_feat.http_input_port, cfg_ref),
            daemon=True,
        ).start()

    while True:
        try:
            data, (src_ip, _) = udp.recvfrom(65535)
        except OSError as e:
            log(f"ERROR recvfrom UDP: {e}")
            continue

        # Reload config if beacon wrote a new version
        if CONFIG_FILE:
            try:
                mt = os.path.getmtime(CONFIG_FILE)
                if mt != cfg_mtime:
                    cfg_ref[0] = load_config()
                    cfg_mtime  = mt
                    # Proxy targets are reloaded dynamically from new config
                    _apply_satellite_features(cfg_ref[0])
                    log(f"INFO config reloaded ({len(cfg_ref[0].get('filter_rules', []))} rules)")
            except OSError:
                pass

        msg = parse_message(data, src_ip)
        if DEBUG:
            log(f"DEBUG {src_ip} fac={msg['facility']} sev={msg['severity']} "
                f"prog={msg['program']} msg={msg['message'][:60]!r}")

        if not should_forward(msg, cfg_ref[0]):
            if DEBUG:
                log(f"DEBUG dropped: {src_ip} {msg['message'][:60]!r}")
            continue

        forward(msg)
        proxy_forward(msg)


if __name__ == "__main__":
    main()
