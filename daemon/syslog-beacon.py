#!/usr/bin/env python3
"""
syslog-beacon.py
================
Sends a heartbeat to the central IcingaWeb2 syslog module so the
Satellites dashboard can detect when a satellite stops reporting.

The beacon response includes the current filter rules from the central
server. The script saves them to CONFIG_FILE so that syslog-receiver.py
can apply them locally to pre-filter messages.

Run via systemd timer (syslog-beacon.timer) or cron every 5 minutes:
  */5 * * * * syslog /usr/local/lib/syslog-daemon/syslog-beacon.py

Configuration: values must match syslog-receiver.py exactly.
"""

# ---------------------------------------------------------------------------
# Configuration — adjust before deploying
# ---------------------------------------------------------------------------

BEACON_URL   = "https://central.example.com/icingaweb2/syslog/api/beacon"
ICINGA_USER  = "syslog-satellite"
ICINGA_PASS  = "CHANGE_ME"
SATELLITE_ID = "sat-01"
VERSION      = "1.0"
VERIFY_SSL   = True
TIMEOUT      = 10
LOG_FILE     = "/var/log/syslog-receiver.log"

# Config file written on every hash change. Must match the path in
# syslog-receiver.py. Create the directory once: mkdir -p /var/lib/syslog-daemon
CONFIG_FILE  = "/var/lib/syslog-daemon/satellite-config.json"

# ---------------------------------------------------------------------------

import os
import sys
import json
import ssl
import socket
import base64
import datetime
import urllib.request
import urllib.error


def log(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"{ts} {msg}"
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass
    if msg.startswith("ERROR"):
        print(line, file=sys.stderr)


def send_beacon() -> None:
    payload = json.dumps({
        "satellite_id": SATELLITE_ID,
        "version":      VERSION,
        "hostname":     socket.getfqdn(),
    }).encode("utf-8")

    creds = base64.b64encode(f"{ICINGA_USER}:{ICINGA_PASS}".encode()).decode()
    req   = urllib.request.Request(
        BEACON_URL, data=payload,
        headers={
            "Content-Type":  "application/json",
            "Accept":        "application/json",
            "Authorization": f"Basic {creds}",
        },
        method="POST",
    )

    if not VERIFY_SSL:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
    else:
        opener = urllib.request.build_opener()

    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.URLError as e:
        log(f"ERROR beacon failed: {e}")
        return

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        log(f"ERROR invalid JSON response: {body[:120]}")
        return

    if not data.get("ok"):
        log(f"ERROR beacon rejected: {data.get('error', 'unknown')}")
        return

    cfg = data.get("config")
    if not isinstance(cfg, dict):
        log("INFO beacon OK (no config payload)")
        return

    new_hash = cfg.get("hash", "")
    old_hash = ""
    if CONFIG_FILE and os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE) as f:
                old = json.load(f)
            old_hash = old.get("hash", "")
        except Exception:
            pass

    if new_hash != old_hash:
        try:
            os.makedirs(os.path.dirname(CONFIG_FILE), exist_ok=True)
            with open(CONFIG_FILE, "w") as f:
                json.dump(cfg, f)
            n = len(cfg.get("filter_rules", []))
            log(f"INFO config updated ({n} rules, hash={new_hash[:8]})")
        except OSError as e:
            log(f"ERROR writing config: {e}")
    else:
        log("INFO beacon OK (config unchanged)")


if __name__ == "__main__":
    send_beacon()
