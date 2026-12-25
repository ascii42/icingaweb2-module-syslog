# Installation

## Requirements

| Component | Version |
|-----------|---------|
| IcingaWeb2 | 2.9+ |
| PHP | 7.4+ |
| PHP extensions | `pdo_mysql` or `pdo_pgsql`, `sockets`, `pcntl`, `posix` |
| MySQL / MariaDB **or** PostgreSQL | 5.7+ / 12+ |
| Redis *(optional, for high-throughput spooling)* | 6.0+ |

---

## Step 1 — Install module files

```bash
cp -r icingaweb2-module-syslog /usr/share/icingaweb2/modules/syslog
icingacli module enable syslog
```

---

## Step 2 — Create service users

The daemon needs a dedicated system user so it can bind port 514 without running as root.

```bash
sudo icingacli syslog setup user --apply
```

This creates two accounts:

| User | Purpose |
|------|---------|
| `icinga-syslog` | Daemon process, owns config and spool directories |
| `icinga-syslog-redis` | Dedicated Redis spool instance (only needed with Redis spool) |

Both users are added to the `icingaweb2` group so they can read the module config.

---

## Step 3 — Import the database schema

**MySQL / MariaDB:**

```bash
mysql -u root -p icingasyslog < /usr/share/icingaweb2/modules/syslog/schema/mysql.sql
```

**PostgreSQL:**

```bash
psql -U icingaweb2 icingasyslog < /usr/share/icingaweb2/modules/syslog/schema/pgsql.sql
```

**Upgrading from an older version** — apply pending migrations instead:

```bash
icingacli syslog setup db          # dry-run: show pending migrations
icingacli syslog setup db --apply  # apply all pending migrations
```

---

## Step 4 — Configure the daemon

Copy the example config and edit it:

```bash
cp /usr/share/icingaweb2/modules/syslog/daemon/syslog-daemon.conf.example \
   /etc/icingaweb2/modules/syslog/config.ini
$EDITOR /etc/icingaweb2/modules/syslog/config.ini
```

Minimum required settings:

```ini
[daemon]
listen_address  = 0.0.0.0
listen_port_udp = 514
listen_port_tcp = 514
user            = icinga-syslog
group           = icinga-syslog

[database]
type     = mysql        ; or pgsql
host     = localhost
port     = 3306
dbname   = icingasyslog
username = icingaweb2
password = secret
```

For all options see [Configuration reference](../README.md#daemon-configuration).

The config file must be readable by the daemon user:

```bash
chown root:icinga-syslog /etc/icingaweb2/modules/syslog/config.ini
chmod 640 /etc/icingaweb2/modules/syslog/config.ini
```

---

## Step 5 — Enable the systemd service

```bash
cp /usr/share/icingaweb2/modules/syslog/daemon/syslog-daemon.service \
   /etc/systemd/system/syslog-daemon.service
systemctl daemon-reload
systemctl enable --now syslog-daemon
```

Verify it started:

```bash
systemctl status syslog-daemon
journalctl -u syslog-daemon -f
```

The service uses `AmbientCapabilities=CAP_NET_BIND_SERVICE` so the daemon can bind port 514 as the unprivileged `icinga-syslog` user.

---

## Step 6 — Configure the module in IcingaWeb2

Open **Configuration -> Modules -> syslog** and enter the same database connection used in `config.ini`. This is what the web UI uses to query syslog data.

---

## Step 7 — Verify syslog reception

Send a test message:

```bash
logger -n 127.0.0.1 -P 514 --udp "Test message from $(hostname)"
```

It should appear in **Syslog -> Events** within seconds. If not, check:

```bash
# Is the port open?
ss -ulnp | grep 514

# Is the daemon receiving?
journalctl -u syslog-daemon -f

# Can you reach the port?
nc -zu 127.0.0.1 514 && echo "UDP OK"
```

---

## Optional: Redis spool

For high-throughput environments (thousands of messages per second), enable Redis spooling so the daemon writes asynchronously:

```bash
sudo icingacli syslog setup user --apply    # ensure icinga-syslog-redis user exists
sudo icingacli syslog setup redis           # dry-run: show current state
sudo icingacli syslog setup redis --apply   # configure and start Redis instance
```

This sets up a dedicated Redis instance on port 6382 as `icinga-syslog-redis.service` and updates `config.ini` automatically.

---

## Optional: Satellite forwarders

If you have remote sites that cannot reach the central database directly, deploy a satellite receiver on each remote host. The satellite forwards messages over HTTPS to the central server.

See [Satellite Forwarders](../README.md#satellite-forwarders) for the full setup procedure.

---

## Upgrading

```bash
# 1. Replace module files
cp -r icingaweb2-module-syslog /usr/share/icingaweb2/modules/syslog

# 2. Apply any new schema migrations
sudo icingacli syslog setup db --apply

# 3. Restart the daemon
systemctl restart syslog-daemon
```

---

## Troubleshooting

| Symptom | Check |
|---------|-------|
| Daemon not starting | `journalctl -u syslog-daemon` |
| Port 514 not bound | `ss -ulnp \| grep 514` — verify `CAP_NET_BIND_SERVICE` |
| Messages not in UI | Database section in config.ini matches the web module config |
| Redis fails | `icingacli syslog setup redis` to auto-diagnose |
| Schema mismatch | `icingacli syslog setup db` to see pending migrations |
| Satellite UNKNOWN | Check `systemctl status syslog-beacon.timer` on the satellite |
