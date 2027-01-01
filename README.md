# icingaweb2-module-syslog

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![PHP](https://img.shields.io/badge/PHP-7.4%2B-blue.svg)](https://www.php.net/)
[![Monitoring](https://img.shields.io/badge/Monitoring-Icinga%2FNagios-blue.svg)](https://icinga.com/)
[![Version](https://img.shields.io/badge/version-1.0.0-orange.svg)](module.info)

An IcingaWeb2 module for receiving, displaying, and managing syslog messages (RFC 3164 / RFC 5424). Includes a built-in PHP daemon — no dependency on `rsyslog` or `syslog-ng`. Messages are received via UDP/TCP port 514, optionally filtered, stored in MySQL/PostgreSQL, and exposed through a full web UI with acknowledgement workflow, role-based access control, and native Icinga check integration.

## Features

- **Built-in syslog daemon** — PHP daemon with RFC 3164 and RFC 5424 support; binds UDP + TCP 514, drops privileges after bind
- **Deduplication** — repeated messages from the same host+program+message are merged; event count and first/last timestamps tracked and shown in the UI
- **Severity-based retention** — per-severity message retention (e.g. keep debug logs for 1 hour, errors for 90 days) configurable without code changes
- **Pre-write filter rules** — drop, accept, or tag messages *before* they reach the database; rules have priority, AND/OR condition matching, and multiple operators
- **Filter actions**: `drop` | `accept` | `set_severity` | `add_tag`
- **Redis spool** — optional Redis-backed ingest queue for high-throughput environments; `icingacli syslog setup redis` for guided setup
- **Satellite forwarders** — receive messages forwarded via HTTP ingest from remote log receivers; source IPs are preserved; heartbeat beacon monitoring via `icingacli syslog check satellite`
- **Event correlation** — correlation rules can auto-acknowledge open incidents based on configurable resolve conditions
- **Acknowledgement workflow** — acknowledge individual messages or bulk-acknowledge filtered views
- **Monitoring rules** — define host-pattern-based rules exposed as Icinga checks; alert on unacknowledged messages by severity within a configurable lookback window
- **Passive check push** — per-rule option to push results directly to Icinga2 via its API when a matching message arrives
- **Icinga Notifications integration** — per-rule option to push incidents to the [icinga-notifications](https://github.com/Icinga/icinga-notifications) daemon via Unix socket or TCP
- **Per-host Icinga check** — `icingacli syslog check host` — check any host directly without a monitoring rule
- **IcingaWeb2 Health panel** — daemon, database, and Redis status (if configured) shown in the IcingaWeb2 Health overview; dedicated health page at `syslog/health`
- **Role-based access control** — granular permissions (view / acknowledge / delete / manage filters / configure)
- **Housekeeping** — configurable message retention, acknowledged-message retention, and auto-acknowledgement; scheduleable via cron or run from the web UI
- **Schema migration helper** — `icingacli syslog setup db` applies outstanding migrations automatically on both MySQL and PostgreSQL
- **Dashboard** — severity summary boxes and recent-messages quick view on the module landing page

## Screenshots

### Events

![Events list](doc/screenshots/events.png)

Received syslog messages with severity badges, host, program, and message text. Rows can be acknowledged individually or in bulk.

### Incidents

![Incidents list](doc/screenshots/incidents.png)

Incidents raised by correlation rules. Each incident shows the trigger condition, source host, and current state.

### Filter Rules

![Filter rules](doc/screenshots/filter-rules.png)

Pre-write filter rules evaluated by the daemon before messages reach the database. Rules support multiple conditions (AND/OR) with operators such as `eq`, `regex`, and `contains`.

### Correlation Rules

![Correlation rules](doc/screenshots/correlation-rules.png)

Correlation rules group related events into incidents with configurable resolve conditions and auto-acknowledgement.

### Statistics

![Statistics](doc/screenshots/statistics.png)

Overview of message volume, top sources, and unacknowledged host counts with bar charts.

### Incidents Statistics

![Incidents statistics](doc/screenshots/incidents-statistics.png)

Aggregated incident counts and top source hosts from correlation rule hits.

### Access Control

![Access control](doc/screenshots/access-control.png)

Role-based access control reference showing available permissions and restrictions.

### MITRE ATT&CK

![MITRE ATT\&CK](doc/screenshots/mitre.png)

MITRE ATT&CK technique matrix mapped to syslog events.

## Requirements

| Component | Version |
|-----------|---------|
| IcingaWeb2 | 2.9+ |
| PHP | 7.4+ |
| PHP extensions | `pdo_mysql` or `pdo_pgsql`, `sockets`, `pcntl`, `posix` |
| MySQL / MariaDB **or** PostgreSQL | 5.7+ / 12+ |
| Redis *(optional)* | 6.0+ |

## Installation

### 1. Create dedicated service users

```bash
cp -r icingaweb2-module-syslog /usr/share/icingaweb2/modules/syslog
icingacli module enable syslog
sudo icingacli syslog setup user --apply
```

This creates `icinga-syslog` and `icinga-syslog-redis` system users with their directories.

### 2. Import schema

```bash
# MySQL / MariaDB
mysql -u root -p icingasyslog < /usr/share/icingaweb2/modules/syslog/schema/mysql.sql

# PostgreSQL
psql -U icingaweb2 icingasyslog < /usr/share/icingaweb2/modules/syslog/schema/pgsql.sql
```

**Upgrading from an older version?** Run the schema migration helper:

```bash
icingacli syslog setup db          # dry-run: show pending migrations
icingacli syslog setup db --apply  # apply all pending migrations
```

### 3. Configure the daemon

```bash
cp /usr/share/icingaweb2/modules/syslog/daemon/syslog-daemon.conf.example \
   /etc/icingaweb2/modules/syslog/config.ini
$EDITOR /etc/icingaweb2/modules/syslog/config.ini
```

See [Daemon Configuration](#daemon-configuration) for all options.

### 4. Install and enable the systemd service

```bash
sudo icingacli syslog setup daemon --apply --start
```

This installs `icinga-syslog.service`, creates the `multi-user.target.wants` symlink (auto-enable), installs the sudoers rule for web-based start/stop, and starts the daemon.

### 5. Configure the module in IcingaWeb2

Open **Configuration -> Modules -> syslog** and set the database connection. The same database the daemon writes to must be configured here.

## Service Users

The recommended setup uses two dedicated system accounts:

| User | Purpose | Home |
|------|---------|------|
| `icinga-syslog` | Daemon process user | `/var/lib/icinga-syslog` |
| `icinga-syslog-redis` | Redis spool process user | `/var/lib/icinga-syslog-redis` |

Both are created by `icingacli syslog setup user --apply`. Both are added to the `icingaweb2` group (to read the module config) and the `redis` group (to access `/etc/redis/`).

## Daemon Configuration

```ini
[daemon]
listen_address    = 0.0.0.0     ; IP to bind (0.0.0.0 = all)
listen_port_udp   = 514         ; UDP port (514 requires CAP_NET_BIND_SERVICE)
listen_port_tcp   = 514         ; TCP port
user              = icinga-syslog ; Run as this user after bind
group             = icinga-syslog
log_level         = INFO        ; DEBUG | INFO | WARNING | ERROR | CRITICAL
resolve_hostnames = 0           ; Reverse-resolve source IPs (adds latency)
dedup_enabled     = 1           ; Merge repeated messages from same host+program+msg (0 to disable)
filter_reload_interval = 60     ; Seconds between filter rule reloads

[database]
type     = mysql                ; mysql | pgsql
host     = localhost
port     = 3306
dbname   = icingasyslog
username = icingaweb2
password = secret

[spool]
type     = file                 ; file | redis | none
dir      = /var/spool/icinga-syslog
fallback = none                 ; file: fall back to file spool when Redis is unreachable

[redis]                         ; used when spool.type = redis
host     = 127.0.0.1
port     = 6382
password =
list_key = syslog:incoming
db       = 1

[housekeeping]
retention_days              = 90
retention_acknowledged_days = 30
auto_ack_hours              = 2
; Per-severity retention (overrides retention_days). Values: Nh (hours) or N (days)
; 0 = debug, 1 = info, 2 = notice, 3 = warning, 4 = error, 5 = critical, 6 = alert, 7 = emergency
sev_retention_0 = 1h   ; debug
sev_retention_1 = 1h   ; info
sev_retention_2 = 1h   ; notice

[notifications]            ; Icinga Notifications integration (optional)
url      =                 ; unix:///run/icinga-notifications/api.sock  OR  http://localhost:5680
; username =               ; TCP transport only
; password =
; verify_ssl = 0
```

## Redis Spool

For high-throughput environments, the daemon can spool received messages through Redis rather than writing directly to the database on each receive.

### Automated setup

```bash
sudo icingacli syslog setup user --apply   # create icinga-syslog-redis user + dirs
sudo icingacli syslog setup redis          # dry-run: show current state
sudo icingacli syslog setup redis --apply  # write config, start service, update config.ini
```

Options: `--port PORT` (default 6382), `--password PASS`, `--config PATH`, `--log-file PATH`.

The Redis instance runs as a dedicated `icinga-syslog-redis` user via `icinga-syslog-redis.service` on port 6382 (avoiding conflicts with default Redis 6379, IcingaDB Redis 6380, and SNMP Traps Redis 6381).

## Satellite Forwarders

Satellites are remote log receivers that forward syslog messages to the central server via HTTP ingest. This preserves the original source IP and allows the central server to monitor each satellite's health via a heartbeat beacon.

### Setup

**1. Create a machine user** in IcingaWeb2 on the central server (e.g. `syslog-satellite`) with the `syslog/ingest` permission.

**2. Install receiver and beacon on the satellite:**

```bash
mkdir -p /usr/local/lib/icinga-syslog
cp syslog-receiver.py syslog-beacon.py /usr/local/lib/icinga-syslog/
chmod +x /usr/local/lib/icinga-syslog/*.py
mkdir -p /var/lib/icinga-syslog
```

**3. Configure both scripts** — edit and set:

```python
INGEST_URL   = "https://CENTRAL/icingaweb2/syslog/api/ingest"
BEACON_URL   = "https://CENTRAL/icingaweb2/syslog/api/beacon"
ICINGA_USER  = "syslog-satellite"
ICINGA_PASS  = "YOUR_PASSWORD"
SATELLITE_ID = "sat-01"   # unique per satellite
```

**4. Install systemd units:**

```bash
cp icinga-syslog-receiver.service icinga-syslog-beacon.service icinga-syslog-beacon.timer \
   /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now icinga-syslog-receiver icinga-syslog-beacon.timer
```

On the satellite, redirect rsyslog/syslog-ng to the receiver:
```
# rsyslog: add to /etc/rsyslog.conf
*.* @127.0.0.1:514
```

### Monitoring satellites from Icinga

```bash
icingacli syslog check satellite --satellite sat-01
icingacli syslog check satellite --satellite sat-01 --warn-minutes 10 --crit-minutes 60
```

| Flag | Default | Description |
|------|---------|-------------|
| `--satellite` | — | Satellite ID as configured in `SATELLITE_ID` (required) |
| `--warn-minutes` | 10 | Warn threshold: no beacon received within N minutes |
| `--crit-minutes` | 60 | Critical threshold: no beacon received within N minutes |

```icinga2
object CheckCommand "syslog_satellite" {
  command = [ "/usr/bin/icingacli", "syslog", "check", "satellite" ]
  arguments = {
    "--satellite"    = "$syslog_satellite_id$"
    "--warn-minutes" = { value = "$syslog_sat_warn$"; required = false }
    "--crit-minutes" = { value = "$syslog_sat_crit$"; required = false }
  }
}

apply Service "Syslog Satellite" {
  check_command = "syslog_satellite"
  vars.syslog_satellite_id = host.vars.syslog_satellite_id
  assign where host.vars.syslog_satellite_id
}
```

## Icinga Integration

### Option A: Monitoring rule (recommended for groups of hosts)

Define a rule in the web UI under **Monitoring Rules**, then reference it by ID or name in Icinga:

```bash
icingacli syslog check rule --id 1
icingacli syslog check rule --name "Firewall Cluster"
```

```icinga2
object CheckCommand "syslog_monitor" {
  command = [ "/usr/bin/icingacli", "syslog", "check", "rule" ]
  arguments = {
    "--id" = "$syslog_monitor_id$"
  }
}

apply Service "Syslog Monitor" {
  check_command = "syslog_monitor"
  vars.syslog_monitor_id = host.vars.syslog_monitor_id
  assign where host.vars.syslog_monitor_id
}
```

### Option B: Per-host check (no rule needed)

Check all messages from a specific IP or hostname directly:

```bash
icingacli syslog check host --host 10.0.1.100
icingacli syslog check host --host fw01.example.com --hours 4 --severity warning
icingacli syslog check host --host fw01.example.com --last-only --reset-on-ok
```

| Flag | Default | Description |
|------|---------|-------------|
| `--host` | — | IP address, FQDN, or short hostname (required) |
| `--hours` | 2 | Lookback window in hours |
| `--severity` | warning | Minimum severity to count |
| `--last-only` | — | Show only the most recent message; exit code based on that message alone |
| `--reset-on-ok` | — | If the most recent message is OK-level (debug/info/notice), force OK |

**Severity -> Icinga state mapping:**

| Severity | Icinga state |
|----------|-------------|
| `debug`, `info`, `notice` | OK (exit 0) |
| `warning` | WARNING (exit 1) |
| `error`, `critical`, `alert`, `emergency` | CRITICAL (exit 2) |
| `unknown` | UNKNOWN (exit 3) |

```icinga2
object CheckCommand "syslog_host" {
  command = [ "/usr/bin/icingacli", "syslog", "check", "host" ]
  arguments = {
    "--host"        = "$syslog_host$"
    "--hours"       = { value = "$syslog_hours$";    required = false }
    "--severity"    = { value = "$syslog_severity$"; required = false }
    "--last-only"   = { set_if = "$syslog_last_only$" }
    "--reset-on-ok" = { set_if = "$syslog_reset_on_ok$" }
  }
  vars.syslog_host        = "$host.address$"
  vars.syslog_hours       = "2"
  vars.syslog_severity    = "warning"
  vars.syslog_last_only   = false
  vars.syslog_reset_on_ok = false
}

apply Service "Syslog Messages" {
  check_command = "syslog_host"
  assign where host.vars.syslog_check == true
}
```

### Option C: Passive check push (daemon-driven, no polling)

Enable **Passive Check** on a monitoring rule to have the daemon push check results directly to Icinga2 via its API.

**Prerequisites:**

1. Configure the Icinga2 API under **Configuration -> syslog -> Icinga2 API**:

   ```ini
   [icinga2api]
   url        = https://localhost:5665
   username   = root
   password   = yourpassword
   verify_ssl = 0
   ```

2. Create a passive service on the target host in Icinga2:

   ```icinga2
   object Service "Syslog" {
     host_name             = "fw01"
     check_command         = "dummy"
     enable_active_checks  = false
     enable_passive_checks = true
   }
   ```

3. In the monitor rule editor, enable **Passive Check** and set the **Service Name**.

### Option D: Icinga Notifications incidents

Enable **Push to Icinga Notifications** on a monitor rule to have the daemon post incidents to the [icinga-notifications](https://github.com/Icinga/icinga-notifications) daemon. One incident per rule is maintained, keyed by `{"syslog_rule_id": "N"}`. The incident closes automatically when no matching messages remain in the lookback window.

The daemon pushes current state for all notif-enabled rules every 5 minutes.

**Setup — Unix socket (recommended for local daemon):**

1. Add the daemon OS user to the `icinga-notifications` group:

   ```bash
   sudo usermod -aG icinga-notifications icinga-syslog
   sudo systemctl restart icinga-syslog
   ```

2. Set the Listener URL in `config.ini`:

   ```ini
   [notifications]
   url = unix:///run/icinga-notifications/api.sock
   ```

   Or via the web UI: **Configuration -> syslog -> Notifications**.

3. In Icinga Notifications Web (**Configuration -> Sources**), create a source:
   - **Listener Username**: `icinga-syslog` (the OS user the daemon runs as)
   - Leave the password empty (OS-user auth via socket).

4. Create an **Event Rule** in Icinga Notifications Web:
   - Set **Source** to the source you just created.
   - Optionally filter by tag `syslog_rule_id` = `"1"` (the rule's database ID as a string — shown in the monitor rule editor URL) to route per-rule alerts to different contacts.
   - Assign contacts / escalation channels.

5. Enable **Push to Icinga Notifications** on the desired monitor rules.

**Incident event format** (pushed to `/v1/process-event`):

```json
{
  "name":     "Syslog — My Rule Name",
  "tags":     { "syslog_rule_id": "3" },
  "severity": "critical",
  "summary":  "[CRITICAL] \"My Rule Name\": 2 critical message(s) (last 2h, unacked)",
  "incident": true
}
```

Severity values: `ok` (auto-closes incident), `warning`, `critical`.

**Setup — TCP:**

```ini
[notifications]
url      = http://localhost:5680
username = syslog
password = yourpassword
```

Enable the TCP listener in `/etc/icinga-notifications/config.yml`:

```yaml
listener:
  address: "localhost:5680"
```

### Housekeeping via cron

```bash
0 2 * * * icingacli syslog housekeeping run
```

## Filter Rules

Rules are evaluated by the daemon **before** writing to the database, in ascending priority order.

| Action | Description |
|--------|-------------|
| `drop` | Discard the message — not written to the database |
| `accept` | Accept the message and stop evaluating further rules |
| `set_severity` | Override the message's severity |
| `add_tag` | Attach a text tag to the message |

### Condition fields

| Field | Description |
|-------|-------------|
| `host_address` | Source IP address |
| `host_name` | Resolved hostname |
| `program` | Program/process name from syslog header |
| `severity` | Assigned severity |
| `message` | Log message text |
| `facility` | Syslog facility (0-23) |
| `received_hour` | Hour of receipt in UTC (0-23) |
| `received_weekday` | Day of week (0=Sunday ... 6=Saturday) |

### Operators

| Operator | Description |
|----------|-------------|
| `eq` / `ne` | Exact match / not equal |
| `contains` / `startswith` / `endswith` | Substring match |
| `regex` | Regular expression |
| `lt` / `gt` / `lte` / `gte` | Numeric comparison |

## IcingaWeb2 Health Panel

The module registers a health hook that appears in the IcingaWeb2 Health overview alongside icingadb and other modules. It checks:

- **Daemon** — whether `icinga-syslog` is active (via systemd or pgrep)
- **Database** — whether the configured database is reachable
- **Redis** — only checked when spool type is `redis`; reported as WARNING (not CRITICAL) when a file fallback is configured
- **Satellites** — WARNING if any registered satellite hasn't sent a beacon within 10 minutes

Clicking the entry opens the dedicated health page at `syslog/health` which shows daemon uptime, PID, message counts, and Redis queue length.

## Permissions

| Permission | Description |
|------------|-------------|
| `syslog/view` | View received messages |
| `syslog/acknowledge` | Acknowledge / unacknowledge messages |
| `syslog/delete` | Delete messages from the event list |
| `syslog/manage-filters` | Create, edit, and delete filter rules |
| `syslog/ingest` | Accept messages via the HTTP ingest API (satellite forwarders) |

| Restriction | Description |
|-------------|-------------|
| `syslog/filter/host` | Restrict event list to messages from specific hosts (comma-separated, wildcards allowed) |
| `syslog/filter/severity` | Restrict event list to specific severity levels |
| `syslog/filter/program` | Restrict event list to specific program names |

## Module Structure

```
icingaweb2-module-syslog/
├── application/
│   ├── clicommands/
│   │   ├── CheckCommand.php        # check rule|host|incident|satellite
│   │   ├── SetupCommand.php        # setup user|db|redis
│   │   └── HousekeepingCommand.php # housekeeping run
│   ├── controllers/
│   │   ├── IndexController.php     # dashboard
│   │   ├── EventController.php     # message list / detail / ack / delete
│   │   ├── FilterController.php    # filter rule management
│   │   ├── HealthController.php    # health page (daemon / DB / Redis status)
│   │   ├── MonitorController.php   # monitoring rule management
│   │   ├── CorrelationController.php # event correlation rules
│   │   ├── IncidentController.php  # correlation incidents
│   │   ├── StatsController.php     # statistics and charts
│   │   ├── AclController.php       # ACL reference
│   │   ├── ApiController.php       # HTTP ingest + beacon API
│   │   ├── ConfigController.php    # module settings
│   │   └── DirectorController.php  # Director integration
│   └── views/scripts/
│       ├── index/index.phtml        # dashboard
│       ├── event/{index,show}.phtml # message list and detail
│       ├── filter/{index,edit}.phtml
│       ├── health/index.phtml       # health page
│       ├── monitor/{index,edit}.phtml
│       ├── stats/index.phtml
│       └── config/{daemon,database,housekeeping,icinga2api,notifications,satellite}.phtml
├── daemon/
│   ├── syslog-daemon.php              # syslog receiver daemon
│   ├── syslog-daemon.conf.example     # example daemon config
│   ├── icinga-syslog.service          # systemd unit (central server)
│   ├── icinga-syslog-redis.service    # systemd unit (dedicated Redis)
│   ├── syslog-redis.conf.example      # Redis spool instance config
│   ├── syslog-beacon.py                   # satellite heartbeat beacon
│   ├── icinga-syslog-beacon.service       # systemd unit for beacon (satellite)
│   ├── icinga-syslog-beacon.timer         # systemd timer (satellite, every 5 min)
│   ├── syslog-receiver.py                 # satellite log receiver
│   ├── icinga-syslog-receiver.service     # systemd unit for receiver (satellite)
│   └── syslog-satellite.conf.example  # satellite config example
├── library/Syslog/
│   ├── Backend/SyslogBackend.php  # data access layer
│   └── ProvidedHook/Health.php    # IcingaWeb2 health hook
├── schema/
│   ├── mysql.sql                   # schema + upgrade migrations
│   └── pgsql.sql                   # schema + upgrade migrations
├── public/
│   └── css/module.less
├── configuration.php               # routes, nav, permissions
├── run.php                         # autoloader + hook registration
└── module.info
```

## Database Tables

| Table | Purpose |
|-------|---------|
| `syslog_message` | One row per received message; `event_count` / `last_seen_at` for dedup |
| `syslog_tag` | Tags attached to messages (from filter rules or manual tagging) |
| `syslog_filter` | Pre-write filter rules (priority, AND/OR mode, action, conditions as JSON) |
| `syslog_monitor` | Monitoring rules (host patterns, severity threshold, lookback window, passive check config) |
| `syslog_correlation_rule` | Event correlation rules with resolve conditions |
| `syslog_correlation_event` | Active correlation incidents |
| `syslog_satellite` | Satellite forwarder registry; last beacon and message timestamps |

## Security Considerations

- **Dedicated service user**: The daemon runs as `icinga-syslog` with `CAP_NET_BIND_SERVICE` to bind port 514 without root. Created by `icingacli syslog setup user --apply`.
- **Redis isolation**: The dedicated `icinga-syslog-redis` instance runs as `icinga-syslog-redis` on port 6382, isolated from the system Redis and IcingaDB Redis instances.
- **Database credentials**: Store the database password in `/etc/icingaweb2/modules/syslog/config.ini` with mode `0640`, owned by the daemon user.
- **Role separation**: Assign the `syslog/view` permission broadly; restrict `syslog/delete` and `syslog/manage-filters` to operators.
- **Host restrictions**: Use `syslog/filter/host` restrictions to limit what each role can see.
- **HTTP ingest**: Satellite forwarders authenticate via IcingaWeb2 Basic auth. Assign the `syslog/ingest` permission to a dedicated machine account.

## Troubleshooting

**Daemon not receiving messages:**
- Verify UDP 514 is reachable: `nc -zu 10.0.1.100 514`
- Check the daemon log: `journalctl -u icinga-syslog -f`
- Confirm the daemon is bound: `ss -ulnp | grep 514`
- If running rootless, `CAP_NET_BIND_SERVICE` must be set: `icinga-syslog.service` sets `AmbientCapabilities=CAP_NET_BIND_SERVICE` automatically

**Messages not appearing in the web UI:**
- Check database section in `config.ini` matches the daemon's `[database]` section
- Run `icingacli syslog setup db` to check for pending schema migrations

**Redis fails to start:**
- Ensure the `icinga-syslog-redis` user is in the `redis` group: `id icinga-syslog-redis`
- If not, run `sudo usermod -aG redis icinga-syslog-redis`
- For Redis 8.x: ensure `locale-collate "C"` is in the config (added automatically by `icingacli syslog setup redis --apply`)
- Run `icingacli syslog setup redis` to diagnose and repair automatically

**Health panel shows green even when Redis is down:**
- Verify Redis is configured: `config.ini` must have `[spool] type = redis`
- Run `icingacli syslog setup redis --apply` to ensure config is consistent

**PostgreSQL: column does not exist error after upgrade:**
- Run `icingacli syslog setup db` to see which migrations are pending
- Run `icingacli syslog setup db --apply` to apply them

**Satellite showing UNKNOWN / no beacon received:**
- Verify the beacon timer is active on the satellite: `systemctl status icinga-syslog-beacon.timer`
- Check beacon script output: `journalctl -u icinga-syslog-beacon`
- Confirm `INGEST_URL`, `BEACON_URL`, `ICINGA_USER`, `ICINGA_PASS`, and `SATELLITE_ID` are set correctly in the Python scripts
- The HTTP ingest endpoint requires the `Accept: application/json` header to bypass the IcingaWeb2 session redirect

**Passive check push not submitting results:**
- Confirm the Icinga2 API credentials are set under **Configuration -> Icinga2 API**
- The daemon discovers Icinga2 host objects by IP address — check `journalctl -u icinga-syslog` for `passive: no Icinga2 host found` messages

## Author

**Felix Longardt**
- GitHub: [@ascii42](https://github.com/ascii42)
