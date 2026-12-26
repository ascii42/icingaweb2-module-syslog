-- icingaweb2-module-syslog  PostgreSQL schema
-- Apply with: psql -U icingaweb2 icingasyslog < schema/pgsql.sql

-- -------------------------------------------------------------------------
-- Core syslog message table
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS syslog_message (
    id              BIGSERIAL       NOT NULL,
    received_at     TIMESTAMP(3)    NOT NULL,
    host_address    VARCHAR(45)     NOT NULL DEFAULT '',
    host_name       VARCHAR(255)    DEFAULT NULL,
    facility        SMALLINT        NOT NULL DEFAULT 1,
    severity        SMALLINT        NOT NULL DEFAULT 6,
    program         VARCHAR(255)    DEFAULT NULL,
    pid             INTEGER         DEFAULT NULL,
    msg_id          VARCHAR(64)     DEFAULT NULL,
    message         TEXT            DEFAULT NULL,
    raw_message     TEXT            DEFAULT NULL,
    acknowledged    SMALLINT        NOT NULL DEFAULT 0,
    acknowledged_by VARCHAR(255)    DEFAULT NULL,
    acknowledged_at TIMESTAMP       DEFAULT NULL,
    delete_pending  SMALLINT        NOT NULL DEFAULT 0,
    fingerprint     VARCHAR(40)     DEFAULT NULL,
    event_count     INTEGER         NOT NULL DEFAULT 1,
    last_seen_at    TIMESTAMP(3)    DEFAULT NULL,
    satellite       VARCHAR(64)     DEFAULT NULL,
    parsed_fields   TEXT            DEFAULT NULL,
    poller          VARCHAR(64)     DEFAULT NULL,
    PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS idx_received      ON syslog_message (received_at);
CREATE INDEX IF NOT EXISTS idx_host          ON syslog_message (host_address);
CREATE INDEX IF NOT EXISTS idx_host_name     ON syslog_message (host_name);
CREATE INDEX IF NOT EXISTS idx_facility      ON syslog_message (facility);
CREATE INDEX IF NOT EXISTS idx_severity      ON syslog_message (severity);
CREATE INDEX IF NOT EXISTS idx_program       ON syslog_message (program);
CREATE INDEX IF NOT EXISTS idx_ack           ON syslog_message (acknowledged);
CREATE INDEX IF NOT EXISTS idx_fingerprint   ON syslog_message (fingerprint, acknowledged);
CREATE INDEX IF NOT EXISTS idx_sev_recv      ON syslog_message (severity,     received_at);
CREATE INDEX IF NOT EXISTS idx_ack_sev_recv  ON syslog_message (acknowledged, severity, received_at);
CREATE INDEX IF NOT EXISTS idx_host_recv     ON syslog_message (host_address, received_at);
CREATE INDEX IF NOT EXISTS idx_prog_recv     ON syslog_message (program,      received_at);
CREATE INDEX IF NOT EXISTS idx_last_seen     ON syslog_message (last_seen_at);
CREATE INDEX IF NOT EXISTS idx_event_count   ON syslog_message (event_count);

-- -------------------------------------------------------------------------
-- Tag table
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS syslog_tag (
    message_id BIGINT       NOT NULL,
    tag        VARCHAR(255) NOT NULL,
    PRIMARY KEY (message_id, tag),
    CONSTRAINT fk_syslog_tag_msg
        FOREIGN KEY (message_id) REFERENCES syslog_message (id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tag ON syslog_tag (tag);

-- -------------------------------------------------------------------------
-- Filter rules
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS syslog_filter (
    id           SERIAL       NOT NULL,
    name         VARCHAR(255) NOT NULL,
    description  TEXT         DEFAULT NULL,
    priority     INTEGER      NOT NULL DEFAULT 100,
    enabled      SMALLINT     NOT NULL DEFAULT 1,
    action       VARCHAR(20)  NOT NULL DEFAULT 'drop'
                 CHECK (action IN ('drop', 'accept', 'set_severity', 'add_tag')),
    action_param VARCHAR(255) DEFAULT NULL,
    match_mode   VARCHAR(3)   NOT NULL DEFAULT 'all',
    conditions   JSONB        NOT NULL,
    created_at   TIMESTAMP    NOT NULL,
    created_by   VARCHAR(255) DEFAULT NULL,
    updated_at   TIMESTAMP    DEFAULT NULL,
    updated_by   VARCHAR(255) DEFAULT NULL,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX IF NOT EXISTS uk_filter_name ON syslog_filter (name);
CREATE INDEX        IF NOT EXISTS idx_filter_prio ON syslog_filter (priority, enabled);

-- -------------------------------------------------------------------------
-- Monitor rules
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS syslog_monitor (
    id                  SERIAL       NOT NULL,
    name                VARCHAR(255) NOT NULL,
    description         TEXT         DEFAULT NULL,
    host_patterns       JSONB        NOT NULL,
    program_filter      VARCHAR(255) DEFAULT NULL,
    min_severity        VARCHAR(20)  NOT NULL DEFAULT 'warning',
    lookback_hours      INTEGER      NOT NULL DEFAULT 2,
    auto_ok_after_hours INTEGER      NOT NULL DEFAULT 0,
    only_unacked        SMALLINT     NOT NULL DEFAULT 1,
    enabled             SMALLINT     NOT NULL DEFAULT 1,
    passive_enabled     SMALLINT     NOT NULL DEFAULT 0,
    passive_service     VARCHAR(255) DEFAULT NULL,
    passive_output_mode VARCHAR(20)  NOT NULL DEFAULT 'summary',
    passive_max_lines   SMALLINT     NOT NULL DEFAULT 10,
    notif_enabled       SMALLINT     NOT NULL DEFAULT 0,
    conditions          JSONB        DEFAULT NULL,
    suppress_close_on   JSONB        DEFAULT NULL,
    created_at          TIMESTAMP    NOT NULL,
    created_by          VARCHAR(255) DEFAULT NULL,
    updated_at          TIMESTAMP    DEFAULT NULL,
    updated_by          VARCHAR(255) DEFAULT NULL,
    PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS idx_monitor_enabled ON syslog_monitor (enabled);

-- -------------------------------------------------------------------------
-- Satellite registry
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS syslog_satellite (
    id             BIGSERIAL    NOT NULL,
    satellite_id   VARCHAR(64)  NOT NULL,
    display_name   VARCHAR(128) DEFAULT NULL,
    last_seen_at   TIMESTAMP(3) DEFAULT NULL,
    last_beacon_at TIMESTAMP(3) DEFAULT NULL,
    last_ip        VARCHAR(45)  DEFAULT NULL,
    version        VARCHAR(32)  DEFAULT NULL,
    message_count  BIGINT       NOT NULL DEFAULT 0,
    features_json  TEXT         DEFAULT NULL,
    created_at     TIMESTAMP(3) NOT NULL,
    PRIMARY KEY (id),
    UNIQUE (satellite_id)
);

-- -------------------------------------------------------------------------
-- Correlation rules
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS syslog_correlation_rule (
    id                   SERIAL       NOT NULL,
    name                 VARCHAR(255) NOT NULL,
    description          TEXT         DEFAULT NULL,
    enabled              SMALLINT     NOT NULL DEFAULT 1,
    corr_type            VARCHAR(20)  NOT NULL DEFAULT 'threshold'
                         CHECK (corr_type IN ('threshold', 'burst', 'multi_host')),
    conditions           JSONB        NOT NULL,
    window_seconds       INTEGER      NOT NULL DEFAULT 60,
    threshold            SMALLINT     NOT NULL DEFAULT 5,
    cooldown_seconds     INTEGER      NOT NULL DEFAULT 300,
    action               VARCHAR(20)  NOT NULL DEFAULT 'notify'
                         CHECK (action IN ('tag', 'set_severity', 'notify')),
    action_param         VARCHAR(255) DEFAULT NULL,
    notif_enabled        SMALLINT     NOT NULL DEFAULT 0,
    mitre_tactic         VARCHAR(60)  DEFAULT NULL,
    mitre_technique_id   VARCHAR(20)  DEFAULT NULL,
    mitre_technique_name VARCHAR(100) DEFAULT NULL,
    resolve_conditions   JSONB        DEFAULT NULL,
    created_at           TIMESTAMP    NOT NULL,
    created_by           VARCHAR(255) DEFAULT NULL,
    updated_at           TIMESTAMP    DEFAULT NULL,
    updated_by           VARCHAR(255) DEFAULT NULL,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX IF NOT EXISTS uk_corr_name    ON syslog_correlation_rule (name);
CREATE INDEX        IF NOT EXISTS idx_corr_enabled ON syslog_correlation_rule (enabled);

-- -------------------------------------------------------------------------
-- Correlation event log
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS syslog_correlation_event (
    id                 BIGSERIAL    NOT NULL,
    fired_at           TIMESTAMP(3) NOT NULL,
    rule_id            INTEGER      NOT NULL,
    rule_name          VARCHAR(255) NOT NULL,
    corr_type          VARCHAR(20)  NOT NULL,
    source_host        VARCHAR(255) DEFAULT NULL,
    host_count         SMALLINT     NOT NULL DEFAULT 1,
    event_count        INTEGER      NOT NULL DEFAULT 1,
    window_seconds     INTEGER      NOT NULL DEFAULT 60,
    severity           SMALLINT     NOT NULL DEFAULT 2,
    action             VARCHAR(20)  NOT NULL DEFAULT 'notify',
    action_param       VARCHAR(255) DEFAULT NULL,
    message_id         BIGINT       DEFAULT NULL,
    trigger_message_id BIGINT       DEFAULT NULL,
    trigger_fields     TEXT         DEFAULT NULL,
    acknowledged       SMALLINT     NOT NULL DEFAULT 0,
    acknowledged_by    VARCHAR(255) DEFAULT NULL,
    acknowledged_at    TIMESTAMP    DEFAULT NULL,
    delete_pending     SMALLINT     NOT NULL DEFAULT 0,
    PRIMARY KEY (id)
);

CREATE INDEX IF NOT EXISTS idx_correv_fired_at    ON syslog_correlation_event (fired_at);
CREATE INDEX IF NOT EXISTS idx_correv_rule_id     ON syslog_correlation_event (rule_id);
CREATE INDEX IF NOT EXISTS idx_correv_source_host ON syslog_correlation_event (source_host);
CREATE INDEX IF NOT EXISTS idx_correv_sev         ON syslog_correlation_event (severity);
CREATE INDEX IF NOT EXISTS idx_correv_ack         ON syslog_correlation_event (acknowledged);

-- -------------------------------------------------------------------------
-- Default filter rules
-- -------------------------------------------------------------------------
INSERT INTO syslog_filter
    (name, description, priority, enabled, action, action_param, match_mode, conditions, created_at)
VALUES
  ('Drop: empty message',
   'Discard packets that arrived with no message body.',
   1, 1, 'drop', NULL, 'all',
   '[[{"field":"message","operator":"eq","value":""}]]',
   NOW()),

  ('Tag: SSH auth failure',
   'Mark failed SSH login attempts; feeds the SSH Brute-Force correlation rule.',
   50, 1, 'add_tag', 'ssh-auth-failure', 'all',
   '[[{"field":"program","operator":"eq","value":"sshd"},{"field":"message","operator":"contains","value":"Failed"}],[{"field":"program","operator":"eq","value":"sshd"},{"field":"message","operator":"contains","value":"authentication failure"}],[{"field":"program","operator":"eq","value":"sshd"},{"field":"message","operator":"contains","value":"Invalid user"}]]',
   NOW()),

  ('Tag: Sudo command',
   'Track privilege escalation via sudo.',
   60, 1, 'add_tag', 'sudo', 'all',
   '[[{"field":"program","operator":"eq","value":"sudo"}]]',
   NOW()),

  ('Tag: Service start/stop',
   'Mark systemd service lifecycle events.',
   70, 1, 'add_tag', 'service-event', 'all',
   '[[{"field":"program","operator":"eq","value":"systemd"}],[{"field":"program","operator":"eq","value":"systemd[1]"}]]',
   NOW()),

  ('Tag: Firewall drop/deny',
   'Mark traffic that was blocked by a firewall (FortiGate, iptables, nftables, PF).',
   80, 1, 'add_tag', 'firewall-drop', 'all',
   '[[{"field":"message","operator":"contains","value":"action=deny"}],[{"field":"message","operator":"contains","value":"action=block"}],[{"field":"message","operator":"regex","value":"(DENY|DROP|REJECT).*IN="}]]',
   NOW()),

  ('Tag: OOM / kernel critical',
   'Catch kernel out-of-memory events and other kernel severity <=3 messages.',
   90, 1, 'add_tag', 'kernel-critical', 'all',
   '[[{"field":"facility","operator":"eq","value":"0"},{"field":"severity","operator":"lte","value":"3"}],[{"field":"message","operator":"contains","value":"Out of memory"},{"field":"message","operator":"contains","value":"Kill process"}]]',
   NOW()),

  ('Tag: TLS/certificate error',
   'Flag SSL handshake failures, certificate expiry warnings, and crypto errors.',
   100, 1, 'add_tag', 'tls-error', 'all',
   '[[{"field":"message","operator":"contains","value":"SSL_ERROR"}],[{"field":"message","operator":"contains","value":"certificate verify failed"}],[{"field":"message","operator":"contains","value":"certificate has expired"}],[{"field":"message","operator":"regex","value":"(handshake|TLS).*(fail|error|abort)"}]]',
   NOW()),

  ('Drop: cron noise',
   'Suppress low-severity cron scheduler messages (facility=9, severity INFO/DEBUG).',
   200, 1, 'drop', NULL, 'all',
   '[[{"field":"facility","operator":"eq","value":"9"},{"field":"severity","operator":"gte","value":"6"}]]',
   NOW())

ON CONFLICT (name) DO NOTHING;

-- -------------------------------------------------------------------------
-- Default correlation rules
-- -------------------------------------------------------------------------
INSERT INTO syslog_correlation_rule
    (name, description, enabled, corr_type, conditions,
     window_seconds, threshold, cooldown_seconds, action, action_param, notif_enabled, created_at)
VALUES
  ('SSH Brute-Force',
   'Triggers when the same host produces multiple SSH authentication failures within a short window.',
   1, 'threshold',
   '[[{"field":"program","operator":"eq","value":"sshd"},{"field":"message","operator":"contains","value":"Failed"}],[{"field":"program","operator":"eq","value":"sshd"},{"field":"message","operator":"contains","value":"authentication failure"}],[{"field":"program","operator":"eq","value":"sshd"},{"field":"message","operator":"contains","value":"Invalid user"}]]',
   60, 5, 300, 'tag', 'ssh-brute-force', 0, NOW()),

  ('Authentication Failure Storm',
   'Catches a flood of auth failures across any service (PAM, web, VPN) from one host.',
   1, 'threshold',
   '[[{"field":"message","operator":"contains","value":"authentication failure"}],[{"field":"message","operator":"contains","value":"Failed password"}],[{"field":"message","operator":"contains","value":"Invalid user"}],[{"field":"message","operator":"contains","value":"FAILED LOGIN"}]]',
   120, 10, 600, 'tag', 'auth-storm', 0, NOW()),

  ('Host Message Flood (Burst)',
   'Detects a host sending an abnormally high volume of syslog messages regardless of content.',
   1, 'burst', '[]',
   60, 500, 300, 'tag', 'message-flood', 0, NOW()),

  ('Widespread SSH Scan',
   'Triggers when the same SSH attack pattern appears from N different targets within the window.',
   1, 'multi_host',
   '[[{"field":"program","operator":"eq","value":"sshd"},{"field":"message","operator":"contains","value":"Failed"}]]',
   300, 3, 600, 'tag', 'widespread-ssh-scan', 0, NOW()),

  ('Firewall Drop Storm',
   'Triggers when the same source host causes many firewall denials in a short window.',
   1, 'threshold',
   '[[{"field":"message","operator":"contains","value":"action=deny"}],[{"field":"message","operator":"contains","value":"action=block"}],[{"field":"message","operator":"regex","value":"(DENY|DROP).*IN="}]]',
   30, 50, 120, 'tag', 'fw-drop-storm', 0, NOW()),

  ('Repeated Kernel Crash / Oops',
   'Flags a host producing multiple kernel-level critical messages — hardware fault, driver bug, or active exploit.',
   1, 'threshold',
   '[[{"field":"facility","operator":"eq","value":"0"},{"field":"severity","operator":"lte","value":"2"}]]',
   300, 3, 1800, 'set_severity', 'critical', 0, NOW()),

  ('Firewall Config Change Storm',
   'Triggers on rapid successive firewall configuration change log entries.',
   1, 'threshold',
   '[[{"field":"message","operator":"contains","value":"config changed"}],[{"field":"message","operator":"contains","value":"conf_change"}],[{"field":"message","operator":"contains","value":"policy_change"}]]',
   120, 5, 600, 'tag', 'fw-config-change', 0, NOW())

ON CONFLICT (name) DO NOTHING;
