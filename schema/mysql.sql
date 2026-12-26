-- icingaweb2-module-syslog  MySQL/MariaDB schema
-- Apply with: mysql -u root icingaweb2 < schema/mysql.sql

SET NAMES utf8mb4;

-- -------------------------------------------------------------------------
-- Core syslog message table
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `syslog_message` (
    `id`                BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `received_at`       DATETIME(3)     NOT NULL COMMENT 'UTC receive timestamp',
    `host_address`      VARCHAR(45)     NOT NULL COMMENT 'Source IPv4/IPv6',
    `host_name`         VARCHAR(255)    DEFAULT NULL COMMENT 'Resolved hostname',
    `facility`          TINYINT UNSIGNED NOT NULL DEFAULT 1 COMMENT 'RFC syslog facility 0-23',
    `severity`          TINYINT UNSIGNED NOT NULL DEFAULT 6 COMMENT 'RFC syslog severity 0-7',
    `program`           VARCHAR(255)    DEFAULT NULL COMMENT 'App-name / process name',
    `pid`               INT             DEFAULT NULL COMMENT 'Process ID',
    `msg_id`            VARCHAR(64)     DEFAULT NULL COMMENT 'RFC 5424 MSGID',
    `message`           TEXT            DEFAULT NULL,
    `raw_message`       TEXT            DEFAULT NULL COMMENT 'Original unparsed syslog line',
    `acknowledged`      TINYINT(1)      NOT NULL DEFAULT 0,
    `acknowledged_by`   VARCHAR(255)    DEFAULT NULL,
    `acknowledged_at`   DATETIME        DEFAULT NULL,
    `delete_pending`    TINYINT(1)      NOT NULL DEFAULT 0 COMMENT '1 = soft-deleted, daemon will hard-delete',
    `fingerprint`       VARCHAR(40)     DEFAULT NULL COMMENT 'SHA1 for deduplication',
    `event_count`       INT UNSIGNED    NOT NULL DEFAULT 1,
    `last_seen_at`      DATETIME(3)     DEFAULT NULL,
    PRIMARY KEY (`id`),
    INDEX `idx_received`     (`received_at`),
    INDEX `idx_host`         (`host_address`),
    INDEX `idx_host_name`    (`host_name`),
    INDEX `idx_facility`     (`facility`),
    INDEX `idx_severity`     (`severity`),
    INDEX `idx_program`      (`program`(64)),
    INDEX `idx_ack`          (`acknowledged`),
    INDEX `idx_fingerprint`  (`fingerprint`, `acknowledged`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------------------------
-- Tag table — tags attached to messages by filter rules (action=add_tag)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `syslog_tag` (
    `message_id` BIGINT UNSIGNED NOT NULL,
    `tag`        VARCHAR(255)   NOT NULL,
    PRIMARY KEY (`message_id`, `tag`),
    CONSTRAINT `fk_syslog_tag_msg`
        FOREIGN KEY (`message_id`) REFERENCES `syslog_message` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------------------------
-- Filter rules — pre-write filters; matching messages are dropped or tagged
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `syslog_filter` (
    `id`            INT UNSIGNED    NOT NULL AUTO_INCREMENT,
    `name`          VARCHAR(255)    NOT NULL,
    `description`   TEXT            DEFAULT NULL,
    `priority`      INT             NOT NULL DEFAULT 100,
    `enabled`       TINYINT(1)      NOT NULL DEFAULT 1,
    `action`        ENUM('drop','accept','set_severity','add_tag') NOT NULL DEFAULT 'drop',
    `action_param`  VARCHAR(255)    DEFAULT NULL,
    `match_mode`    VARCHAR(3)      NOT NULL DEFAULT 'all',
    `conditions`    JSON            NOT NULL,
    `created_at`    DATETIME        NOT NULL,
    `created_by`    VARCHAR(255)    DEFAULT NULL,
    `updated_at`    DATETIME        DEFAULT NULL,
    `updated_by`    VARCHAR(255)    DEFAULT NULL,
    PRIMARY KEY (`id`),
    INDEX `idx_priority` (`priority`, `enabled`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
-- Filter fields: host_address, host_name, program, facility, severity, message
-- Filter operators: eq, ne, startswith, endswith, contains, regex, lt, gt, lte, gte

-- -------------------------------------------------------------------------
-- Monitor rules — Icinga check integration for syslog events
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `syslog_monitor` (
    `id`                   INT UNSIGNED    NOT NULL AUTO_INCREMENT,
    `name`                 VARCHAR(255)    NOT NULL,
    `description`          TEXT            DEFAULT NULL,
    `host_patterns`        JSON            NOT NULL COMMENT 'JSON array of IP/hostname patterns',
    `program_filter`       VARCHAR(255)    DEFAULT NULL COMMENT 'Filter by program name (optional)',
    `min_severity`         VARCHAR(20)     NOT NULL DEFAULT 'warning',
    `lookback_hours`       INT UNSIGNED    NOT NULL DEFAULT 2,
    `auto_ok_after_hours`  INT UNSIGNED    NOT NULL DEFAULT 0,
    `only_unacked`         TINYINT(1)      NOT NULL DEFAULT 1,
    `enabled`              TINYINT(1)      NOT NULL DEFAULT 1,
    `passive_enabled`      TINYINT(1)      NOT NULL DEFAULT 0,
    `passive_service`      VARCHAR(255)    DEFAULT NULL,
    `passive_output_mode`  VARCHAR(20)     NOT NULL DEFAULT 'summary',
    `passive_max_lines`    SMALLINT        NOT NULL DEFAULT 10,
    `notif_enabled`        TINYINT(1)      NOT NULL DEFAULT 0,
    `created_at`           DATETIME        NOT NULL,
    `created_by`           VARCHAR(255)    DEFAULT NULL,
    `updated_at`           DATETIME        DEFAULT NULL,
    `updated_by`           VARCHAR(255)    DEFAULT NULL,
    PRIMARY KEY (`id`),
    INDEX `idx_enabled` (`enabled`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------------------------
-- Satellite registry (HTTP ingest forwarders)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `syslog_satellite` (
    `id`              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    `satellite_id`    VARCHAR(64)     NOT NULL,
    `display_name`    VARCHAR(128)    DEFAULT NULL,
    `last_seen_at`    DATETIME(3)     DEFAULT NULL COMMENT 'Last message forwarded',
    `last_beacon_at`  DATETIME(3)     DEFAULT NULL COMMENT 'Last heartbeat',
    `last_ip`         VARCHAR(45)     DEFAULT NULL,
    `version`         VARCHAR(32)     DEFAULT NULL,
    `message_count`   BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `features_json`   TEXT            DEFAULT NULL COMMENT 'Per-satellite feature overrides as JSON. NULL = use global satellite_features config.',
    `created_at`      DATETIME(3)     NOT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `uk_satellite_id` (`satellite_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------------------------
-- Correlation rules — SIEM-style cross-event detection
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `syslog_correlation_rule` (
    `id`               INT UNSIGNED    NOT NULL AUTO_INCREMENT,
    `name`             VARCHAR(255)    NOT NULL,
    `description`      TEXT            DEFAULT NULL,
    `enabled`          TINYINT(1)      NOT NULL DEFAULT 1,
    `corr_type`        ENUM('threshold','burst','multi_host') NOT NULL DEFAULT 'threshold'
                       COMMENT 'threshold: N matching events from same host; burst: N any events from same host; multi_host: same pattern from N hosts',
    `conditions`       JSON            NOT NULL COMMENT 'Array of condition groups (same format as filter rules)',
    `window_seconds`   INT UNSIGNED    NOT NULL DEFAULT 60   COMMENT 'Time window for counting events',
    `threshold`        SMALLINT UNSIGNED NOT NULL DEFAULT 5  COMMENT 'Event count to trigger',
    `cooldown_seconds` INT UNSIGNED    NOT NULL DEFAULT 300  COMMENT 'Suppress re-trigger for this many seconds',
    `action`           ENUM('tag','set_severity','notify')   NOT NULL DEFAULT 'notify',
    `action_param`     VARCHAR(255)    DEFAULT NULL          COMMENT 'Tag name, severity value, or empty for notify',
    `notif_enabled`    TINYINT(1)      NOT NULL DEFAULT 0    COMMENT 'Push incidents to Icinga Notifications',
    `created_at`       DATETIME        NOT NULL,
    `created_by`       VARCHAR(255)    DEFAULT NULL,
    `updated_at`       DATETIME        DEFAULT NULL,
    `updated_by`       VARCHAR(255)    DEFAULT NULL,
    PRIMARY KEY (`id`),
    INDEX `idx_enabled` (`enabled`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Migration: satellite column on syslog_message
ALTER TABLE `syslog_message`
  ADD COLUMN IF NOT EXISTS `satellite` VARCHAR(64) DEFAULT NULL
  COMMENT 'Satellite ID if message was forwarded via HTTP ingest';

-- Migration: daemon-driven passive checks and notifications per monitor rule
ALTER TABLE `syslog_monitor`
  ADD COLUMN IF NOT EXISTS `passive_enabled`     TINYINT(1)   NOT NULL DEFAULT 0
      COMMENT 'Push passive check results to Icinga2 when messages arrive or window clears',
  ADD COLUMN IF NOT EXISTS `passive_service`     VARCHAR(255) DEFAULT NULL
      COMMENT 'Icinga2 service object name to submit passive results to',
  ADD COLUMN IF NOT EXISTS `passive_output_mode` VARCHAR(20)  NOT NULL DEFAULT 'summary'
      COMMENT 'summary | detailed | last',
  ADD COLUMN IF NOT EXISTS `passive_max_lines`   SMALLINT     NOT NULL DEFAULT 10
      COMMENT 'Max message lines to include in detailed output mode';

ALTER TABLE `syslog_monitor`
  ADD COLUMN IF NOT EXISTS `notif_enabled` TINYINT(1) NOT NULL DEFAULT 0
      COMMENT 'Push state change incidents to Icinga Notifications daemon';

-- Migration: structured field extraction column
ALTER TABLE `syslog_message`
  ADD COLUMN IF NOT EXISTS `parsed_fields` LONGTEXT DEFAULT NULL
  COMMENT 'JSON object of vendor-parsed structured fields (srcip, dstip, action, mnemonic, …)';

-- Migration: external poller source column
ALTER TABLE `syslog_message`
  ADD COLUMN IF NOT EXISTS `poller` VARCHAR(64) DEFAULT NULL
  COMMENT 'External poller key (e.g. splunk_splunk) if message was fetched from a remote SIEM';

-- Clean up field-derived tags now superseded by parsed_fields
DELETE FROM `syslog_tag` WHERE
  `tag` LIKE 'srcip:%' OR `tag` LIKE 'dstip:%' OR
  `tag` LIKE 'fw-action:%' OR `tag` LIKE 'fw-policy:%' OR
  `tag` LIKE 'fw-logid:%' OR `tag` LIKE 'fw-service:%' OR
  `tag` LIKE 'fw-app:%' OR `tag` LIKE 'fw-vdom:%' OR `tag` LIKE 'fw-proto:%' OR
  `tag` LIKE 'cisco:%' OR `tag` LIKE 'if:%' OR `tag` LIKE 'bgp-peer:%' OR `tag` LIKE 'vlan:%';

-- Migration: unique rule names (allow INSERT IGNORE for seeding)
ALTER TABLE `syslog_filter`
  ADD UNIQUE KEY IF NOT EXISTS `uk_filter_name` (`name`);

ALTER TABLE `syslog_correlation_rule`
  ADD UNIQUE KEY IF NOT EXISTS `uk_corr_name` (`name`);

-- Migration: MITRE ATT&CK classification on correlation rules
ALTER TABLE `syslog_correlation_rule`
  ADD COLUMN IF NOT EXISTS `mitre_tactic`         VARCHAR(60)  DEFAULT NULL,
  ADD COLUMN IF NOT EXISTS `mitre_technique_id`   VARCHAR(20)  DEFAULT NULL,
  ADD COLUMN IF NOT EXISTS `mitre_technique_name` VARCHAR(100) DEFAULT NULL;

-- Migration: auto-resolve conditions on correlation rules
ALTER TABLE `syslog_correlation_rule`
  ADD COLUMN IF NOT EXISTS `resolve_conditions` JSON DEFAULT NULL
  COMMENT 'If set, a matching message auto-acknowledges open incidents from this rule on the same host';

-- Migration: coherent correlation type
ALTER TABLE `syslog_correlation_rule`
  MODIFY COLUMN `corr_type` ENUM('threshold','burst','multi_host','coherent') NOT NULL DEFAULT 'threshold'
  COMMENT 'threshold: N matching events from same host; burst: N any events from same host; multi_host: same pattern from N hosts; coherent: first match triggers, resolve message auto-acks';

-- Migration: message conditions on monitor rules
ALTER TABLE `syslog_monitor`
  ADD COLUMN IF NOT EXISTS `conditions` JSON DEFAULT NULL
  COMMENT 'Optional JSON condition groups applied per message in addition to host_patterns';

-- Migration: suppress OK close event reasons on monitor rules
ALTER TABLE `syslog_monitor`
  ADD COLUMN IF NOT EXISTS `suppress_close_on` JSON DEFAULT NULL
  COMMENT 'JSON array of close reasons to suppress: housekeeping, deleted, ack, auto_resolve';

-- Migration: performance indexes
-- Tag reverse lookup (find all messages for a given tag)
ALTER TABLE `syslog_tag`
  ADD INDEX IF NOT EXISTS `idx_tag` (`tag`);

-- Combined indexes for the most common filter+sort combinations
ALTER TABLE `syslog_message`
  ADD INDEX IF NOT EXISTS `idx_sev_recv`      (`severity`,    `received_at`),
  ADD INDEX IF NOT EXISTS `idx_ack_sev_recv`  (`acknowledged`, `severity`, `received_at`),
  ADD INDEX IF NOT EXISTS `idx_host_recv`     (`host_address`, `received_at`),
  ADD INDEX IF NOT EXISTS `idx_prog_recv`     (`program`(64),  `received_at`),
  ADD INDEX IF NOT EXISTS `idx_last_seen`     (`last_seen_at`),
  ADD INDEX IF NOT EXISTS `idx_event_count`   (`event_count`);

-- -------------------------------------------------------------------------
-- Correlation event log — structured record of every rule firing
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS `syslog_correlation_event` (
    `id`              BIGINT UNSIGNED  NOT NULL AUTO_INCREMENT,
    `fired_at`        DATETIME(3)      NOT NULL,
    `rule_id`         INT UNSIGNED     NOT NULL,
    `rule_name`       VARCHAR(255)     NOT NULL,
    `corr_type`       VARCHAR(20)      NOT NULL,
    `source_host`     VARCHAR(255)     DEFAULT NULL  COMMENT 'Triggering host; NULL for multi_host',
    `host_count`      SMALLINT UNSIGNED NOT NULL DEFAULT 1,
    `event_count`     INT UNSIGNED     NOT NULL DEFAULT 1,
    `window_seconds`  INT UNSIGNED     NOT NULL DEFAULT 60,
    `severity`        TINYINT UNSIGNED NOT NULL DEFAULT 2,
    `action`          VARCHAR(20)      NOT NULL DEFAULT 'notify',
    `action_param`    VARCHAR(255)     DEFAULT NULL,
    `message_id`         BIGINT UNSIGNED  DEFAULT NULL  COMMENT 'FK to syslog_message incident log entry',
    `trigger_message_id` BIGINT UNSIGNED  DEFAULT NULL  COMMENT 'FK to the last syslog_message that triggered the rule',
    `trigger_fields`     LONGTEXT         DEFAULT NULL  COMMENT 'JSON parsed_fields snapshot from triggering message',
    `acknowledged`    TINYINT(1)       NOT NULL DEFAULT 0,
    `acknowledged_by` VARCHAR(255)     DEFAULT NULL,
    `acknowledged_at` DATETIME         DEFAULT NULL,
    `delete_pending`  TINYINT(1)       NOT NULL DEFAULT 0 COMMENT '1 = soft-deleted, daemon will hard-delete',
    PRIMARY KEY (`id`),
    INDEX `idx_fired_at`    (`fired_at`),
    INDEX `idx_rule_id`     (`rule_id`),
    INDEX `idx_source_host` (`source_host`),
    INDEX `idx_sev`         (`severity`),
    INDEX `idx_ack`         (`acknowledged`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -------------------------------------------------------------------------
-- Default filter rules
-- -------------------------------------------------------------------------
INSERT IGNORE INTO `syslog_filter`
    (`name`, `description`, `priority`, `enabled`, `action`, `action_param`, `match_mode`, `conditions`, `created_at`)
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
   NOW());

-- -------------------------------------------------------------------------
-- Default correlation rules
-- -------------------------------------------------------------------------
INSERT IGNORE INTO `syslog_correlation_rule`
    (`name`, `description`, `enabled`, `corr_type`, `conditions`,
     `window_seconds`, `threshold`, `cooldown_seconds`, `action`, `action_param`, `notif_enabled`, `created_at`)
VALUES
  ('SSH Brute-Force',
   'Triggers when the same host produces multiple SSH authentication failures within a short window. Classic credential-stuffing / dictionary attack indicator.',
   1, 'threshold',
   '[[{"field":"program","operator":"eq","value":"sshd"},{"field":"message","operator":"contains","value":"Failed"}],[{"field":"program","operator":"eq","value":"sshd"},{"field":"message","operator":"contains","value":"authentication failure"}],[{"field":"program","operator":"eq","value":"sshd"},{"field":"message","operator":"contains","value":"Invalid user"}]]',
   60, 5, 300, 'tag', 'ssh-brute-force', 0, NOW()),

  ('Authentication Failure Storm',
   'Catches a flood of auth failures across any service (PAM, web, VPN) from one host.',
   1, 'threshold',
   '[[{"field":"message","operator":"contains","value":"authentication failure"}],[{"field":"message","operator":"contains","value":"Failed password"}],[{"field":"message","operator":"contains","value":"Invalid user"}],[{"field":"message","operator":"contains","value":"FAILED LOGIN"}]]',
   120, 10, 600, 'tag', 'auth-storm', 0, NOW()),

  ('Host Message Flood (Burst)',
   'Detects a host sending an abnormally high volume of syslog messages regardless of content — possible misconfiguration, logging loop, or DoS amplification.',
   1, 'burst', '[]',
   60, 500, 300, 'tag', 'message-flood', 0, NOW()),

  ('Widespread SSH Scan',
   'Triggers when the same SSH attack pattern appears from N different targets within the window — lateral movement or scanning worm indicator.',
   1, 'multi_host',
   '[[{"field":"program","operator":"eq","value":"sshd"},{"field":"message","operator":"contains","value":"Failed"}]]',
   300, 3, 600, 'tag', 'widespread-ssh-scan', 0, NOW()),

  ('Firewall Drop Storm',
   'Triggers when the same source host causes many firewall denials in a short window — possible port scan, reconnaissance, or DDoS attempt.',
   1, 'threshold',
   '[[{"field":"message","operator":"contains","value":"action=deny"}],[{"field":"message","operator":"contains","value":"action=block"}],[{"field":"message","operator":"regex","value":"(DENY|DROP).*IN="}]]',
   30, 50, 120, 'tag', 'fw-drop-storm', 0, NOW()),

  ('Repeated Kernel Crash / Oops',
   'Flags a host producing multiple kernel-level critical messages — hardware fault, driver bug, or active exploit.',
   1, 'threshold',
   '[[{"field":"facility","operator":"eq","value":"0"},{"field":"severity","operator":"lte","value":"2"}]]',
   300, 3, 1800, 'set_severity', 'critical', 0, NOW()),

  ('Firewall Config Change Storm',
   'Triggers on rapid successive firewall configuration change log entries — possible unauthorised access or automated attack on management plane.',
   1, 'threshold',
   '[[{"field":"message","operator":"contains","value":"config changed"}],[{"field":"message","operator":"contains","value":"conf_change"}],[{"field":"message","operator":"contains","value":"policy_change"}]]',
   120, 5, 600, 'tag', 'fw-config-change', 0, NOW());
