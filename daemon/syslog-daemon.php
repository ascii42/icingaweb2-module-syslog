#!/usr/bin/env php
<?php
/**
 * syslog-daemon.php
 * =================
 * Receives syslog messages on UDP/TCP port 514 (or as configured), applies
 * filter rules, and writes matching messages to the MySQL/MariaDB database.
 *
 * Usage:  php syslog-daemon.php [/path/to/config.ini]
 *
 * Config file defaults to /etc/icingaweb2/modules/syslog/config.ini
 * Compatible with RFC 3164 (BSD syslog) and RFC 5424.
 */

declare(strict_types=1);

// -------------------------------------------------------------------------
// Helpers
// -------------------------------------------------------------------------

function daemon_log(string $level, string $msg): void
{
    global $logLevel;
    $order = ['DEBUG' => 0, 'INFO' => 1, 'WARNING' => 2, 'ERROR' => 3];
    if (($order[$level] ?? 0) < ($order[$logLevel] ?? 1)) {
        return;
    }
    $ts = gmdate('Y-m-d H:i:s');
    $line = "{$ts} {$level} {$msg}";
    global $logFile;
    if ($logFile) {
        @file_put_contents($logFile, $line . "\n", FILE_APPEND);
    } else {
        fwrite(STDERR, $line . "\n");
    }
}

// -------------------------------------------------------------------------
// RFC 3164 / 5424 parser
// -------------------------------------------------------------------------

/**
 * Parse a syslog line. Returns array with:
 *   facility, severity, host_address (string), program, pid, msg_id, message, raw_message
 * or null on hard parse failure.
 *
 * @param string $line     Raw syslog packet payload
 * @param string $sourceIp Sender IP from UDP recvfrom / TCP accept
 */
function parse_syslog(string $line, string $sourceIp): ?array
{
    $line = rtrim($line, "\r\n\0");
    $raw  = $line;

    // Priority: <NNN>
    $pri = 13; // default: daemon.notice
    $rest = $line;
    if ($line !== '' && $line[0] === '<') {
        $close = strpos($line, '>');
        if ($close !== false) {
            $pri  = (int) substr($line, 1, $close - 1);
            $rest = substr($line, $close + 1);
        }
    }

    $facility = (int) ($pri >> 3);
    $severity = (int) ($pri & 0x07);

    // Try RFC 5424: VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [SD-DATA] MSG
    // <PRI>1 2003-10-11T22:14:15.003Z hostname appname procid msgid - message
    if (isset($rest[0]) && $rest[0] === '1' && isset($rest[1]) && $rest[1] === ' ') {
        $parts = explode(' ', $rest, 8);
        // parts[0]=version, [1]=timestamp, [2]=hostname, [3]=appname, [4]=procid, [5]=msgid, [6]=structured-data, [7..]=msg
        if (count($parts) >= 7) {
            $hostname = $parts[2] !== '-' ? $parts[2] : $sourceIp;
            $program  = $parts[3] !== '-' ? $parts[3] : null;
            $pid      = ($parts[4] !== '-' && $parts[4] !== '') ? (int)$parts[4] : null;
            $msgId    = $parts[5] !== '-' ? $parts[5] : null;
            // Skip structured data (parts[6]) and collect message
            $message  = isset($parts[7]) ? $parts[7] : '';
            // Handle BOM prefix on message
            if (str_starts_with($message, "\xEF\xBB\xBF")) {
                $message = substr($message, 3);
            }
            return [
                'facility'    => $facility,
                'severity'    => $severity,
                'host_address' => $sourceIp,
                'host_name'   => ($hostname !== $sourceIp) ? $hostname : null,
                'program'     => $program,
                'pid'         => $pid,
                'msg_id'      => $msgId,
                'message'     => trim($message),
                'raw_message' => $raw,
            ];
        }
    }

    // RFC 3164: TIMESTAMP HOSTNAME PROGRAM[PID]: MESSAGE
    // Timestamp: "Jan  1 00:00:00" or "2024-01-01T00:00:00"
    $hostname = $sourceIp;
    $program  = null;
    $pid      = null;
    $message  = $rest;

    // Try to strip timestamp
    $noTs = $rest;
    // Mon DD HH:MM:SS
    if (preg_match('/^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(.*)$/s', $rest, $m)) {
        $noTs = $m[2];
    }
    // ISO timestamp
    elseif (preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.]\d+)?(?:Z|[+-]\d{2}:\d{2})?\s+(.*)$/s', $rest, $m)) {
        $noTs = $m[1];
    }

    // hostname word — skip key=value tokens (FortiGate starts with date=YYYY-MM-DD)
    if (preg_match('/^(\S+)\s+(.*)$/s', $noTs, $m) && strpos($m[1], '=') === false) {
        $hostname = $m[1];
        $rest2    = $m[2];
        // program[pid]: or program: prefix
        if (preg_match('/^([A-Za-z0-9_.\/\-]+?)(?:\[(\d+)\])?:\s*(.*)$/s', $rest2, $pm)) {
            $program = $pm[1];
            $pid     = !empty($pm[2]) ? (int)$pm[2] : null;
            $message = $pm[3];
        } else {
            $message = $rest2;
        }
    } else {
        // No parseable hostname header — full rest is the message (FortiGate KV, etc.)
        $message = $noTs;
    }

    return [
        'facility'     => $facility,
        'severity'     => $severity,
        'host_address' => $sourceIp,
        'host_name'    => ($hostname !== $sourceIp && $hostname !== '') ? $hostname : null,
        'program'      => $program,
        'pid'          => $pid,
        'msg_id'       => null,
        'message'      => trim($message),
        'raw_message'  => $raw,
    ];
}

// -------------------------------------------------------------------------
// Filter rule engine
// -------------------------------------------------------------------------

function filter_test(string $op, string $actual, string $expected): bool
{
    switch ($op) {
        case 'eq':
        case 'equals':     return strcasecmp($actual, $expected) === 0;
        case 'ne':         return strcasecmp($actual, $expected) !== 0;
        case 'contains':   return stripos($actual, $expected) !== false;
        case 'startswith': return strncasecmp($actual, $expected, strlen($expected)) === 0;
        case 'endswith':   return strcasecmp(substr($actual, -strlen($expected)), $expected) === 0;
        case 'regex':      return @preg_match('/' . str_replace('/', '\/', $expected) . '/i', $actual) === 1;
        case 'lt':         return is_numeric($actual) && is_numeric($expected) && (float)$actual <  (float)$expected;
        case 'lte':        return is_numeric($actual) && is_numeric($expected) && (float)$actual <= (float)$expected;
        case 'gt':         return is_numeric($actual) && is_numeric($expected) && (float)$actual >  (float)$expected;
        case 'gte':        return is_numeric($actual) && is_numeric($expected) && (float)$actual >= (float)$expected;
    }
    return false;
}

function match_condition_groups(array $conditions, array $msg): bool
{
    // Detect grouped format [[{field,op,val},...],...]  vs flat [{field,op,val},...]
    // Grouped: first element is an indexed array of condition objects (no 'field' key at top level)
    $isGrouped = !empty($conditions)
        && is_array($conditions[0])
        && !array_key_exists('field', $conditions[0]);

    if ($isGrouped) {
        // Groups are OR-ed; conditions within a group are AND-ed
        foreach ($conditions as $group) {
            $groupOk = true;
            foreach ((array)$group as $cond) {
                $field    = $cond['field']    ?? '';
                $op       = $cond['operator'] ?? 'eq';
                $expected = (string)($cond['value'] ?? '');
                $actual   = (string)($msg[$field] ?? '');
                if (!filter_test($op, $actual, $expected)) { $groupOk = false; break; }
            }
            if ($groupOk) return true;
        }
        return false;
    }

    // Legacy flat format: match_mode is not passed here, default all-match
    foreach ($conditions as $cond) {
        $field    = $cond['field']    ?? '';
        $op       = $cond['operator'] ?? 'eq';
        $expected = (string)($cond['value'] ?? '');
        $actual   = (string)($msg[$field] ?? '');
        if (!filter_test($op, $actual, $expected)) return false;
    }
    return true;
}

function apply_filter_rules(array &$msg, array $rules): bool
{
    $severitySet = false;
    foreach ($rules as $rule) {
        $conditions = is_string($rule['conditions'])
            ? (json_decode($rule['conditions'], true) ?? [])
            : (array) $rule['conditions'];
        if (empty($conditions)) continue;

        $matched = match_condition_groups($conditions, $msg);

        if (!$matched) continue;

        $action = $rule['action'] ?? '';
        $param  = (string)($rule['action_param'] ?? '');

        daemon_log('DEBUG', "Rule \"{$rule['name']}\" matched (action={$action})");

        if ($action === 'drop')   return false;
        if ($action === 'accept') return true;
        if ($action === 'set_severity' && $param !== '' && !$severitySet) {
            // Map severity name back to int
            static $sevMap = [
                'emergency'=>0,'alert'=>1,'critical'=>2,'error'=>3,
                'warning'=>4,'notice'=>5,'info'=>6,'debug'=>7,
            ];
            if (isset($sevMap[$param])) {
                $msg['severity'] = $sevMap[$param];
                $severitySet = true;
            }
        }
        if ($action === 'add_tag' && $param !== '') {
            $msg['tags'][] = $param;
        }
    }
    return true;
}

// -------------------------------------------------------------------------
// SIEM field enrichment — vendor-specific parsing
// -------------------------------------------------------------------------

/** Parse a key=value or key="value" string into an associative array. */
function parse_kv(string $text): array
{
    $kv = [];
    preg_match_all('/\b(\w+)=(?:"([^"\\\\]*(?:\\\\.[^"\\\\]*)*)"|(\S*))/', $text, $m, PREG_SET_ORDER);
    foreach ($m as $match) {
        $kv[$match[1]] = $match[2] !== '' ? $match[2] : $match[3];
    }
    return $kv;
}

function enrich_fortigate(array &$msg, array $kv): void
{
    // Hostname: devname (friendly name) over devid (serial)
    if (!empty($kv['devname'])) {
        $msg['host_name'] = $kv['devname'];
    } elseif (!empty($kv['devid']) && empty($msg['host_name'])) {
        $msg['host_name'] = $kv['devid'];
    }

    // Program: type/subtype  (e.g. "traffic/forward", "event/wireless")
    if (empty($msg['program'])) {
        $type    = $kv['type']    ?? '';
        $subtype = $kv['subtype'] ?? '';
        if ($type !== '') {
            $msg['program'] = $subtype !== '' ? "{$type}/{$subtype}" : $type;
        }
    }

    // Severity: map FortiGate level field to syslog integer
    if (!empty($kv['level'])) {
        static $lvlMap = [
            'emergency' => 0, 'alert' => 1, 'critical' => 2, 'error'       => 3,
            'warning'   => 4, 'notice' => 5, 'information' => 6, 'debug'   => 7,
        ];
        $l = strtolower($kv['level']);
        if (isset($lvlMap[$l])) $msg['severity'] = $lvlMap[$l];
    }

    // Vendor / device-type identification tags
    $msg['tags'][] = 'vendor:fortigate';
    $msg['tags'][] = 'device-type:firewall';

    // Structured fields stored in parsed_fields (searchable JSON column)
    $fields = [];
    $map = [
        'srcip' => 'srcip', 'dstip' => 'dstip', 'srcport' => 'srcport', 'dstport' => 'dstport',
        'action' => 'action', 'policyid' => 'policy', 'logid' => 'logid',
        'service' => 'service', 'app' => 'app', 'proto' => 'proto',
        'vd' => 'vdom', 'type' => 'type', 'subtype' => 'subtype',
        'sentbyte' => 'sent_bytes', 'rcvdbyte' => 'rcvd_bytes',
        'sessionid' => 'session_id', 'duration' => 'duration',
        'srcintf' => 'src_intf', 'dstintf' => 'dst_intf',
        'srccountry' => 'src_country', 'dstcountry' => 'dst_country',
        'user' => 'user', 'group' => 'group', 'devname' => 'devname', 'devid' => 'devid',
    ];
    foreach ($map as $kKey => $fKey) {
        $v = $kv[$kKey] ?? '';
        if ($v !== '' && $v !== 'N/A') $fields[$fKey] = $v;
    }
    if (!empty($fields)) {
        $msg['parsed_fields'] = array_merge($msg['parsed_fields'] ?? [], $fields);
    }
}

function enrich_cisco_ios(array &$msg, string $text): void
{
    // %FACILITY-SEVERITY-MNEMONIC: description
    if (!preg_match('/^%([A-Z][A-Z0-9_]+)-(\d)-([A-Z_]+):?\s*/s', $text, $m)) return;

    $facility = $m[1]; $sev = (int)$m[2]; $mnemonic = $m[3];

    if (empty($msg['program'])) $msg['program'] = $facility;

    // Vendor / device-type identification tags
    $msg['tags'][] = 'vendor:cisco';
    $msg['tags'][] = 'device-type:switch';

    // Keep the full Cisco message ID as a tag — useful for correlation rule matching
    $msg['tags'][] = "cisco:{$facility}-{$sev}-{$mnemonic}";

    // Structured fields in parsed_fields
    $fields = [
        'cisco_facility' => $facility,
        'cisco_severity' => $sev,
        'mnemonic'       => $mnemonic,
    ];

    if (preg_match('/\b(?:Interface|interface)\s+(\S+)/', $text, $if)) {
        $fields['interface'] = rtrim($if[1], '.,;');
    }
    if (preg_match('/\bneighbor\s+([\d.]+)/', $text, $nb)) {
        $fields['bgp_peer'] = $nb[1];
    }
    if (preg_match('/\bVLAN\s*(\d+)/i', $text, $vl)) {
        $fields['vlan'] = $vl[1];
    }

    $msg['parsed_fields'] = array_merge($msg['parsed_fields'] ?? [], $fields);
}

function enrich_linux(array &$msg, string $text): void
{
    $prog = $msg['program'] ?? '';

    // PAM: "authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=1.2.3.4  user=root"
    if (preg_match('/rhost=(\S+)/', $text, $m) && $m[1] !== '') {
        $msg['parsed_fields']['rhost'] = $m[1];
        // rhost IS the remote attacker — also expose as srcip for consistency
        if (!isset($msg['parsed_fields']['srcip'])) {
            $msg['parsed_fields']['srcip'] = $m[1];
        }
    }
    if (preg_match('/\buser=(\S+)/', $text, $m) && $m[1] !== '') {
        $msg['parsed_fields']['user'] = $m[1];
    }
    if (preg_match('/\btty=(\S+)/', $text, $m) && $m[1] !== '') {
        $msg['parsed_fields']['tty'] = $m[1];
    }

    // sshd: "Failed password for [invalid user] X from Y port Z ssh2"
    //       "Accepted password for X from Y port Z ssh2"
    //       "Invalid user X from Y port Z"
    //       "Disconnected from [invalid user] X Y port Z"
    if (preg_match('/\b(?:for(?:\s+invalid\s+user)?|from)\s+(\S+)\s+from\s+([\d.a-fA-F:]+)\s+port\s+(\d+)/i', $text, $m)) {
        // group 1 = user (may be "invalid" if "for invalid user" match), 2 = IP, 3 = port
        $user = $m[1];
        $ip   = $m[2];
        $port = $m[3];
        if (!isset($msg['parsed_fields']['srcip'])) $msg['parsed_fields']['srcip'] = $ip;
        if (!isset($msg['parsed_fields']['rhost'])) $msg['parsed_fields']['rhost'] = $ip;
        if (!isset($msg['parsed_fields']['src_port'])) $msg['parsed_fields']['src_port'] = $port;
        if (!isset($msg['parsed_fields']['user']) && $user !== '' && $user !== 'authenticating') {
            $msg['parsed_fields']['user'] = $user;
        }
    } elseif (preg_match('/\bfrom\s+([\d.a-fA-F:]+)\s+port\s+(\d+)/i', $text, $m)) {
        if (!isset($msg['parsed_fields']['srcip'])) $msg['parsed_fields']['srcip'] = $m[1];
        if (!isset($msg['parsed_fields']['rhost'])) $msg['parsed_fields']['rhost'] = $m[1];
        if (!isset($msg['parsed_fields']['src_port'])) $msg['parsed_fields']['src_port'] = $m[2];
    }

    // sudo: "user : ... USER=root ; COMMAND=..."
    if (($prog === 'sudo' || str_starts_with($prog, 'sudo')) && preg_match('/COMMAND=(.+)$/', $text, $m)) {
        $msg['parsed_fields']['command'] = trim($m[1]);
    }
}

function detect_and_enrich(array &$msg): void
{
    $text = $msg['message'] ?? '';
    if ($text === '') return;

    if (!isset($msg['parsed_fields'])) $msg['parsed_fields'] = [];

    // FortiGate: key=value with FortiGate-specific anchor fields
    if (strpos($text, 'devname=') !== false
        || strpos($text, 'devid=')   !== false
        || strpos($text, 'logid=')   !== false) {
        enrich_fortigate($msg, parse_kv($text));
        return;
    }

    // Cisco IOS / NX-OS / IOS-XE: %FACILITY-SEV-MNEMONIC
    if ($text[0] === '%'
        && preg_match('/^%[A-Z][A-Z0-9_]+-\d-[A-Z_]+/', $text)) {
        enrich_cisco_ios($msg, $text);
        return;
    }

    // Linux / sshd / PAM: extract rhost, srcip, user, port
    enrich_linux($msg, $text);
}

// -------------------------------------------------------------------------
// Database writer
// -------------------------------------------------------------------------

class SyslogWriter
{
    private \PDO $pdo;
    private bool $isPg;
    private bool $dedupEnabled;

    public function __construct(\PDO $pdo, bool $isPg, bool $dedupEnabled)
    {
        $this->pdo          = $pdo;
        $this->isPg         = $isPg;
        $this->dedupEnabled = $dedupEnabled;
    }

    /**
     * Normalize message text before fingerprinting so that the same log pattern
     * deduplicates even when it contains varying timestamps, session IDs, or IPs.
     * The raw message is always stored as-is; normalization only affects the fingerprint.
     */
    private static function normalizeForDedup(string $msg): string
    {
        // IPv4 addresses (before any other numeric stripping)
        $msg = preg_replace('/\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/', 'IP', $msg);
        // HH:MM:SS timestamps (e.g. FortiGate time=12:45:13)
        $msg = preg_replace('/\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b/', 'T', $msg);
        // ISO dates (e.g. FortiGate date=2026-12-22)
        $msg = preg_replace('/\b\d{4}-\d{2}-\d{2}\b/', 'D', $msg);
        // High-precision decimals with 4+ fractional digits (e.g. remotewtptime=365.775068)
        $msg = preg_replace('/\b\d+\.\d{4,}\b/', 'F', $msg);
        // Long numeric IDs >= 8 digits (eventtime, sessionid, epoch timestamps…)
        $msg = preg_replace('/\b\d{8,}\b/', 'N', $msg);
        // FortiGate volatile per-flow counters — small integers that vary every session
        $msg = preg_replace('/\b(?:duration|sentbyte|rcvdbyte|sentpkt|rcvdpkt|srcport|sentdelta|rcvddelta|bandwidth|countweb|countapp|noise|snr|rssi)=[-\d]+/', '', $msg);
        // Signal-strength values anywhere in the text (e.g. "rssi -12dBm, threshold rssi -95dBm")
        $msg = preg_replace('/-?\d+\s*dBm/', 'dBm', $msg);
        return $msg;
    }

    public function write(array $msg): ?int
    {
        $pdo  = $this->pdo;
        $isPg = $this->isPg;
        $now  = gmdate('Y-m-d H:i:s.') . sprintf('%03d', (int)(microtime(true) * 1000) % 1000);

        // Fingerprint: SHA1(host|facility|severity|program|normalised_message)
        // Normalization strips IPs, timestamps, and long IDs so the same log
        // pattern still deduplicates even when per-event fields vary.
        $fp = sha1(
            ($msg['host_address'] ?? '') . '|' .
            ($msg['facility']     ?? '') . '|' .
            ($msg['severity']     ?? '') . '|' .
            ($msg['program']      ?? '') . '|' .
            self::normalizeForDedup($msg['message'] ?? '')
        );

        $pdo->beginTransaction();
        try {
            if ($this->dedupEnabled) {
                $st = $pdo->prepare(
                    'SELECT id FROM syslog_message WHERE fingerprint = ? AND acknowledged = 0 ORDER BY id DESC LIMIT 1'
                );
                $st->execute([$fp]);
                $existing = $st->fetchColumn();
                if ($existing) {
                    $pdo->prepare(
                        'UPDATE syslog_message SET event_count = event_count + 1, last_seen_at = ?, message = ?, poller = COALESCE(poller, ?) WHERE id = ?'
                    )->execute([$now, $msg['message'] ?? null, $msg['poller'] ?? null, (int)$existing]);
                    $pdo->commit();
                    return (int)$existing;
                }
            }

            $parsedFieldsJson = (!empty($msg['parsed_fields']) && is_array($msg['parsed_fields']))
                ? json_encode($msg['parsed_fields'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
                : null;

            $pdo->prepare(
                'INSERT INTO syslog_message
                   (received_at, host_address, host_name, facility, severity, program, pid,
                    msg_id, message, raw_message, fingerprint, event_count, last_seen_at, poller, parsed_fields)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,1,?,?,?)'
            )->execute([
                $now,
                $msg['host_address'] ?? '',
                $msg['host_name']    ?? null,
                (int)($msg['facility'] ?? 1),
                (int)($msg['severity'] ?? 6),
                $msg['program']  ?? null,
                isset($msg['pid']) ? (int)$msg['pid'] : null,
                $msg['msg_id']   ?? null,
                $msg['message']  ?? null,
                $msg['raw_message'] ?? null,
                $fp,
                $now,
                $msg['poller']   ?? null,
                $parsedFieldsJson,
            ]);

            $msgId = $isPg
                ? (int)$pdo->query('SELECT lastval()')->fetchColumn()
                : (int)$pdo->lastInsertId();

            foreach ($msg['tags'] ?? [] as $tag) {
                $tag = trim((string)$tag);
                if ($tag === '') continue;
                try {
                    $pdo->prepare(
                        $isPg
                            ? 'INSERT INTO syslog_tag (message_id, tag) VALUES (?,?) ON CONFLICT DO NOTHING'
                            : 'INSERT IGNORE INTO syslog_tag (message_id, tag) VALUES (?,?)'
                    )->execute([$msgId, $tag]);
                } catch (\Throwable $_) {}
            }

            $pdo->commit();
            return $msgId;
        } catch (\Throwable $e) {
            try { $pdo->rollBack(); } catch (\Throwable $_) {}
            daemon_log('ERROR', 'DB write failed: ' . $e->getMessage());
            return null;
        }
    }

    public function housekeeping(
        int   $retentionDays,
        int   $retentionAckedDays,
        int   $autoAckHours,
        int   $incRetentionDays,
        int   $incRetentionAckedDays,
        int   $incAutoAckHours,
        array $sevRetention = []   // [sev => seconds, ...] per-severity overrides
    ): void {
        $softDel = "acknowledged=1, acknowledged_by='housekeeping', acknowledged_at=UTC_TIMESTAMP(), delete_pending=1";
        try {
            // --- Messages: per-severity retention (runs first, most specific) ---
            // Soft-delete so close_acked_notif_events() can push closes before hard-delete.
            asort($sevRetention);
            foreach ($sevRetention as $sev => $seconds) {
                if ($seconds <= 0) continue;
                $cutoff = gmdate('Y-m-d H:i:s', time() - $seconds);
                $n = $this->pdo->prepare(
                    "UPDATE syslog_message SET {$softDel} WHERE severity = ? AND received_at < ? AND delete_pending = 0"
                );
                $n->execute([$sev, $cutoff]);
                $cnt = $n->rowCount();
                $label = $seconds >= 86400 ? round($seconds/86400).'d' : round($seconds/3600).'h';
                if ($cnt > 0) daemon_log('INFO', "Housekeeping: soft-deleted {$cnt} sev={$sev} messages (>{$label})");
            }

            // --- Messages: global rules ---
            if ($autoAckHours > 0) {
                $cutoff = gmdate('Y-m-d H:i:s', strtotime("-{$autoAckHours} hours"));
                $n = $this->pdo->prepare(
                    "UPDATE syslog_message SET acknowledged=1, acknowledged_by='housekeeping', acknowledged_at=UTC_TIMESTAMP()"
                    . ' WHERE acknowledged=0 AND received_at < ?'
                );
                $n->execute([$cutoff]);
                $cnt = $n->rowCount();
                if ($cnt > 0) daemon_log('INFO', "Housekeeping: auto-acknowledged {$cnt} messages (>{$autoAckHours}h)");
            }
            if ($retentionAckedDays > 0) {
                $cutoff = gmdate('Y-m-d H:i:s', strtotime("-{$retentionAckedDays} days"));
                $n = $this->pdo->prepare(
                    "UPDATE syslog_message SET {$softDel} WHERE acknowledged = 1 AND received_at < ? AND delete_pending = 0"
                );
                $n->execute([$cutoff]);
                $cnt = $n->rowCount();
                if ($cnt > 0) daemon_log('INFO', "Housekeeping: soft-deleted {$cnt} acknowledged messages (>{$retentionAckedDays}d)");
            }
            if ($retentionDays > 0) {
                $cutoff = gmdate('Y-m-d H:i:s', strtotime("-{$retentionDays} days"));
                $n = $this->pdo->prepare(
                    "UPDATE syslog_message SET {$softDel} WHERE received_at < ? AND delete_pending = 0"
                );
                $n->execute([$cutoff]);
                $cnt = $n->rowCount();
                if ($cnt > 0) daemon_log('INFO', "Housekeeping: soft-deleted {$cnt} old messages (>{$retentionDays}d)");
            }

            // --- Incidents ---
            if ($incAutoAckHours > 0) {
                $cutoff = gmdate('Y-m-d H:i:s', strtotime("-{$incAutoAckHours} hours"));
                $n = $this->pdo->prepare(
                    "UPDATE syslog_correlation_event SET acknowledged=1, acknowledged_by='housekeeping', acknowledged_at=UTC_TIMESTAMP()"
                    . ' WHERE acknowledged=0 AND fired_at < ?'
                );
                $n->execute([$cutoff]);
                $cnt = $n->rowCount();
                if ($cnt > 0) daemon_log('INFO', "Housekeeping: auto-acknowledged {$cnt} incidents (>{$incAutoAckHours}h)");
            }
            if ($incRetentionAckedDays > 0) {
                $cutoff = gmdate('Y-m-d H:i:s', strtotime("-{$incRetentionAckedDays} days"));
                $n = $this->pdo->prepare(
                    "UPDATE syslog_correlation_event SET {$softDel} WHERE acknowledged = 1 AND fired_at < ? AND delete_pending = 0"
                );
                $n->execute([$cutoff]);
                $cnt = $n->rowCount();
                if ($cnt > 0) daemon_log('INFO', "Housekeeping: soft-deleted {$cnt} acknowledged incidents (>{$incRetentionAckedDays}d)");
            }
            if ($incRetentionDays > 0) {
                $cutoff = gmdate('Y-m-d H:i:s', strtotime("-{$incRetentionDays} days"));
                $n = $this->pdo->prepare(
                    "UPDATE syslog_correlation_event SET {$softDel} WHERE fired_at < ? AND delete_pending = 0"
                );
                $n->execute([$cutoff]);
                $cnt = $n->rowCount();
                if ($cnt > 0) daemon_log('INFO', "Housekeeping: soft-deleted {$cnt} old incidents (>{$incRetentionDays}d)");
            }
        } catch (\Throwable $e) {
            daemon_log('ERROR', 'Housekeeping failed: ' . $e->getMessage());
        }
    }
}

// -------------------------------------------------------------------------
// Minimal Redis client (RESP protocol, no extensions required)
// -------------------------------------------------------------------------

class MinimalRedisClient
{
    private $sock = null;
    private string $host;
    private int    $port;
    private string $password;
    private int    $dbNum;

    public function __construct(string $host, int $port, string $password, int $db = 0)
    {
        $this->host     = $host;
        $this->port     = $port;
        $this->password = $password;
        $this->dbNum    = $db;
    }

    private function connect(): void
    {
        $this->sock = @fsockopen($this->host, $this->port, $errno, $errstr, 2.0);
        if (!$this->sock) {
            throw new \RuntimeException("Redis connect to {$this->host}:{$this->port} failed: {$errstr}");
        }
        stream_set_timeout($this->sock, 2);
        if ($this->password !== '') $this->command(['AUTH', $this->password]);
        if ($this->dbNum  >  0)    $this->command(['SELECT', (string)$this->dbNum]);
    }

    private function ensureConnected(): void
    {
        if (!$this->sock || feof($this->sock)) {
            $this->sock = null;
            $this->connect();
        }
    }

    private function command(array $parts): mixed
    {
        $this->ensureConnected();
        $cmd = '*' . count($parts) . "\r\n";
        foreach ($parts as $p) {
            $p    = (string)$p;
            $cmd .= '$' . strlen($p) . "\r\n{$p}\r\n";
        }
        if (!fwrite($this->sock, $cmd)) {
            $this->sock = null;
            throw new \RuntimeException('Redis write failed');
        }
        return $this->readReply();
    }

    private function readReply(): mixed
    {
        $line = fgets($this->sock, 4096);
        if ($line === false) { $this->sock = null; throw new \RuntimeException('Redis connection lost'); }
        $type = $line[0];
        $data = rtrim(substr($line, 1), "\r\n");
        switch ($type) {
            case '+': return $data;
            case ':': return (int)$data;
            case '-': throw new \RuntimeException("Redis error: {$data}");
            case '$':
                $len = (int)$data;
                if ($len === -1) return null;
                $bulk = '';
                while (strlen($bulk) < $len + 2) {
                    $chunk = fread($this->sock, $len + 2 - strlen($bulk));
                    if ($chunk === false) { $this->sock = null; throw new \RuntimeException('Redis read failed'); }
                    $bulk .= $chunk;
                }
                return substr($bulk, 0, $len);
            case '*':
                $count = (int)$data;
                if ($count === -1) return null;
                $arr = [];
                for ($i = 0; $i < $count; $i++) $arr[] = $this->readReply();
                return $arr;
        }
        throw new \RuntimeException("Unknown Redis reply type: {$type}");
    }

    public function lpush(string $key, string $value): int { return (int)$this->command(['LPUSH', $key, $value]); }
    public function rpop(string $key): ?string              { return $this->command(['RPOP', $key]); }
    public function ping(): bool
    {
        try { return $this->command(['PING']) === 'PONG'; } catch (\Throwable $e) { return false; }
    }
}

// -------------------------------------------------------------------------
// Spool manager — decouples UDP/TCP receive from DB writes
// -------------------------------------------------------------------------

class SpoolManager
{
    private string $type;
    private string $dir;
    private ?MinimalRedisClient $redis;
    private string $redisKey;
    private bool   $fileFallback;

    public function __construct(string $type, array $cfg)
    {
        $this->type         = $type;
        $this->dir          = rtrim($cfg['spool']['dir'] ?? '/var/spool/icinga-syslog', '/');
        $this->redisKey     = $cfg['redis']['list_key'] ?? 'syslog:incoming';
        $this->redis        = null;
        $this->fileFallback = ($cfg['spool']['fallback'] ?? 'none') === 'file';

        if ($type === 'file' || ($type === 'redis' && $this->fileFallback)) {
            $incoming = $this->dir . '/incoming';
            if (!is_dir($incoming)) {
                @mkdir($incoming, 0750, true);
                // Fix ownership so the daemon user can write after privilege drop
                $user  = $cfg['daemon']['user']  ?? null;
                $group = $cfg['daemon']['group'] ?? null;
                if ($user)  { @chown($this->dir, $user);  @chown($incoming, $user); }
                if ($group) { @chgrp($this->dir, $group); @chgrp($incoming, $group); }
            }
        }
        if ($type === 'redis') {
            try {
                $this->redis = new MinimalRedisClient(
                    $cfg['redis']['host']     ?? '127.0.0.1',
                    (int)($cfg['redis']['port']     ?? 6382),
                    $cfg['redis']['password'] ?? '',
                    (int)($cfg['redis']['db']       ?? 1)
                );
                if (!$this->redis->ping()) throw new \RuntimeException('Redis ping failed');
                daemon_log('INFO', "Redis spool connected to {$cfg['redis']['host']}:{$cfg['redis']['port']}");
            } catch (\Throwable $e) {
                if ($this->fileFallback) {
                    daemon_log('WARNING', 'Redis spool unavailable: ' . $e->getMessage() . ' — using file fallback');
                    $this->redis = null;
                } else {
                    daemon_log('ERROR', 'Redis spool unavailable: ' . $e->getMessage() . ' — falling back to direct write');
                    $this->redis = null;
                    $this->type  = 'none';
                }
            }
        }
    }

    public function getType(): string { return $this->type; }

    public function spool(array $msg): bool
    {
        if ($this->type === 'file') {
            $this->spoolFile($msg);
            return true;
        } elseif ($this->type === 'redis') {
            return $this->spoolRedis($msg);
        }
        return false;
    }

    public function drainBatch(int $max = 100): array
    {
        if ($this->type === 'file') return $this->drainFile($max);
        if ($this->type === 'redis') {
            $msgs = [];
            if ($this->fileFallback) $msgs = $this->drainFile(min($max, 20));
            if ($this->redis !== null) $msgs = array_merge($msgs, $this->drainRedis($max - count($msgs)));
            return $msgs;
        }
        return [];
    }

    private function spoolFile(array $msg): void
    {
        $ts   = microtime(true);
        $base = $this->dir . '/incoming/msg-' . sprintf('%.6f', $ts) . '-' . getmypid();
        $tmp  = $base . '.json.tmp';
        $dest = $base . '.json';
        if (@file_put_contents($tmp, json_encode($msg, JSON_UNESCAPED_UNICODE)) !== false) {
            @rename($tmp, $dest);
        } else {
            daemon_log('WARNING', 'File spool write failed: ' . $dest);
        }
    }

    private function drainFile(int $max): array
    {
        $files = glob($this->dir . '/incoming/msg-*.json') ?: [];
        sort($files);
        $msgs = [];
        foreach (array_slice($files, 0, $max) as $file) {
            $data = @file_get_contents($file);
            @unlink($file);
            if ($data === false) continue;
            $msg = @json_decode($data, true);
            if (is_array($msg)) $msgs[] = $msg;
        }
        return $msgs;
    }

    private function spoolRedis(array $msg): bool
    {
        if ($this->redis !== null) {
            try {
                $this->redis->lpush($this->redisKey, json_encode($msg, JSON_UNESCAPED_UNICODE));
                return true;
            } catch (\Throwable $e) {
                daemon_log('WARNING', 'Redis spool write failed: ' . $e->getMessage()
                    . ($this->fileFallback ? ' — writing to file fallback' : ' — falling back to direct write'));
                $this->redis = null;
            }
        }
        if ($this->fileFallback) {
            $this->spoolFile($msg);
            return true;
        }
        return false;
    }

    private function drainRedis(int $max): array
    {
        $msgs = [];
        for ($i = 0; $i < $max; $i++) {
            try {
                $data = $this->redis->rpop($this->redisKey);
            } catch (\Throwable $e) {
                daemon_log('WARNING', 'Redis spool drain failed: ' . $e->getMessage());
                $this->redis = null;
                break;
            }
            if ($data === null) break;
            $msg = @json_decode($data, true);
            if (is_array($msg)) $msgs[] = $msg;
        }
        return $msgs;
    }
}

// -------------------------------------------------------------------------
// Correlation engine
// -------------------------------------------------------------------------

class CorrelationEngine
{
    private array $rules     = [];
    private array $windows   = [];   // [ruleId][key]  => float[] microtime timestamps
    private array $cooldowns = [];   // [ruleId][key]  => int expire_time
    private \PDO  $pdo;
    private bool  $isPg;
    private int   $reloadAt  = 0;
    private ?IcingaNotificationsApi $notifApi         = null;
    private ?IcingaNotificationsApi $notifIncidentApi = null;

    private static array $sevMap = [
        'emergency' => 0, 'alert' => 1, 'critical' => 2, 'error' => 3,
        'warning'   => 4, 'notice' => 5, 'info'    => 6, 'debug' => 7,
    ];

    public function __construct(
        \PDO $pdo,
        bool $isPg,
        ?IcingaNotificationsApi $notifApi = null,
        ?IcingaNotificationsApi $notifIncidentApi = null
    ) {
        $this->pdo             = $pdo;
        $this->isPg            = $isPg;
        $this->notifApi        = $notifApi;
        $this->notifIncidentApi = $notifIncidentApi;
        $this->reload();
        daemon_log('INFO', 'Loaded ' . count($this->rules) . ' correlation rules');
    }

    public function maybeReload(int $interval): void
    {
        $now = time();
        if ($now >= $this->reloadAt) {
            $this->reload();
            $this->reloadAt = $now + $interval;
        }
    }

    private function reload(): void
    {
        try {
            $this->rules = $this->pdo->query(
                'SELECT * FROM syslog_correlation_rule WHERE enabled = 1 ORDER BY id ASC'
            )->fetchAll(\PDO::FETCH_ASSOC);
        } catch (\Throwable $e) {
            daemon_log('WARNING', 'Could not load correlation rules: ' . $e->getMessage());
        }
    }

    public function tick(): void
    {
        $now = time();
        foreach ($this->cooldowns as $ruleId => &$keys) {
            foreach ($keys as $key => $exp) {
                if ($now > $exp) unset($keys[$key]);
            }
        }
        unset($keys);
    }

    public function evaluate(array $msg, SyslogWriter $writer, ?int $triggerMsgId = null): void
    {
        foreach ($this->rules as $rule) {
            // Check resolve conditions first (independent of trigger evaluation)
            if (!empty($rule['resolve_conditions'])) {
                $resConds = is_string($rule['resolve_conditions'])
                    ? (json_decode($rule['resolve_conditions'], true) ?? [])
                    : (array)$rule['resolve_conditions'];
                if (!empty($resConds) && match_condition_groups($resConds, $msg)) {
                    $this->resolveIncidents($rule, $msg);
                }
            }
            $this->evaluateRule($rule, $msg, $writer, $triggerMsgId);
        }
    }

    private function resolveIncidents(array $rule, array $msg): void
    {
        $sourceHost = $msg['host_address'] ?? null;
        try {
            $sql = "UPDATE syslog_correlation_event
                    SET acknowledged=1, acknowledged_by='auto-resolve', acknowledged_at=UTC_TIMESTAMP()
                    WHERE rule_id=? AND acknowledged=0";
            $params = [(int)$rule['id']];
            if ($sourceHost !== null && $sourceHost !== '') {
                $sql    .= ' AND source_host=?';
                $params[] = $sourceHost;
            }
            $n = $this->pdo->prepare($sql);
            $n->execute($params);
            $cnt = $n->rowCount();
            if ($cnt > 0) {
                daemon_log('INFO', "Auto-resolved {$cnt} incident(s) for rule \"{$rule['name']}\" (host={$sourceHost})");
                if (!empty($rule['notif_enabled'])) {
                    $incidentApi = ($this->notifIncidentApi !== null && $this->notifIncidentApi->isEnabled())
                        ? $this->notifIncidentApi
                        : $this->notifApi;
                    if ($incidentApi !== null && $incidentApi->isEnabled()) {
                        $incidentApi->pushCorrelationClose([
                            'rule_id'         => $rule['id'],
                            'rule_name'       => $rule['name'],
                            'source_host'     => $sourceHost ?? '',
                            'corr_type'       => $rule['corr_type'] ?? '',
                            'acknowledged_by' => 'auto-resolve',
                        ]);
                    }
                }
            }
        } catch (\Throwable $e) {
            daemon_log('WARNING', 'Resolve incidents failed: ' . $e->getMessage());
        }
        if (($rule['corr_type'] ?? '') === 'coherent') {
            $this->resolveMessages($rule, $msg);
        }
    }

    private function resolveMessages(array $rule, array $msg): void
    {
        $sourceHost = $msg['host_address'] ?? null;
        if (!$sourceHost) return;
        $conds = is_string($rule['conditions'])
            ? (json_decode($rule['conditions'], true) ?? [])
            : (array)$rule['conditions'];
        if (empty($conds)) return;
        try {
            $st = $this->pdo->prepare(
                'SELECT MIN(fired_at) FROM syslog_correlation_event
                 WHERE rule_id = ? AND source_host = ? AND acknowledged = 0'
            );
            $st->execute([(int)$rule['id'], $sourceHost]);
            $minFired = $st->fetchColumn();
            $lookback = $minFired ?: gmdate('Y-m-d H:i:s', time() - max(60, (int)$rule['window_seconds']) * 10);

            $st = $this->pdo->prepare(
                'SELECT id, host_address, host_name, program, severity, message, facility
                   FROM syslog_message
                  WHERE host_address = ? AND acknowledged = 0 AND received_at >= ?
                  LIMIT 500'
            );
            $st->execute([$sourceHost, $lookback]);
            $rows = $st->fetchAll(\PDO::FETCH_ASSOC);

            $matchIds = [];
            foreach ($rows as $row) {
                $fakeMsg = [
                    'host_address' => $row['host_address'],
                    'host_name'    => $row['host_name'],
                    'program'      => $row['program'],
                    'severity'     => (int)$row['severity'],
                    'message'      => $row['message'],
                    'facility'     => (int)$row['facility'],
                ];
                if (match_condition_groups($conds, $fakeMsg)) {
                    $matchIds[] = (int)$row['id'];
                }
            }
            if (empty($matchIds)) return;

            $placeholders = implode(',', array_fill(0, count($matchIds), '?'));
            $this->pdo->prepare(
                "UPDATE syslog_message
                 SET acknowledged=1, acknowledged_by='auto-resolve', acknowledged_at=UTC_TIMESTAMP()
                 WHERE id IN ({$placeholders})"
            )->execute($matchIds);

            daemon_log('INFO', sprintf(
                'Coherent: auto-acknowledged %d message(s) for rule "%s" (host=%s)',
                count($matchIds), $rule['name'], $sourceHost
            ));
        } catch (\Throwable $e) {
            daemon_log('WARNING', 'Coherent message resolve failed: ' . $e->getMessage());
        }
    }

    private function evaluateRule(array $rule, array $msg, SyslogWriter $writer, ?int $triggerMsgId = null): void
    {
        $ruleId = (int)$rule['id'];
        $type   = $rule['corr_type'];
        $window = (int)$rule['window_seconds'];
        $thresh = (int)$rule['threshold'];
        $now    = microtime(true);
        $nowInt = (int)$now;

        // For burst type skip condition matching; for others check conditions
        if ($type !== 'burst') {
            $conds = is_string($rule['conditions'])
                ? (json_decode($rule['conditions'], true) ?? [])
                : (array)$rule['conditions'];
            if (!empty($conds) && !match_condition_groups($conds, $msg)) return;
        }

        if ($type === 'multi_host') {
            $cdKey = 'global';
            if (isset($this->cooldowns[$ruleId][$cdKey]) && $nowInt < $this->cooldowns[$ruleId][$cdKey]) return;
            if (!isset($this->windows[$ruleId])) $this->windows[$ruleId] = [];
            $host = $msg['host_address'] ?? '';
            $this->windows[$ruleId][$host] = $now;
            $cutoff = $now - $window;
            foreach ($this->windows[$ruleId] as $h => $ts) {
                if ($ts < $cutoff) unset($this->windows[$ruleId][$h]);
            }
            $count = count($this->windows[$ruleId]);
        } else {
            $cdKey = $msg['host_address'] ?? 'unknown';
            if (isset($this->cooldowns[$ruleId][$cdKey]) && $nowInt < $this->cooldowns[$ruleId][$cdKey]) return;
            if ($type === 'coherent') {
                $count = 1; // fires on first match; threshold/window don't apply
            } else {
                if (!isset($this->windows[$ruleId][$cdKey])) $this->windows[$ruleId][$cdKey] = [];
                $this->windows[$ruleId][$cdKey][] = $now;
                $cutoff = $now - $window;
                $this->windows[$ruleId][$cdKey] = array_values(array_filter(
                    $this->windows[$ruleId][$cdKey],
                    fn($ts) => $ts >= $cutoff
                ));
                $count = count($this->windows[$ruleId][$cdKey]);
            }
        }

        if ($type !== 'coherent' && $count < $thresh) return;

        $hostCount = ($type === 'multi_host') ? count($this->windows[$ruleId]) : 1;
        $keyLabel  = ($type === 'multi_host')
            ? $hostCount . ' hosts'
            : ($msg['host_address'] ?? 'unknown');
        daemon_log('INFO', "Corr rule \"{$rule['name']}\" triggered: {$count}x in {$window}s from {$keyLabel}");

        // Reset window and set cooldown
        if ($type === 'multi_host') {
            $this->windows[$ruleId] = [];
        } elseif ($type !== 'coherent') {
            $this->windows[$ruleId][$cdKey] = [];
        }
        $cd = (int)$rule['cooldown_seconds'];
        if ($cd > 0) $this->cooldowns[$ruleId][$cdKey] = $nowInt + $cd;

        // Determine severity for the incident
        $action = $rule['action'] ?? 'notify';
        $param  = trim((string)($rule['action_param'] ?? ''));
        $sev    = 2; // critical by default
        if ($action === 'set_severity' && $param !== '' && isset(self::$sevMap[$param])) {
            $sev = self::$sevMap[$param];
        }

        $incMsg = [
            'facility'     => 1,
            'severity'     => $sev,
            'host_address' => ($type === 'multi_host') ? 'correlation-engine' : ($msg['host_address'] ?? ''),
            'host_name'    => null,
            'program'      => 'syslog-correlation',
            'pid'          => null,
            'msg_id'       => null,
            'message'      => "Rule \"{$rule['name']}\" triggered: {$count}x in {$window}s from {$keyLabel}",
            'raw_message'  => null,
            'tags'         => ['correlation-incident', "corr-rule-{$ruleId}"],
        ];
        if ($action === 'tag' && $param !== '') {
            $incMsg['tags'][] = $param;
        }

        $msgId      = $writer->write($incMsg);
        $firedAt    = gmdate('Y-m-d H:i:s.') . sprintf('%03d', (int)(microtime(true) * 1000) % 1000);
        $sourceHost = ($type === 'multi_host') ? null : ($msg['host_address'] ?? '');
        $trigFields = (!empty($msg['parsed_fields']) && is_array($msg['parsed_fields']))
            ? json_encode($msg['parsed_fields'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
            : null;
        try {
            $this->pdo->prepare(
                'INSERT INTO syslog_correlation_event
                     (fired_at, rule_id, rule_name, corr_type, source_host, host_count,
                      event_count, window_seconds, severity, action, action_param,
                      message_id, trigger_message_id, trigger_fields)
                 VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
            )->execute([
                $firedAt, $ruleId, $rule['name'], $type,
                $sourceHost, $hostCount, $count, $window,
                $sev, $action, $param ?: null,
                $msgId, $triggerMsgId, $trigFields,
            ]);
        } catch (\Throwable $e) {
            daemon_log('WARNING', 'Could not record correlation incident: ' . $e->getMessage());
        }

        // Push to icinga-notifications if this correlation rule has notif_enabled.
        // Prefer the dedicated incident API (syslog-incident source type) if configured;
        // fall back to the main notifications API for backward compatibility.
        $incidentApi = ($this->notifIncidentApi !== null && $this->notifIncidentApi->isEnabled())
            ? $this->notifIncidentApi
            : $this->notifApi;
        if ($incidentApi !== null && $incidentApi->isEnabled() && !empty($rule['notif_enabled'])) {
            $pushHost   = ($type === 'multi_host') ? 'correlation-engine' : ($msg['host_address'] ?? 'unknown');
            $sevNames   = [0=>'EMERGENCY',1=>'ALERT',2=>'CRITICAL',3=>'ERROR',4=>'WARNING',5=>'NOTICE',6=>'INFO',7=>'DEBUG'];
            $trigSev    = $sevNames[$msg['severity'] ?? 7] ?? 'UNKNOWN';
            $trigProg   = !empty($msg['program']) ? "[{$msg['program']}] " : '';
            $trigText   = rtrim(strtok($msg['message'] ?? '', "\n"));
            $triggerMsg = "[{$trigSev}] {$trigProg}{$trigText}";
            $incidentApi->pushCorrelationIncident($rule, $pushHost, $count, $window, $sev, $triggerMsg);
        }
    }
}

// -------------------------------------------------------------------------
// Icinga Notifications API
// -------------------------------------------------------------------------
class IcingaNotificationsApi
{
    private array  $cfg;
    private bool   $enabled;
    private bool   $isUnixSocket;
    private string $socketPath = '';

    public function __construct(array $cfg)
    {
        $this->cfg = $cfg;
        $url = $cfg['url'] ?? '';

        if (str_starts_with($url, 'unix://')) {
            $this->isUnixSocket = true;
            $this->socketPath   = substr($url, 7);
            $this->enabled      = $this->socketPath !== '';
        } else {
            $this->isUnixSocket = false;
            $this->enabled      = $url !== '' && isset($cfg['username']) && $cfg['username'] !== '';
        }
    }

    public function isEnabled(): bool { return $this->enabled; }

    public function pushRule(array $rule, \PDO $pdo): bool
    {
        if (!$this->enabled) return false;

        $severityOrder = [
            'debug' => 0, 'info' => 1, 'notice' => 2,
            'warning' => 3, 'error' => 4,
            'critical' => 5, 'alert' => 6, 'emergency' => 7,
        ];

        $ruleId        = (int)$rule['id'];
        $ruleName      = $rule['name'];
        $lookback      = (int)($rule['lookback_hours'] ?? 2);
        $onlyUnacked   = (bool)(int)($rule['only_unacked'] ?? 1);
        $minSeverity   = $rule['min_severity'] ?? 'warning';
        $minSevNum     = $severityOrder[$minSeverity] ?? 3;
        $programFilter = $rule['program_filter'] ?: null;
        $patterns      = is_string($rule['host_patterns'])
            ? (json_decode($rule['host_patterns'], true) ?? [])
            : (array)$rule['host_patterns'];
        $window        = "last {$lookback}h" . ($onlyUnacked ? ', unacked' : '');

        $since = date('Y-m-d H:i:s', time() - $lookback * 3600);
        $sql   = 'SELECT severity, host_address, host_name, program, message, received_at'
               . ' FROM syslog_message WHERE received_at >= ?';
        $params = [$since];
        if ($onlyUnacked) $sql .= ' AND acknowledged = 0';
        if ($programFilter !== null) { $sql .= ' AND program = ?'; $params[] = $programFilter; }
        $sql .= ' ORDER BY received_at DESC';

        try {
            $stmt = $pdo->prepare($sql);
            $stmt->execute($params);
            $allMsgs = $stmt->fetchAll(\PDO::FETCH_ASSOC);
        } catch (\Throwable $e) {
            daemon_log('WARNING', "notifications: DB query failed for rule \"{$ruleName}\": " . $e->getMessage());
            return false;
        }

        $counts  = array_fill_keys(['emergency','alert','critical','error','warning','unknown','notice','info','debug'], 0);
        $matched = [];

        foreach ($allMsgs as $m) {
            $sev    = $m['severity'] ?? 'info';
            if (is_int($sev)) $sev = ['debug','info','notice','warning','error','critical','alert','emergency'][$sev] ?? 'info';
            $sevNum = $severityOrder[$sev] ?? 1;
            if ($sevNum < $minSevNum) continue;

            $ip   = $m['host_address'] ?? '';
            $name = $m['host_name']    ?? '';
            $hit  = false;
            foreach ($patterns as $p) {
                if (host_matches_pattern($ip, $p) || ($name && host_matches_pattern($name, $p))) {
                    $hit = true; break;
                }
            }
            if (!$hit) continue;

            if (!empty($rule['conditions'])) {
                $rConds = is_string($rule['conditions'])
                    ? (json_decode($rule['conditions'], true) ?? [])
                    : (array)$rule['conditions'];
                if (!empty($rConds)) {
                    $fakeMsg = [
                        'host_address' => $m['host_address'] ?? '',
                        'host_name'    => $m['host_name']    ?? '',
                        'program'      => $m['program']      ?? '',
                        'severity'     => is_int($m['severity'] ?? 6) ? (int)($m['severity'] ?? 6) : 6,
                        'message'      => $m['message']      ?? '',
                        'facility'     => is_int($m['facility'] ?? 1) ? (int)($m['facility'] ?? 1) : 1,
                    ];
                    if (!match_condition_groups($rConds, $fakeMsg)) continue;
                }
            }

            $counts[$sev] = ($counts[$sev] ?? 0) + 1;
            $matched[]    = $m;
        }

        $critCount = $counts['critical'] + $counts['alert'] + $counts['emergency'] + $counts['error'];
        $warnCount = $counts['warning'];
        $total     = count($matched);

        if ($critCount > 0) {
            $severity = 'critical';
            $summary  = "[CRITICAL] \"{$ruleName}\": {$critCount} critical message(s) ({$window})";
        } elseif ($warnCount > 0) {
            $severity = 'warning';
            $summary  = "[WARNING] \"{$ruleName}\": {$warnCount} warning message(s) ({$window})";
        } elseif ($total > 0) {
            $severity = 'ok';
            $summary  = "[OK] \"{$ruleName}\": {$total} info message(s) ({$window})";
        } else {
            $severity = 'ok';
            $summary  = "[OK] \"{$ruleName}\": no messages ({$window})";
        }

        static $sevMap = [0=>'EMERGENCY',1=>'ALERT',2=>'CRITICAL',3=>'ERROR',4=>'WARNING',5=>'NOTICE',6=>'INFO',7=>'DEBUG'];
        $lines = [];
        foreach (array_slice($matched, 0, 10) as $m) {
            $sev  = is_int($m['severity']) ? ($sevMap[$m['severity']] ?? 'UNKNOWN') : strtoupper((string)($m['severity'] ?? 'INFO'));
            $prog = $m['program'] ? "[{$m['program']}] " : '';
            $msg  = rtrim($m['message'] ?? '(no message)');
            $ts   = substr($m['received_at'] ?? '', 0, 19);
            $lines[] = "[{$sev}] {$prog}" . strtok($msg, "\n") . ($ts !== '' ? " ({$ts})" : '');
        }
        $message = implode("\n", $lines);

        $tags  = ['syslog_rule_id' => (string)$ruleId];
        $event = [
            'name'      => "Syslog: {$ruleName}",
            'tags'      => $tags,
            'relations' => $tags,
            'severity'  => $severity,
            'summary'   => $summary,
            'incident'  => true,
        ];
        if ($message !== '') $event['message'] = $message;
        if ($severity === 'ok') $event['close'] = true;

        $json = json_encode($event, JSON_UNESCAPED_UNICODE);
        $code = $this->isUnixSocket
            ? $this->postViaSocket($json)
            : $this->postViaTcp($json);

        if ($code === 204) {
            daemon_log('DEBUG', "notifications: pushed rule \"{$ruleName}\" severity={$severity}");
            return true;
        }
        daemon_log('WARNING', "notifications: push failed for rule \"{$ruleName}\" HTTP {$code}");
        return false;
    }

    private static array $sevNames = [
        0 => 'emergency', 1 => 'alert',   2 => 'critical', 3 => 'error',
        4 => 'warning',   5 => 'notice',  6 => 'info',     7 => 'debug',
    ];

    private static array $facNames = [
        0=>'kern',  1=>'user',    2=>'mail',    3=>'daemon',
        4=>'auth',  5=>'syslog',  6=>'lpr',     7=>'news',
        8=>'uucp',  9=>'cron',   10=>'authpriv',11=>'ftp',
        16=>'local0',17=>'local1',18=>'local2', 19=>'local3',
        20=>'local4',21=>'local5',22=>'local6', 23=>'local7',
    ];

    /**
     * Push a single syslog message as an individual event.
     * This enables per-host / per-program / per-facility / per-severity filtering in event rules.
     */
    public function pushMsgEvent(array $msg, int $ruleId, string $ruleName): bool
    {
        if (!$this->enabled) return false;

        $sevInt  = is_int($msg['severity'] ?? 6) ? (int)($msg['severity'] ?? 6) : 6;
        $sevInt  = max(0, min(7, $sevInt));
        $sevName = self::$sevNames[$sevInt];
        $icingSev = $sevInt <= 3 ? 'critical' : ($sevInt === 4 ? 'warning' : 'ok');

        $facInt  = is_int($msg['facility'] ?? 1) ? (int)($msg['facility'] ?? 1) : 1;
        $facName = self::$facNames[$facInt] ?? (string)$facInt;

        $host    = $msg['host_address'] ?? '';
        $hname   = $msg['host_name']    ?? $host;
        $program = $msg['program']      ?? '';
        $text    = rtrim(strtok($msg['message'] ?? '(no message)', "\n"));

        $hostDisplay = ($hname !== '' && $hname !== $host)
            ? "{$hname} ({$host})" : ($hname ?: $host);

        $tags = [
            'event_type'     => 'message',
            'syslog_rule_id' => (string)$ruleId,
            'host_address'   => $host,
            'host_name'      => $hname,
            'program'        => $program,
            'facility'       => $facName,
            'severity'       => $sevName,
        ];
        $event = [
            'name'      => "Syslog: {$ruleName} {$hostDisplay}",
            'tags'      => $tags,
            'relations' => $tags,
            'severity'  => $icingSev,
            'summary'   => strtoupper($sevName) . ($program !== '' ? " [{$program}]" : '') . ' ' . $text,
            'incident'  => true,
        ];
        if (!empty($msg['message'])) {
            $event['message'] = rtrim($msg['message']);
        }

        $json = json_encode($event, JSON_UNESCAPED_UNICODE);
        $code = $this->isUnixSocket ? $this->postViaSocket($json) : $this->postViaTcp($json);

        if ($code === 204) {
            daemon_log('DEBUG', "notifications: msg event pushed rule=\"{$ruleName}\" host={$host} prog={$program} sev={$sevName}");
            return true;
        }
        daemon_log('WARNING', "notifications: msg event push failed rule=\"{$ruleName}\" HTTP {$code}");
        return false;
    }

    /**
     * Push severity:ok + close:true for a per-message event that was acknowledged.
     * Closes the per-message incident in icinga-notifications.
     */
    public function pushMsgClose(array $msg, int $ruleId, string $ruleName): bool
    {
        if (!$this->enabled) return false;

        $facInt  = is_int($msg['facility'] ?? 1) ? (int)($msg['facility'] ?? 1) : 1;
        $facName = self::$facNames[$facInt] ?? (string)$facInt;
        $host    = $msg['host_address'] ?? '';
        $hname   = $msg['host_name']    ?? $host;
        $program = $msg['program']      ?? '';

        $hostDisplay = ($hname !== '' && $hname !== $host)
            ? "{$hname} ({$host})" : ($hname ?: $host);

        $ackedBy = $msg['acknowledged_by'] ?? '';
        $tags = [
            'event_type'     => 'message',
            'syslog_rule_id' => (string)$ruleId,
            'host_address'   => $host,
            'host_name'      => $hname,
            'program'        => $program,
            'facility'       => $facName,
            'severity'       => 'ok',
            'close_reason'   => self::closeReason($ackedBy),
        ];
        $event = [
            'name'      => "Syslog: {$ruleName} {$hostDisplay}",
            'tags'      => $tags,
            'relations' => $tags,
            'severity'  => 'ok',
            'summary'   => self::closeLabel($ackedBy),
            'incident'  => true,
            'close'     => true,
        ];

        $json = json_encode($event, JSON_UNESCAPED_UNICODE);
        $code = $this->isUnixSocket ? $this->postViaSocket($json) : $this->postViaTcp($json);
        return $code === 204;
    }

    private static function closeReason(string $ackedBy): string
    {
        return match ($ackedBy) {
            'housekeeping' => 'housekeeping',
            'deleted'      => 'deleted',
            'auto-resolve' => 'auto_resolve',
            default        => 'ack',
        };
    }

    private static function closeLabel(string $ackedBy): string
    {
        return match ($ackedBy) {
            'housekeeping' => 'OK: Closed by retention housekeeping',
            'deleted'      => 'OK: Deleted by user',
            'auto-resolve' => 'OK: Auto-resolved by rule',
            default        => 'OK: Acknowledged by ' . ($ackedBy !== '' ? $ackedBy : 'user'),
        };
    }

    /**
     * Push a correlation incident as an event (incident=true, keyed by syslog_incident_rule_id).
     * Enables per-host / per-severity filtering for correlation-triggered alerts.
     */
    public function pushCorrelationIncident(array $rule, string $sourceHost, int $count, int $windowSec, int $sevInt, string $triggerMsg = ''): bool
    {
        if (!$this->enabled) return false;

        $sevInt   = max(0, min(7, $sevInt));
        $sevName  = self::$sevNames[$sevInt];
        $icingSev = $sevInt <= 3 ? 'critical' : ($sevInt === 4 ? 'warning' : 'ok');
        $ruleId   = (int)$rule['id'];
        $ruleName = $rule['name'];
        $corrType = $rule['corr_type'] ?? '';

        $incName = $sourceHost !== ''
            ? "Syslog Incident: {$ruleName} {$sourceHost}"
            : "Syslog Incident: {$ruleName}";

        $tags = [
            'event_type'              => 'incident',
            'syslog_incident_rule_id' => (string)$ruleId,
            'source_host'             => $sourceHost,
            'host_address'            => $sourceHost,
            'host_name'               => $sourceHost,
            'severity'                => $sevName,
            'corr_type'               => $corrType,
        ];
        $event = [
            'name'      => $incName,
            'tags'      => $tags,
            'relations' => $tags,
            'severity'  => $icingSev,
            'summary'   => strtoupper($sevName) . " Rule \"{$ruleName}\" triggered: {$count}x in {$windowSec}s from {$sourceHost}",
            'message'   => $triggerMsg,
            'incident'  => true,
        ];

        $json = json_encode($event, JSON_UNESCAPED_UNICODE);
        $code = $this->isUnixSocket ? $this->postViaSocket($json) : $this->postViaTcp($json);

        if ($code === 204) {
            daemon_log('DEBUG', "notifications: correlation incident pushed rule=\"{$ruleName}\" host={$sourceHost} sev={$sevName}");
            return true;
        }
        daemon_log('WARNING', "notifications: correlation incident push failed rule=\"{$ruleName}\" HTTP {$code}");
        return false;
    }

    public function pushCorrelationClose(array $event): bool
    {
        if (!$this->enabled) return false;

        $ruleId     = (int)($event['rule_id']   ?? 0);
        $ruleName   = (string)($event['rule_name'] ?? '');
        $sourceHost = (string)($event['source_host'] ?? '');
        $corrType   = (string)($event['corr_type']   ?? '');
        $ackedBy    = (string)($event['acknowledged_by'] ?? 'user');

        $incName = $sourceHost !== ''
            ? "Syslog Incident: {$ruleName} {$sourceHost}"
            : "Syslog Incident: {$ruleName}";

        $closeTags = [
            'event_type'              => 'incident',
            'syslog_incident_rule_id' => (string)$ruleId,
            'source_host'             => $sourceHost,
            'host_address'            => $sourceHost,
            'host_name'               => $sourceHost,
            'severity'                => 'ok',
            'corr_type'               => $corrType,
            'close_reason'            => self::closeReason($ackedBy),
        ];
        $payload = [
            'name'      => $incName,
            'tags'      => $closeTags,
            'relations' => $closeTags,
            'severity'  => 'ok',
            'summary'   => self::closeLabel($ackedBy),
            'incident'  => true,
            'close'     => true,
        ];

        $json = json_encode($payload, JSON_UNESCAPED_UNICODE);
        $code = $this->isUnixSocket ? $this->postViaSocket($json) : $this->postViaTcp($json);
        return $code === 204;
    }

    private function postViaTcp(string $json): int
    {
        $url  = rtrim($this->cfg['url'], '/') . '/v1/process-event';
        $user = $this->cfg['username'];
        $pass = $this->cfg['password'] ?? '';
        $ssl  = (bool)(int)($this->cfg['verify_ssl'] ?? '0');

        $ctx = stream_context_create([
            'http' => [
                'method'        => 'POST',
                'header'        => implode("\r\n", [
                    'Authorization: Basic ' . base64_encode($user . ':' . $pass),
                    'Content-Type: application/json',
                    'Content-Length: ' . strlen($json),
                ]),
                'content'       => $json,
                'ignore_errors' => true,
                'timeout'       => 5,
            ],
            'ssl' => [
                'verify_peer'      => $ssl,
                'verify_peer_name' => $ssl,
            ],
        ]);

        @file_get_contents($url, false, $ctx);
        foreach ($http_response_header ?? [] as $h) {
            if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) return (int)$m[1];
        }
        return 0;
    }

    private function postViaSocket(string $json): int
    {
        $ch = curl_init();
        curl_setopt_array($ch, [
            CURLOPT_URL              => 'http://localhost/v1/process-event',
            CURLOPT_UNIX_SOCKET_PATH => $this->socketPath,
            CURLOPT_POST             => true,
            CURLOPT_POSTFIELDS       => $json,
            CURLOPT_HTTPHEADER       => ['Content-Type: application/json'],
            CURLOPT_RETURNTRANSFER   => true,
            CURLOPT_TIMEOUT          => 5,
        ]);
        curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        return $code;
    }
}

function host_matches_pattern(string $host, string $pattern): bool
{
    if (str_contains($pattern, '*')) {
        return fnmatch($pattern, $host, FNM_CASEFOLD);
    }
    return strcasecmp($host, $pattern) === 0;
}

function push_all_notif_rules(\PDO $pdo, IcingaNotificationsApi $api): void
{
    if (!$api->isEnabled()) return;
    try {
        $rules = $pdo->query(
            'SELECT * FROM syslog_monitor WHERE enabled = 1 AND notif_enabled = 1'
        )->fetchAll(\PDO::FETCH_ASSOC);
    } catch (\Throwable $e) {
        daemon_log('WARNING', 'notifications: could not load monitor rules: ' . $e->getMessage());
        return;
    }
    foreach ($rules as $rule) {
        $api->pushRule($rule, $pdo);
    }
}

/**
 * Detect newly-acknowledged messages and push close events for each matching
 * notification rule, so icinga-notifications incidents resolve immediately.
 * Also fires push_all_notif_rules to close aggregate (monitor-rule) incidents.
 */
function close_acked_notif_events(\PDO $pdo, array $rules, IcingaNotificationsApi $api, string &$lastAckTs): void
{
    if (!$api->isEnabled()) return;

    // Snapshot the cutoff timestamp ONCE so both queries use the same window.
    $since     = $lastAckTs;
    $nowTs     = date('Y-m-d H:i:s');
    $msgCount  = 0;
    $corrCount = 0;

    static $sevOrder = [
        'emergency' => 0, 'alert' => 1, 'critical' => 2, 'error' => 3,
        'warning'   => 4, 'notice' => 5, 'info'    => 6, 'debug' => 7,
    ];

    // --- Per-message close events for monitor rules ---
    if (!empty($rules)) {
        try {
            $stmt = $pdo->prepare(
                'SELECT host_address, host_name, facility, severity, program, message, acknowledged_by
                   FROM syslog_message
                  WHERE acknowledged = 1 AND acknowledged_at > ?
                  LIMIT 500'
            );
            $stmt->execute([$since]);
            $msgs = $stmt->fetchAll(\PDO::FETCH_ASSOC);
        } catch (\Throwable $e) {
            daemon_log('WARNING', 'notifications: ack-close query failed: ' . $e->getMessage());
            $msgs = [];
        }

        foreach ($msgs as $msg) {
            $msgSevInt  = max(0, min(7, (int)($msg['severity'] ?? 6)));
            $msgHost    = $msg['host_address'] ?? '';
            $msgName    = $msg['host_name']    ?? '';
            $msgProgram = $msg['program']      ?? '';

            foreach ($rules as $rule) {
                $minSev    = $rule['min_severity'] ?? 'warning';
                $minSevIdx = $sevOrder[$minSev]    ?? 4;
                if ($msgSevInt > $minSevIdx) continue;

                $progFilter = $rule['program_filter'] ?: null;
                if ($progFilter !== null && $msgProgram !== $progFilter) continue;

                $patterns = is_string($rule['host_patterns'])
                    ? (json_decode($rule['host_patterns'], true) ?? [])
                    : (array)$rule['host_patterns'];
                $hit = empty($patterns);
                foreach ($patterns as $p) {
                    if (host_matches_pattern($msgHost, $p)
                        || ($msgName !== '' && host_matches_pattern($msgName, $p))) {
                        $hit = true; break;
                    }
                }
                if (!$hit) continue;

                // Conditions check (same as notif_check_msg)
                if (!empty($rule['conditions'])) {
                    $conds = is_string($rule['conditions'])
                        ? (json_decode($rule['conditions'], true) ?? [])
                        : (array)$rule['conditions'];
                    if (!empty($conds) && !match_condition_groups($conds, $msg)) continue;
                }

                $api->pushMsgClose($msg, (int)$rule['id'], $rule['name']);
                $msgCount++;
            }
        }
    }

    // --- Correlation incident close events (uses same $since snapshot) ---
    try {
        $cstmt = $pdo->prepare(
            'SELECT id, rule_id, rule_name, source_host, corr_type, acknowledged_by
               FROM syslog_correlation_event
              WHERE acknowledged = 1 AND acknowledged_at > ?
              LIMIT 500'
        );
        $cstmt->execute([$since]);
        $corrEvents = $cstmt->fetchAll(\PDO::FETCH_ASSOC);
    } catch (\Throwable $e) {
        daemon_log('WARNING', 'notifications: correlation ack-close query failed: ' . $e->getMessage());
        $corrEvents = [];
    }

    foreach ($corrEvents as $ce) {
        $api->pushCorrelationClose($ce);
        $corrCount++;
    }

    // Update watermark only after both queries ran against the same snapshot.
    if ($msgCount > 0 || $corrCount > 0) {
        $lastAckTs = $nowTs;
        daemon_log('DEBUG', "notifications: closed {$msgCount} message event(s), {$corrCount} incident(s)");
        // Re-push aggregate monitor rules so their state reflects the new acks.
        push_all_notif_rules($pdo, $api);
    }

    // Hard-delete soft-deleted rows a cycle after the close events have been pushed.
    try {
        $pdo->exec(
            "DELETE FROM syslog_message WHERE delete_pending = 1"
            . " AND acknowledged_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 SECOND)"
        );
        $pdo->exec(
            "DELETE FROM syslog_correlation_event WHERE delete_pending = 1"
            . " AND acknowledged_at < DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 SECOND)"
        );
    } catch (\Throwable $e) {
        daemon_log('WARNING', 'notifications: hard-delete of pending rows failed: ' . $e->getMessage());
    }
}

// -------------------------------------------------------------------------
// Config loader
// -------------------------------------------------------------------------

function load_config(string $path): array
{
    if (!file_exists($path)) {
        fwrite(STDERR, "Config file not found: {$path}\n");
        exit(1);
    }
    $ini = parse_ini_file($path, true, INI_SCANNER_RAW);
    if ($ini === false) {
        fwrite(STDERR, "Failed to parse config file: {$path}\n");
        exit(1);
    }
    return $ini;
}

function build_pdo(array $dbSec): array
{
    $type = strtolower($dbSec['type'] ?? 'mysql');
    $host = $dbSec['host'] ?? 'localhost';
    $port = (int)($dbSec['port'] ?? 3306);
    $name = $dbSec['dbname'] ?? '';
    $user = $dbSec['username'] ?? '';
    $pass = $dbSec['password'] ?? '';
    $isPg = in_array($type, ['pgsql', 'postgresql']);

    $dsn  = $isPg
        ? "pgsql:host={$host};port={$port};dbname={$name}"
        : "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
    $pdo  = new \PDO($dsn, $user, $pass, [
        \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
        \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
    ]);
    return [$pdo, $isPg];
}

function load_filter_rules(\PDO $pdo): array
{
    try {
        return $pdo->query(
            'SELECT id, name, priority, action, action_param, match_mode, conditions
               FROM syslog_filter WHERE enabled = 1 ORDER BY priority ASC'
        )->fetchAll(\PDO::FETCH_ASSOC);
    } catch (\Throwable $e) {
        daemon_log('WARNING', 'Could not load filter rules: ' . $e->getMessage());
        return [];
    }
}

function load_notif_rules(\PDO $pdo): array
{
    try {
        return $pdo->query(
            'SELECT id, name, host_patterns, program_filter, min_severity, conditions
               FROM syslog_monitor WHERE enabled = 1 AND notif_enabled = 1'
        )->fetchAll(\PDO::FETCH_ASSOC);
    } catch (\Throwable $e) {
        daemon_log('WARNING', 'Could not load notif rules: ' . $e->getMessage());
        return [];
    }
}

function notif_check_msg(array $msg, array $rules, IcingaNotificationsApi $api): void
{
    if (!$api->isEnabled() || empty($rules)) return;

    static $sevOrder = [
        'emergency' => 0, 'alert' => 1, 'critical' => 2, 'error' => 3,
        'warning'   => 4, 'notice' => 5, 'info'    => 6, 'debug' => 7,
    ];

    $msgSevInt  = is_int($msg['severity'] ?? 6) ? (int)($msg['severity'] ?? 6) : 6;
    $msgHost    = $msg['host_address'] ?? '';
    $msgName    = $msg['host_name']    ?? '';
    $msgProgram = $msg['program']      ?? '';

    foreach ($rules as $rule) {
        $minSev    = $rule['min_severity'] ?? 'warning';
        $minSevIdx = $sevOrder[$minSev]    ?? 4;

        // syslog: lower int = more severe; msg must be at least as severe as the threshold
        if ($msgSevInt > $minSevIdx) continue;

        $progFilter = $rule['program_filter'] ?: null;
        if ($progFilter !== null && $msgProgram !== $progFilter) continue;

        $patterns = is_string($rule['host_patterns'])
            ? (json_decode($rule['host_patterns'], true) ?? [])
            : (array)$rule['host_patterns'];
        $hit = false;
        foreach ($patterns as $p) {
            if (host_matches_pattern($msgHost, $p)
                || ($msgName !== '' && host_matches_pattern($msgName, $p))) {
                $hit = true; break;
            }
        }
        if (!$hit) continue;

        if (!empty($rule['conditions'])) {
            $conds = is_string($rule['conditions'])
                ? (json_decode($rule['conditions'], true) ?? [])
                : (array)$rule['conditions'];
            if (!empty($conds) && !match_condition_groups($conds, $msg)) continue;
        }

        $api->pushMsgEvent($msg, (int)$rule['id'], $rule['name']);
    }
}

// -------------------------------------------------------------------------
// External Source Pollers (Elasticsearch, Graylog, …)
// -------------------------------------------------------------------------

abstract class ExternalSourcePoller
{
    protected string  $name;
    protected array   $cfg;
    protected string  $stateFile;
    protected array   $extraState = [];
    private   ?string $cursor = null;

    public function __construct(string $name, array $cfg, string $stateDir)
    {
        $this->name      = $name;
        $this->cfg       = $cfg;
        $this->stateFile = rtrim($stateDir, '/') . '/poller_' . preg_replace('/[^a-z0-9]+/', '_', strtolower($name)) . '.json';
        $this->loadState();
    }

    abstract public function fetch(): array;

    protected function getCursor(): string
    {
        if ($this->cursor !== null) return $this->cursor;
        $lookback = (int)($this->cfg['initial_lookback'] ?? 300);
        return gmdate('Y-m-d\TH:i:s\Z', time() - $lookback);
    }

    protected function saveCursor(string $cursor): void
    {
        $this->cursor = $cursor;
        $this->saveState();
    }

    protected function saveState(array $extra = []): void
    {
        $this->extraState = array_merge($this->extraState, $extra);
        $result = file_put_contents($this->stateFile, json_encode(
            array_merge(['cursor' => $this->cursor ?? $this->getCursor()], $this->extraState)
        ));
        if ($result === false) {
            daemon_log('WARNING', "Poller {$this->name}: failed to save state to {$this->stateFile}: " . (error_get_last()['message'] ?? 'unknown'));
        }
    }

    protected function loadState(): void
    {
        if (!file_exists($this->stateFile)) return;
        $data = json_decode((string)@file_get_contents($this->stateFile), true);
        if (!is_array($data)) return;
        if (isset($data['cursor'])) $this->cursor = $data['cursor'];
        $this->extraState = $data;
    }

    // Navigate a dotted field path: "host.name" or "log.level"
    protected function getNestedField(array $data, string $path): mixed
    {
        $val = $data;
        foreach (explode('.', $path) as $key) {
            if (!is_array($val) || !array_key_exists($key, $val)) return null;
            $val = $val[$key];
        }
        return is_scalar($val) ? $val : null;
    }

    // Apply custom field mappings from config key "custom_fields" (JSON array).
    // Destination can be a standard field name or "tag:name" to store as a tag.
    protected function applyCustomFields(array $src, array $result): array
    {
        $maps = json_decode($this->cfg['custom_fields'] ?? '[]', true);
        if (!is_array($maps)) return $result;
        foreach ($maps as $map) {
            $srcField = $map['src'] ?? '';
            $dstField = $map['dst'] ?? '';
            if ($srcField === '' || $dstField === '') continue;
            $val = $this->getNestedField($src, $srcField);
            if ($val === null) continue;
            if (str_starts_with($dstField, 'tag:')) {
                $result['tags'][substr($dstField, 4)] = (string)$val;
            } else {
                $result[$dstField] = (string)$val;
            }
        }
        return $result;
    }

    protected function normalizeHost(string $host): array
    {
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return ['host_address' => $host, 'host_name' => null];
        }
        return ['host_address' => $host, 'host_name' => $host];
    }

    protected function mapSeverity(string $sev): int
    {
        static $map = [
            'emergency' => 0, 'emerg'         => 0,
            'alert'     => 1,
            'critical'  => 2, 'crit'          => 2,
            'error'     => 3, 'err'            => 3,
            'warning'   => 4, 'warn'           => 4,
            'notice'    => 5,
            'info'      => 6, 'information'   => 6, 'informational' => 6,
            'debug'     => 7, 'trace'          => 7, 'verbose'       => 7,
        ];
        return $map[strtolower($sev)] ?? 6;
    }

    protected function isoToDbTs(string $ts): string
    {
        $t = strtotime($ts);
        return $t ? gmdate('Y-m-d H:i:s', $t) : gmdate('Y-m-d H:i:s');
    }

    protected function httpRequest(string $method, string $url, string $body = '', array $extraHeaders = []): ?string
    {
        $headers = array_merge(['Content-Type: application/json', 'Accept: application/json'], $extraHeaders);
        $ctx = stream_context_create([
            'http' => [
                'method'        => $method,
                'header'        => implode("\r\n", $headers),
                'content'       => $body,
                'timeout'       => (int)($this->cfg['timeout'] ?? 15),
                'ignore_errors' => true,
            ],
            'ssl' => [
                'verify_peer'      => (bool)(int)($this->cfg['verify_ssl'] ?? '0'),
                'verify_peer_name' => (bool)(int)($this->cfg['verify_ssl'] ?? '0'),
            ],
        ]);
        $result = @file_get_contents($url, false, $ctx);
        return $result !== false ? $result : null;
    }
}

class ElasticsearchPoller extends ExternalSourcePoller
{
    public function fetch(): array
    {
        $host      = $this->cfg['host']         ?? 'localhost';
        $port      = (int)($this->cfg['port']   ?? 9200);
        $scheme    = $this->cfg['scheme']        ?? 'http';
        $index     = $this->cfg['index']         ?? 'logs-*';
        $timeField = $this->cfg['field_time']    ?? '@timestamp';
        $limit     = (int)($this->cfg['fetch_size'] ?? 500);
        $userQuery = trim($this->cfg['query']    ?? '');
        $since     = $this->getCursor();

        $rangeFilter = ['range' => [$timeField => ['gt' => $since, 'lte' => 'now']]];
        if ($userQuery !== '' && $userQuery !== '*') {
            $esQuery = ['bool' => ['must' => [$rangeFilter, ['query_string' => ['query' => $userQuery, 'default_field' => 'message']]]]];
        } else {
            $esQuery = $rangeFilter;
        }

        $body = json_encode([
            'size'  => $limit,
            'sort'  => [[$timeField => ['order' => 'asc']]],
            'query' => $esQuery,
        ]);

        $user    = $this->cfg['username'] ?? '';
        $pass    = $this->cfg['password'] ?? '';
        $esAuth  = $user !== '' ? ['Authorization: Basic ' . base64_encode("{$user}:{$pass}")] : [];

        $url  = "{$scheme}://{$host}:{$port}/" . ltrim($index, '/') . "/_search";
        $resp = $this->httpRequest('POST', $url, $body, $esAuth);
        if ($resp === null) {
            daemon_log('WARNING', "Poller {$this->name}: HTTP request failed");
            return [];
        }

        $data = json_decode($resp, true);
        if (!empty($data['error'])) {
            daemon_log('WARNING', "Poller {$this->name}: ES error: " . ($data['error']['reason'] ?? json_encode($data['error'])));
            return [];
        }

        $hits = $data['hits']['hits'] ?? [];
        if (empty($hits)) return [];

        $msgs  = [];
        $maxTs = $since;
        foreach ($hits as $hit) {
            $src = $hit['_source'] ?? [];
            $msg = $this->normalizeDoc($src);
            if ($msg === null) continue;
            $msgs[] = $msg;
            $ts = $this->getNestedField($src, $timeField);
            if ($ts !== null && strcmp((string)$ts, $maxTs) > 0) $maxTs = (string)$ts;
        }

        if (!empty($msgs)) $this->saveCursor($maxTs);
        return $msgs;
    }

    private function normalizeDoc(array $src): ?array
    {
        $timeField = $this->cfg['field_time']     ?? '@timestamp';
        $hostField = $this->cfg['field_host']     ?? 'host.name';
        $msgField  = $this->cfg['field_message']  ?? 'message';
        $sevField  = $this->cfg['field_severity'] ?? 'log.level';
        $progField = $this->cfg['field_program']  ?? 'process.name';

        $host    = $this->getNestedField($src, $hostField) ?? $this->getNestedField($src, 'host') ?? 'unknown';
        $message = $this->getNestedField($src, $msgField)  ?? '';
        $sevRaw  = $this->getNestedField($src, $sevField)  ?? 'info';
        $program = $this->getNestedField($src, $progField) ?? $this->getNestedField($src, 'service.name') ?? '';
        $ts      = $this->getNestedField($src, $timeField) ?? gmdate('Y-m-d\TH:i:s\Z');

        $severity = is_numeric($sevRaw) ? max(0, min(7, (int)$sevRaw)) : $this->mapSeverity($sevRaw);

        $result = array_merge($this->normalizeHost($host), [
            'program'     => (string)$program,
            'facility'    => 'user',
            'severity'    => $severity,
            'message'     => (string)$message,
            'received_at' => $this->isoToDbTs((string)$ts),
            'raw'         => json_encode($src, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            'tags'        => [],
        ]);
        return $this->applyCustomFields($src, $result);
    }
}

class GraylogPoller extends ExternalSourcePoller
{
    public function fetch(): array
    {
        $host   = $this->cfg['host']          ?? 'localhost';
        $port   = (int)($this->cfg['port']    ?? 9000);
        $scheme = $this->cfg['scheme']         ?? 'http';
        $token  = $this->cfg['token']          ?? '';
        $stream = $this->cfg['stream_id']      ?? '';
        $query  = $this->cfg['query']          ?? '*';
        $limit  = (int)($this->cfg['fetch_size'] ?? 500);
        $since  = $this->getCursor();

        $from = str_replace('T', ' ', substr($since, 0, 19));
        $to   = gmdate('Y-m-d H:i:s');

        $params = ['query' => $query, 'from' => $from, 'to' => $to, 'limit' => $limit, 'sort' => 'timestamp:asc'];
        if ($stream !== '') $params['streams'] = $stream;

        $url    = "{$scheme}://{$host}:{$port}/api/search/universal/absolute?" . http_build_query($params);
        $glAuth = $token !== '' ? ['Authorization: Basic ' . base64_encode("{$token}:token")] : [];

        $resp = $this->httpRequest('GET', $url, '', $glAuth);
        if ($resp === null) {
            daemon_log('WARNING', "Poller {$this->name}: HTTP request failed");
            return [];
        }

        $data    = json_decode($resp, true);
        $entries = $data['messages'] ?? [];
        if (empty($entries)) return [];

        $msgs  = [];
        $maxTs = $since;
        foreach ($entries as $entry) {
            $src = $entry['message'] ?? [];
            $msg = $this->normalizeDoc($src);
            if ($msg === null) continue;
            $msgs[] = $msg;
            $ts = $src['timestamp'] ?? null;
            if ($ts && strcmp($ts, $maxTs) > 0) $maxTs = $ts;
        }

        if (!empty($msgs)) $this->saveCursor($maxTs);
        return $msgs;
    }

    private function normalizeDoc(array $src): ?array
    {
        $host     = $src['source']           ?? $src['host']          ?? 'unknown';
        $message  = $src['message']          ?? $src['short_message'] ?? '';
        $program  = $src['application_name'] ?? $src['facility']      ?? '';
        $ts       = $src['timestamp']        ?? gmdate('Y-m-d\TH:i:s\Z');
        $level    = $src['level']            ?? 6;
        $severity = is_numeric($level) ? max(0, min(7, (int)$level)) : $this->mapSeverity((string)$level);

        $result = array_merge($this->normalizeHost((string)$host), [
            'program'     => (string)$program,
            'facility'    => 'user',
            'severity'    => $severity,
            'message'     => (string)$message,
            'received_at' => $this->isoToDbTs((string)$ts),
            'raw'         => json_encode($src, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            'tags'        => [],
        ]);
        return $this->applyCustomFields($src, $result);
    }
}

// ============================================================
// SIEM Pollers — Splunk, QRadar, LogRhythm, Sentinel, Trellix, Opsanio, Generic
// ============================================================

class SplunkPoller extends ExternalSourcePoller
{
    public function fetch(): array
    {
        $host    = $this->cfg['host']          ?? 'localhost';
        $port    = (int)($this->cfg['port']    ?? 8089);
        $scheme  = $this->cfg['scheme']         ?? 'https';
        $user    = $this->cfg['username']       ?? '';
        $pass    = $this->cfg['password']       ?? '';
        $token   = $this->cfg['token']          ?? '';
        $index   = trim($this->cfg['index']     ?? 'main');
        $query   = trim($this->cfg['query']     ?? '');
        $limit   = (int)($this->cfg['fetch_size'] ?? 500);
        $since   = $this->getCursor();

        $sinceEpoch = strtotime($since) ?: (time() - 300);
        $search = "search index=\"{$index}\" earliest={$sinceEpoch} latest=now";
        if ($query !== '' && $query !== '*') $search .= " {$query}";
        $search .= " | sort _time asc | head {$limit} | table _time, host, source, sourcetype, _raw";

        $body = http_build_query(['search' => $search, 'output_mode' => 'json', 'count' => $limit]);
        $auth = $token !== ''
            ? ['Authorization: Bearer ' . $token]
            : ($user !== '' ? ['Authorization: Basic ' . base64_encode("{$user}:{$pass}")] : []);

        $url  = "{$scheme}://{$host}:{$port}/services/search/jobs/export";
        $resp = $this->httpRequest('POST', $url, $body,
            array_merge(['Content-Type: application/x-www-form-urlencoded'], $auth));

        if ($resp === null) {
            daemon_log('WARNING', "Poller {$this->name}: Splunk request failed");
            return [];
        }

        $msgs  = [];
        $maxTs = $since;
        foreach (explode("\n", trim($resp)) as $line) {
            $line = trim($line);
            if ($line === '') continue;
            $row = json_decode($line, true);
            if (!is_array($row)) continue;
            $src = $row['result'] ?? $row;
            if (!is_array($src) || empty($src)) continue;
            $msg = $this->normalizeDoc($src);
            if ($msg === null) continue;
            $msgs[] = $msg;
            $rawTime = $src['_time'] ?? null;
            if ($rawTime !== null) {
                $iso = is_numeric($rawTime) ? gmdate('Y-m-d\TH:i:s\Z', (int)$rawTime) : (string)$rawTime;
                if (strcmp($iso, $maxTs) > 0) $maxTs = $iso;
            }
        }

        if (!empty($msgs)) $this->saveCursor($maxTs);
        return $msgs;
    }

    private function normalizeDoc(array $src): ?array
    {
        $host    = (string)($src['host']       ?? 'unknown');
        $message = (string)($src['_raw']       ?? $src['message'] ?? '');
        $program = (string)($src['sourcetype'] ?? $src['source']  ?? '');
        $rawTime = $src['_time'] ?? null;
        $ts      = $rawTime !== null
            ? (is_numeric($rawTime) ? gmdate('Y-m-d\TH:i:s\Z', (int)$rawTime) : (string)$rawTime)
            : gmdate('Y-m-d\TH:i:s\Z');

        $result = array_merge($this->normalizeHost($host), [
            'program'     => $program,
            'facility'    => 'user',
            'severity'    => 6,
            'message'     => $message,
            'received_at' => $this->isoToDbTs($ts),
            'raw'         => json_encode($src, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            'tags'        => [],
        ]);
        return $this->applyCustomFields($src, $result);
    }
}

class QRadarPoller extends ExternalSourcePoller
{
    public function fetch(): array
    {
        $host    = $this->cfg['host']         ?? 'localhost';
        $port    = (int)($this->cfg['port']   ?? 443);
        $scheme  = $this->cfg['scheme']        ?? 'https';
        $token   = $this->cfg['token']         ?? '';
        $table   = $this->cfg['table']         ?? 'events';
        $query   = trim($this->cfg['query']    ?? '');
        $limit   = (int)($this->cfg['fetch_size'] ?? 500);
        $since   = $this->getCursor();
        $auth    = $token !== '' ? ["SEC: {$token}"] : [];
        $base    = "{$scheme}://{$host}:{$port}";

        // Check if we have a pending async search from last cycle
        $pendingId = $this->extraState['qradar_search_id'] ?? null;
        $pendingTs = $this->extraState['qradar_search_start'] ?? $since;

        if ($pendingId !== null) {
            $status = json_decode((string)$this->httpRequest('GET', "{$base}/api/ariel/searches/{$pendingId}", '', $auth), true);
            $state  = $status['status'] ?? 'UNKNOWN';
            if ($state === 'COMPLETED') {
                $results = json_decode((string)$this->httpRequest(
                    'GET', "{$base}/api/ariel/searches/{$pendingId}/results/events?Range=items=0-" . ($limit - 1), '', $auth
                ), true);
                $this->saveState(['qradar_search_id' => null, 'qradar_search_start' => null]);
                return $this->processQRadarResults($results['events'] ?? [], $pendingTs);
            }
            if (in_array($state, ['ERROR', 'CANCELLED'], true)) {
                daemon_log('WARNING', "Poller {$this->name}: QRadar search {$pendingId} {$state}");
                $this->saveState(['qradar_search_id' => null, 'qradar_search_start' => null]);
            }
            return [];  // Still pending
        }

        // Create new search
        $sinceMs = strtotime($since) * 1000;
        $nowMs   = time() * 1000;
        $aql = "SELECT DATEFORMAT(devicetime,'yyyy-MM-dd HH:mm:ss') AS timestamp,sourceip,"
             . "logsourcename(logsourceid) AS source,QIDNAME(qid) AS event_name,"
             . "UTF8(payload) AS message FROM {$table}"
             . " WHERE devicetime>={$sinceMs} AND devicetime<={$nowMs}";
        if ($query !== '') $aql .= " AND {$query}";
        $aql .= " ORDER BY devicetime ASC LIMIT {$limit}";

        $resp = $this->httpRequest('POST', "{$base}/api/ariel/searches",
            json_encode(['query_expression' => $aql]), $auth);
        $data = json_decode((string)$resp, true);
        $searchId = $data['search_id'] ?? null;

        if (!$searchId) {
            daemon_log('WARNING', "Poller {$this->name}: QRadar search create failed");
            return [];
        }

        $this->saveState(['qradar_search_id' => $searchId, 'qradar_search_start' => $since]);
        return [];  // Results come next cycle
    }

    private function processQRadarResults(array $events, string $cursorStart): array
    {
        $msgs  = [];
        $maxTs = $cursorStart;
        foreach ($events as $src) {
            if (!is_array($src)) continue;
            $host    = (string)($src['sourceip']   ?? $src['source'] ?? 'unknown');
            $message = (string)($src['message']    ?? $src['UTF8(payload)'] ?? '');
            $program = (string)($src['source']     ?? $src['event_name'] ?? '');
            $ts      = (string)($src['timestamp']  ?? gmdate('Y-m-d H:i:s'));
            $mag     = isset($src['magnitude']) ? (int)$src['magnitude'] : null;
            $severity = $mag !== null
                ? ($mag >= 9 ? 0 : ($mag >= 7 ? 2 : ($mag >= 5 ? 3 : ($mag >= 3 ? 4 : 6))))
                : 6;

            $result = array_merge($this->normalizeHost($host), [
                'program'     => $program,
                'facility'    => 'user',
                'severity'    => $severity,
                'message'     => $message,
                'received_at' => $this->isoToDbTs($ts),
                'raw'         => json_encode($src, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'tags'        => [],
            ]);
            $msgs[] = $this->applyCustomFields($src, $result);
            if (strcmp($ts, $maxTs) > 0) $maxTs = $ts;
        }
        if (!empty($msgs)) $this->saveCursor($maxTs);
        return $msgs;
    }
}

class LogRhythmPoller extends ExternalSourcePoller
{
    public function fetch(): array
    {
        $host   = $this->cfg['host']         ?? 'localhost';
        $port   = (int)($this->cfg['port']   ?? 443);
        $scheme = $this->cfg['scheme']        ?? 'https';
        $token  = $this->cfg['token']         ?? '';
        $limit  = (int)($this->cfg['fetch_size'] ?? 500);
        $since  = $this->getCursor();
        $auth   = $token !== '' ? ["Authorization: Bearer {$token}"] : [];

        $sinceRfc = gmdate('Y-m-d\TH:i:s\Z', strtotime($since) ?: (time() - 300));

        // LR SIEM Web Console API — alarm list endpoint
        $params = [
            'pageSize'    => $limit,
            'orderBy'     => 'dateInserted+asc',
            'dateCreated' => ">={$sinceRfc}",
        ];
        $url  = "{$scheme}://{$host}:{$port}/api/v1/alarms?" . http_build_query($params);
        $resp = $this->httpRequest('GET', $url, '', $auth);

        if ($resp === null) {
            daemon_log('WARNING', "Poller {$this->name}: LogRhythm request failed");
            return [];
        }

        $data   = json_decode($resp, true);
        $alarms = $data['alarmsSearchDetails'] ?? $data['data'] ?? $data ?? [];
        if (!is_array($alarms)) return [];

        $msgs  = [];
        $maxTs = $since;
        foreach ($alarms as $alarm) {
            if (!is_array($alarm)) continue;
            $host    = (string)($alarm['sourceHostname'] ?? $alarm['sourceIp'] ?? 'unknown');
            $message = (string)($alarm['alarmRuleName']  ?? $alarm['name']     ?? '');
            if ($message === '') continue;
            $ts      = (string)($alarm['dateInserted']   ?? $alarm['dateUpdated'] ?? gmdate('Y-m-d\TH:i:s\Z'));
            $riskScore = (int)($alarm['riskScore']       ?? 0);
            $severity  = $riskScore >= 90 ? 0 : ($riskScore >= 70 ? 2 : ($riskScore >= 50 ? 3 : ($riskScore >= 30 ? 4 : 6)));

            $result = array_merge($this->normalizeHost($host), [
                'program'     => (string)($alarm['alarmRuleName'] ?? ''),
                'facility'    => 'user',
                'severity'    => $severity,
                'message'     => $message,
                'received_at' => $this->isoToDbTs($ts),
                'raw'         => json_encode($alarm, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'tags'        => [],
            ]);
            $msgs[] = $this->applyCustomFields($alarm, $result);
            if (strcmp($ts, $maxTs) > 0) $maxTs = $ts;
        }

        if (!empty($msgs)) $this->saveCursor($maxTs);
        return $msgs;
    }
}

class SentinelPoller extends ExternalSourcePoller
{
    private function getAccessToken(): ?string
    {
        $tenantId     = $this->cfg['tenant_id']     ?? '';
        $clientId     = $this->cfg['client_id']     ?? '';
        $clientSecret = $this->cfg['client_secret'] ?? '';
        if ($tenantId === '' || $clientId === '' || $clientSecret === '') return null;

        // Check cached token (stored in state file, valid for 55 min to be safe)
        $cachedToken  = $this->extraState['sentinel_token']   ?? '';
        $tokenExpiry  = (int)($this->extraState['sentinel_token_expiry'] ?? 0);
        if ($cachedToken !== '' && time() < $tokenExpiry) return $cachedToken;

        $tokenUrl = "https://login.microsoftonline.com/{$tenantId}/oauth2/v2.0/token";
        $body     = http_build_query([
            'grant_type'    => 'client_credentials',
            'client_id'     => $clientId,
            'client_secret' => $clientSecret,
            'scope'         => 'https://api.loganalytics.io/.default',
        ]);

        $ctx  = stream_context_create([
            'http' => ['method' => 'POST', 'header' => 'Content-Type: application/x-www-form-urlencoded',
                       'content' => $body, 'timeout' => 15, 'ignore_errors' => true],
        ]);
        $resp = @file_get_contents($tokenUrl, false, $ctx);
        if ($resp === false) return null;
        $data  = json_decode($resp, true);
        $token = $data['access_token'] ?? '';
        if ($token === '') return null;

        $this->saveState(['sentinel_token' => $token, 'sentinel_token_expiry' => time() + 3300]);
        return $token;
    }

    public function fetch(): array
    {
        $workspaceId = $this->cfg['workspace_id'] ?? '';
        $kql         = trim($this->cfg['kql_query'] ?? 'Syslog');
        $limit       = (int)($this->cfg['fetch_size'] ?? 500);
        $since       = $this->getCursor();
        if ($workspaceId === '') {
            daemon_log('WARNING', "Poller {$this->name}: Sentinel workspace_id not configured");
            return [];
        }

        $token = $this->getAccessToken();
        if ($token === null) {
            daemon_log('WARNING', "Poller {$this->name}: Sentinel OAuth2 token fetch failed");
            return [];
        }

        $sinceKql = gmdate('Y-m-d\TH:i:s\Z', strtotime($since) ?: (time() - 300));
        $fullKql  = "{$kql} | where TimeGenerated > datetime({$sinceKql}) | order by TimeGenerated asc | take {$limit}";

        $url  = "https://api.loganalytics.io/v1/workspaces/{$workspaceId}/query";
        $resp = $this->httpRequest('POST', $url, json_encode(['query' => $fullKql]),
            ["Authorization: Bearer {$token}"]);

        if ($resp === null) {
            daemon_log('WARNING', "Poller {$this->name}: Sentinel query failed");
            return [];
        }

        $data   = json_decode($resp, true);
        $tables = $data['tables'] ?? [];
        if (empty($tables[0])) return [];

        $cols = array_column($tables[0]['columns'] ?? [], 'name');
        $rows = $tables[0]['rows'] ?? [];
        if (empty($rows)) return [];

        $msgs  = [];
        $maxTs = $since;
        foreach ($rows as $row) {
            $src = array_combine($cols, $row) ?: [];
            $host    = (string)($src['Computer']         ?? $src['HostName']    ?? 'unknown');
            $message = (string)($src['SyslogMessage']    ?? $src['Message']     ?? $src['RawMessage'] ?? '');
            $program = (string)($src['ProcessName']      ?? $src['Facility']    ?? '');
            $ts      = (string)($src['TimeGenerated']    ?? $src['timestamp']   ?? gmdate('Y-m-d\TH:i:s\Z'));
            $sevRaw  = (string)($src['SeverityLevel']    ?? $src['EventSeverity'] ?? 'info');
            $severity = is_numeric($sevRaw) ? max(0, min(7, (int)$sevRaw)) : $this->mapSeverity($sevRaw);

            $result = array_merge($this->normalizeHost($host), [
                'program'     => $program,
                'facility'    => 'user',
                'severity'    => $severity,
                'message'     => $message,
                'received_at' => $this->isoToDbTs($ts),
                'raw'         => json_encode($src, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'tags'        => [],
            ]);
            $msgs[] = $this->applyCustomFields($src, $result);
            if (strcmp($ts, $maxTs) > 0) $maxTs = $ts;
        }

        if (!empty($msgs)) $this->saveCursor($maxTs);
        return $msgs;
    }
}

class TrellixPoller extends ExternalSourcePoller
{
    private function getSession(): ?string
    {
        $cached  = $this->extraState['trellix_token']        ?? '';
        $expiry  = (int)($this->extraState['trellix_expiry'] ?? 0);
        if ($cached !== '' && time() < $expiry) return $cached;

        $host   = $this->cfg['host']        ?? 'localhost';
        $port   = (int)($this->cfg['port']  ?? 443);
        $scheme = $this->cfg['scheme']       ?? 'https';
        $user   = $this->cfg['username']     ?? '';
        $pass   = $this->cfg['password']     ?? '';

        $resp = $this->httpRequest('POST',
            "{$scheme}://{$host}:{$port}/wsapis/v2.0.0/auth/login",
            json_encode(['username' => $user, 'password' => $pass]));

        if ($resp === null) return null;
        $data  = json_decode($resp, true);
        $token = $data['token'] ?? '';
        if ($token === '') {
            // Some versions return cookie-based session
            foreach ($http_response_header ?? [] as $h) {
                if (preg_match('/^Set-Cookie:\s*X-FeApi-Token=([^;]+)/i', $h, $m)) {
                    $token = $m[1];
                    break;
                }
            }
        }
        if ($token === '') return null;
        $this->saveState(['trellix_token' => $token, 'trellix_expiry' => time() + 1800]);
        return $token;
    }

    public function fetch(): array
    {
        $host   = $this->cfg['host']        ?? 'localhost';
        $port   = (int)($this->cfg['port']  ?? 443);
        $scheme = $this->cfg['scheme']       ?? 'https';
        $limit  = (int)($this->cfg['fetch_size'] ?? 200);
        $since  = $this->getCursor();

        $token = $this->cfg['api_key'] ?? $this->getSession();
        if ($token === null || $token === '') {
            daemon_log('WARNING', "Poller {$this->name}: Trellix auth failed");
            return [];
        }
        $authHeader = str_starts_with($this->cfg['api_key'] ?? '', '')
            ? "X-FeApi-Token: {$token}" : "Authorization: Bearer {$token}";

        $sinceTs  = gmdate('Y-m-d\TH:i:s', strtotime($since) ?: (time() - 300));
        $nowTs    = gmdate('Y-m-d\TH:i:s');
        $params   = ['start_time' => $sinceTs, 'end_time' => $nowTs,
                     'info_level' => 'concise', 'limit' => $limit];
        $url      = "{$scheme}://{$host}:{$port}/wsapis/v2.0.0/alerts?" . http_build_query($params);
        $resp     = $this->httpRequest('GET', $url, '', [$authHeader]);

        if ($resp === null) {
            daemon_log('WARNING', "Poller {$this->name}: Trellix request failed");
            return [];
        }

        $data   = json_decode($resp, true);
        $alerts = $data['alert'] ?? $data['alerts'] ?? $data ?? [];
        if (!is_array($alerts)) return [];

        $msgs  = [];
        $maxTs = $since;
        foreach ($alerts as $alert) {
            if (!is_array($alert)) continue;
            $host    = (string)($alert['src']['host']   ?? $alert['src']['ip']  ?? 'unknown');
            $message = (string)($alert['explanation']   ?? $alert['name']       ?? '');
            $ts      = (string)($alert['occurred']      ?? $alert['timestamp']  ?? gmdate('Y-m-d\TH:i:s\Z'));
            $sev     = (string)($alert['severity']      ?? 'info');
            $severity = $this->mapSeverity($sev);

            $result = array_merge($this->normalizeHost($host), [
                'program'     => (string)($alert['name'] ?? $alert['type'] ?? 'trellix'),
                'facility'    => 'user',
                'severity'    => $severity,
                'message'     => $message,
                'received_at' => $this->isoToDbTs($ts),
                'raw'         => json_encode($alert, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'tags'        => [],
            ]);
            $msgs[] = $this->applyCustomFields($alert, $result);
            if (strcmp($ts, $maxTs) > 0) $maxTs = $ts;
        }

        if (!empty($msgs)) $this->saveCursor($maxTs);
        return $msgs;
    }
}

class OpsanioPoller extends ExternalSourcePoller
{
    public function fetch(): array
    {
        $host   = $this->cfg['host']        ?? 'localhost';
        $port   = (int)($this->cfg['port']  ?? 443);
        $scheme = $this->cfg['scheme']       ?? 'https';
        $apiKey = $this->cfg['api_key']      ?? '';
        $query  = trim($this->cfg['query']   ?? '');
        $limit  = (int)($this->cfg['fetch_size'] ?? 500);
        $since  = $this->getCursor();

        $auth    = $apiKey !== '' ? ["X-API-Key: {$apiKey}"] : [];
        $sinceTs = gmdate('Y-m-d\TH:i:s\Z', strtotime($since) ?: (time() - 300));
        $params  = ['from' => $sinceTs, 'limit' => $limit, 'sort' => 'timestamp:asc'];
        if ($query !== '') $params['query'] = $query;

        $url  = "{$scheme}://{$host}:{$port}/api/v1/events?" . http_build_query($params);
        $resp = $this->httpRequest('GET', $url, '', $auth);

        if ($resp === null) {
            daemon_log('WARNING', "Poller {$this->name}: Opsanio request failed");
            return [];
        }

        $data   = json_decode($resp, true);
        $events = $data['events'] ?? $data['data'] ?? $data ?? [];
        if (!is_array($events)) return [];

        $msgs  = [];
        $maxTs = $since;
        foreach ($events as $src) {
            if (!is_array($src)) continue;
            $host    = (string)($src['source_host'] ?? $src['host']    ?? $src['src_ip']  ?? 'unknown');
            $message = (string)($src['message']     ?? $src['summary'] ?? $src['description'] ?? '');
            $ts      = (string)($src['timestamp']   ?? $src['created_at'] ?? gmdate('Y-m-d\TH:i:s\Z'));
            $sevRaw  = (string)($src['severity']    ?? $src['level']   ?? 'info');
            $severity = is_numeric($sevRaw) ? max(0, min(7, (int)$sevRaw)) : $this->mapSeverity($sevRaw);

            $result = array_merge($this->normalizeHost($host), [
                'program'     => (string)($src['program'] ?? $src['application'] ?? ''),
                'facility'    => 'user',
                'severity'    => $severity,
                'message'     => $message,
                'received_at' => $this->isoToDbTs($ts),
                'raw'         => json_encode($src, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'tags'        => [],
            ]);
            $msgs[] = $this->applyCustomFields($src, $result);
            if (strcmp($ts, $maxTs) > 0) $maxTs = $ts;
        }

        if (!empty($msgs)) $this->saveCursor($maxTs);
        return $msgs;
    }
}

class GenericHttpPoller extends ExternalSourcePoller
{
    public function fetch(): array
    {
        $urlTpl       = $this->cfg['url']            ?? '';
        $method       = strtoupper($this->cfg['method']       ?? 'GET');
        $bodyTpl      = $this->cfg['body_template']  ?? '';
        $authType     = $this->cfg['auth_type']      ?? 'none';
        $authValue    = $this->cfg['auth_value']     ?? '';
        $authHeader   = $this->cfg['auth_header']    ?? 'X-API-Key';
        $authParam    = $this->cfg['auth_param']     ?? 'api_key';
        $recordsPath  = $this->cfg['records_path']   ?? '';
        $cursorField  = $this->cfg['cursor_field']   ?? '';
        $cursorFmt    = $this->cfg['cursor_format']  ?? 'iso';
        $limit        = (int)($this->cfg['fetch_size'] ?? 500);
        $since        = $this->getCursor();

        if ($urlTpl === '') {
            daemon_log('WARNING', "Poller {$this->name}: Generic poller missing url");
            return [];
        }

        $sinceStr = match ($cursorFmt) {
            'unix_s'  => (string)strtotime($since),
            'unix_ms' => (string)(strtotime($since) * 1000),
            default   => gmdate('Y-m-d\TH:i:s\Z', strtotime($since) ?: (time() - 300)),
        };

        $url  = str_replace(['{since}', '{limit}'], [$sinceStr, (string)$limit], $urlTpl);
        $body = $bodyTpl !== '' ? str_replace(['{since}', '{limit}'], [$sinceStr, (string)$limit], $bodyTpl) : '';

        // Auth
        $authHeaders = [];
        switch ($authType) {
            case 'basic':
                $authHeaders[] = 'Authorization: Basic ' . base64_encode($authValue);
                break;
            case 'bearer': case 'token':
                $authHeaders[] = "Authorization: Bearer {$authValue}";
                break;
            case 'apikey_header':
                $authHeaders[] = "{$authHeader}: {$authValue}";
                break;
            case 'apikey_query':
                $url .= (str_contains($url, '?') ? '&' : '?') . urlencode($authParam) . '=' . urlencode($authValue);
                break;
        }

        $resp = $this->httpRequest($method, $url, $body, $authHeaders);
        if ($resp === null) {
            daemon_log('WARNING', "Poller {$this->name}: Generic request failed");
            return [];
        }

        $data = json_decode($resp, true);
        if (!is_array($data)) return [];

        // Navigate to records array
        $records = $data;
        if ($recordsPath !== '') {
            foreach (explode('.', $recordsPath) as $key) {
                $records = $records[$key] ?? null;
                if (!is_array($records)) return [];
            }
        }
        if (!is_array($records)) return [];
        // If single object (not array of records), wrap it
        if (isset($records[0]) === false && count($records) > 0) {
            $keys = array_keys($records);
            if (!is_int($keys[0])) $records = [$records];
        }

        $timeField = $this->cfg['field_time']     ?? $cursorField;
        $hostField = $this->cfg['field_host']      ?? 'host';
        $msgField  = $this->cfg['field_message']   ?? 'message';
        $sevField  = $this->cfg['field_severity']  ?? 'severity';
        $progField = $this->cfg['field_program']   ?? 'program';

        $msgs  = [];
        $maxTs = $since;
        foreach ($records as $src) {
            if (!is_array($src)) continue;
            $host    = (string)($this->getNestedField($src, $hostField) ?? 'unknown');
            $message = (string)($this->getNestedField($src, $msgField)  ?? '');
            $sevRaw  = $this->getNestedField($src, $sevField) ?? 'info';
            $program = (string)($this->getNestedField($src, $progField) ?? '');
            $tsRaw   = $this->getNestedField($src, $timeField) ?? null;

            $ts = match ($cursorFmt) {
                'unix_s'  => $tsRaw !== null ? gmdate('Y-m-d\TH:i:s\Z', (int)$tsRaw) : gmdate('Y-m-d\TH:i:s\Z'),
                'unix_ms' => $tsRaw !== null ? gmdate('Y-m-d\TH:i:s\Z', (int)((float)$tsRaw / 1000)) : gmdate('Y-m-d\TH:i:s\Z'),
                default   => $tsRaw !== null ? (string)$tsRaw : gmdate('Y-m-d\TH:i:s\Z'),
            };
            $severity = is_numeric($sevRaw) ? max(0, min(7, (int)$sevRaw)) : $this->mapSeverity((string)$sevRaw);

            $result = array_merge($this->normalizeHost($host), [
                'program'     => $program,
                'facility'    => 'user',
                'severity'    => $severity,
                'message'     => $message,
                'received_at' => $this->isoToDbTs($ts),
                'raw'         => json_encode($src, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'tags'        => [],
            ]);
            $msgs[] = $this->applyCustomFields($src, $result);
            if (strcmp($ts, $maxTs) > 0) $maxTs = $ts;
        }

        if (!empty($msgs)) $this->saveCursor($maxTs);
        return $msgs;
    }
}

class WazuhPoller extends ExternalSourcePoller
{
    private ?string $token = null;
    private int $tokenExpiry = 0;

    public function fetch(): array
    {
        $host     = rtrim($this->cfg['host'] ?? 'localhost', '/');
        $port     = (int)($this->cfg['port'] ?? 55000);
        $scheme   = $this->cfg['scheme']     ?? 'https';
        $user     = $this->cfg['username']   ?? 'wazuh-wui';
        $pass     = $this->cfg['password']   ?? '';
        $minLevel = (int)($this->cfg['min_level']   ?? 3);
        $limit    = (int)($this->cfg['fetch_size']  ?? 500);
        $since    = $this->getCursor();
        $base     = "{$scheme}://{$host}:{$port}";

        // Restore cached token from persisted state
        if ($this->token === null && !empty($this->extraState['wazuh_token'])) {
            $this->token       = $this->extraState['wazuh_token'];
            $this->tokenExpiry = (int)($this->extraState['wazuh_token_expiry'] ?? 0);
        }

        // Authenticate if token missing or expired (Wazuh JWT TTL 900s, refresh at 850)
        if ($this->token === null || time() >= $this->tokenExpiry) {
            $authResp = $this->httpRequest('POST', "{$base}/security/user/authenticate", '',
                ['Authorization: Basic ' . base64_encode("{$user}:{$pass}")]);
            if ($authResp === null) {
                daemon_log('WARNING', "Poller {$this->name}: Wazuh auth failed (no response)");
                return [];
            }
            $authData = json_decode($authResp, true);
            $tok = $authData['data']['token'] ?? null;
            if ($tok === null) {
                daemon_log('WARNING', "Poller {$this->name}: Wazuh auth: " . substr($authResp, 0, 120));
                return [];
            }
            $this->token       = $tok;
            $this->tokenExpiry = time() + 850;
            $this->saveState(['wazuh_token' => $tok, 'wazuh_token_expiry' => $this->tokenExpiry]);
        }

        $auth  = ['Authorization: Bearer ' . $this->token];
        $query = 'timestamp>' . $since;
        if ($minLevel > 0) $query .= ';rule.level>=' . $minLevel;

        $url  = "{$base}/alerts?limit={$limit}&sort=%2Btimestamp&q=" . urlencode($query);
        $resp = $this->httpRequest('GET', $url, '', $auth);
        if ($resp === null) {
            daemon_log('WARNING', "Poller {$this->name}: Wazuh alerts request failed");
            return [];
        }

        $data = json_decode($resp, true);
        if (!empty($data['title'])) { // API error envelope (e.g. 401 token expired)
            daemon_log('WARNING', "Poller {$this->name}: Wazuh API error: " . substr($resp, 0, 120));
            $this->token = null;
            $this->saveState(['wazuh_token' => null, 'wazuh_token_expiry' => 0]);
            return [];
        }

        $items = $data['data']['affected_items'] ?? [];
        if (empty($items)) return [];

        $msgs  = [];
        $maxTs = $since;
        foreach ($items as $item) {
            $msg = $this->normalizeAlert($item);
            if ($msg === null) continue;
            $msgs[] = $msg;
            $ts = (string)($item['timestamp'] ?? '');
            if ($ts !== '' && strcmp($ts, $maxTs) > 0) $maxTs = $ts;
        }

        if (!empty($msgs)) $this->saveCursor($maxTs);
        return $msgs;
    }

    private function normalizeAlert(array $a): ?array
    {
        $ts      = (string)($a['timestamp'] ?? gmdate('Y-m-d\TH:i:s\Z'));
        $host    = (string)($a['agent']['ip'] ?? $a['agent']['name'] ?? $a['manager']['name'] ?? 'unknown');
        $program = (string)($a['agent']['name'] ?? '');
        $message = (string)($a['rule']['description'] ?? '');
        if ($message === '') $message = (string)($a['full_log'] ?? '');
        $level   = (int)($a['rule']['level'] ?? 3);

        $severity = match (true) {
            $level >= 12 => 3,
            $level >= 8  => 4,
            $level >= 4  => 5,
            default      => 6,
        };

        $result = array_merge($this->normalizeHost($host), [
            'program'     => $program,
            'facility'    => 'user',
            'severity'    => $severity,
            'message'     => $message,
            'received_at' => $this->isoToDbTs($ts),
            'raw'         => json_encode($a, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
            'tags'        => [
                'wazuh_rule_id'    => (string)($a['rule']['id'] ?? ''),
                'wazuh_rule_level' => (string)$level,
                'wazuh_groups'     => implode(',', (array)($a['rule']['groups'] ?? [])),
            ],
        ]);
        return $this->applyCustomFields($a, $result);
    }
}

// -------------------------------------------------------------------------
// Main
// -------------------------------------------------------------------------

$configPath = $argv[1] ?? '/etc/icingaweb2/modules/syslog/config.ini';
$ini        = load_config($configPath);

$logFile   = $ini['daemon']['log_file']  ?? null;
$logLevel  = strtoupper($ini['daemon']['log_level'] ?? 'INFO');
$listenIp  = $ini['daemon']['listen_address']  ?? '0.0.0.0';
$udpPort   = (int)($ini['daemon']['listen_port_udp'] ?? 514);
$tcpPort   = (int)($ini['daemon']['listen_port_tcp'] ?? 514);
$resolveHostnames = ($ini['daemon']['resolve_hostnames'] ?? '1') === '1';
$dedupEnabled     = ($ini['daemon']['dedup_enabled']     ?? '1') === '1';

$retDays              = (int)($ini['housekeeping']['retention_days']                       ?? 90);
$retAckedDays         = (int)($ini['housekeeping']['retention_acknowledged_days']           ?? 30);
$autoAckHours         = (int)($ini['housekeeping']['auto_ack_hours']                        ?? 0);
$incRetDays           = (int)($ini['housekeeping']['incident_retention_days']               ?? 180);
$incRetAckedDays      = (int)($ini['housekeeping']['incident_retention_acknowledged_days']  ?? 90);
$incAutoAckHours      = (int)($ini['housekeeping']['incident_auto_ack_hours']               ?? 0);

// Per-severity retention: "Nh" = N hours, "Nd" = N days, "0" = disabled
$sevRetention = [];
for ($s = 0; $s <= 7; $s++) {
    $raw = trim((string)($ini['housekeeping']["sev_retention_{$s}"] ?? '0'));
    if (preg_match('/^(\d+)(h|d)$/', $raw, $m) && (int)$m[1] > 0) {
        $sevRetention[$s] = (int)$m[1] * ($m[2] === 'd' ? 86400 : 3600);
    }
}

// Spool config (read now — SpoolManager must init BEFORE privilege drop to mkdir as root)
$spoolType = $ini['spool']['type'] ?? 'none';

// Drop privileges
$runUser  = $ini['daemon']['user']  ?? null;
$runGroup = $ini['daemon']['group'] ?? null;

$filterReloadInterval = (int)($ini['daemon']['filter_reload_interval'] ?? 60);
$corrTickInterval     = (int)($ini['correlation']['tick_interval']    ?? 10);

[$pdo, $isPg] = build_pdo($ini['database'] ?? []);
$writer = new SyslogWriter($pdo, $isPg, $dedupEnabled);
$filterRules = load_filter_rules($pdo);

$notifApi = new IcingaNotificationsApi($ini['notifications'] ?? []);
if ($notifApi->isEnabled()) {
    daemon_log('INFO', 'Icinga Notifications configured (' . ($ini['notifications']['url'] ?? '') . ')');
}

$notifIncidentApi = new IcingaNotificationsApi($ini['notifications_incident'] ?? []);
if ($notifIncidentApi->isEnabled()) {
    daemon_log('INFO', 'Icinga Notifications (incidents) configured (' . ($ini['notifications_incident']['url'] ?? '') . ')');
}

$notifRules = load_notif_rules($pdo);
$filterReloadAt = time() + $filterReloadInterval;

daemon_log('INFO', "Loaded " . count($filterRules) . " filter rules");

$corrEngine   = new CorrelationEngine($pdo, $isPg, $notifApi, $notifIncidentApi);
$corrNextTick = time() + $corrTickInterval;

// Initialize external source pollers
// Section naming: [elasticsearch] or [elasticsearch_NAME], [graylog] or [graylog_NAME]
$pollers        = [];
$pollerNextAt   = [];
$pollerConfigs  = [];
$pollerStateDir = $ini['spool']['dir'] ?? '/var/spool/icinga-syslog';
foreach ((array)$ini as $_pSec => $_pCfg) {
    $_pCfg = (array)$_pCfg;
    if (!preg_match(
        '/^(elasticsearch|graylog|splunk|qradar|logrhythm|sentinel|trellix|opsanio|generic|wazuh)(?:_([a-z0-9_-]+))?$/i',
        (string)$_pSec, $_pm
    )) continue;
    $_pType = strtolower($_pm[1]);
    $_pInst = (isset($_pm[2]) && $_pm[2] !== '') ? $_pm[2] : 'default';
    if (empty($_pCfg['enabled']) || $_pCfg['enabled'] !== '1') continue;
    $_pKey = "{$_pType}_{$_pInst}";
    $pollers[$_pKey] = match($_pType) {
        'elasticsearch' => new ElasticsearchPoller($_pKey, $_pCfg, $pollerStateDir),
        'graylog'       => new GraylogPoller($_pKey, $_pCfg, $pollerStateDir),
        'splunk'        => new SplunkPoller($_pKey, $_pCfg, $pollerStateDir),
        'qradar'        => new QRadarPoller($_pKey, $_pCfg, $pollerStateDir),
        'logrhythm'     => new LogRhythmPoller($_pKey, $_pCfg, $pollerStateDir),
        'sentinel'      => new SentinelPoller($_pKey, $_pCfg, $pollerStateDir),
        'trellix'       => new TrellixPoller($_pKey, $_pCfg, $pollerStateDir),
        'opsanio'       => new OpsanioPoller($_pKey, $_pCfg, $pollerStateDir),
        'generic'       => new GenericHttpPoller($_pKey, $_pCfg, $pollerStateDir),
        'wazuh'         => new WazuhPoller($_pKey, $_pCfg, $pollerStateDir),
    };
    $pollerConfigs[$_pKey] = $_pCfg;
    $pollerNextAt[$_pKey]  = time() + (int)($_pCfg['poll_interval'] ?? 30);
    daemon_log('INFO', "External poller configured: {$_pKey}");
}
unset($_pSec, $_pCfg, $_pm, $_pType, $_pInst, $_pKey);

// Init spool BEFORE privilege drop so SpoolManager can mkdir as root
$spool = null;
if ($spoolType !== 'none') {
    $spool = new SpoolManager($spoolType, $ini);
    if ($spool->getType() === 'none') {
        $spool = null;
        daemon_log('WARNING', 'Spool init failed — using direct writes');
    } else {
        daemon_log('INFO', 'Spool active: ' . $spool->getType());
    }
}

// Bind UDP socket
$udpSock = @socket_create(AF_INET, SOCK_DGRAM, SOL_UDP);
if ($udpSock === false) {
    daemon_log('ERROR', 'socket_create UDP failed: ' . socket_strerror(socket_last_error()));
    exit(1);
}
socket_set_option($udpSock, SOL_SOCKET, SO_REUSEADDR, 1);
if (!@socket_bind($udpSock, $listenIp, $udpPort)) {
    daemon_log('ERROR', "socket_bind UDP {$listenIp}:{$udpPort} failed: " . socket_strerror(socket_last_error($udpSock)));
    exit(1);
}
socket_set_nonblock($udpSock);
daemon_log('INFO', "Listening for syslog on UDP {$listenIp}:{$udpPort}");

// Bind TCP socket
$tcpSock = @socket_create(AF_INET, SOCK_STREAM, SOL_TCP);
if ($tcpSock !== false) {
    socket_set_option($tcpSock, SOL_SOCKET, SO_REUSEADDR, 1);
    if (@socket_bind($tcpSock, $listenIp, $tcpPort) && @socket_listen($tcpSock, 32)) {
        socket_set_nonblock($tcpSock);
        daemon_log('INFO', "Listening for syslog on TCP {$listenIp}:{$tcpPort}");
    } else {
        daemon_log('WARNING', "TCP bind {$listenIp}:{$tcpPort} failed: " . socket_strerror(socket_last_error($tcpSock)));
        socket_close($tcpSock);
        $tcpSock = false;
    }
}

// Drop privileges
if ($runGroup && function_exists('posix_getgrnam')) {
    $gi = posix_getgrnam($runGroup);
    if ($gi && posix_getegid() === 0) posix_setgid($gi['gid']);
}
if ($runUser && function_exists('posix_getpwnam')) {
    $ui = posix_getpwnam($runUser);
    if ($ui && posix_geteuid() === 0) posix_setuid($ui['uid']);
    daemon_log('INFO', "Dropped privileges to {$runUser}");
}

daemon_log('INFO', 'Daemon started (PID ' . getmypid() . ')');

$tcpClients    = [];
$hkInterval    = 3600;
$hkNextAt      = time() + $hkInterval;
$notifInterval = 300;
$notifNextAt   = time() + $notifInterval;
$ackCheckInterval = 5;
$ackCheckNextAt   = time() + $ackCheckInterval;
$lastAckTs        = date('Y-m-d H:i:s');

// Main loop
while (true) {
    $now = time();

    // Reload filter + notif rules + correlation rules
    if ($now >= $filterReloadAt) {
        $filterRules    = load_filter_rules($pdo);
        $notifRules     = load_notif_rules($pdo);
        $filterReloadAt = $now + $filterReloadInterval;
        $corrEngine->maybeReload($filterReloadInterval);
    }

    // Correlation engine tick (prune stale cooldowns)
    if ($now >= $corrNextTick) {
        $corrEngine->tick();
        $corrNextTick = $now + $corrTickInterval;
    }

    // Housekeeping
    if ($now >= $hkNextAt) {
        $writer->housekeeping($retDays, $retAckedDays, $autoAckHours, $incRetDays, $incRetAckedDays, $incAutoAckHours, $sevRetention);
        $hkNextAt = $now + $hkInterval;
    }

    // Icinga Notifications push (all notif-enabled monitor rules, every 5 min)
    if ($now >= $notifNextAt) {
        push_all_notif_rules($pdo, $notifApi);
        $notifNextAt = $now + $notifInterval;
    }

    // Close icinga-notifications incidents for newly-acknowledged messages (every 5 s)
    if ($now >= $ackCheckNextAt) {
        close_acked_notif_events($pdo, $notifRules, $notifApi, $lastAckTs);
        $ackCheckNextAt = $now + $ackCheckInterval;
    }

    // Drain spool batch before waiting for new messages
    if ($spool !== null) {
        foreach ($spool->drainBatch(100) as $spoolMsg) {
            $trigId = $writer->write($spoolMsg);
            $corrEngine->evaluate($spoolMsg, $writer, $trigId);
            notif_check_msg($spoolMsg, $notifRules, $notifApi);
        }
    }

    // External source pollers (Elasticsearch, Graylog, …)
    foreach ($pollers as $_pKey => $_poller) {
        if ($now < $pollerNextAt[$_pKey]) continue;
        $pollerNextAt[$_pKey] = $now + (int)($pollerConfigs[$_pKey]['poll_interval'] ?? 30);
        try {
            $_polled = $_poller->fetch();
            foreach ($_polled as $_pmsg) {
                $_pmsg['poller'] = $_pKey;
                detect_and_enrich($_pmsg);
                if (!apply_filter_rules($_pmsg, $filterRules)) continue;
                if ($spool !== null && $spool->spool($_pmsg)) {
                    // queued in Redis/file spool; drainBatch will process
                } else {
                    $_ptrigId = $writer->write($_pmsg);
                    $corrEngine->evaluate($_pmsg, $writer, $_ptrigId);
                    notif_check_msg($_pmsg, $notifRules, $notifApi);
                }
            }
            if (!empty($_polled)) {
                daemon_log('INFO', "Poller {$_pKey}: ingested " . count($_polled) . " messages");
            }
        } catch (\Throwable $_pe) {
            daemon_log('WARNING', "Poller {$_pKey} error: " . $_pe->getMessage());
        }
    }

    $read = [$udpSock];
    if ($tcpSock !== false) $read[] = $tcpSock;
    foreach ($tcpClients as $cl) $read[] = $cl;

    $write = $except = null;
    $n = @socket_select($read, $write, $except, 0, 200000);
    if ($n === false || $n === 0) continue;

    foreach ($read as $sock) {
        // New TCP connection
        if ($tcpSock !== false && $sock === $tcpSock) {
            $client = @socket_accept($tcpSock);
            if ($client !== false) {
                socket_set_nonblock($client);
                $tcpClients[] = $client;
            }
            continue;
        }

        // UDP packet
        if ($sock === $udpSock) {
            $buf = '';
            $from = '';
            $port = 0;
            $len = @socket_recvfrom($udpSock, $buf, 65535, 0, $from, $port);
            if ($len === false || $len === 0) continue;
            $lines = explode("\n", $buf);
            foreach ($lines as $line) {
                $line = trim($line);
                if ($line === '') continue;
                $msg = parse_syslog($line, $from);
                if ($msg === null) continue;
                if ($resolveHostnames && $msg['host_name'] === null) {
                    $r = @gethostbyaddr($from);
                    if ($r !== false && $r !== $from) $msg['host_name'] = $r;
                }
                $msg['tags'] = [];
                detect_and_enrich($msg);
                if (!apply_filter_rules($msg, $filterRules)) {
                    daemon_log('DEBUG', "Dropped: {$from} " . ($msg['program'] ?? ''));
                    continue;
                }
                if ($spool !== null && $spool->spool($msg)) {
                    // spooled; will be drained below
                } else {
                    $trigId = $writer->write($msg);
                    $corrEngine->evaluate($msg, $writer, $trigId);
                    notif_check_msg($msg, $notifRules, $notifApi);
                }
            }
            continue;
        }

        // TCP client data
        $buf = '';
        $chunk = @socket_read($sock, 65535, PHP_NORMAL_READ);
        if ($chunk === false || $chunk === '') {
            @socket_close($sock);
            $tcpClients = array_values(array_filter($tcpClients, fn($c) => $c !== $sock));
            continue;
        }
        $lines = explode("\n", $chunk);
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '') continue;
            @socket_getpeername($sock, $from);
            $msg = parse_syslog($line, $from ?? '');
            if ($msg === null) continue;
            if ($resolveHostnames && $msg['host_name'] === null && !empty($from)) {
                $r = @gethostbyaddr($from);
                if ($r !== false && $r !== $from) $msg['host_name'] = $r;
            }
            $msg['tags'] = [];
            detect_and_enrich($msg);
            if (!apply_filter_rules($msg, $filterRules)) continue;
            if ($spool !== null && $spool->spool($msg)) {
                // spooled; will be drained below
            } else {
                $trigId = $writer->write($msg);
                $corrEngine->evaluate($msg, $writer, $trigId);
                notif_check_msg($msg, $notifRules, $notifApi);
            }
        }
    }
}
