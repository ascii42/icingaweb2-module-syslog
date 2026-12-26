<?php

namespace Icinga\Module\Syslog\Clicommands;

use Icinga\Application\Config;
use Icinga\Cli\Command;

/**
 * Check syslog monitoring rules, hosts, incidents, and satellite health.
 *
 * Usage:
 *   icingacli syslog check host      --host 192.168.1.1
 *   icingacli syslog check rule      --id 1
 *   icingacli syslog check rule      --name "Production Servers"
 *   icingacli syslog check incident  --id 1
 *   icingacli syslog check satellite --satellite sat-01
 *
 * Passive submission (all check commands):
 *   --passive           Submit result to Icinga2 API AND output to stdout
 *   --passive-only      Submit result to Icinga2 API only; exit 0 (use from cron)
 *   --passive-host      Icinga2 host object name (required for passive)
 *   --passive-service   Icinga2 service object name (required for service check)
 */
class CheckCommand extends Command
{
    private int  $_passiveExitCode = 0;
    private bool $_passive         = false;
    private bool $_passiveOnly     = false;

    /**
     * Check all syslog messages from a specific host directly.
     *
     * USAGE
     *
     *   icingacli syslog check host --host HOST [OPTIONS]
     *
     * OPTIONS
     *
     *   --host            IP, hostname, or FQDN to check (required)
     *   --hours           Lookback window in hours (default: 2)
     *   --severity        Minimum severity: debug|info|notice|warning|error|critical|alert|emergency (default: warning)
     *   --program         Only count messages from this program (syslog program field)
     *   --unacked         Only count unacknowledged messages: 0|1 (default: 1)
     *   --include-acked   Include acknowledged messages (overrides --unacked)
     *   --short           One-line summary output
     *   --all             Show all severities (overrides --severity)
     *   --last-only       Show only the most recently received message; exit code based on that alone
     *   --reset-on-ok     If the most recent message is OK-level (debug/info/notice), return OK
     *   --passive         Also submit result to Icinga2 API
     *   --passive-only    Submit to Icinga2 API only; exit 0
     *   --passive-host    Icinga2 host object name
     *   --passive-service Icinga2 service object name
     */
    public function hostAction(): void
    {
        $this->_initPassive();
        $host         = $this->params->getRequired('host');
        $hours        = (int)$this->params->get('hours',    2);
        $unacked      = (bool)(int)$this->params->get('unacked', 1);
        $includeAcked = $this->params->get('include-acked') !== null;
        $programFilter = (string)($this->params->get('program', '') ?? '');
        $short        = $this->params->get('short') !== null;
        $all          = $this->params->get('all') !== null;
        $lastOnly     = $this->params->get('last-only') !== null;
        $resetOnOk    = $this->params->get('reset-on-ok') !== null;
        $minSev       = $all ? 'debug' : $this->params->get('severity', 'warning');

        if ($includeAcked) $unacked = false;

        $pdo  = $this->_buildPdo();
        $snum = $this->_sevOrder();
        $minN = $snum[$minSev] ?? 3;

        $since     = date('Y-m-d H:i:s', time() - $hours * 3600);
        $shortHost = strpos($host, '.') !== false ? strstr($host, '.', true) : $host;

        $where  = ' AND (host_address = ? OR host_name = ? OR host_name = ?)';
        $params = [$since, $host, $host, $shortHost];

        if ($programFilter !== '') {
            $where   .= ' AND program = ?';
            $params[] = $programFilter;
        }

        $baseQ = 'SELECT severity, program, message, received_at FROM syslog_message WHERE received_at >= ?';
        if ($unacked) $baseQ .= ' AND acknowledged = 0';
        $baseQ .= $where;

        if ($lastOnly || $resetOnOk) {
            $lStmt = $pdo->prepare($baseQ . ' ORDER BY received_at DESC LIMIT 1');
            $lStmt->execute($params);
            $last = $lStmt->fetch() ?: null;
        } else {
            $last = null;
        }

        $stmt = $pdo->prepare($baseQ . ' ORDER BY received_at DESC');
        $stmt->execute($params);
        $rows = $stmt->fetchAll();

        $counts  = $this->_zeroCounts();
        $matched = [];
        foreach ($rows as $row) {
            $sev = $row['severity'] ?? 'info';
            if (is_int($sev)) $sev = $this->_numToSev($sev);
            $n = $snum[$sev] ?? 1;
            if ($n < $minN) continue;
            $counts[$sev] = ($counts[$sev] ?? 0) + 1;
            $matched[] = ['sev' => $sev, 'sevNum' => $n, 'msg' => $row['message'] ?? '', 'time' => substr($row['received_at'] ?? '', 0, 19)];
        }

        $window = "last {$hours}h" . ($unacked ? ', unacked' : '');
        $perfdata = $this->_perfdata($counts, count($matched));

        if ($lastOnly) {
            if ($last === null) { echo "[OK] No messages found ({$window}) | {$perfdata}\n"; $this->_doExit(0); }
            $sev = $last['severity'] ?? 'info';
            if (is_int($sev)) $sev = $this->_numToSev($sev);
            [$label, $ec] = $this->_sevToState($sev);
            echo $this->_fmt($label, $last['message'] ?? '', substr($last['received_at'] ?? '', 0, 19), $perfdata) . "\n";
            $this->_doExit($ec);
        }

        if ($resetOnOk && $last !== null) {
            $sev = $last['severity'] ?? 'info';
            if (is_int($sev)) $sev = $this->_numToSev($sev);
            [, $lec] = $this->_sevToState($sev);
            if ($lec === 0) {
                echo $this->_fmt('OK', $last['message'] ?? '', substr($last['received_at'] ?? '', 0, 19), $perfdata) . "\n";
                $this->_doExit(0);
            }
        }

        $this->_outputResult($counts, $matched, count($matched), $window, $perfdata, $short, $host);
    }

    /**
     * Check a monitor rule and output an Icinga-compatible result.
     *
     * USAGE
     *
     *   icingacli syslog check rule --id ID
     *   icingacli syslog check rule --name NAME
     *
     * OPTIONS
     *
     *   --id              Monitor rule ID from syslog_monitor table
     *   --name            Monitor rule name (alternative to --id)
     *   --include-acked   Include acknowledged messages (overrides rule's only_unacked setting)
     *   --passive         Also submit result to Icinga2 API
     *   --passive-only    Submit to Icinga2 API only; exit 0
     *   --passive-host    Icinga2 host object name
     *   --passive-service Icinga2 service object name
     */
    public function ruleAction(): void
    {
        $this->_initPassive();
        $pdo          = $this->_buildPdo();
        $id           = $this->params->get('id');
        $ruleName     = $this->params->get('name');
        $includeAcked = $this->params->get('include-acked') !== null;

        if ($id !== null) {
            $stmt = $pdo->prepare('SELECT * FROM syslog_monitor WHERE id = ?');
            $stmt->execute([(int)$id]);
        } elseif ($ruleName !== null) {
            $stmt = $pdo->prepare('SELECT * FROM syslog_monitor WHERE name = ?');
            $stmt->execute([$ruleName]);
        } else {
            echo "[UNKNOWN] Specify --id or --name\n";
            $this->_doExit(3);
        }

        $rule = $stmt->fetch();
        if (!$rule) { echo "[UNKNOWN] Monitor rule not found\n"; $this->_doExit(3); }
        if (!$rule['enabled']) { echo "[UNKNOWN] Monitor rule is disabled\n"; $this->_doExit(3); }

        $patterns = is_string($rule['host_patterns'])
            ? (json_decode($rule['host_patterns'], true) ?? [])
            : (array)$rule['host_patterns'];
        $programFilter = $rule['program_filter'] ?: null;
        $minSev        = $rule['min_severity'] ?? 'warning';
        $hours         = (int)($rule['lookback_hours'] ?? 2);
        $onlyUnacked   = (bool)(int)($rule['only_unacked'] ?? 1);
        $label         = $rule['name'];

        if ($includeAcked) $onlyUnacked = false;
        if (empty($patterns)) { echo "[UNKNOWN] No host patterns defined in rule\n"; $this->_doExit(3); }

        $snum = $this->_sevOrder();
        $minN = $snum[$minSev] ?? 3;
        $since = date('Y-m-d H:i:s', time() - $hours * 3600);

        $conditions = is_string($rule['conditions'] ?? null)
            ? (json_decode($rule['conditions'], true) ?? [])
            : (array)($rule['conditions'] ?? []);

        $sql = 'SELECT host_address, host_name, severity, program, message, facility, received_at FROM syslog_message WHERE received_at >= ?';
        $params = [$since];
        if ($onlyUnacked) $sql .= ' AND acknowledged = 0';
        if ($programFilter !== null) { $sql .= ' AND program = ?'; $params[] = $programFilter; }

        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        $rows = $stmt->fetchAll();

        $counts  = $this->_zeroCounts();
        $matched = [];
        $total   = 0;

        foreach ($rows as $row) {
            $sev = $row['severity'] ?? 'info';
            if (is_int($sev)) $sev = $this->_numToSev($sev);
            $n = $snum[$sev] ?? 1;
            if ($n < $minN) continue;

            $addr = $row['host_address'] ?? '';
            $name = $row['host_name'] ?? '';
            $hit  = false;
            foreach ($patterns as $pat) {
                if ($this->_match($pat, $addr) || ($name && $this->_match($pat, $name))) { $hit = true; break; }
            }
            if (!$hit) continue;

            if (!empty($conditions) && !$this->_matchConditions($conditions, $row)) continue;

            $total++;
            $counts[$sev] = ($counts[$sev] ?? 0) + 1;
            $matched[] = ['sev' => $sev, 'sevNum' => $n, 'msg' => $row['message'] ?? '', 'time' => substr($row['received_at'] ?? '', 0, 19)];
        }

        $window   = "last {$hours}h" . ($onlyUnacked ? ', unacked' : '');
        $perfdata = $this->_perfdata($counts, $total);

        $this->_outputResult($counts, $matched, $total, $window, $perfdata, false, $label);
    }

    /**
     * Check open (unacknowledged) incidents for a correlation rule or a host.
     *
     * USAGE
     *
     *   icingacli syslog check incident --id RULE_ID
     *   icingacli syslog check incident --host HOST
     *
     * OPTIONS
     *
     *   --id              Correlation rule ID from syslog_correlation_rule table
     *   --host            Host IP or hostname — reports all open incidents for that host
     *   --warn            Warn threshold: number of open incidents (default: 1)
     *   --crit            Critical threshold: number of open incidents (default: 3)
     *   --passive         Also submit result to Icinga2 API
     *   --passive-only    Submit to Icinga2 API only; exit 0
     *   --passive-host    Icinga2 host object name
     *   --passive-service Icinga2 service object name
     */
    public function incidentAction(): void
    {
        $this->_initPassive();
        $pdo  = $this->_buildPdo();
        $id   = $this->params->get('id');
        $host = $this->params->get('host');
        $warn = (int)$this->params->get('warn', 1);
        $crit = (int)$this->params->get('crit', 3);

        if ($host !== null) {
            // Per-host mode: show all open incidents for this host across all rules
            $eStmt = $pdo->prepare(
                'SELECT e.rule_name, e.corr_type, e.event_count, e.fired_at, e.severity
                   FROM syslog_correlation_event e
                  WHERE e.source_host = ? AND e.acknowledged = 0 AND e.delete_pending = 0
                  ORDER BY e.fired_at DESC'
            );
            $eStmt->execute([$host]);
            $events = $eStmt->fetchAll();
            $open   = count($events);

            $perfdata = "incidents_open={$open};{$warn};{$crit}";
            $label    = $host;

            if ($open >= $crit) {
                $rules = implode(', ', array_slice(array_unique(array_column($events, 'rule_name')), 0, 3));
                echo "[CRITICAL] {$label}: {$open} open incident(s) (rules: {$rules}) | {$perfdata}\n";
                foreach (array_slice($events, 0, 5) as $ev) {
                    echo " - [{$ev['rule_name']}] {$ev['event_count']}× " . substr($ev['fired_at'], 0, 16) . "\n";
                }
                $this->_doExit(2);
            }
            if ($open >= $warn) {
                $rules = implode(', ', array_slice(array_unique(array_column($events, 'rule_name')), 0, 3));
                echo "[WARNING] {$label}: {$open} open incident(s) (rules: {$rules}) | {$perfdata}\n";
                foreach (array_slice($events, 0, 3) as $ev) {
                    echo " - [{$ev['rule_name']}] {$ev['event_count']}× " . substr($ev['fired_at'], 0, 16) . "\n";
                }
                $this->_doExit(1);
            }
            echo "[OK] {$label}: no open incidents | {$perfdata}\n";
            $this->_doExit(0);
        }

        if ($id === null) {
            echo "[UNKNOWN] Specify --id RULE_ID or --host HOST\n";
            $this->_doExit(3);
        }
        $id = (int)$id;

        $rStmt = $pdo->prepare('SELECT * FROM syslog_correlation_rule WHERE id = ?');
        $rStmt->execute([$id]);
        $rule = $rStmt->fetch();

        if (!$rule) { echo "[UNKNOWN] Correlation rule {$id} not found\n"; $this->_doExit(3); }
        if (!$rule['enabled']) { echo "[UNKNOWN] Correlation rule is disabled\n"; $this->_doExit(3); }

        $eStmt = $pdo->prepare(
            'SELECT source_host, event_count, fired_at FROM syslog_correlation_event'
            . ' WHERE rule_id = ? AND acknowledged = 0 AND delete_pending = 0 ORDER BY fired_at DESC'
        );
        $eStmt->execute([$id]);
        $events = $eStmt->fetchAll();
        $open   = count($events);

        $perfdata = "incidents_open={$open};{$warn};{$crit}";
        $ruleName = $rule['name'];

        if ($open >= $crit) {
            $hosts = implode(', ', array_slice(array_column($events, 'source_host'), 0, 3));
            echo "[CRITICAL] \"{$ruleName}\": {$open} open incident(s) (hosts: {$hosts}) | {$perfdata}\n";
            $this->_doExit(2);
        }
        if ($open >= $warn) {
            $hosts = implode(', ', array_slice(array_column($events, 'source_host'), 0, 3));
            echo "[WARNING] \"{$ruleName}\": {$open} open incident(s) (hosts: {$hosts}) | {$perfdata}\n";
            $this->_doExit(1);
        }
        echo "[OK] \"{$ruleName}\": no open incidents | {$perfdata}\n";
        $this->_doExit(0);
    }

    // -------------------------------------------------------------------------
    // Shared output helpers
    // -------------------------------------------------------------------------

    /**
     * Check a satellite forwarder's heartbeat beacon status.
     *
     * USAGE
     *
     *   icingacli syslog check satellite --satellite ID [OPTIONS]
     *
     * OPTIONS
     *
     *   --satellite       Satellite ID as configured in SATELLITE_ID (required)
     *   --warn-minutes    Warn if no beacon received within N minutes (default: 10)
     *   --crit-minutes    Critical if no beacon received within N minutes (default: 60)
     *   --passive         Also submit result to Icinga2 API
     *   --passive-only    Submit to Icinga2 API only; exit 0
     *   --passive-host    Icinga2 host object name
     *   --passive-service Icinga2 service object name
     */
    public function satelliteAction(): void
    {
        $this->_initPassive();
        $satId    = $this->params->getRequired('satellite');
        $warnMins = (int)$this->params->get('warn-minutes', 10);
        $critMins = (int)$this->params->get('crit-minutes', 60);

        $pdo  = $this->_buildPdo();
        $stmt = $pdo->prepare('SELECT * FROM syslog_satellite WHERE satellite_id = ?');
        $stmt->execute([$satId]);
        $sat = $stmt->fetch();

        if (!$sat) {
            echo "[UNKNOWN] Satellite '{$satId}' not found in database\n";
            $this->_doExit(3);
        }

        $lastBeacon = $sat['last_beacon_at'] ?? null;
        $msgCount   = (int)($sat['message_count'] ?? 0);
        $displayName = $sat['display_name'] ? " ({$sat['display_name']})" : '';

        if (empty($lastBeacon)) {
            echo "[UNKNOWN] Satellite '{$satId}'{$displayName} — no beacon received yet | messages={$msgCount}\n";
            $this->_doExit(3);
        }

        $age  = max(0, time() - (int) strtotime($lastBeacon));
        $mins = round($age / 60);
        $ago  = $age < 60 ? "{$age}s ago" : ($age < 3600 ? "{$mins}min ago" : round($age / 3600) . 'h ago');
        $perf = "age_seconds={$age};".($warnMins*60).";".($critMins*60)." messages={$msgCount}";

        if ($age > $critMins * 60) {
            echo "[CRITICAL] Satellite '{$satId}'{$displayName} — no beacon for {$ago} | {$perf}\n";
            $this->_doExit(2);
        }
        if ($age > $warnMins * 60) {
            echo "[WARNING] Satellite '{$satId}'{$displayName} — no beacon for {$ago} | {$perf}\n";
            $this->_doExit(1);
        }
        echo "[OK] Satellite '{$satId}'{$displayName} — beacon {$ago}, {$msgCount} messages | {$perf}\n";
        $this->_doExit(0);
    }

    private function _outputResult(
        array  $counts,
        array  $matched,
        int    $total,
        string $window,
        string $perfdata,
        bool   $short,
        string $label
    ): void {
        $critCount = ($counts['critical'] ?? 0) + ($counts['alert'] ?? 0) + ($counts['emergency'] ?? 0) + ($counts['error'] ?? 0);
        $warnCount = $counts['warning'] ?? 0;
        $unknCount = $counts['unknown'] ?? 0;

        if ($total === 0 || ($critCount + $warnCount + $unknCount + ($counts['notice'] ?? 0) + ($counts['info'] ?? 0) + ($counts['debug'] ?? 0)) === 0) {
            echo "[OK] No messages found ({$window}) | {$perfdata}\n";
            $this->_doExit(0);
        }

        if ($critCount > 0)      { $overall = 'CRITICAL'; $ec = 2; }
        elseif ($warnCount > 0)  { $overall = 'WARNING';  $ec = 1; }
        elseif ($unknCount > 0)  { $overall = 'UNKNOWN';  $ec = 3; }
        else                     { $overall = 'OK';       $ec = 0; }

        if ($short || $total === 0) {
            $sum = $critCount > 0
                ? "{$critCount} critical message(s)"
                : ($warnCount > 0 ? "{$warnCount} warning message(s)" : "{$total} info message(s)");
            echo "[{$overall}] \"{$label}\": {$sum} ({$window}) | {$perfdata}\n";
            $this->_doExit($ec);
        }

        usort($matched, fn($a, $b) => $b['sevNum'] <=> $a['sevNum']);
        $first = true;
        foreach ($matched as $m) {
            [$sl] = $this->_sevToState($m['sev']);
            $pd   = $first ? $perfdata : '';
            echo $this->_fmt($sl, $m['msg'], $m['time'], $pd) . "\n";
            $first = false;
        }
        $this->_doExit($ec);
    }

    // -------------------------------------------------------------------------
    // Passive check support
    // -------------------------------------------------------------------------

    private function _initPassive(): void
    {
        $this->_passive     = $this->params->get('passive')      !== null;
        $this->_passiveOnly = $this->params->get('passive-only') !== null;
        if (!$this->_passive && !$this->_passiveOnly) return;

        ob_start();
        $self = $this;
        register_shutdown_function(static function () use ($self) {
            $output = ob_get_clean() ?? '';
            if (!$self->_passiveOnly) echo $output;
            $self->_submitPassive(rtrim($output), $self->_passiveExitCode);
        });
    }

    private function _doExit(int $code): never
    {
        $this->_passiveExitCode = $code;
        exit($this->_passiveOnly ? 0 : $code);
    }

    private function _submitPassive(string $output, int $exitCode): void
    {
        $cfg  = Config::module('syslog')->getSection('icinga2api');
        $url  = rtrim((string)($this->params->get('icinga2-url')  ?? $cfg->get('url',      'https://localhost:5665')), '/');
        $user = (string)($this->params->get('icinga2-user')  ?? $cfg->get('username', ''));
        $pass = (string)($this->params->get('icinga2-pass')  ?? $cfg->get('password', ''));
        $ssl  = (bool)(int)$cfg->get('verify_ssl', '0');

        $passiveHost    = (string)($this->params->get('passive-host',    '') ?? '');
        $passiveService = (string)($this->params->get('passive-service', '') ?? '');

        if ($passiveHost === '' || $user === '') {
            fwrite(STDERR, "syslog: passive submission skipped — --passive-host and [icinga2api] username required\n");
            return;
        }

        $filter = $passiveService !== ''
            ? "host.name==\"{$passiveHost}\" && service.name==\"{$passiveService}\""
            : "host.name==\"{$passiveHost}\"";
        $type = $passiveService !== '' ? 'Service' : 'Host';

        $body = json_encode([
            'type'          => $type,
            'filter'        => $filter,
            'exit_status'   => $exitCode,
            'plugin_output' => $output,
            'check_source'  => 'syslog',
        ]);

        $ctx = stream_context_create([
            'http' => [
                'method'        => 'POST',
                'header'        => implode("\r\n", [
                    'Authorization: Basic ' . base64_encode("{$user}:{$pass}"),
                    'Accept: application/json',
                    'Content-Type: application/json',
                    'Content-Length: ' . strlen($body),
                ]),
                'content'       => $body,
                'ignore_errors' => true,
                'timeout'       => 5,
            ],
            'ssl'  => [
                'verify_peer'      => $ssl,
                'verify_peer_name' => $ssl,
            ],
        ]);

        $result = @file_get_contents("{$url}/v1/actions/process-check-result", false, $ctx);
        if ($result === false) {
            fwrite(STDERR, "syslog: passive submission to {$url} failed\n");
        }
    }

    // -------------------------------------------------------------------------
    // Shared helpers
    // -------------------------------------------------------------------------

    private function _sevOrder(): array
    {
        return [
            'debug' => 0, 'info' => 1, 'notice' => 2,
            'warning' => 3, 'error' => 4,
            'critical' => 5, 'alert' => 6, 'emergency' => 7,
            'unknown' => 8,
        ];
    }

    private function _numToSev(int $n): string
    {
        return ['emergency','alert','critical','error','warning','notice','info','debug'][$n] ?? 'unknown';
    }

    private function _zeroCounts(): array
    {
        return ['emergency' => 0, 'alert' => 0, 'critical' => 0, 'error' => 0,
                'warning' => 0, 'notice' => 0, 'info' => 0, 'debug' => 0, 'unknown' => 0];
    }

    private function _sevToState(string $sev): array
    {
        return match ($sev) {
            'debug', 'info', 'notice' => ['OK', 0],
            'warning'                 => ['WARNING', 1],
            'error', 'critical', 'alert', 'emergency' => ['CRITICAL', 2],
            default => ['UNKNOWN', 3],
        };
    }

    private function _perfdata(array $counts, int $total): string
    {
        $crit = ($counts['critical'] ?? 0) + ($counts['alert'] ?? 0) + ($counts['emergency'] ?? 0) + ($counts['error'] ?? 0);
        return sprintf(
            'messages_critical=%d messages_warning=%d messages_info=%d messages_total=%d',
            $crit,
            $counts['warning'] ?? 0,
            ($counts['info'] ?? 0) + ($counts['notice'] ?? 0) + ($counts['debug'] ?? 0),
            $total
        );
    }

    private function _fmt(string $label, string $msg, string $received, string $perfdata): string
    {
        $msg   = rtrim(preg_replace('/[ \t]*\n[ \t]*\n[ \t]*/u', "\n", $msg));
        $lines = explode("\n", $msg);
        $first = rtrim(array_shift($lines));
        $pd    = $perfdata !== '' ? " | {$perfdata}" : '';
        $ts    = $received !== '' ? " (Received: {$received})" : '';
        $out   = "[{$label}] {$first}{$ts}{$pd}";
        foreach ($lines as $l) {
            $l = rtrim($l);
            if ($l !== '') $out .= "\n{$l}";
        }
        return $out;
    }

    private function _matchConditions(array $conditions, array $row): bool
    {
        $isGrouped = !empty($conditions) && is_array($conditions[0]) && !array_key_exists('field', $conditions[0]);
        $groups    = $isGrouped ? $conditions : [$conditions];

        foreach ($groups as $group) {
            $groupOk = true;
            foreach ($group as $cond) {
                $field = $cond['field'] ?? '';
                $op    = $cond['operator'] ?? 'eq';
                $val   = (string)($cond['value'] ?? '');
                $actual = match ($field) {
                    'host_address' => (string)($row['host_address'] ?? ''),
                    'host_name'    => (string)($row['host_name'] ?? ''),
                    'program'      => (string)($row['program'] ?? ''),
                    'message'      => (string)($row['message'] ?? ''),
                    'severity'     => (string)($row['severity'] ?? ''),
                    'facility'     => (string)($row['facility'] ?? ''),
                    default        => '',
                };
                $ok = match ($op) {
                    'eq'         => $actual === $val,
                    'ne'         => $actual !== $val,
                    'contains'   => str_contains($actual, $val),
                    'startswith' => str_starts_with($actual, $val),
                    'endswith'   => str_ends_with($actual, $val),
                    'regex'      => (bool)@preg_match('/' . $val . '/i', $actual),
                    'lt'         => is_numeric($actual) && is_numeric($val) && (float)$actual < (float)$val,
                    'lte'        => is_numeric($actual) && is_numeric($val) && (float)$actual <= (float)$val,
                    'gt'         => is_numeric($actual) && is_numeric($val) && (float)$actual > (float)$val,
                    'gte'        => is_numeric($actual) && is_numeric($val) && (float)$actual >= (float)$val,
                    default      => true,
                };
                if (!$ok) { $groupOk = false; break; }
            }
            if ($groupOk) return true;
        }
        return false;
    }

    private function _match(string $pattern, string $value): bool
    {
        if ($pattern === '' || $value === '') return false;
        if ($pattern === '*') return true;
        if (preg_match('|^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}/24$|', $pattern, $m)) {
            return strncmp($value, $m[1] . '.', strlen($m[1]) + 1) === 0;
        }
        if (preg_match('|^(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}/16$|', $pattern, $m)) {
            return strncmp($value, $m[1] . '.', strlen($m[1]) + 1) === 0;
        }
        if (strpos($pattern, '*') !== false) {
            $regex = '/^' . str_replace(['.', '*'], ['\.', '.*'], preg_quote($pattern, '/')) . '$/';
            return (bool)@preg_match($regex, $value);
        }
        return $value === $pattern;
    }

    private function _buildPdo(): \PDO
    {
        $cfg  = Config::module('syslog');
        $db   = $cfg->getSection('database');
        $type = strtolower($db->get('type', 'mysql'));
        $host = $db->get('host', 'localhost');
        $port = (int)$db->get('port', 3306);
        $name = $db->get('dbname', '');
        $user = $db->get('username', '');
        $pass = $db->get('password', '');

        try {
            $dsn = in_array($type, ['mysql', 'mariadb'], true)
                ? "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4"
                : "pgsql:host={$host};port={$port};dbname={$name}";
            return new \PDO($dsn, $user, $pass, [
                \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            ]);
        } catch (\PDOException $e) {
            echo "[UNKNOWN] DB connection failed: " . $e->getMessage() . "\n";
            $this->_doExit(3);
        }
    }
}
