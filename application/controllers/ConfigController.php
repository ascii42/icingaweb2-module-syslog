<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Application\Config;
use Icinga\Module\Syslog\Controllers\DashboardController;
use Icinga\Web\Controller;
use Icinga\Web\Notification;
use Icinga\Web\Url;

class ConfigController extends Controller
{
    public function init(): void
    {
        $this->assertPermission('config/modules');
    }

    public function indexAction(): void
    {
        $this->redirectNow(Url::fromPath('syslog/config/database'));
    }

    public function databaseAction(): void
    {
        $this->_configTab('database', $this->translate('Database'));
        $cfg = Config::module('syslog');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();
            $cfg->setSection('database', [
                'type'     => trim($post['type']     ?? 'mysql'),
                'host'     => trim($post['host']     ?? 'localhost'),
                'port'     => (int)($post['port']    ?? 3306),
                'dbname'   => trim($post['dbname']   ?? ''),
                'username' => trim($post['username'] ?? ''),
                'password' => $post['password']      ?? '',
            ]);
            $cfg->saveIni();
            $cfg = Config::module('syslog');

            if (!empty($post['test_connection'])) {
                try {
                    $this->_buildPdo($cfg->getSection('database'));
                    Notification::success($this->translate('Configuration saved. Database connection successful.'));
                } catch (\Exception $e) {
                    Notification::error($this->translate('Configuration saved. Connection failed: ') . $e->getMessage());
                }
            } elseif (!empty($post['init_schema'])) {
                try {
                    $pdo    = $this->_buildPdo($cfg->getSection('database'));
                    $result = $this->_initSchema($pdo, $cfg->get('database', 'type', 'mysql'));
                    Notification::success($this->translate('Configuration saved. ') . $result);
                } catch (\Exception $e) {
                    Notification::error($this->translate('Configuration saved. Schema error: ') . $e->getMessage());
                }
            } else {
                Notification::success($this->translate('Database configuration saved.'));
            }

            $this->redirectNow(Url::fromPath('syslog/config/database'));
        }

        $this->view->cfg = $cfg->getSection('database');

        try {
            $dbSec = $cfg->getSection('database');
            if ($dbSec->get('host')) {
                $pdo = $this->_buildPdo($dbSec);
                $this->view->schemaStatus = $this->_checkSchema($pdo);
            } else {
                $this->view->schemaStatus = null;
            }
        } catch (\Throwable $e) {
            $this->view->schemaStatus = null;
        }
    }

    public function daemonAction(): void
    {
        $this->_configTab('daemon', $this->translate('Daemon'));
        $cfg = Config::module('syslog');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();

            if (!empty($post['daemon_start'])) {
                exec('/usr/bin/sudo -n /bin/systemctl start icinga-syslog 2>&1', $out, $rc);
                if ($rc === 0) {
                    Notification::success($this->translate('Daemon started.'));
                } else {
                    Notification::error($this->translate('Failed to start daemon: ') . implode(' ', $out));
                }
                $this->redirectNow(Url::fromPath('syslog/config/daemon'));
                return;
            }
            if (!empty($post['daemon_stop'])) {
                exec('/usr/bin/sudo -n /bin/systemctl stop icinga-syslog 2>&1', $out, $rc);
                if ($rc === 0) {
                    Notification::success($this->translate('Daemon stopped.'));
                } else {
                    Notification::error($this->translate('Failed to stop daemon: ') . implode(' ', $out));
                }
                $this->redirectNow(Url::fromPath('syslog/config/daemon'));
                return;
            }
            if (!empty($post['daemon_restart'])) {
                exec('/usr/bin/sudo -n /bin/systemctl restart icinga-syslog 2>&1', $out, $rc);
                if ($rc === 0) {
                    Notification::success($this->translate('Daemon restarted.'));
                } else {
                    Notification::error($this->translate('Failed to restart daemon: ') . implode(' ', $out));
                }
                $this->redirectNow(Url::fromPath('syslog/config/daemon'));
                return;
            }

            $cfg->setSection('daemon', [
                'listen_address'         => trim($post['listen_address']    ?? '0.0.0.0'),
                'listen_port_udp'        => max(1, min(65535, (int)($post['listen_port_udp'] ?? 514))),
                'listen_port_tcp'        => max(1, min(65535, (int)($post['listen_port_tcp'] ?? 514))),
                'user'                   => trim($post['user']              ?? 'syslog'),
                'group'                  => trim($post['group']             ?? 'syslog'),
                'log_level'              => trim($post['log_level']         ?? 'INFO'),
                'resolve_hostnames'      => empty($post['resolve_hostnames'])  ? '0' : '1',
                'dedup_enabled'          => empty($post['dedup_enabled'])      ? '0' : '1',
                'filter_reload_interval' => max(5, (int)($post['filter_reload_interval'] ?? 60)),
                'stats_cache'            => in_array($post['stats_cache'] ?? '', ['auto','redis','file','none'], true)
                                           ? $post['stats_cache'] : 'auto',
                'stats_cache_ttl'        => max(10, min(3600, (int)($post['stats_cache_ttl'] ?? 300))),
            ]);
            $hkSection = [
                'retention_days'                       => max(0, (int)($post['retention_days'] ?? 90)),
                'retention_acknowledged_days'           => max(0, (int)($post['retention_acknowledged_days'] ?? 30)),
                'auto_ack_hours'                        => max(0, (int)($post['auto_ack_hours'] ?? 0)),
                'incident_retention_days'               => max(0, (int)($post['incident_retention_days'] ?? 180)),
                'incident_retention_acknowledged_days'  => max(0, (int)($post['incident_retention_acknowledged_days'] ?? 90)),
                'incident_auto_ack_hours'               => max(0, (int)($post['incident_auto_ack_hours'] ?? 0)),
            ];
            for ($sev = 0; $sev <= 7; $sev++) {
                $val  = max(0, (int)($post["sev_retention_val_{$sev}"]  ?? 0));
                $unit = ($post["sev_retention_unit_{$sev}"] ?? 'h') === 'd' ? 'd' : 'h';
                $hkSection["sev_retention_{$sev}"] = $val > 0 ? "{$val}{$unit}" : '0';
            }
            $cfg->setSection('housekeeping', $hkSection);
            $cfg->setSection('spool', [
                'type'     => in_array($post['spool_type'] ?? '', ['none', 'file', 'redis'], true)
                              ? $post['spool_type'] : 'none',
                'dir'      => trim($post['spool_dir'] ?? '/var/spool/icinga-syslog') ?: '/var/spool/icinga-syslog',
                'fallback' => ($post['spool_fallback'] ?? '') === 'file' ? 'file' : 'none',
            ]);
            $cfg->setSection('redis', [
                'host'     => trim($post['redis_host'] ?? '127.0.0.1') ?: '127.0.0.1',
                'port'     => max(1, min(65535, (int)($post['redis_port'] ?? 6382))),
                'password' => $post['redis_password'] ?? '',
                'list_key' => trim($post['redis_list_key'] ?? 'syslog:incoming') ?: 'syslog:incoming',
                'db'       => max(0, min(15, (int)($post['redis_db'] ?? 1))),
            ]);
            $cfg->saveIni();

            // Auto-create spool directory when file spool or fallback is configured
            $needsSpoolDir = ($post['spool_type'] ?? '') === 'file'
                || ($post['spool_fallback'] ?? '') === 'file';
            $spoolNote = '';
            if ($needsSpoolDir) {
                $spoolNote = $this->_ensureSpoolDir(
                    trim($post['spool_dir'] ?? '/var/spool/icinga-syslog') ?: '/var/spool/icinga-syslog',
                    trim($post['user'] ?? 'syslog'),
                    trim($post['group'] ?? 'syslog')
                );
            }

            $wantAutostart = !empty($post['autostart']);
            exec('/usr/bin/sudo -n /bin/systemctl ' . ($wantAutostart ? 'enable' : 'disable')
                 . ' icinga-syslog 2>&1');

            if (!empty($post['save_restart'])) {
                exec('/usr/bin/sudo -n /bin/systemctl restart icinga-syslog 2>&1', $out, $rc);
                if ($rc === 0) {
                    Notification::success($this->translate('Configuration saved and daemon restarted.') . $spoolNote);
                } else {
                    Notification::warning($this->translate('Configuration saved, but restart failed: ') . implode(' ', $out) . $spoolNote);
                }
            } else {
                Notification::success($this->translate('Configuration saved. Restart the daemon to apply changes.') . $spoolNote);
            }
            $this->redirectNow(Url::fromPath('syslog/config/daemon'));
        }

        $this->view->cfg          = $cfg->getSection('daemon');
        $this->view->hk           = $cfg->getSection('housekeeping');
        $this->view->spool        = $cfg->getSection('spool');
        $this->view->redis        = $cfg->getSection('redis');
        $this->view->daemonStatus = $this->_checkDaemonStatus();
    }

    private function _buildPdo($dbSec): \PDO
    {
        $type = strtolower($dbSec->get('type', 'mysql'));
        $host = $dbSec->get('host', 'localhost');
        $port = (int)$dbSec->get('port', 3306);
        $name = $dbSec->get('dbname', '');
        $user = $dbSec->get('username', '');
        $pass = $dbSec->get('password', '');

        if (in_array($type, ['mysql', 'mariadb'])) {
            $dsn      = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
            $timeout  = defined('PDO::MYSQL_ATTR_CONNECT_TIMEOUT') ? \PDO::MYSQL_ATTR_CONNECT_TIMEOUT : 2007;
            $opts = [
                \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
                $timeout                      => 5,
            ];
        } else {
            $dsn  = "pgsql:host={$host};port={$port};dbname={$name};connect_timeout=5";
            $opts = [
                \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            ];
        }
        return new \PDO($dsn, $user, $pass, $opts);
    }

    private function _checkSchema(\PDO $pdo): array
    {
        $tables   = ['syslog_message', 'syslog_tag', 'syslog_filter', 'syslog_monitor', 'syslog_satellite', 'syslog_correlation_rule'];
        $existing = [];
        foreach ($tables as $t) {
            try {
                $pdo->query("SELECT 1 FROM {$t} LIMIT 0");
                $existing[] = $t;
            } catch (\PDOException $e) {
                // table missing
            }
        }
        return ['found' => $existing, 'expected' => $tables];
    }

    private function _initSchema(\PDO $pdo, string $type): string
    {
        $type    = strtolower($type);
        $isPg    = !in_array($type, ['mysql', 'mariadb']);
        $sqlFile = dirname(__DIR__, 2) . '/schema/' . ($isPg ? 'pgsql' : 'mysql') . '.sql';

        if (!is_readable($sqlFile)) {
            throw new \RuntimeException("Schema file not found: {$sqlFile}");
        }

        $sql   = file_get_contents($sqlFile);
        $sql   = preg_replace('/--[^\n]*\n/', "\n", $sql);
        $count = 0;
        foreach ($this->_splitSql($sql) as $stmt) {
            try {
                $pdo->exec($stmt);
                $count++;
            } catch (\PDOException $e) {
                if (preg_match('/^\s*SET\s+/i', $stmt)) {
                    continue; // MySQL SET NAMES — ignore on PostgreSQL
                }
                // PostgreSQL 15+: CREATE privilege on public schema revoked from non-superusers
                if ($isPg && $e->getCode() === '42501') {
                    $dbUser = 'your_db_user';
                    try { $dbUser = $pdo->query('SELECT current_user')->fetchColumn(); } catch (\Throwable $_) {}
                    throw new \RuntimeException(
                        'Permission denied on schema public. Run this once as a PostgreSQL superuser: ' .
                        "GRANT CREATE ON SCHEMA public TO \"{$dbUser}\";"
                    );
                }
                throw new \RuntimeException(substr($stmt, 0, 120) . ' — ' . $e->getMessage(), 0, $e);
            }
        }
        return sprintf($this->translate('Schema applied: %d statement(s) executed successfully.'), $count);
    }

    private function _splitSql(string $sql): array
    {
        $statements = [];
        $current    = '';
        $inString   = false;
        $stringChar = '';
        $len        = strlen($sql);
        for ($i = 0; $i < $len; $i++) {
            $ch = $sql[$i];
            if ($inString) {
                $current .= $ch;
                if ($ch === $stringChar) {
                    if ($i + 1 < $len && $sql[$i + 1] === $stringChar) {
                        $current .= $sql[++$i];
                    } else {
                        $inString = false;
                    }
                }
            } elseif ($ch === "'" || $ch === '"' || $ch === '`') {
                $inString   = true;
                $stringChar = $ch;
                $current   .= $ch;
            } elseif ($ch === ';') {
                $stmt = trim($current);
                if ($stmt !== '') $statements[] = $stmt;
                $current = '';
            } else {
                $current .= $ch;
            }
        }
        $stmt = trim($current);
        if ($stmt !== '') $statements[] = $stmt;
        return $statements;
    }

    private function _checkDaemonStatus(): array
    {
        $autostart = false;
        exec('systemctl is-enabled icinga-syslog 2>/dev/null', $enLines, $enRc);
        if ($enRc !== 127) {
            $autostart = (trim($enLines[0] ?? '') === 'enabled');
        }

        exec('systemctl is-active icinga-syslog 2>/dev/null', $lines, $rc);
        if ($rc !== 127) {
            return [
                'running'  => ($rc === 0),
                'autostart'=> $autostart,
                'method'   => 'systemctl',
                'detail'   => $rc === 0 ? 'active (running)' : trim($lines[0] ?? 'inactive'),
            ];
        }

        exec('pgrep -a -f syslog-daemon.php 2>/dev/null', $pids, $rc2);
        return [
            'running'  => ($rc2 === 0),
            'autostart'=> $autostart,
            'method'   => 'pgrep',
            'detail'   => ($rc2 === 0) ? 'running (pid ' . implode(', ', $pids) . ')' : 'not running',
        ];
    }

    public function icinga2apiAction(): void
    {
        $this->_configTab('icinga2api', $this->translate('Icinga2 API'));
        $cfg = Config::module('syslog');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();
            $url      = rtrim(trim($post['icinga2_url'] ?? ''), '/');
            $username = trim($post['icinga2_username'] ?? '');
            $password = $post['icinga2_password'] ?? '';
            $ssl      = !empty($post['verify_ssl']) ? '1' : '0';
            $cfg->setSection('icinga2api', compact('url', 'username', 'password') + ['verify_ssl' => $ssl]);
            $cfg->saveIni();

            if (!empty($post['test_connection']) && $url !== '' && $username !== '') {
                $headers = [
                    'Authorization: Basic ' . base64_encode($username . ':' . $password),
                    'Accept: application/json',
                ];
                $ctx = stream_context_create([
                    'http' => ['method' => 'GET', 'header' => implode("\r\n", $headers),
                               'ignore_errors' => true, 'timeout' => 5],
                    'ssl'  => ['verify_peer' => (bool)(int)$ssl, 'verify_peer_name' => (bool)(int)$ssl],
                ]);
                $result = @file_get_contents($url . '/v1', false, $ctx);
                $code = 0;
                foreach ($http_response_header ?? [] as $h) {
                    if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) { $code = (int)$m[1]; break; }
                }
                if ($code === 200 || $code === 404) {
                    $data = @json_decode((string)$result, true);
                    $ver  = $data['results'][0]['version'] ?? null;
                    Notification::success($ver
                        ? sprintf($this->translate('Configuration saved. Icinga2 connection OK (version %s).'), $ver)
                        : $this->translate('Configuration saved. Icinga2 API connection OK.'));
                } elseif ($code === 401 || $code === 403) {
                    Notification::error($this->translate('Configuration saved. Authentication failed — check username and password.'));
                } elseif ($code === 0) {
                    Notification::error($this->translate('Configuration saved. Could not connect to Icinga2 API — check URL and SSL setting.'));
                } else {
                    Notification::error(sprintf($this->translate('Configuration saved. Icinga2 API returned HTTP %d.'), $code));
                }
            } else {
                Notification::success($this->translate('Icinga2 API configuration saved.'));
            }
            $this->redirectNow(Url::fromPath('syslog/config/icinga2api'));
        }

        $this->view->config = Config::module('syslog');
    }

    public function notificationsAction(): void
    {
        $this->_configTab('notifications', $this->translate('Notifications'));
        $cfg = Config::module('syslog');

        if ($this->getRequest()->isPost()) {
            $post   = $this->getRequest()->getPost();
            $url    = rtrim(trim($post['notif_url'] ?? ''), '/');
            $isUnix = str_starts_with($url, 'unix://');
            $section = ['url' => $url];
            if (!$isUnix) {
                $section['username']   = trim($post['notif_username'] ?? '');
                $section['password']   = $post['notif_password'] ?? '';
                $section['verify_ssl'] = !empty($post['verify_ssl']) ? '1' : '0';
            }
            $cfg->setSection('notifications', $section);
            $cfg->saveIni();

            if (!empty($post['test_connection']) && $url !== '') {
                if ($isUnix) {
                    $socketPath = substr($url, 7);
                    if (file_exists($socketPath) && filetype($socketPath) === 'socket') {
                        Notification::success($this->translate(
                            'Configuration saved. Socket file found. '
                            . 'Live HTTP test is not possible from the web process; the daemon will use the socket directly.'
                        ));
                    } else {
                        Notification::error($this->translate(
                            'Configuration saved. Socket file not found — check the path and ensure icinga-notifications is running.'
                        ));
                    }
                } else {
                    Notification::success($this->translate('Notifications configuration saved.'));
                }
            } else {
                Notification::success($this->translate('Notifications configuration saved.'));
            }
            $this->redirectNow(Url::fromPath('syslog/config/notifications'));
        }

        $this->view->config = Config::module('syslog');
    }

    public function directorAction(): void
    {
        $this->_configTab('director', $this->translate('Director'));
        $cfg = Config::module('syslog');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();
            $url      = rtrim(trim($post['director_url'] ?? ''), '/');
            $username = trim($post['director_username'] ?? '');
            $password = $post['director_password'] ?? '';
            $ssl      = !empty($post['verify_ssl']) ? '1' : '0';
            $cfg->setSection('director', compact('url', 'username', 'password') + ['verify_ssl' => $ssl]);
            $cfg->saveIni();

            if (!empty($post['test_connection']) && $url !== '') {
                $headers = [
                    'Authorization: Basic ' . base64_encode($username . ':' . $password),
                    'Accept: application/json',
                ];
                $ctx = stream_context_create([
                    'http' => ['method' => 'GET', 'header' => implode("\r\n", $headers),
                               'ignore_errors' => true, 'timeout' => 5],
                    'ssl'  => ['verify_peer' => (bool)(int)$ssl, 'verify_peer_name' => (bool)(int)$ssl],
                ]);
                $result = @file_get_contents($url . '/self-service/api-key', false, $ctx);
                $code = 0;
                foreach ($http_response_header ?? [] as $h) {
                    if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) { $code = (int)$m[1]; break; }
                }
                if ($code === 200 || $code === 404) {
                    Notification::success($this->translate('Configuration saved. Director connection OK.'));
                } elseif ($code === 401 || $code === 403) {
                    Notification::error($this->translate('Configuration saved. Authentication failed — check credentials.'));
                } elseif ($code === 0) {
                    Notification::error($this->translate('Configuration saved. Could not connect to Director — check URL and SSL setting.'));
                } else {
                    Notification::error(sprintf($this->translate('Configuration saved. Director returned HTTP %d.'), $code));
                }
            } else {
                Notification::success($this->translate('Director configuration saved.'));
            }
            $this->redirectNow(Url::fromPath('syslog/config/director'));
        }

        $this->view->config = Config::module('syslog');
    }

    // -------------------------------------------------------------------------
    // Tab: Satellites
    // -------------------------------------------------------------------------
    public function satelliteAction(): void
    {
        $this->_configTab('satellite', $this->translate('Satellites'));
        $cfg = Config::module('syslog');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();

            // Save satellite_features section
            $rawProxyTargets = trim($post['proxy_targets'] ?? '[]');
            // Validate JSON; fall back to empty array on error
            $decoded = @json_decode($rawProxyTargets, true);
            if (!is_array($decoded)) {
                $rawProxyTargets = '[]';
            } else {
                $rawProxyTargets = json_encode($decoded);
            }

            $cfg->setSection('satellite_features', [
                'http_input_enabled' => isset($post['http_input_enabled']) ? '1' : '0',
                'http_input_port'    => max(1024, min(65535, (int)($post['http_input_port'] ?? 8514))),
                'tls_tcp_enabled'    => isset($post['tls_tcp_enabled']) ? '1' : '0',
                'tls_cert_file'      => trim($post['tls_cert_file'] ?? ''),
                'tls_key_file'       => trim($post['tls_key_file']  ?? ''),
                'proxy_targets'      => $rawProxyTargets,
            ]);
            $cfg->saveIni();
            Notification::success($this->translate('Satellite features configuration saved.'));
            $this->redirectNow(Url::fromPath('syslog/config/satellite'));
        }

        $satellites = [];
        try {
            $pdo = $this->_buildPdo($cfg->getSection('database'));
            $satellites = $pdo->query(
                "SELECT satellite_id, display_name, last_seen_at, last_beacon_at,
                        last_ip, version, message_count, features_json, created_at
                   FROM syslog_satellite
                  ORDER BY last_beacon_at DESC, last_seen_at DESC"
            )->fetchAll(\PDO::FETCH_ASSOC);
        } catch (\Throwable $e) {
            $this->view->dbError = $e->getMessage();
        }

        $feat = $cfg->getSection('satellite_features');
        $this->view->satellites    = $satellites;
        $this->view->now           = time();
        $this->view->featCfg       = $feat;
    }

    public function satelliteFeaturesAction(): void
    {
        $this->_configTab('satellite', $this->translate('Satellites'));
        $cfg         = Config::module('syslog');
        $satelliteId = trim($this->params->get('satellite', ''));

        if ($satelliteId === '') {
            $this->redirectNow(Url::fromPath('syslog/config/satellite'));
            return;
        }

        try {
            $pdo  = $this->_buildPdo($cfg->getSection('database'));
            $stmt = $pdo->prepare(
                "SELECT satellite_id, display_name, features_json FROM syslog_satellite WHERE satellite_id = ?"
            );
            $stmt->execute([$satelliteId]);
            $sat = $stmt->fetch(\PDO::FETCH_ASSOC);
        } catch (\Throwable $e) {
            Notification::error($this->translate('Database error: ') . $e->getMessage());
            $this->redirectNow(Url::fromPath('syslog/config/satellite'));
            return;
        }

        if (!$sat) {
            Notification::error(sprintf($this->translate('Satellite "%s" not found.'), $satelliteId));
            $this->redirectNow(Url::fromPath('syslog/config/satellite'));
            return;
        }

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();

            if (!empty($post['use_global'])) {
                $pdo->prepare("UPDATE syslog_satellite SET features_json = NULL WHERE satellite_id = ?")
                    ->execute([$satelliteId]);
                Notification::success($this->translate(
                    'Per-satellite features cleared — satellite will use global defaults.'
                ));
                $this->redirectNow(Url::fromPath('syslog/config/satellite'));
                return;
            }

            $rawProxyTargets = trim($post['proxy_targets'] ?? '[]');
            $decoded = @json_decode($rawProxyTargets, true);
            $proxyTargets = is_array($decoded) ? $decoded : [];

            $features = json_encode([
                'http_input_enabled' => !empty($post['http_input_enabled']),
                'http_input_port'    => max(1024, min(65535, (int)($post['http_input_port'] ?? 8514))),
                'tls_tcp_enabled'    => !empty($post['tls_tcp_enabled']),
                'tls_cert_file'      => trim($post['tls_cert_file'] ?? ''),
                'tls_key_file'       => trim($post['tls_key_file']  ?? ''),
                'proxy_targets'      => $proxyTargets,
            ]);

            $pdo->prepare("UPDATE syslog_satellite SET features_json = ? WHERE satellite_id = ?")
                ->execute([$features, $satelliteId]);
            Notification::success(sprintf(
                $this->translate('Features saved for satellite "%s". Applied on next beacon cycle.'),
                $satelliteId
            ));
            $this->redirectNow(Url::fromPath('syslog/config/satellite-features', ['satellite' => $satelliteId]));
            return;
        }

        $satFeatures = null;
        if ($sat['features_json'] !== null) {
            $satFeatures = @json_decode($sat['features_json'], true);
        }

        $this->view->sat         = $sat;
        $this->view->satFeatures = $satFeatures;
        $this->view->globalFeat  = $cfg->getSection('satellite_features');
        $this->view->satelliteId = $satelliteId;
    }

    public function deletesatelliteAction(): void
    {
        $this->assertPermission('config/modules');
        $this->assertHttpMethod('POST');
        $id = trim($this->params->get('id', ''));
        if ($id !== '') {
            try {
                $pdo = $this->_buildPdo(Config::module('syslog')->getSection('database'));
                $pdo->prepare('DELETE FROM syslog_satellite WHERE satellite_id = ?')
                    ->execute([$id]);
            } catch (\Throwable $e) {
                // ignore
            }
        }
        $this->redirectNow(Url::fromPath('syslog/config/satellite'));
    }

    private function _ensureSpoolDir(string $dir, string $user, string $group): string
    {
        $incoming = $dir . '/incoming';
        if (is_dir($incoming)) {
            return '';
        }
        // Try direct mkdir (works if the web user owns the parent, e.g. in development)
        if (@mkdir($incoming, 0750, true)) {
            @chown($dir, $user);
            @chmod($incoming, 0750);
            return ' ' . sprintf($this->translate('Spool directory %s created.'), $dir);
        }
        // The daemon creates the directory at startup before dropping privileges.
        // Restart the daemon to have it create the spool directory automatically.
        return ' ' . sprintf(
            $this->translate('Spool directory %s will be created by the daemon on next start.'),
            $dir
        );
    }

    private const POLLER_TYPES = [
        'elasticsearch', 'graylog', 'splunk', 'qradar',
        'logrhythm', 'sentinel', 'trellix', 'opsanio', 'generic',
    ];

    private const POLLER_DEFAULT_PORTS = [
        'elasticsearch' => 9200,
        'graylog'       => 9000,
        'splunk'        => 8089,
        'qradar'        => 443,
        'logrhythm'     => 443,
        'sentinel'      => 443,
        'trellix'       => 443,
        'opsanio'       => 443,
        'generic'       => 443,
    ];

    private static function pollerRegex(): string
    {
        $types = implode('|', self::POLLER_TYPES);
        return "/^({$types})(?:_([a-z0-9_-]+))?\$/i";
    }

    public function externalpollersAction(): void
    {
        $this->_configTab('externalpollers', $this->translate('External Pollers'));
        $cfg     = Config::module('syslog');
        $pollers = [];
        foreach ($cfg as $sectionName => $section) {
            if (!preg_match(self::pollerRegex(), (string)$sectionName, $m)) continue;
            $type = strtolower($m[1]);
            $name = (isset($m[2]) && $m[2] !== '') ? $m[2] : 'default';
            $pollers[] = [
                'section' => $sectionName,
                'type'    => $type,
                'name'    => $name,
                'host'    => $section->get('host', $section->get('workspace_id', '')),
                'port'    => (int)$section->get('port', self::POLLER_DEFAULT_PORTS[$type] ?? 443),
                'enabled' => $section->get('enabled', '0') === '1',
            ];
        }
        $this->view->pollers = $pollers;
    }

    public function editpollerAction(): void
    {
        $this->_configTab('externalpollers', $this->translate('External Pollers'));
        $cfg     = Config::module('syslog');
        $section = trim($this->params->get('section', ''));
        $isNew   = ($section === '');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();
            $type = in_array($post['type'] ?? '', self::POLLER_TYPES, true)
                    ? $post['type'] : 'elasticsearch';
            $name = preg_replace('/[^a-z0-9_-]+/', '_', strtolower(trim($post['name'] ?? '')));
            $name = trim($name, '_-');
            if ($name === '') {
                Notification::error($this->translate('Instance name is required.'));
                $this->redirectNow(Url::fromPath('syslog/config/editpoller', $isNew ? [] : ['section' => $section]));
                return;
            }
            $newSection = ($name === 'default') ? $type : "{$type}_{$name}";

            // Common fields for all types
            $data = [
                'enabled'          => !empty($post['enabled'])    ? '1' : '0',
                'poll_interval'    => max(5, (int)($post['poll_interval']    ?? 30)),
                'fetch_size'       => max(1, min(10000, (int)($post['fetch_size'] ?? 500))),
                'initial_lookback' => max(0, (int)($post['initial_lookback'] ?? 300)),
                'verify_ssl'       => !empty($post['verify_ssl']) ? '1' : '0',
            ];

            // Type-specific fields
            switch ($type) {
                case 'elasticsearch':
                    $data += [
                        'host'          => trim($post['host']          ?? 'localhost') ?: 'localhost',
                        'port'          => max(1, min(65535, (int)($post['port'] ?? 9200))),
                        'scheme'        => in_array($post['scheme'] ?? '', ['http','https'], true) ? $post['scheme'] : 'http',
                        'index'         => trim($post['index']         ?? 'logs-*') ?: 'logs-*',
                        'query'         => trim($post['query']         ?? '*') ?: '*',
                        'username'      => trim($post['username']      ?? ''),
                        'password'      => $post['password']           ?? '',
                        'field_time'    => trim($post['field_time']    ?? '@timestamp') ?: '@timestamp',
                        'field_host'    => trim($post['field_host']    ?? 'host.name')  ?: 'host.name',
                        'field_message' => trim($post['field_message'] ?? 'message')    ?: 'message',
                        'field_severity'=> trim($post['field_severity']?? 'log.level')  ?: 'log.level',
                        'field_program' => trim($post['field_program'] ?? 'process.name') ?: 'process.name',
                    ];
                    break;
                case 'graylog':
                    $data += [
                        'host'      => trim($post['host']      ?? 'localhost') ?: 'localhost',
                        'port'      => max(1, min(65535, (int)($post['port'] ?? 9000))),
                        'scheme'    => in_array($post['scheme'] ?? '', ['http','https'], true) ? $post['scheme'] : 'http',
                        'token'     => trim($post['token']     ?? ''),
                        'stream_id' => trim($post['stream_id'] ?? ''),
                        'query'     => trim($post['query']     ?? '*') ?: '*',
                    ];
                    break;
                case 'splunk':
                    $data += [
                        'host'     => trim($post['host']     ?? 'localhost') ?: 'localhost',
                        'port'     => max(1, min(65535, (int)($post['port'] ?? 8089))),
                        'scheme'   => in_array($post['scheme'] ?? '', ['http','https'], true) ? $post['scheme'] : 'https',
                        'index'    => trim($post['index']    ?? 'main') ?: 'main',
                        'query'    => trim($post['query']    ?? '*') ?: '*',
                        'username' => trim($post['username'] ?? ''),
                        'password' => $post['password']      ?? '',
                        'token'    => trim($post['token']    ?? ''),
                    ];
                    break;
                case 'qradar':
                    $data += [
                        'host'   => trim($post['host']  ?? 'localhost') ?: 'localhost',
                        'port'   => max(1, min(65535, (int)($post['port'] ?? 443))),
                        'scheme' => in_array($post['scheme'] ?? '', ['http','https'], true) ? $post['scheme'] : 'https',
                        'token'  => trim($post['token'] ?? ''),
                        'table'  => in_array($post['table'] ?? '', ['events','flows'], true) ? $post['table'] : 'events',
                        'query'  => trim($post['query'] ?? ''),
                    ];
                    break;
                case 'logrhythm':
                    $data += [
                        'host'   => trim($post['host']  ?? 'localhost') ?: 'localhost',
                        'port'   => max(1, min(65535, (int)($post['port'] ?? 443))),
                        'scheme' => in_array($post['scheme'] ?? '', ['http','https'], true) ? $post['scheme'] : 'https',
                        'token'  => trim($post['token'] ?? ''),
                        'query'  => trim($post['query'] ?? ''),
                    ];
                    break;
                case 'sentinel':
                    $data += [
                        'tenant_id'     => trim($post['tenant_id']     ?? ''),
                        'client_id'     => trim($post['client_id']     ?? ''),
                        'client_secret' => trim($post['client_secret'] ?? ''),
                        'workspace_id'  => trim($post['workspace_id']  ?? ''),
                        'kql_query'     => trim($post['kql_query']     ?? 'Syslog') ?: 'Syslog',
                    ];
                    break;
                case 'trellix':
                    $data += [
                        'host'     => trim($post['host']     ?? 'localhost') ?: 'localhost',
                        'port'     => max(1, min(65535, (int)($post['port'] ?? 443))),
                        'scheme'   => in_array($post['scheme'] ?? '', ['http','https'], true) ? $post['scheme'] : 'https',
                        'username' => trim($post['username'] ?? ''),
                        'password' => $post['password']      ?? '',
                        'api_key'  => trim($post['api_key']  ?? ''),
                    ];
                    break;
                case 'opsanio':
                    $data += [
                        'host'    => trim($post['host']    ?? 'localhost') ?: 'localhost',
                        'port'    => max(1, min(65535, (int)($post['port'] ?? 443))),
                        'scheme'  => in_array($post['scheme'] ?? '', ['http','https'], true) ? $post['scheme'] : 'https',
                        'api_key' => trim($post['api_key'] ?? ''),
                        'query'   => trim($post['query']   ?? ''),
                    ];
                    break;
                case 'generic':
                    $data += [
                        'url'            => trim($post['url']            ?? ''),
                        'method'         => in_array(strtoupper($post['method'] ?? ''), ['GET','POST'], true)
                                            ? strtoupper($post['method']) : 'GET',
                        'body_template'  => $post['body_template']       ?? '',
                        'auth_type'      => in_array($post['auth_type'] ?? '', ['none','basic','bearer','token','apikey_header','apikey_query'], true)
                                            ? $post['auth_type'] : 'none',
                        'auth_value'     => $post['auth_value']          ?? '',
                        'auth_header'    => trim($post['auth_header']    ?? 'X-API-Key') ?: 'X-API-Key',
                        'auth_param'     => trim($post['auth_param']     ?? 'api_key')   ?: 'api_key',
                        'records_path'   => trim($post['records_path']   ?? ''),
                        'cursor_field'   => trim($post['cursor_field']   ?? ''),
                        'cursor_format'  => in_array($post['cursor_format'] ?? '', ['iso','unix_s','unix_ms'], true)
                                            ? $post['cursor_format'] : 'iso',
                        'field_time'     => trim($post['field_time']     ?? ''),
                        'field_host'     => trim($post['field_host']     ?? 'host'),
                        'field_message'  => trim($post['field_message']  ?? 'message'),
                        'field_severity' => trim($post['field_severity'] ?? 'severity'),
                        'field_program'  => trim($post['field_program']  ?? 'program'),
                    ];
                    break;
            }

            // Custom field mappings (dynamic rows)
            $srcFields    = (array)($post['custom_field_src'] ?? []);
            $dstFields    = (array)($post['custom_field_dst'] ?? []);
            $customFields = [];
            foreach (array_values($srcFields) as $i => $src) {
                $src = trim((string)$src);
                $dst = trim((string)($dstFields[$i] ?? ''));
                if ($src !== '' && $dst !== '') {
                    $customFields[] = ['src' => $src, 'dst' => $dst];
                }
            }
            $data['custom_fields'] = json_encode($customFields);

            // If the section name changed (rename), rebuild without the old section
            if (!$isNew && $newSection !== $section) {
                $all = $cfg->toArray();
                unset($all[$section]);
                $all[$newSection] = $data;
                Config::fromArray($all)->saveIni($cfg->getConfigFile());
            } else {
                $cfg->setSection($newSection, $data);
                $cfg->saveIni();
            }
            Notification::success($this->translate('Poller saved. Restart the daemon to apply changes.'));
            $this->redirectNow(Url::fromPath('syslog/config/externalpollers'));
        }

        // Load existing values for the edit form
        $existing = $isNew ? null : $cfg->getSection($section);
        if (!$isNew && preg_match(self::pollerRegex(), $section, $m)) {
            $this->view->type = strtolower($m[1]);
            $this->view->name = (isset($m[2]) && $m[2] !== '') ? $m[2] : 'default';
        } else {
            $this->view->type = 'elasticsearch';
            $this->view->name = '';
        }
        $this->view->section      = $section;
        $this->view->isNew        = $isNew;
        $this->view->existing     = $existing;
        $this->view->customFields = json_decode(
            $existing?->get('custom_fields', '[]') ?? '[]', true
        ) ?: [];
    }

    public function deletepollerAction(): void
    {
        $this->assertPermission('config/modules');
        $this->assertHttpMethod('POST');
        $section = trim($this->params->get('section', ''));
        if ($section !== '' && preg_match(self::pollerRegex(), $section)) {
            $cfg  = Config::module('syslog');
            $all  = $cfg->toArray();
            unset($all[$section]);
            Config::fromArray($all)->saveIni($cfg->getConfigFile());
            Notification::success($this->translate('Poller deleted.'));
        }
        $this->redirectNow(Url::fromPath('syslog/config/externalpollers'));
    }

    public function dashboardsAction(): void
    {
        $this->_configTab('dashboards', $this->translate('Dashboards'));
        $cfg = Config::module('syslog');

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();

            // JSON import
            if (!empty($post['do_import'])) {
                $raw = trim($post['import_json'] ?? '');
                if ($raw === '') {
                    Notification::error($this->translate('Import failed: no JSON provided.'));
                    $this->redirectNow(Url::fromPath('syslog/config/dashboards'));
                    return;
                }
                $data = @json_decode($raw, true);
                if (!is_array($data)) {
                    Notification::error($this->translate('Import failed: invalid JSON format.'));
                    $this->redirectNow(Url::fromPath('syslog/config/dashboards'));
                    return;
                }
                $builtinCats = ['firewall','network','security','linux','windows','proxmox','vmware'];

                // Full-template format (version 2 with 'categories' key)
                if (($data['type'] ?? '') === 'full-template' && isset($data['categories']) && is_array($data['categories'])) {
                    $dashSection = [];
                    $customCats  = [];
                    $validExtras = ['deny_count','unique_ips','src_ips','top_programs'];

                    foreach ($data['categories'] as $catKey => $catData) {
                        if (!is_string($catKey) || !is_array($catData)) continue;
                        $catKey = preg_replace('/[^a-z0-9_]/', '', strtolower($catKey));
                        if ($catKey === '' || $catKey === 'overview') continue;

                        $enabled = !(isset($catData['enabled']) && $catData['enabled'] === false);
                        if (in_array($catKey, $builtinCats, true)) {
                            $dashSection[$catKey] = $enabled ? '1' : '0';
                        } else {
                            $subs = [];
                            foreach ((array)($catData['subs'] ?? []) as $sk => $sub) {
                                if (!is_string($sk) || !is_array($sub)) continue;
                                $sk = preg_replace('/[^a-z0-9_]/', '', strtolower($sk));
                                if ($sk === '') continue;
                                $subEntry = [
                                    'title' => (string)($sub['title'] ?? $sk),
                                    'desc'  => (string)($sub['desc']  ?? ''),
                                    'where' => (string)($sub['where'] ?? ''),
                                    'extra' => in_array($sub['extra'] ?? null, $validExtras, true) ? $sub['extra'] : null,
                                    'fmt'   => (string)($sub['fmt']   ?? ''),
                                ];
                                if (isset($sub['hostsLabel'])) {
                                    $subEntry['hostsLabel'] = (string)$sub['hostsLabel'];
                                    $subEntry['hostsColor'] = (string)($sub['hostsColor'] ?? '#27ae60');
                                    $subEntry['progsLabel'] = (string)($sub['progsLabel'] ?? 'Top Programs');
                                    $subEntry['progsColor'] = (string)($sub['progsColor'] ?? '#8e44ad');
                                    $subEntry['showFlow']   = !empty($sub['showFlow']);
                                    $subEntry['isFlowDash'] = !empty($sub['isFlowDash']);
                                }
                                $subs[$sk] = $subEntry;
                            }
                            $customCats[$catKey] = [
                                'title'   => (string)($catData['title'] ?? $catKey),
                                'desc'    => (string)($catData['desc']  ?? ''),
                                'color'   => preg_match('/^#[0-9a-fA-F]{6}$/', $catData['color'] ?? '') ? $catData['color'] : '#4a90d9',
                                'enabled' => $enabled,
                                'subs'    => $subs,
                            ];
                        }
                    }

                    if (!empty($dashSection)) {
                        $cfg->setSection('dashboards', $dashSection);
                        $cfg->saveIni();
                    }

                    if (!empty($customCats)) {
                        $customPath = '/etc/icingaweb2/modules/syslog/custom_dashboards.json';
                        $existing   = [];
                        if (file_exists($customPath)) {
                            $existing = @json_decode(@file_get_contents($customPath), true) ?: [];
                        }
                        $merged = array_merge(is_array($existing) ? $existing : [], $customCats);
                        @file_put_contents($customPath, json_encode($merged, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
                    }

                    Notification::success(sprintf(
                        $this->translate('Template imported: %d built-in categories updated, %d custom categories added.'),
                        count($dashSection), count($customCats)
                    ));
                    $this->redirectNow(Url::fromPath('syslog/config/dashboards'));
                    return;
                }

                // Legacy format with 'dashboards' key
                if (!empty($data['dashboards']) && is_array($data['dashboards'])) {
                    $section = [];
                    foreach ($builtinCats as $cat) {
                        if (isset($data['dashboards'][$cat])) {
                            $entry       = $data['dashboards'][$cat];
                            $section[$cat] = (isset($entry['enabled']) && $entry['enabled'] === false) ? '0' : '1';
                        }
                    }
                    if (!empty($section)) {
                        $cfg->setSection('dashboards', $section);
                        $cfg->saveIni();
                        Notification::success($this->translate('Dashboard configuration imported.'));
                    } else {
                        Notification::warning($this->translate('Import: no recognised dashboard entries found in JSON.'));
                    }
                    $this->redirectNow(Url::fromPath('syslog/config/dashboards'));
                    return;
                }

                Notification::error($this->translate('Import failed: unrecognised JSON format.'));
                $this->redirectNow(Url::fromPath('syslog/config/dashboards'));
                return;
            }

            $cfg->setSection('dashboards', [
                'firewall' => empty($post['firewall']) ? '0' : '1',
                'network'  => empty($post['network'])  ? '0' : '1',
                'security' => empty($post['security']) ? '0' : '1',
                'linux'    => empty($post['linux'])    ? '0' : '1',
                'windows'  => empty($post['windows'])  ? '0' : '1',
                'proxmox'  => empty($post['proxmox'])  ? '0' : '1',
                'vmware'   => empty($post['vmware'])   ? '0' : '1',
            ]);
            $cfg->saveIni();
            Notification::success($this->translate('Dashboard configuration saved.'));
            $this->redirectNow(Url::fromPath('syslog/config/dashboards'));
        }

        $sec = $cfg->getSection('dashboards');
        $this->view->enabled = [
            'firewall' => $sec->get('firewall', '0') !== '0',
            'network'  => $sec->get('network',  '0') !== '0',
            'security' => $sec->get('security', '0') !== '0',
            'linux'    => $sec->get('linux',    '0') !== '0',
            'windows'  => $sec->get('windows',  '0') !== '0',
            'proxmox'  => $sec->get('proxmox',  '0') !== '0',
            'vmware'   => $sec->get('vmware',   '0') !== '0',
        ];
        $this->view->catDescs = [
            'firewall' => $this->translate('Traffic policy enforcement, blocked connections, and firewall events (FortiGate, iptables, Cisco ASA).'),
            'network'  => $this->translate('Interface state changes, routing events, DHCP, and DNS (BGP, OSPF, named, dhcpd).'),
            'security' => $this->translate('Authentication failures, privilege escalation, and intrusion attempts (SSH, sudo, auditd).'),
            'linux'    => $this->translate('Linux system, kernel, and application logs (systemd, cron, iptables, service daemons).'),
            'windows'  => $this->translate('Windows event log forwarding — system, security, and application events (nxlog, winlogbeat, sysmon).'),
            'proxmox'  => $this->translate('VM and container lifecycle, HA, storage, and cluster events (pvedaemon, corosync, Ceph).'),
            'vmware'   => $this->translate('vCenter, ESXi host, and virtual machine events (vpxd, hostd, vmkernel).'),
        ];
    }

    // -------------------------------------------------------------------------
    // Dashboard editor
    // -------------------------------------------------------------------------

    private const CUSTOM_CATS_PATH = '/etc/icingaweb2/modules/syslog/custom_dashboards.json';
    private const BUILTIN_CATS     = ['firewall','network','security','linux','windows','proxmox','vmware'];
    private const VALID_EXTRAS     = ['','deny_count','unique_ips','src_ips','top_programs'];

    private function _loadCustomCatsRaw(): array
    {
        if (!file_exists(self::CUSTOM_CATS_PATH)) return [];
        $raw = @json_decode(@file_get_contents(self::CUSTOM_CATS_PATH), true);
        return is_array($raw) ? $raw : [];
    }

    private function _saveCustomCatsRaw(array $cats): void
    {
        @file_put_contents(self::CUSTOM_CATS_PATH, json_encode($cats, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE));
    }

    public function dashboardeditorAction(): void
    {
        $this->_configTab('dashboardeditor', $this->translate('Dashboard Editor'));
        $this->view->builtinCats = self::BUILTIN_CATS;
        $this->view->customCats  = $this->_loadCustomCatsRaw();
    }

    public function editcustomcatAction(): void
    {
        $this->_configTab('dashboardeditor', $this->translate('Dashboard Editor'));
        $key      = preg_replace('/[^a-z0-9_]/', '', strtolower(trim($this->params->get('key', ''))));
        $cloneSrc = preg_replace('/[^a-z0-9_]/', '', strtolower(trim($this->params->get('clone', ''))));
        $isNew    = ($key === '');
        $cats     = $this->_loadCustomCatsRaw();
        $existing = (!$isNew && isset($cats[$key])) ? $cats[$key] : null;

        // Pre-fill form when cloning a built-in dashboard
        if (!$isNew && $existing === null && $cloneSrc !== '') {
            $builtins = DashboardController::builtinCatDefinitions();
            if (isset($builtins[$cloneSrc])) {
                $existing = [
                    'title' => $builtins[$cloneSrc]['title'] . ' (Copy)',
                    'desc'  => $builtins[$cloneSrc]['desc'] ?? '',
                    'color' => $builtins[$cloneSrc]['color'] ?? '#4a90d9',
                    'subs'  => [],
                ];
                foreach ($builtins[$cloneSrc]['subs'] as $sk => $sv) {
                    $existing['subs'][$sk] = $sv;
                }
            }
        }

        if ($this->getRequest()->isPost()) {
            $post   = $this->getRequest()->getPost();
            $newKey = $isNew
                ? preg_replace('/[^a-z0-9_]/', '', strtolower(trim($post['cat_key'] ?? '')))
                : $key; // key field is not rendered on edit forms — use URL param
            if ($newKey === '' || in_array($newKey, self::BUILTIN_CATS, true)) {
                Notification::error($this->translate('Invalid or reserved dashboard key.'));
                $this->redirectNow(Url::fromPath('syslog/config/editcustomcat', $isNew ? [] : ['key' => $key]));
                return;
            }

            $subs = [];
            foreach ((array)($post['subs'] ?? []) as $sd) {
                $sk = preg_replace('/[^a-z0-9_]/', '', strtolower(trim($sd['key'] ?? '')));
                if ($sk === '') continue;
                $entry = [
                    'title' => trim($sd['title'] ?? $sk),
                    'desc'  => trim($sd['desc']  ?? ''),
                    'where' => trim($sd['where'] ?? ''),
                    'extra' => in_array($sd['extra'] ?? '', self::VALID_EXTRAS, true) ? ($sd['extra'] ?: null) : null,
                    'fmt'   => trim($sd['fmt']   ?? ''),
                ];
                if (trim($sd['hostsLabel'] ?? '') !== '') {
                    $entry['hostsLabel'] = trim($sd['hostsLabel']);
                    $entry['hostsColor'] = preg_match('/^#[0-9a-fA-F]{6}$/', $sd['hostsColor'] ?? '') ? $sd['hostsColor'] : '#27ae60';
                    $entry['progsLabel'] = trim($sd['progsLabel'] ?? 'Top Programs') ?: 'Top Programs';
                    $entry['progsColor'] = preg_match('/^#[0-9a-fA-F]{6}$/', $sd['progsColor'] ?? '') ? $sd['progsColor'] : '#8e44ad';
                    $entry['showFlow']   = !empty($sd['showFlow']);
                    $entry['isFlowDash'] = !empty($sd['isFlowDash']);
                }
                $subs[$sk] = $entry;
            }

            $catData = [
                'title' => trim($post['cat_title'] ?? $newKey),
                'desc'  => trim($post['cat_desc']  ?? ''),
                'color' => preg_match('/^#[0-9a-fA-F]{6}$/', $post['cat_color'] ?? '') ? $post['cat_color'] : '#4a90d9',
                'subs'  => $subs,
            ];

            // If key changed (rename), remove old entry
            if (!$isNew && $key !== $newKey) unset($cats[$key]);
            $cats[$newKey] = $catData;
            $this->_saveCustomCatsRaw($cats);

            // Also update enabled state in module config
            $cfg = Config::module('syslog');
            $dashSec = [];
            foreach ($cfg->getSection('dashboards') as $k => $v) { $dashSec[$k] = $v; }
            $dashSec[$newKey] = !empty($post['cat_enabled']) ? '1' : '0';
            $cfg->setSection('dashboards', $dashSec);
            $cfg->saveIni();

            Notification::success($this->translate('Dashboard saved.'));
            $this->redirectNow(Url::fromPath('syslog/config/dashboardeditor'));
        }

        $this->view->key      = $key;
        $this->view->isNew    = $isNew;
        $this->view->existing = $existing;
        $this->view->validExtras = self::VALID_EXTRAS;
        $this->view->builtinDefs = DashboardController::builtinCatDefinitions();

        // Enabled state
        $sec = Config::module('syslog')->getSection('dashboards');
        $this->view->catEnabled = $existing !== null
            ? ($sec->get($key, '0') !== '0')
            : false;
    }

    public function deletecustomcatAction(): void
    {
        $this->assertPermission('config/modules');
        $key  = preg_replace('/[^a-z0-9_]/', '', strtolower(trim($this->params->get('key', ''))));
        if ($key !== '' && !in_array($key, self::BUILTIN_CATS, true)) {
            $cats = $this->_loadCustomCatsRaw();
            unset($cats[$key]);
            $this->_saveCustomCatsRaw($cats);
            // Remove from enabled config
            $cfg = Config::module('syslog');
            $dashSec = [];
            foreach ($cfg->getSection('dashboards') as $k => $v) {
                if ($k !== $key) $dashSec[$k] = $v;
            }
            $cfg->setSection('dashboards', $dashSec);
            $cfg->saveIni();
            Notification::success($this->translate('Dashboard deleted.'));
        }
        $this->redirectNow(Url::fromPath('syslog/config/dashboardeditor'));
    }

    public function clonecatAction(): void
    {
        $this->assertPermission('config/modules');
        $src  = trim($this->params->get('src', ''));
        $cats = $this->_loadCustomCatsRaw();

        // Load source: built-in or custom
        $srcData = null;
        if (in_array($src, self::BUILTIN_CATS, true)) {
            // Read from DashboardController's CATS via a temporary include path
            $ctrlFile = dirname(__DIR__) . '/controllers/DashboardController.php';
            if (file_exists($ctrlFile)) {
                // We can't easily instantiate DashboardController here, so we
                // copy what we can from the custom cats or fall back to a stub.
                // Best approach: redirect to edit with src param pre-filled
                $newKey = $src . '_copy';
                $i = 2;
                while (isset($cats[$newKey]) || in_array($newKey, self::BUILTIN_CATS, true)) {
                    $newKey = $src . '_copy' . $i++;
                }
                $this->redirectNow(Url::fromPath('syslog/config/editcustomcat', ['clone' => $src, 'key' => $newKey]));
                return;
            }
        } elseif (isset($cats[$src])) {
            $srcData = $cats[$src];
        }

        if ($srcData === null) {
            $this->redirectNow(Url::fromPath('syslog/config/dashboardeditor'));
            return;
        }

        $newKey = $src . '_copy';
        $i = 2;
        while (isset($cats[$newKey]) || in_array($newKey, self::BUILTIN_CATS, true)) {
            $newKey = $src . '_copy' . $i++;
        }

        $cats[$newKey]          = $srcData;
        $cats[$newKey]['title'] = $srcData['title'] . ' (Copy)';
        $this->_saveCustomCatsRaw($cats);
        Notification::success(sprintf($this->translate('Dashboard cloned as "%s".'), $newKey));
        $this->redirectNow(Url::fromPath('syslog/config/editcustomcat', ['key' => $newKey]));
    }

    private function _configTab(string $name, string $label): void
    {
        $this->getTabs()
            ->add('database',        ['label' => $this->translate('Database'),         'url' => 'syslog/config/database'])
            ->add('daemon',          ['label' => $this->translate('Daemon'),           'url' => 'syslog/config/daemon'])
            ->add('satellite',       ['label' => $this->translate('Satellites'),       'url' => 'syslog/config/satellite'])
            ->add('icinga2api',      ['label' => $this->translate('Icinga2 API'),      'url' => 'syslog/config/icinga2api'])
            ->add('director',        ['label' => $this->translate('Director'),         'url' => 'syslog/config/director'])
            ->add('notifications',   ['label' => $this->translate('Notifications'),    'url' => 'syslog/config/notifications'])
            ->add('externalpollers', ['label' => $this->translate('External Pollers'), 'url' => 'syslog/config/externalpollers'])
            ->add('dashboards',      ['label' => $this->translate('Dashboards'),       'url' => 'syslog/config/dashboards'])
            ->add('dashboardeditor', ['label' => $this->translate('Dashboard Editor'), 'url' => 'syslog/config/dashboardeditor'])
            ->activate($name);
        $this->view->title = $label;
    }
}
