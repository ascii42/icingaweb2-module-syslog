<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Application\Config;
use Icinga\Module\Syslog\Backend\SyslogBackend;
use Icinga\Web\Controller;
use Icinga\Web\Url;

class HealthController extends Controller
{
    public function init(): void
    {
        $this->assertPermission('syslog/view');
    }

    public function indexAction(): void
    {
        $this->getTabs()->add('health', [
            'label' => $this->translate('Health'),
            'url'   => Url::fromPath('syslog/health'),
        ])->activate('health');

        $cfg      = Config::module('syslog');
        $spoolSec = $cfg->getSection('spool');

        $this->view->title           = $this->translate('Syslog Health');
        $this->view->daemonStatus    = $this->getDaemonStatus();
        $this->view->dbStatus        = $this->getDbStatus();
        $this->view->redisStatus     = $this->getRedisStatus();
        $this->view->satellites      = $this->getSatellites();
        $this->view->pollers         = $this->getPollerStatuses();
        $this->view->redisConfigured = ($spoolSec->get('type', 'none') === 'redis');
        $this->view->redisFallback   = ($spoolSec->get('fallback', 'none') === 'file');
        $this->view->spoolType       = $spoolSec->get('type', 'none');
        $this->view->now             = time();

        $this->setAutorefreshInterval(30);
    }

    private function getDaemonStatus(): array
    {
        exec('systemctl is-active syslog-daemon 2>/dev/null', $lines, $rc);
        if ($rc !== 127) {
            $running = ($rc === 0);
            $pid     = null;
            $uptime  = null;

            if ($running) {
                exec('systemctl show syslog-daemon --property=ExecMainPID 2>/dev/null', $pidOut);
                $pid = (int) str_replace('ExecMainPID=', '', $pidOut[0] ?? '');
                if (!$pid) $pid = null;

                exec('systemctl show syslog-daemon --property=ActiveEnterTimestamp 2>/dev/null', $tsOut);
                $tsStr = str_replace('ActiveEnterTimestamp=', '', $tsOut[0] ?? '');
                if ($tsStr !== '') {
                    $ts = strtotime($tsStr);
                    if ($ts !== false) {
                        $uptime = time() - $ts;
                    }
                }
            }

            return [
                'running' => $running,
                'method'  => 'systemd',
                'detail'  => $running ? 'active' : trim($lines[0] ?? 'inactive'),
                'pid'     => $pid,
                'uptime'  => $uptime,
            ];
        }

        exec('pgrep -f "syslog-daemon.php" 2>/dev/null', $pids, $rc2);
        $running = ($rc2 === 0);
        $pid     = $running ? (int)($pids[0] ?? 0) : null;
        $uptime  = null;
        if ($pid) {
            exec("ps -o etimes= -p {$pid} 2>/dev/null", $etOut, $etRc);
            $uptime = ($etRc === 0 && isset($etOut[0])) ? (int) trim($etOut[0]) : null;
        }
        return [
            'running' => $running,
            'method'  => 'pgrep',
            'detail'  => $running ? 'running' : 'not found',
            'pid'     => $pid ?: null,
            'uptime'  => $uptime,
        ];
    }

    private function getDbStatus(): array
    {
        try {
            $backend = SyslogBackend::fromConfig();
            $db      = $backend->getDb();
            $total   = (int) $db->fetchOne('SELECT COUNT(*) FROM syslog_message');
            $unacked = (int) $db->fetchOne('SELECT COUNT(*) FROM syslog_message WHERE acknowledged = 0');
            $deduped = (int) $db->fetchOne(
                'SELECT COALESCE(SUM(event_count - 1), 0) FROM syslog_message WHERE event_count > 1'
            );
            return [
                'ok'      => true,
                'total'   => $total,
                'unacked' => $unacked,
                'deduped' => $deduped,
                'error'   => null,
            ];
        } catch (\Exception $e) {
            return [
                'ok'      => false,
                'total'   => null,
                'unacked' => null,
                'deduped' => null,
                'error'   => $e->getMessage(),
            ];
        }
    }

    private function getSatellites(): array
    {
        try {
            $backend = SyslogBackend::fromConfig();
            $db      = $backend->getDb();
            return $db->fetchAll(
                'SELECT satellite_id, display_name, last_beacon_at, last_seen_at,
                        last_ip, version, message_count
                   FROM syslog_satellite
                  ORDER BY last_beacon_at DESC, last_seen_at DESC'
            ) ?: [];
        } catch (\Exception $e) {
            return [];
        }
    }

    private static array $POLLER_TYPES = [
        'elasticsearch', 'graylog', 'splunk', 'qradar',
        'logrhythm', 'sentinel', 'trellix', 'opsanio', 'generic',
    ];

    private function getPollerStatuses(): array
    {
        $cfg   = Config::module('syslog');
        $regex = '/^(' . implode('|', self::$POLLER_TYPES) . ')(?:_([a-z0-9_-]+))?$/i';
        $result = [];

        $spoolDir = Config::module('syslog')->get('spool', 'dir', '/var/spool/syslog-daemon');

        foreach ($cfg as $sectionName => $section) {
            if (!preg_match($regex, (string)$sectionName, $m)) continue;
            if ($section->get('enabled', '0') !== '1') continue;

            $type = strtolower($m[1]);
            $name = (isset($m[2]) && $m[2] !== '') ? $m[2] : 'default';

            // Host / resolved IP
            if ($type === 'generic') {
                $parsed = parse_url($section->get('url', ''));
                $host   = $parsed['host'] ?? '';
                $port   = $parsed['port'] ?? 443;
            } elseif ($type === 'sentinel') {
                $host = 'login.microsoftonline.com';
                $port = 443;
            } else {
                $host = $section->get('host', '');
                $port = (int)$section->get('port', 443);
            }
            $resolvedIp = '';
            if ($host !== '') {
                $ip = @gethostbyname($host);
                $resolvedIp = ($ip !== $host) ? $ip : ''; // empty when already an IP or unresolvable
            }

            // Cursor state from spool file
            $stateKey  = preg_replace('/[^a-z0-9]+/', '_', strtolower($sectionName));
            $stateFile = rtrim($spoolDir, '/') . '/poller_' . $stateKey . '.json';
            $cursor    = null;
            $cursorAge = null;
            if (is_readable($stateFile)) {
                $state = @json_decode((string)file_get_contents($stateFile), true);
                if (isset($state['cursor'])) {
                    $cursor = (string)$state['cursor'];
                    $t = strtotime($cursor);
                    if ($t !== false) $cursorAge = time() - $t;
                }
            }

            // Message count from DB
            $dbCount = null;
            try {
                $db      = SyslogBackend::fromConfig()->getDb();
                $dbCount = (int)$db->fetchOne(
                    $db->select()
                        ->from('syslog_message', ['cnt' => new \Zend_Db_Expr('COUNT(*)')])
                        ->where('poller = ?', $sectionName)
                );
            } catch (\Throwable $_) {}

            [$ok, $code, $error] = $this->probePoller($type, $section);
            $result[] = [
                'type'       => $type,
                'name'       => $name,
                'display'    => ucfirst($type) . ($name !== 'default' ? " ($name)" : ''),
                'host'       => $host,
                'port'       => $port,
                'resolvedIp' => $resolvedIp,
                'cursor'     => $cursor,
                'cursorAge'  => $cursorAge,
                'dbCount'    => $dbCount,
                'ok'         => $ok,
                'code'       => $code,
                'error'      => $error,
            ];
        }
        return $result;
    }

    private function probePoller(string $type, $section): array
    {
        if ($type === 'sentinel') {
            return $this->probeSentinel($section);
        }

        if ($type === 'generic') {
            $url = trim($section->get('url', ''));
            if ($url === '') return [false, 0, 'No URL configured'];
            $parsed = parse_url($url);
            $host   = $parsed['host'] ?? '';
            $port   = $parsed['port'] ?? (($parsed['scheme'] ?? 'https') === 'https' ? 443 : 80);
            $ssl    = (($parsed['scheme'] ?? 'https') === 'https');
        } else {
            $host = $section->get('host', '');
            $port = (int)$section->get('port', 443);
            $ssl  = ($section->get('scheme', 'https') === 'https');
            if ($host === '') return [false, 0, 'No host configured'];
        }

        // TCP connectivity check
        $sockHost = $ssl ? "ssl://{$host}" : $host;
        $sock = @fsockopen($sockHost, $port, $errno, $errstr, 3.0);
        if ($sock === false) {
            // Fallback: plain TCP (ssl:// fails without cert, try plain)
            $sock = @fsockopen($host, $port, $errno, $errstr, 3.0);
            if ($sock === false) {
                return [false, 0, "Unreachable ({$errstr})"];
            }
        }
        fclose($sock);

        // HTTP credential check
        $scheme  = $ssl ? 'https' : 'http';
        $path    = $this->pollerCheckPath($type);
        $url     = "{$scheme}://{$host}:{$port}{$path}";
        $headers = array_merge(['Accept: application/json'], $this->pollerAuthHeaders($type, $section));

        $ctx = stream_context_create([
            'http' => ['method' => 'GET', 'header' => implode("\r\n", $headers),
                       'ignore_errors' => true, 'timeout' => 5],
            'ssl'  => ['verify_peer' => false, 'verify_peer_name' => false],
        ]);
        @file_get_contents($url, false, $ctx);

        $code = 0;
        foreach ($http_response_header ?? [] as $h) {
            if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) { $code = (int)$m[1]; break; }
        }

        if ($code === 200 || $code === 201) {
            return [true, $code, null];
        }
        if ($code === 401 || $code === 403) {
            return [false, $code, "Authentication failed (HTTP {$code})"];
        }
        if ($code > 0) {
            return [true, $code, null]; // reachable, non-auth error (e.g. 404 on path) = OK
        }
        return [true, 0, null]; // TCP OK but no HTTP response — count as reachable
    }

    private function probeSentinel($section): array
    {
        $tenantId = trim($section->get('tenant_id', ''));
        $clientId = trim($section->get('client_id', ''));
        $secret   = trim($section->get('client_secret', ''));
        if ($tenantId === '' || $clientId === '' || $secret === '') {
            return [false, 0, 'Sentinel credentials not configured'];
        }
        $url  = "https://login.microsoftonline.com/{$tenantId}/oauth2/v2.0/token";
        $body = http_build_query([
            'grant_type'    => 'client_credentials',
            'client_id'     => $clientId,
            'client_secret' => $secret,
            'scope'         => 'https://api.loganalytics.io/.default',
        ]);
        $ctx = stream_context_create([
            'http' => ['method' => 'POST', 'header' => 'Content-Type: application/x-www-form-urlencoded',
                       'content' => $body, 'ignore_errors' => true, 'timeout' => 8],
        ]);
        $result = @file_get_contents($url, false, $ctx);
        $code = 0;
        foreach ($http_response_header ?? [] as $h) {
            if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) { $code = (int)$m[1]; break; }
        }
        if ($code === 200) return [true, 200, null];
        if ($code === 401 || $code === 400) {
            $decoded = @json_decode((string)$result, true);
            return [false, $code, $decoded['error_description'] ?? "Auth failed (HTTP {$code})"];
        }
        return [false, $code ?: 0, $code ? "HTTP {$code}" : 'Unreachable'];
    }

    private function pollerCheckPath(string $type): string
    {
        return match ($type) {
            'elasticsearch' => '/_cluster/health',
            'graylog'       => '/api/system',
            'splunk'        => '/services/server/info?output_mode=json',
            'qradar'        => '/api/system/information/versions',
            'logrhythm'     => '/lr-core-api/health',
            'trellix'       => '/trellix/xdr/v1/health',
            'opsanio'       => '/v1/health',
            default         => '/',
        };
    }

    private function pollerAuthHeaders(string $type, $section): array
    {
        $token = trim($section->get('token', $section->get('api_key', '')));
        $user  = trim($section->get('username', ''));
        $pass  = $section->get('password', '');

        return match ($type) {
            'elasticsearch',
            'splunk',
            'trellix'   => $user !== '' ? ['Authorization: Basic ' . base64_encode("{$user}:{$pass}")] : [],
            'graylog',
            'logrhythm',
            'opsanio'   => $token !== '' ? ["Authorization: Bearer {$token}"] : [],
            'qradar'    => $token !== '' ? ["SEC: {$token}"] : [],
            default     => [],
        };
    }

    private function getRedisStatus(): array
    {
        $cfg      = Config::module('syslog');
        $redisSec = $cfg->getSection('redis');
        $host     = $redisSec->get('host', '127.0.0.1');
        $port     = (int) $redisSec->get('port', 6382);
        $password = $redisSec->get('password', '');
        $listKey  = $redisSec->get('list_key', 'syslog:incoming');
        $db       = (int) $redisSec->get('db', 1);

        $errno = $errstr = null;
        $sock = @fsockopen($host, $port, $errno, $errstr, 2.0);

        if ($sock === false) {
            return ['ok' => false, 'error' => "Connect failed: {$errstr}", 'queue' => null, 'host' => $host, 'port' => $port];
        }

        try {
            $send = function (string $cmd) use ($sock): string {
                fwrite($sock, $cmd);
                $line = fgets($sock, 512);
                return rtrim($line ?? '');
            };

            if ($password !== '') {
                $send("AUTH {$password}\r\n");
            }
            if ($db !== 0) {
                $send("SELECT {$db}\r\n");
            }

            $resp  = $send("LLEN {$listKey}\r\n");
            $queue = (int) ltrim($resp, ':');

            $resp2 = $send("PING\r\n");
            $pong  = (strpos($resp2, 'PONG') !== false || strpos($resp2, '+PONG') !== false);

            fclose($sock);

            return [
                'ok'    => $pong,
                'queue' => $queue,
                'host'  => $host,
                'port'  => $port,
                'error' => $pong ? null : 'No PONG response',
            ];
        } catch (\Exception $e) {
            @fclose($sock);
            return ['ok' => false, 'error' => $e->getMessage(), 'queue' => null, 'host' => $host, 'port' => $port];
        }
    }
}
