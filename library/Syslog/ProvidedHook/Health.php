<?php

namespace Icinga\Module\Syslog\ProvidedHook;

use Exception;
use Icinga\Application\Config;
use Icinga\Application\Hook\HealthHook;
use ipl\Web\Url;

class Health extends HealthHook
{
    public function getName(): string
    {
        return 'Syslog Daemon';
    }

    public function getUrl(): Url
    {
        return Url::fromPath('syslog/health');
    }

    public function checkHealth(): void
    {
        $daemonOk = $this->isDaemonRunning($daemonDetail);
        $dbOk     = $this->isDbReachable();

        $cfg             = Config::module('syslog');
        $spoolSec        = $cfg->getSection('spool');
        $spoolType       = $spoolSec->get('type', 'none');
        $redisConfigured = ($spoolType === 'redis');
        $redisFallback   = ($spoolSec->get('fallback', 'none') === 'file');
        $redisOk         = true;
        $redisError      = null;

        if ($redisConfigured) {
            $redisOk = $this->isRedisReachable($redisError);
        }

        $metrics = [
            'daemon_running' => (int) $daemonOk,
            'db_reachable'   => (int) $dbOk,
        ];
        if ($redisConfigured) {
            $metrics['redis_reachable'] = (int) $redisOk;
        }
        $this->setMetrics($metrics);

        if (! $daemonOk) {
            $this->setState(self::STATE_CRITICAL);
            $this->setMessage('Syslog daemon is not running');
            return;
        }
        if (! $dbOk) {
            $this->setState(self::STATE_CRITICAL);
            $this->setMessage('Syslog daemon database is not reachable');
            return;
        }
        if ($redisConfigured && ! $redisOk) {
            if ($redisFallback) {
                $this->setState(self::STATE_WARNING);
                $this->setMessage('Syslog Redis spool unreachable - file fallback active: ' . ($redisError ?? 'unreachable'));
            } else {
                $this->setState(self::STATE_CRITICAL);
                $this->setMessage('Syslog Redis spool is not reachable: ' . ($redisError ?? 'unreachable'));
            }
            return;
        }

        $satWarning = $this->getSatelliteWarning();
        if ($satWarning !== null) {
            $this->setState(self::STATE_WARNING);
            $this->setMessage($satWarning);
            return;
        }

        $pollerWarning = $this->getPollerWarning();
        if ($pollerWarning !== null) {
            $this->setState(self::STATE_WARNING);
            $this->setMessage($pollerWarning);
            return;
        }

        $this->setState(self::STATE_OK);
        $this->setMessage('Syslog daemon is running' . ($daemonDetail ? ' (' . $daemonDetail . ')' : ''));
    }

    private function getPollerWarning(): ?string
    {
        try {
            $cfg   = Config::module('syslog');
            $types = ['elasticsearch','graylog','splunk','qradar','logrhythm','sentinel','trellix','opsanio','generic','wazuh'];
            $regex = '/^(' . implode('|', $types) . ')(?:_([a-z0-9_-]+))?$/i';
            $failed = [];

            foreach ($cfg as $sectionName => $section) {
                if (!preg_match($regex, (string)$sectionName, $m)) continue;
                if ($section->get('enabled', '0') !== '1') continue;

                $type = strtolower($m[1]);
                $name = (isset($m[2]) && $m[2] !== '') ? $m[2] : 'default';
                $display = ucfirst($type) . ($name !== 'default' ? " ($name)" : '');

                [$ok,, $error] = $this->probePollerQuick($type, $section);
                if (!$ok) {
                    $failed[] = $display . ($error ? " ({$error})" : '');
                }
            }

            return empty($failed) ? null
                : 'External poller(s) unreachable: ' . implode(', ', $failed);
        } catch (Exception $e) {
            return null;
        }
    }

    private function probePollerQuick(string $type, $section): array
    {
        if ($type === 'sentinel') {
            $tenantId = trim($section->get('tenant_id', ''));
            $clientId = trim($section->get('client_id', ''));
            $secret   = trim($section->get('client_secret', ''));
            if ($tenantId === '' || $clientId === '' || $secret === '') {
                return [false, 0, 'credentials not configured'];
            }
            $url  = "https://login.microsoftonline.com/{$tenantId}/oauth2/v2.0/token";
            $body = http_build_query([
                'grant_type' => 'client_credentials', 'client_id' => $clientId,
                'client_secret' => $secret, 'scope' => 'https://api.loganalytics.io/.default',
            ]);
            $ctx = stream_context_create([
                'http' => ['method' => 'POST', 'header' => 'Content-Type: application/x-www-form-urlencoded',
                           'content' => $body, 'ignore_errors' => true, 'timeout' => 8],
            ]);
            @file_get_contents($url, false, $ctx);
            $code = 0;
            foreach ($http_response_header ?? [] as $h) {
                if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m2)) { $code = (int)$m2[1]; break; }
            }
            return $code === 200 ? [true, 200, null] : [false, $code, "auth failed (HTTP {$code})"];
        }

        if ($type === 'generic') {
            $url = trim($section->get('url', ''));
            if ($url === '') return [false, 0, 'no URL configured'];
            $parsed = parse_url($url);
            $host   = $parsed['host'] ?? '';
            $port   = $parsed['port'] ?? (($parsed['scheme'] ?? 'https') === 'https' ? 443 : 80);
        } else {
            $host = $section->get('host', '');
            $port = (int)$section->get('port', 443);
            if ($host === '') return [false, 0, 'no host configured'];
        }

        $sock = @fsockopen($host, $port, $errno, $errstr, 3.0);
        if ($sock !== false) { fclose($sock); return [true, 0, null]; }
        // Try SSL wrapper
        $sock = @fsockopen("ssl://{$host}", $port, $errno, $errstr, 3.0);
        if ($sock !== false) { fclose($sock); return [true, 0, null]; }
        return [false, 0, "unreachable ({$errstr})"];
    }

    private function getSatelliteWarning(): ?string
    {
        try {
            $cfg   = Config::module('syslog');
            $dbSec = $cfg->getSection('database');
            $type  = strtolower($dbSec->get('type', 'mysql'));
            $host  = $dbSec->get('host', 'localhost');
            $port  = (int) $dbSec->get('port', 3306);
            $name  = $dbSec->get('dbname', '');
            $user  = $dbSec->get('username', '');
            $pass  = $dbSec->get('password', '');

            $dsn  = in_array($type, ['mysql', 'mariadb'])
                ? "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4"
                : "pgsql:host={$host};port={$port};dbname={$name};connect_timeout=3";
            $pdo  = new \PDO($dsn, $user, $pass, [\PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION]);
            $rows = $pdo->query(
                'SELECT satellite_id, last_beacon_at FROM syslog_satellite'
            )->fetchAll(\PDO::FETCH_ASSOC);

            if (empty($rows)) {
                return null;
            }

            $now   = time();
            $stale = [];
            foreach ($rows as $row) {
                if (empty($row['last_beacon_at'])) {
                    $stale[] = $row['satellite_id'] . ' (no beacon yet)';
                    continue;
                }
                $age = $now - (int) strtotime(substr((string) $row['last_beacon_at'], 0, 19) . ' UTC');
                if ($age > 600) {
                    $mins = round($age / 60);
                    $stale[] = $row['satellite_id'] . " ({$mins}min ago)";
                }
            }

            return empty($stale) ? null
                : 'Satellite(s) missed heartbeat: ' . implode(', ', $stale);
        } catch (Exception $e) {
            return null;
        }
    }

    private function isDaemonRunning(?string &$detail): bool
    {
        exec('systemctl is-active icinga-syslog 2>/dev/null', $lines, $rc);
        if ($rc !== 127) {
            $detail = trim($lines[0] ?? ($rc === 0 ? 'active' : 'inactive'));
            return $rc === 0;
        }

        exec('pgrep -f "syslog-daemon.php" 2>/dev/null', $pids, $rc2);
        if ($rc2 === 0) {
            $detail = 'pid ' . implode(', ', $pids);
            return true;
        }
        $detail = null;
        return false;
    }

    private function isDbReachable(): bool
    {
        try {
            $cfg  = Config::module('syslog');
            $sec  = $cfg->getSection('database');
            $type = strtolower($sec->get('type', 'mysql'));
            $host = $sec->get('host', 'localhost');
            $port = (int) $sec->get('port', 3306);
            $name = $sec->get('dbname', '');
            $user = $sec->get('username', '');
            $pass = $sec->get('password', '');

            if (in_array($type, ['mysql', 'mariadb'])) {
                $dsn = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
                $pdo = new \PDO($dsn, $user, $pass, [
                    \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
                    \PDO::ATTR_TIMEOUT => 3,
                ]);
            } else {
                $dsn = "pgsql:host={$host};port={$port};dbname={$name};connect_timeout=3";
                $pdo = new \PDO($dsn, $user, $pass, [
                    \PDO::ATTR_ERRMODE => \PDO::ERRMODE_EXCEPTION,
                ]);
            }
            $pdo->query('SELECT 1');
            return true;
        } catch (Exception $e) {
            return false;
        }
    }

    private function isRedisReachable(?string &$error): bool
    {
        $cfg      = Config::module('syslog');
        $redisSec = $cfg->getSection('redis');
        $host     = $redisSec->get('host', '127.0.0.1');
        $port     = (int) $redisSec->get('port', 6382);
        $password = $redisSec->get('password', '');
        $db       = (int) $redisSec->get('db', 1);

        $errno = $errstr = null;
        $sock = @fsockopen($host, $port, $errno, $errstr, 2.0);
        if ($sock === false) {
            $error = "Connect to {$host}:{$port} failed: {$errstr}";
            return false;
        }

        try {
            if ($password !== '') {
                fwrite($sock, "AUTH {$password}\r\n");
                fgets($sock, 128);
            }
            if ($db !== 0) {
                fwrite($sock, "SELECT {$db}\r\n");
                fgets($sock, 128);
            }
            fwrite($sock, "PING\r\n");
            $resp = fgets($sock, 128);
            fclose($sock);

            if (strpos($resp ?? '', 'PONG') === false) {
                $error = 'No PONG response';
                return false;
            }
            $error = null;
            return true;
        } catch (Exception $e) {
            @fclose($sock);
            $error = $e->getMessage();
            return false;
        }
    }
}
