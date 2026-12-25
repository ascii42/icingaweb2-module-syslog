<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Application\Config;
use Icinga\Web\Controller;

/**
 * HTTP ingest API for satellite syslog forwarders.
 *
 * Authentication: IcingaWeb2 HTTP Basic auth with a machine user
 * that has the 'syslog/ingest' permission.
 *
 * --- Ingest endpoint ---
 * POST /icingaweb2/syslog/api/ingest
 * Content-Type: application/json
 * Authorization: Basic base64(username:password)
 *
 * {
 *   "satellite_id": "sat-01",
 *   "host_address": "192.168.1.1",
 *   "host_name":    "server.example.com",
 *   "facility":     1,
 *   "severity":     3,
 *   "program":      "sshd",
 *   "pid":          1234,
 *   "msg_id":       null,
 *   "message":      "Failed password for root",
 *   "raw_message":  "<11>Dec 22 10:00:00 server sshd[1234]: Failed password..."
 * }
 *
 * Response: {"ok": true}  |  {"ok": true, "deduped": true}  |  {"error": "..."}
 *
 * --- Beacon endpoint ---
 * POST /icingaweb2/syslog/api/beacon
 * Content-Type: application/json
 *
 * {
 *   "satellite_id": "sat-01",
 *   "version":      "1.0",
 *   "hostname":     "satellite.example.com"
 * }
 *
 * Response: {"ok": true, "config": {"filter_rules": [...], "hash": "..."}}
 */
class ApiController extends Controller
{
    public function init(): void
    {
        // IcingaWeb2 handles HTTP Basic auth automatically for requests
        // that include Accept: application/json (isApiRequest() == true).
    }

    // -------------------------------------------------------------------------
    // POST /syslog/api/ingest
    // -------------------------------------------------------------------------
    public function ingestAction(): void
    {
        $this->prepareApiResponse();

        if (!$this->hasPermission('syslog/ingest')) {
            $this->apiError(403, 'Forbidden: syslog/ingest permission required');
            return;
        }
        if (!$this->getRequest()->isPost()) {
            $this->apiError(405, 'Method not allowed');
            return;
        }

        $data = $this->parseJsonBody();
        if ($data === null) {
            $this->apiError(400, 'Invalid JSON body');
            return;
        }

        $satelliteId = trim($data['satellite_id'] ?? '');
        $hostAddress = trim($data['host_address'] ?? '');
        if ($hostAddress === '') {
            $this->apiError(422, 'host_address is required');
            return;
        }

        try {
            $cfg      = Config::module('syslog');
            $pdo      = $this->buildPdo($cfg->getSection('database'));
            $isPg     = strtolower($cfg->get('database', 'type', 'mysql')) === 'pgsql';
            $sourceIp = $this->getRequest()->getServer('REMOTE_ADDR', '');

            $deduped = $this->insertMessage($pdo, $isPg, $satelliteId, $data);

            if ($satelliteId !== '') {
                $this->upsertSatellite($pdo, $isPg, $satelliteId, $sourceIp, null, true);
            }

            echo json_encode(['ok' => true, 'deduped' => $deduped]);
        } catch (\Exception $e) {
            $this->apiError(500, $e->getMessage());
        }
    }

    // -------------------------------------------------------------------------
    // POST /syslog/api/beacon
    // -------------------------------------------------------------------------
    public function beaconAction(): void
    {
        $this->prepareApiResponse();

        if (!$this->hasPermission('syslog/ingest')) {
            $this->apiError(403, 'Forbidden: syslog/ingest permission required');
            return;
        }
        if (!$this->getRequest()->isPost()) {
            $this->apiError(405, 'Method not allowed');
            return;
        }

        $data = $this->parseJsonBody();
        if ($data === null) {
            $this->apiError(400, 'Invalid JSON body');
            return;
        }

        $satelliteId = trim($data['satellite_id'] ?? '');
        if ($satelliteId === '') {
            $this->apiError(422, 'satellite_id is required');
            return;
        }

        try {
            $cfg      = Config::module('syslog');
            $pdo      = $this->buildPdo($cfg->getSection('database'));
            $isPg     = strtolower($cfg->get('database', 'type', 'mysql')) === 'pgsql';
            $sourceIp = $this->getRequest()->getServer('REMOTE_ADDR', '');
            $version  = trim($data['version'] ?? '');

            $this->upsertSatellite($pdo, $isPg, $satelliteId, $sourceIp, $version ?: null, false);

            $satConfig = $this->buildSatelliteConfig($pdo, $satelliteId);

            echo json_encode(['ok' => true, 'config' => $satConfig]);
        } catch (\Exception $e) {
            $this->apiError(500, $e->getMessage());
        }
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    private function insertMessage(\PDO $pdo, bool $isPg, string $satelliteId, array $d): bool
    {
        $hostAddress = trim($d['host_address'] ?? '');
        $hostName    = trim($d['host_name']    ?? '') ?: null;
        $facility    = max(0, min(23, (int)($d['facility'] ?? 1)));
        $severity    = max(0, min(7,  (int)($d['severity'] ?? 6)));
        $program     = trim($d['program']      ?? '') ?: null;
        $pid         = isset($d['pid']) && is_numeric($d['pid']) ? (int)$d['pid'] : null;
        $msgId       = trim($d['msg_id']       ?? '') ?: null;
        $message     = trim($d['message']      ?? '');
        $raw         = trim($d['raw_message']  ?? '') ?: null;
        $satId       = $satelliteId ?: null;
        $now         = gmdate('Y-m-d H:i:s.') . sprintf('%03d', round(microtime(true) * 1000) % 1000);

        // Build dedup fingerprint: sha1(host_address|program|message)
        $fingerprint = sha1($hostAddress . '|' . ($program ?? '') . '|' . $message);

        // Check for existing unacknowledged duplicate
        $existing = $pdo->prepare(
            "SELECT id FROM syslog_message
              WHERE fingerprint = ? AND acknowledged = 0
              LIMIT 1"
        );
        $existing->execute([$fingerprint]);
        $existingRow = $existing->fetch(\PDO::FETCH_ASSOC);

        if ($existingRow) {
            if ($isPg) {
                $pdo->prepare(
                    "UPDATE syslog_message SET event_count = event_count + 1, last_seen_at = ?
                      WHERE id = ?"
                )->execute([$now, $existingRow['id']]);
            } else {
                $pdo->prepare(
                    "UPDATE syslog_message SET event_count = event_count + 1, last_seen_at = ?
                      WHERE id = ?"
                )->execute([$now, $existingRow['id']]);
            }
            return true;
        }

        $pdo->prepare(
            "INSERT INTO syslog_message
               (received_at, host_address, host_name, facility, severity,
                program, pid, msg_id, message, raw_message,
                fingerprint, satellite)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )->execute([
            $now, $hostAddress, $hostName, $facility, $severity,
            $program, $pid, $msgId, $message, $raw,
            $fingerprint, $satId,
        ]);

        return false;
    }

    private function upsertSatellite(
        \PDO   $pdo,
        bool   $isPg,
        string $satelliteId,
        string $sourceIp,
        ?string $version,
        bool   $isMessage
    ): void {
        $now = gmdate('Y-m-d H:i:s.') . sprintf('%03d', round(microtime(true) * 1000) % 1000);

        // Check if satellite exists
        $check = $pdo->prepare("SELECT id FROM syslog_satellite WHERE satellite_id = ?");
        $check->execute([$satelliteId]);
        $exists = (bool)$check->fetchColumn();

        if (!$exists) {
            $pdo->prepare(
                "INSERT INTO syslog_satellite
                   (satellite_id, last_ip, version, message_count, created_at,
                    last_seen_at, last_beacon_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?)"
            )->execute([
                $satelliteId, $sourceIp, $version,
                $isMessage ? 1 : 0,
                $now,
                $isMessage ? $now : null,
                $isMessage ? null : $now,
            ]);
        } else {
            if ($isMessage) {
                $pdo->prepare(
                    "UPDATE syslog_satellite
                        SET last_seen_at   = ?,
                            last_ip        = ?,
                            message_count  = message_count + 1
                      WHERE satellite_id = ?"
                )->execute([$now, $sourceIp, $satelliteId]);
            } else {
                $sets = "last_beacon_at = ?, last_ip = ?";
                $params = [$now, $sourceIp];
                if ($version !== null) {
                    $sets    .= ", version = ?";
                    $params[] = $version;
                }
                $params[] = $satelliteId;
                $pdo->prepare("UPDATE syslog_satellite SET {$sets} WHERE satellite_id = ?")
                    ->execute($params);
            }
        }
    }

    private function buildSatelliteConfig(\PDO $pdo, string $satelliteId): array
    {
        $rows = $pdo->query(
            "SELECT id, name, priority, action, action_param, match_mode, conditions
               FROM syslog_filter
              WHERE enabled = 1
              ORDER BY priority ASC"
        )->fetchAll(\PDO::FETCH_ASSOC);

        $rules = [];
        foreach ($rows as $row) {
            $row['conditions'] = is_string($row['conditions'])
                ? (json_decode($row['conditions'], true) ?? [])
                : (array) $row['conditions'];
            $rules[] = $row;
        }

        $payload = ['filter_rules' => $rules];

        // Resolve effective satellite features:
        // 1. Start with global defaults from [satellite_features] in config.ini
        // 2. If the satellite has per-satellite features_json set, use those instead
        $modCfg = \Icinga\Application\Config::module('syslog');
        $feat   = (array) $modCfg->getSection('satellite_features');
        $ptRaw  = $feat['proxy_targets'] ?? '[]';
        $proxyTargets = is_string($ptRaw) ? (json_decode($ptRaw, true) ?: []) : [];

        $features = [
            'http_input_enabled' => ($feat['http_input_enabled'] ?? '0') === '1',
            'http_input_port'    => max(1024, min(65535, (int)($feat['http_input_port'] ?? 8514))),
            'tls_tcp_enabled'    => ($feat['tls_tcp_enabled']    ?? '0') === '1',
            'tls_cert_file'      => (string)($feat['tls_cert_file'] ?? ''),
            'tls_key_file'       => (string)($feat['tls_key_file']  ?? ''),
            'proxy_targets'      => $proxyTargets,
        ];

        // Per-satellite override: if features_json is set, replace the global defaults entirely
        try {
            $stmt = $pdo->prepare("SELECT features_json FROM syslog_satellite WHERE satellite_id = ?");
            $stmt->execute([$satelliteId]);
            $row = $stmt->fetch(\PDO::FETCH_ASSOC);
            if ($row && $row['features_json'] !== null) {
                $override = @json_decode($row['features_json'], true);
                if (is_array($override)) {
                    $features = $override;
                }
            }
        } catch (\Exception $e) {
            // features_json column may not exist on old schema — fall back to global
        }

        $payload['satellite_features'] = $features;
        $payload['hash'] = md5(json_encode($payload));
        return $payload;
    }

    private function prepareApiResponse(): void
    {
        $this->_helper->layout->disableLayout();
        $this->_helper->viewRenderer->setNoRender(true);
        $this->getResponse()->setHeader('Content-Type', 'application/json', true);
    }

    private function apiError(int $code, string $message): void
    {
        $this->getResponse()->setHttpResponseCode($code);
        echo json_encode(['error' => $message]);
    }

    private function parseJsonBody(): ?array
    {
        $body = $this->getRequest()->getRawBody();
        $data = @json_decode($body, true);
        return is_array($data) ? $data : null;
    }

    private function buildPdo($dbSec): \PDO
    {
        $type = strtolower($dbSec->get('type', 'mysql'));
        $host = $dbSec->get('host', 'localhost');
        $port = (int)$dbSec->get('port', 3306);
        $name = $dbSec->get('dbname', '');
        $user = $dbSec->get('username', '');
        $pass = $dbSec->get('password', '');

        if (in_array($type, ['mysql', 'mariadb'])) {
            $dsn     = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
            $timeout = defined('PDO::MYSQL_ATTR_CONNECT_TIMEOUT') ? \PDO::MYSQL_ATTR_CONNECT_TIMEOUT : 2007;
            $opts    = [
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
}
