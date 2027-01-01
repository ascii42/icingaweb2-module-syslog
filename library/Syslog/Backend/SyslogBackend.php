<?php

namespace Icinga\Module\Syslog\Backend;

use Icinga\Application\Config;

class SyslogBackend
{
    /** @var \Zend_Db_Adapter_Abstract */
    protected $db;

    /** @var string */
    protected $dbType = 'mysql';

    /** @var string[] host/IP glob patterns from role restrictions */
    private array $hostRestrictions = [];

    /** @var int[] facility integers from role restrictions */
    private array $facilityRestrictions = [];

    public function __construct(\Zend_Db_Adapter_Abstract $db, string $dbType = 'mysql')
    {
        $this->db     = $db;
        $this->dbType = $dbType;
    }

    /**
     * Apply IcingaWeb2 role restrictions. Call once per request with values from
     * Controller::getRestrictions('syslog/filter/host') and 'syslog/filter/facility'.
     *
     * @param string[] $hostPatterns   e.g. ['10.42.89.*', '10.42.90.*']
     * @param string[] $facilityValues e.g. ['kern', 'auth'] or ['0', '4']
     */
    public function setRestrictions(array $hostPatterns, array $facilityValues): void
    {
        $this->hostRestrictions = array_values(array_filter(array_map('trim', $hostPatterns)));

        static $nameToInt = [
            'kern'=>0,'user'=>1,'mail'=>2,'daemon'=>3,'auth'=>4,'syslog'=>5,
            'lpr'=>6,'news'=>7,'uucp'=>8,'cron'=>9,'authpriv'=>10,'ftp'=>11,
            'local0'=>16,'local1'=>17,'local2'=>18,'local3'=>19,
            'local4'=>20,'local5'=>21,'local6'=>22,'local7'=>23,
        ];
        $ints = [];
        foreach ($facilityValues as $v) {
            $v = trim($v);
            if ($v === '') continue;
            $ints[] = is_numeric($v) ? (int)$v : ($nameToInt[$v] ?? null);
        }
        $this->facilityRestrictions = array_values(array_filter($ints, fn($x) => $x !== null));
    }

    /** Returns a SQL AND-fragment for the active restrictions, or '' if none. */
    public function restrictionWhere(string $hostCol = 'host_address', string $nameCol = 'host_name', string $facCol = 'facility'): string
    {
        $clauses = [];
        if (!empty($this->hostRestrictions)) {
            $parts = [];
            foreach ($this->hostRestrictions as $pattern) {
                $p = str_replace('*', '%', $pattern);
                $parts[] = "{$hostCol} LIKE " . $this->db->quote($p)
                         . " OR {$nameCol} LIKE " . $this->db->quote($p);
            }
            $clauses[] = '(' . implode(' OR ', $parts) . ')';
        }
        if (!empty($this->facilityRestrictions)) {
            $clauses[] = "{$facCol} IN (" . implode(',', $this->facilityRestrictions) . ')';
        }
        return $clauses ? implode(' AND ', $clauses) : '';
    }

    private function applyRestrictions(\Zend_Db_Select $select, string $alias = 'm'): void
    {
        $w = $this->restrictionWhere("{$alias}.host_address", "{$alias}.host_name", "{$alias}.facility");
        if ($w !== '') {
            $select->where(new \Zend_Db_Expr($w));
        }
    }

    public function isPgsql(): bool
    {
        return $this->dbType === 'pgsql';
    }

    public static function fromConfig(): self
    {
        $cfg  = Config::module('syslog');
        $sec  = $cfg->getSection('database');
        $type = strtolower($sec->get('type', 'mysql'));

        if (in_array($type, ['mysql', 'mariadb'])) {
            $adapter = 'Pdo_Mysql';
            $params  = [
                'host'           => $sec->get('host', 'localhost'),
                'port'           => (int)$sec->get('port', 3306),
                'dbname'         => $sec->get('dbname', 'icingaweb2'),
                'username'       => $sec->get('username', ''),
                'password'       => $sec->get('password', ''),
                'charset'        => 'utf8mb4',
                'driver_options' => [\PDO::ATTR_PERSISTENT => true],
            ];
        } else {
            $adapter = 'Pdo_Pgsql';
            $params  = [
                'host'           => $sec->get('host', 'localhost'),
                'port'           => (int)$sec->get('port', 5432),
                'dbname'         => $sec->get('dbname', 'icingaweb2'),
                'username'       => $sec->get('username', ''),
                'password'       => $sec->get('password', ''),
                'driver_options' => [\PDO::ATTR_PERSISTENT => true],
            ];
        }

        $db = \Zend_Db::factory($adapter === 'Pdo_Mysql' ? 'Pdo_Mysql' : 'Pdo_Pgsql', $params);
        $db->setFetchMode(\Zend_Db::FETCH_ASSOC);
        return new static($db, in_array($type, ['mysql', 'mariadb']) ? 'mysql' : 'pgsql');
    }

    public function getDb(): \Zend_Db_Adapter_Abstract
    {
        return $this->db;
    }

    // -------------------------------------------------------------------------
    // Facility / severity helpers
    // -------------------------------------------------------------------------

    public static function facilityName(int $f): string
    {
        return [
            0 => 'kern', 1 => 'user', 2 => 'mail', 3 => 'daemon',
            4 => 'auth', 5 => 'syslog', 6 => 'lpr', 7 => 'news',
            8 => 'uucp', 9 => 'cron', 10 => 'authpriv', 11 => 'ftp',
            12 => 'ntp', 13 => 'audit', 14 => 'alert', 15 => 'clock',
            16 => 'local0', 17 => 'local1', 18 => 'local2', 19 => 'local3',
            20 => 'local4', 21 => 'local5', 22 => 'local6', 23 => 'local7',
        ][$f] ?? "facility{$f}";
    }

    public static function severityName(int $s): string
    {
        return [
            0 => 'emergency', 1 => 'alert', 2 => 'critical', 3 => 'error',
            4 => 'warning', 5 => 'notice', 6 => 'info', 7 => 'debug',
        ][$s] ?? "unknown";
    }

    // -------------------------------------------------------------------------
    // Message queries
    // -------------------------------------------------------------------------

    public function selectMessages(array $filters = [], ?string $search = null): \Zend_Db_Select
    {
        $tagsExpr = $this->isPgsql()
            ? "(SELECT STRING_AGG(tag, ',' ORDER BY tag) FROM syslog_tag WHERE message_id = m.id)"
            : "(SELECT GROUP_CONCAT(tag ORDER BY tag SEPARATOR ',') FROM syslog_tag WHERE message_id = m.id)";

        $select = $this->db->select()
            ->from(['m' => 'syslog_message'], [
                'id', 'received_at', 'host_address', 'host_name',
                'facility', 'severity', 'program', 'pid', 'msg_id',
                'message', 'acknowledged', 'acknowledged_by', 'acknowledged_at',
                'event_count', 'last_seen_at', 'satellite', 'poller', 'parsed_fields',
                'tags' => new \Zend_Db_Expr($tagsExpr),
            ])
            ->where('m.delete_pending = 0')
            ->order(new \Zend_Db_Expr('COALESCE(m.last_seen_at, m.received_at) DESC'));

        // Source filter: 'native', 'satellite:X', 'poller:X'
        if (!empty($filters['source'])) {
            $src = $filters['source'];
            if ($src === 'native') {
                $select->where('m.satellite IS NULL AND m.poller IS NULL');
            } elseif (strncmp($src, 'satellite:', 10) === 0) {
                $select->where('m.satellite = ?', substr($src, 10));
            } elseif (strncmp($src, 'poller:', 7) === 0) {
                $select->where('m.poller = ?', substr($src, 7));
            }
            unset($filters['source']);
        }

        foreach ($filters as $col => $val) {
            if ($val !== null && $val !== '') {
                $select->where("m.{$col} = ?", $val);
            }
        }

        $this->applyRestrictions($select, 'm');

        if ($search !== null && $search !== '') {
            $this->applySearch($select, $search);
        }

        return $select;
    }

    /**
     * Apply a free-text search string to the given select.
     *
     * Terms of the form  field:value  are matched against parsed_fields using
     * JSON_EXTRACT; all other terms are matched with LIKE against the standard
     * text columns (host_address, host_name, program, message, parsed_fields).
     */
    private function applySearch(\Zend_Db_Select $select, string $search): void
    {
        preg_match_all('/"[^"]*"|\S+/', $search, $tokens);
        $terms = $tokens[0];

        foreach ($terms as $term) {
            $term = trim($term, '"');
            if ($term === '') continue;

            if (preg_match('/^([a-z_][a-z0-9_]{0,30}):(.+)$/i', $term, $m)) {
                // field:value -> JSON field lookup
                $jsonPath     = $this->db->quote('$.' . $m[1]);
                $exactValue   = $this->db->quote($m[2]);
                $likeValue    = $this->db->quote('%' . $m[2] . '%');
                if ($this->isPgsql()) {
                    $col = $this->db->quoteIdentifier($m[1]);
                    $select->where(
                        "m.parsed_fields::jsonb->>{$col} = {$exactValue}"
                        . " OR m.parsed_fields::jsonb->>{$col} LIKE {$likeValue}"
                    );
                } else {
                    $select->where(
                        "JSON_UNQUOTE(JSON_EXTRACT(m.parsed_fields, {$jsonPath})) = {$exactValue}"
                        . " OR JSON_UNQUOTE(JSON_EXTRACT(m.parsed_fields, {$jsonPath})) LIKE {$likeValue}"
                    );
                }
            } else {
                $like = '%' . $term . '%';
                $select->where(
                    $this->db->quoteInto('m.host_address LIKE ?', $like)
                    . ' OR ' . $this->db->quoteInto('m.host_name LIKE ?', $like)
                    . ' OR ' . $this->db->quoteInto('m.program LIKE ?', $like)
                    . ' OR ' . $this->db->quoteInto('m.message LIKE ?', $like)
                    . ' OR ' . $this->db->quoteInto('m.parsed_fields LIKE ?', $like)
                );
            }
        }
    }

    public function fetchMessage(int $id): ?array
    {
        $row = $this->db->fetchRow(
            $this->db->select()->from('syslog_message')->where('id = ?', $id)
        );
        if (!$row) return null;
        $row = (array) $row;
        $tags = $this->db->fetchCol(
            $this->db->select()->from('syslog_tag', ['tag'])->where('message_id = ?', $id)->order('tag')
        );
        $row['tags'] = $tags ? implode(',', $tags) : null;
        return $row;
    }

    public function acknowledgeMessage(int $id, string $username): bool
    {
        return (bool) $this->db->update('syslog_message', [
            'acknowledged'    => 1,
            'acknowledged_by' => $username,
            'acknowledged_at' => date('Y-m-d H:i:s'),
        ], $this->db->quoteInto('id = ?', $id));
    }

    public function unacknowledgeMessage(int $id): bool
    {
        return (bool) $this->db->update('syslog_message', [
            'acknowledged'    => 0,
            'acknowledged_by' => null,
            'acknowledged_at' => null,
        ], $this->db->quoteInto('id = ?', $id));
    }

    public function deleteMessage(int $id): bool
    {
        return (bool) $this->db->update('syslog_message', [
            'acknowledged'    => 1,
            'acknowledged_by' => 'deleted',
            'acknowledged_at' => date('Y-m-d H:i:s'),
            'delete_pending'  => 1,
        ], $this->db->quoteInto('id = ?', $id));
    }

    public function deleteMessages(array $ids): int
    {
        if (empty($ids)) return 0;
        return $this->db->update('syslog_message', [
            'acknowledged'    => 1,
            'acknowledged_by' => 'deleted',
            'acknowledged_at' => date('Y-m-d H:i:s'),
            'delete_pending'  => 1,
        ], $this->db->quoteInto('id IN (?)', $ids));
    }

    public function acknowledgeMessages(array $ids, string $username): int
    {
        if (empty($ids)) return 0;
        return $this->db->update('syslog_message', [
            'acknowledged'    => 1,
            'acknowledged_by' => $username,
            'acknowledged_at' => date('Y-m-d H:i:s'),
        ], $this->db->quoteInto('id IN (?) AND acknowledged = 0', $ids));
    }

    public function acknowledgeAllMessages(array $filters, ?string $search, string $username): int
    {
        $where = ['acknowledged = 0'];
        foreach ($filters as $col => $val) {
            if ($val !== null && $val !== '' && $col !== 'acknowledged') {
                $where[] = $this->db->quoteInto("{$col} = ?", $val);
            }
        }
        if ($search !== null && $search !== '') {
            $like = '%' . $search . '%';
            $where[] = '('
                . $this->db->quoteInto('host_address LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('host_name LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('program LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('message LIKE ?', $like)
                . ')';
        }
        return $this->db->update('syslog_message', [
            'acknowledged'    => 1,
            'acknowledged_by' => $username,
            'acknowledged_at' => date('Y-m-d H:i:s'),
        ], implode(' AND ', $where));
    }

    public function mergeMessages(array $ids): array
    {
        if (count($ids) < 2) {
            return ['primary_id' => $ids[0] ?? 0, 'merged_count' => 0];
        }
        $ids = array_values(array_unique(array_filter(array_map('intval', $ids))));
        sort($ids);

        $rows = $this->db->fetchAll(
            $this->db->select()
                ->from('syslog_message', ['id', 'received_at', 'last_seen_at', 'event_count'])
                ->where($this->db->quoteInto('id IN (?)', $ids))
        );
        if (empty($rows)) {
            return ['primary_id' => 0, 'merged_count' => 0];
        }

        $primaryId  = $ids[0];
        $totalCount = 0;
        $latestTime = null;
        foreach ($rows as $row) {
            $row        = (array) $row;
            $totalCount += max(1, (int)($row['event_count'] ?? 1));
            foreach ([$row['received_at'] ?? null, $row['last_seen_at'] ?? null] as $t) {
                if ($t && ($latestTime === null || $t > $latestTime)) {
                    $latestTime = $t;
                }
            }
        }

        $removeIds = array_values(array_filter($ids, fn($i) => $i !== $primaryId));
        $this->db->update('syslog_message', [
            'event_count'  => $totalCount,
            'last_seen_at' => $latestTime,
        ], $this->db->quoteInto('id = ?', $primaryId));
        if (!empty($removeIds)) {
            $this->db->delete('syslog_message', $this->db->quoteInto('id IN (?)', $removeIds));
        }
        return ['primary_id' => $primaryId, 'merged_count' => count($removeIds)];
    }

    public function deleteAllMessages(array $filters, ?string $search): int
    {
        $where = [];
        foreach ($filters as $col => $val) {
            if ($val !== null && $val !== '') {
                $where[] = $this->db->quoteInto("{$col} = ?", $val);
            }
        }
        if ($search !== null && $search !== '') {
            $like = '%' . $search . '%';
            $where[] = '('
                . $this->db->quoteInto('host_address LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('host_name LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('program LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('message LIKE ?', $like)
                . ')';
        }
        return $this->db->update('syslog_message', [
            'acknowledged'    => 1,
            'acknowledged_by' => 'deleted',
            'acknowledged_at' => date('Y-m-d H:i:s'),
            'delete_pending'  => 1,
        ], $where ? implode(' AND ', $where) : '1 = 1');
    }

    public function selectMessageChart(array $filters = [], ?string $search = null): array
    {
        $select = $this->db->select()
            ->from(['m' => 'syslog_message'], [
                'bucket'   => new \Zend_Db_Expr(
                    $this->isPgsql()
                        ? "TO_CHAR(m.received_at, 'YYYY-MM-DD HH24:00')"
                        : "DATE_FORMAT(m.received_at, '%Y-%m-%d %H:00')"
                ),
                'severity' => 'm.severity',
                'cnt' => new \Zend_Db_Expr('COUNT(*)'),
            ])
            ->where('m.received_at >= ?', date('Y-m-d H:i:s', strtotime('-24 hours')))
            ->group(['bucket', 'm.severity'])
            ->order('bucket ASC');

        // Source filter: 'native', 'satellite:X', 'poller:X'
        if (!empty($filters['source'])) {
            $src = $filters['source'];
            if ($src === 'native') {
                $select->where('m.satellite IS NULL AND m.poller IS NULL');
            } elseif (strncmp($src, 'satellite:', 10) === 0) {
                $select->where('m.satellite = ?', substr($src, 10));
            } elseif (strncmp($src, 'poller:', 7) === 0) {
                $select->where('m.poller = ?', substr($src, 7));
            }
            unset($filters['source']);
        }

        foreach ($filters as $col => $val) {
            if ($val !== null && $val !== '') {
                $select->where("m.{$col} = ?", $val);
            }
        }
        if ($search !== null && $search !== '') {
            $like = '%' . $search . '%';
            $select->where(
                $this->db->quoteInto('m.host_address LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('m.program LIKE ?', $like)
                . ' OR ' . $this->db->quoteInto('m.message LIKE ?', $like)
            );
        }
        return $this->db->fetchAll($select);
    }

    public function getSummaryCounts(): array
    {
        $rw    = $this->restrictionWhere();
        $where = $rw ? " WHERE {$rw}" : '';
        $row   = $this->db->fetchRow(
            "SELECT COUNT(*)                                                            AS total,
                    SUM(CASE WHEN acknowledged = 0 THEN 1 ELSE 0 END)                 AS unacked,
                    SUM(CASE WHEN acknowledged = 1 THEN 1 ELSE 0 END)                 AS acked,
                    SUM(CASE WHEN severity <= 2 THEN 1 ELSE 0 END)                    AS critical,
                    SUM(CASE WHEN severity = 4  THEN 1 ELSE 0 END)                    AS warning,
                    COALESCE(SUM(CASE WHEN event_count > 1 THEN event_count - 1 ELSE 0 END), 0) AS deduped
             FROM syslog_message{$where}"
        );
        return $row
            ? (array) $row
            : ['total' => 0, 'unacked' => 0, 'acked' => 0, 'critical' => 0, 'warning' => 0, 'deduped' => 0];
    }

    public function countMessages(array $filters = [], ?string $search = null, int $cap = 50001): int
    {
        $inner = $this->selectMessages($filters, $search);
        $inner->reset(\Zend_Db_Select::COLUMNS)
              ->reset(\Zend_Db_Select::ORDER)
              ->columns([new \Zend_Db_Expr('1')])
              ->limit($cap);
        return (int) $this->db->fetchOne(
            'SELECT COUNT(*) FROM (' . $inner->__toString() . ') AS _cap'
        );
    }

    // -------------------------------------------------------------------------
    // Filter rules
    // -------------------------------------------------------------------------

    public function fetchFilterRules(): array
    {
        return $this->db->fetchAll(
            $this->db->select()->from('syslog_filter')->order('priority ASC')->order('id ASC')
        );
    }

    public function fetchFilterRule(int $id): ?array
    {
        $row = $this->db->fetchRow(
            $this->db->select()->from('syslog_filter')->where('id = ?', $id)
        );
        return $row ? (array) $row : null;
    }

    public function saveFilterRule(array $data, ?int $id = null): bool
    {
        $data['updated_at'] = date('Y-m-d H:i:s');
        if ($id === null) {
            $data['created_at'] = $data['updated_at'];
            return (bool) $this->db->insert('syslog_filter', $data);
        }
        return (bool) $this->db->update('syslog_filter', $data, $this->db->quoteInto('id = ?', $id));
    }

    public function deleteFilterRule(int $id): bool
    {
        return (bool) $this->db->delete('syslog_filter', $this->db->quoteInto('id = ?', $id));
    }

    /** INSERT IGNORE a list of default filter rules; returns number actually inserted. */
    public function loadDefaultFilterRules(array $rules, string $username): int
    {
        $pdo = $this->db->getConnection();
        $sql = $this->isPgsql()
            ? 'INSERT INTO syslog_filter
                    (name, description, priority, enabled, action, action_param, match_mode, conditions, created_at, created_by, updated_at, updated_by)
               VALUES (?,?,?,?,?,?,?,?,NOW(),?,NOW(),?)
               ON CONFLICT (name) DO NOTHING'
            : 'INSERT IGNORE INTO syslog_filter
                    (name, description, priority, enabled, action, action_param, match_mode, conditions, created_at, created_by, updated_at, updated_by)
               VALUES (?,?,?,?,?,?,?,?,NOW(),?,NOW(),?)';
        $stmt = $pdo->prepare($sql);
        $n = 0;
        foreach ($rules as $r) {
            $stmt->execute([
                $r['name'], $r['description'] ?? null, $r['priority'], $r['enabled'] ?? 1,
                $r['action'], $r['action_param'] ?? null, $r['match_mode'] ?? 'all',
                $r['conditions'], $username, $username,
            ]);
            $n += $stmt->rowCount();
        }
        return $n;
    }

    public function toggleFilterRule(int $id, bool $enabled): bool
    {
        return (bool) $this->db->update(
            'syslog_filter', ['enabled' => (int) $enabled], $this->db->quoteInto('id = ?', $id)
        );
    }

    // -------------------------------------------------------------------------
    // Monitor rules
    // -------------------------------------------------------------------------

    public function fetchMonitorRules(): array
    {
        return $this->db->fetchAll(
            $this->db->select()->from('syslog_monitor')->order('name ASC')
        );
    }

    public function fetchMonitorRule(int $id): ?array
    {
        $row = $this->db->fetchRow(
            $this->db->select()->from('syslog_monitor')->where('id = ?', $id)
        );
        return $row ? (array) $row : null;
    }

    public function saveMonitorRule(array $data, ?int $id = null): bool
    {
        $data['updated_at'] = date('Y-m-d H:i:s');
        if ($id === null) {
            $data['created_at'] = $data['updated_at'];
            return (bool) $this->db->insert('syslog_monitor', $data);
        }
        return (bool) $this->db->update('syslog_monitor', $data, $this->db->quoteInto('id = ?', $id));
    }

    public function deleteMonitorRule(int $id): bool
    {
        return (bool) $this->db->delete('syslog_monitor', $this->db->quoteInto('id = ?', $id));
    }

    // -------------------------------------------------------------------------
    // Correlation rules
    // -------------------------------------------------------------------------

    public function fetchCorrelationRules(): array
    {
        return $this->db->fetchAll(
            $this->db->select()->from('syslog_correlation_rule')->order('name ASC')
        );
    }

    public function fetchCorrelationRule(int $id): ?array
    {
        $row = $this->db->fetchRow(
            $this->db->select()->from('syslog_correlation_rule')->where('id = ?', $id)
        );
        return $row ? (array) $row : null;
    }

    public function saveCorrelationRule(array $data, ?int $id = null): bool
    {
        $data['updated_at'] = date('Y-m-d H:i:s');
        if ($id === null) {
            $data['created_at'] = $data['updated_at'];
            return (bool) $this->db->insert('syslog_correlation_rule', $data);
        }
        return (bool) $this->db->update('syslog_correlation_rule', $data, $this->db->quoteInto('id = ?', $id));
    }

    public function deleteCorrelationRule(int $id): bool
    {
        return (bool) $this->db->delete('syslog_correlation_rule', $this->db->quoteInto('id = ?', $id));
    }

    /** INSERT or update MITRE fields on existing correlation rules; returns new+updated count. */
    public function loadDefaultCorrelationRules(array $rules, string $username): int
    {
        $pdo = $this->db->getConnection();
        $sql = $this->isPgsql()
            ? 'INSERT INTO syslog_correlation_rule
                    (name, description, enabled, corr_type, conditions,
                     window_seconds, threshold, cooldown_seconds, action, action_param, notif_enabled,
                     mitre_tactic, mitre_technique_id, mitre_technique_name,
                     created_at, created_by, updated_at, updated_by)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,NOW(),?,NOW(),?)
               ON CONFLICT (name) DO UPDATE SET
                    mitre_tactic         = EXCLUDED.mitre_tactic,
                    mitre_technique_id   = EXCLUDED.mitre_technique_id,
                    mitre_technique_name = EXCLUDED.mitre_technique_name'
            : 'INSERT INTO syslog_correlation_rule
                    (name, description, enabled, corr_type, conditions,
                     window_seconds, threshold, cooldown_seconds, action, action_param, notif_enabled,
                     mitre_tactic, mitre_technique_id, mitre_technique_name,
                     created_at, created_by, updated_at, updated_by)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,NOW(),?,NOW(),?)
               ON DUPLICATE KEY UPDATE
                    mitre_tactic         = VALUES(mitre_tactic),
                    mitre_technique_id   = VALUES(mitre_technique_id),
                    mitre_technique_name = VALUES(mitre_technique_name)';
        $stmt = $pdo->prepare($sql);
        $n = 0;
        foreach ($rules as $r) {
            $stmt->execute([
                $r['name'], $r['description'] ?? null, $r['enabled'] ?? 1, $r['corr_type'],
                $r['conditions'], $r['window_seconds'], $r['threshold'], $r['cooldown_seconds'],
                $r['action'], $r['action_param'] ?? null, $r['notif_enabled'] ?? 0,
                $r['mitre_tactic'] ?? null, $r['mitre_technique_id'] ?? null, $r['mitre_technique_name'] ?? null,
                $username, $username,
            ]);
            if ($stmt->rowCount() > 0) $n++;
        }
        return $n;
    }

    public function toggleCorrelationRule(int $id, bool $enabled): bool
    {
        return (bool) $this->db->update(
            'syslog_correlation_rule', ['enabled' => (int) $enabled], $this->db->quoteInto('id = ?', $id)
        );
    }

    // -------------------------------------------------------------------------
    // Correlation events (incidents)
    // -------------------------------------------------------------------------

    private function buildIncidentSelect(array $filters): \Zend_Db_Select
    {
        $select = $this->db->select()->from('syslog_correlation_event')->where('delete_pending = 0')->order('fired_at DESC');
        if (!empty($filters['rule_name'])) {
            $select->where('rule_name = ?', $filters['rule_name']);
        }
        if (!empty($filters['corr_type'])) {
            $select->where('corr_type = ?', $filters['corr_type']);
        }
        if (isset($filters['severity']) && $filters['severity'] !== '') {
            $select->where('severity = ?', (int)$filters['severity']);
        }
        if (!empty($filters['source_host'])) {
            $select->where('source_host LIKE ?', '%' . $filters['source_host'] . '%');
        }
        if (isset($filters['acknowledged']) && $filters['acknowledged'] !== '') {
            $select->where('acknowledged = ?', (int)$filters['acknowledged']);
        }
        if (!empty($filters['timerange'])) {
            $map = ['1h' => '-1 hour', '6h' => '-6 hours', '24h' => '-24 hours', '7d' => '-7 days'];
            if (isset($map[$filters['timerange']])) {
                $cutoff = gmdate('Y-m-d H:i:s', strtotime($map[$filters['timerange']]));
                $select->where('fired_at >= ?', $cutoff);
            }
        }
        return $select;
    }

    public function fetchCorrelationEvents(array $filters, int $offset, int $limit): array
    {
        $select = $this->buildIncidentSelect($filters)->limit($limit, $offset);
        return $this->db->fetchAll($select);
    }

    public function countCorrelationEvents(array $filters): int
    {
        $sub    = $this->buildIncidentSelect($filters);
        $select = $this->db->select()->from(['t' => $sub], ['cnt' => 'COUNT(*)']);
        return (int) $this->db->fetchOne($select);
    }

    public function getIncidentSummary(): array
    {
        $row = $this->db->fetchRow(
            $this->db->select()->from('syslog_correlation_event', [
                'total'       => 'COUNT(*)',
                'unacked'     => 'SUM(CASE WHEN acknowledged = 0 THEN 1 ELSE 0 END)',
                'critical'    => 'SUM(CASE WHEN severity <= 2 AND acknowledged = 0 THEN 1 ELSE 0 END)',
                'last_24h'    => new \Zend_Db_Expr(
                    $this->isPgsql()
                        ? "SUM(CASE WHEN fired_at >= NOW() - INTERVAL '24 hours' THEN 1 ELSE 0 END)"
                        : 'SUM(CASE WHEN fired_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL 24 HOUR) THEN 1 ELSE 0 END)'
                ),
            ])->where('delete_pending = 0')
        );
        return $row ? (array)$row : ['total' => 0, 'unacked' => 0, 'critical' => 0, 'last_24h' => 0];
    }

    public function getDistinctIncidentRuleNames(): array
    {
        return $this->db->fetchCol(
            $this->db->select()->from('syslog_correlation_event', 'rule_name')
                ->group('rule_name')->order('rule_name ASC')
        );
    }

    public function acknowledgeCorrelationEvent(int $id, string $username): bool
    {
        return (bool) $this->db->update(
            'syslog_correlation_event',
            ['acknowledged' => 1, 'acknowledged_by' => $username, 'acknowledged_at' => date('Y-m-d H:i:s')],
            $this->db->quoteInto('id = ?', $id)
        );
    }

    public function acknowledgeAllCorrelationEvents(array $filters, string $username): int
    {
        $sub  = $this->buildIncidentSelect($filters)->reset(\Zend_Db_Select::ORDER)->columns('id');
        $ids  = $this->db->fetchCol($sub);
        if (empty($ids)) return 0;
        return (int) $this->db->update(
            'syslog_correlation_event',
            ['acknowledged' => 1, 'acknowledged_by' => $username, 'acknowledged_at' => date('Y-m-d H:i:s')],
            'id IN (' . implode(',', array_map('intval', $ids)) . ')'
        );
    }

    public function fetchCorrelationEvent(int $id): ?array
    {
        $row = $this->db->fetchRow(
            $this->db->select()->from('syslog_correlation_event')->where('id = ?', $id)
        );
        return $row ? (array)$row : null;
    }

    public function deleteCorrelationEvent(int $id): bool
    {
        return (bool) $this->db->update('syslog_correlation_event', [
            'acknowledged'    => 1,
            'acknowledged_by' => 'deleted',
            'acknowledged_at' => date('Y-m-d H:i:s'),
            'delete_pending'  => 1,
        ], $this->db->quoteInto('id = ?', $id));
    }

    // -------------------------------------------------------------------------
    // Incident statistics + MITRE queries
    // -------------------------------------------------------------------------

    public function getMitreIncidents(): array
    {
        $sql = "
            SELECT
                COALESCE(r.mitre_tactic, '(Unclassified)') AS tactic,
                r.mitre_technique_id  AS technique_id,
                r.mitre_technique_name AS technique_name,
                e.rule_id,
                e.rule_name,
                COUNT(*)                                           AS incident_count,
                SUM(CASE WHEN e.acknowledged = 0 THEN 1 ELSE 0 END) AS unacked,
                MAX(e.fired_at)                                    AS last_fired
            FROM syslog_correlation_event e
            LEFT JOIN syslog_correlation_rule r ON e.rule_id = r.id
            GROUP BY
                r.mitre_tactic,
                r.mitre_technique_id,
                r.mitre_technique_name,
                e.rule_id,
                e.rule_name
            ORDER BY
                CASE WHEN r.mitre_tactic IS NULL THEN 1 ELSE 0 END,
                COALESCE(r.mitre_tactic, ''),
                COALESCE(r.mitre_technique_id, ''),
                e.rule_name
        ";
        return $this->db->fetchAll($sql);
    }

    public function getIncidentTopRules(int $days = 30, int $limit = 10): array
    {
        $cutoff = date('Y-m-d H:i:s', strtotime("-{$days} days"));
        return $this->db->fetchAll(
            $this->db->select()
                ->from('syslog_correlation_event', [
                    'rule_name',
                    'total'      => new \Zend_Db_Expr('COUNT(*)'),
                    'unacked'    => new \Zend_Db_Expr('SUM(CASE WHEN acknowledged=0 THEN 1 ELSE 0 END)'),
                    'last_fired' => new \Zend_Db_Expr('MAX(fired_at)'),
                ])
                ->where('fired_at >= ?', $cutoff)
                ->group('rule_name')
                ->order('total DESC')
                ->limit($limit)
        );
    }

    public function getIncidentTopHosts(int $days = 30, int $limit = 10): array
    {
        $cutoff = date('Y-m-d H:i:s', strtotime("-{$days} days"));
        return $this->db->fetchAll(
            $this->db->select()
                ->from('syslog_correlation_event', [
                    'source_host',
                    'total'      => new \Zend_Db_Expr('COUNT(*)'),
                    'unacked'    => new \Zend_Db_Expr('SUM(CASE WHEN acknowledged=0 THEN 1 ELSE 0 END)'),
                    'last_fired' => new \Zend_Db_Expr('MAX(fired_at)'),
                ])
                ->where('fired_at >= ?', $cutoff)
                ->where('source_host IS NOT NULL')
                ->where('source_host != ?', '')
                ->group('source_host')
                ->order('total DESC')
                ->limit($limit)
        );
    }

    public function getIncidentPerDay(int $days = 14): array
    {
        $cutoff = date('Y-m-d', strtotime("-{$days} days"));
        $dayExpr = $this->isPgsql()
            ? "DATE_TRUNC('day', fired_at)"
            : 'DATE(fired_at)';
        return $this->db->fetchAll(
            $this->db->select()
                ->from('syslog_correlation_event', [
                    'day'      => new \Zend_Db_Expr($dayExpr),
                    'total'    => new \Zend_Db_Expr('COUNT(*)'),
                    'unacked'  => new \Zend_Db_Expr('SUM(CASE WHEN acknowledged=0 THEN 1 ELSE 0 END)'),
                    'critical' => new \Zend_Db_Expr('SUM(CASE WHEN severity <= 2 THEN 1 ELSE 0 END)'),
                ])
                ->where(new \Zend_Db_Expr("DATE(fired_at) >= " . $this->db->quote($cutoff)))
                ->group(new \Zend_Db_Expr($dayExpr))
                ->order(new \Zend_Db_Expr($dayExpr . ' ASC'))
        );
    }
}
