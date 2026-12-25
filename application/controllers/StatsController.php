<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Application\Config;
use Icinga\Module\Syslog\Backend\SyslogBackend;
use Icinga\Web\Controller;
use Icinga\Web\Url;

class StatsController extends Controller
{
    public function indexAction(): void
    {
        $this->assertPermission('syslog/view');
        $this->getTabs()->add('stats', [
            'label' => $this->translate('Statistics'),
            'url'   => Url::fromPath('syslog/stats'),
        ])->activate('stats');

        $backend = SyslogBackend::fromConfig();
        $db      = $backend->getDb();
        $isPg    = $backend->isPgsql();

        // Apply role restrictions
        $hostRestr = $this->_flatRestriction('syslog/filter/host');
        $facRestr  = $this->_flatRestriction('syslog/filter/facility');
        $backend->setRestrictions($hostRestr, $facRestr);
        $rw  = $backend->restrictionWhere();
        $and = $rw ? " AND ({$rw})" : '';
        $whr = $rw ? " WHERE {$rw}" : '';

        $cfg          = Config::module('syslog');
        $cacheDriver  = $cfg->getSection('daemon')->get('stats_cache', 'auto');
        $cacheTtl     = max(10, (int) $cfg->getSection('daemon')->get('stats_cache_ttl', 300));
        $refresh      = (bool) $this->params->get('refresh', false);
        $cacheHash    = md5(serialize([$hostRestr, $facRestr]));

        // Resolve 'auto': use Redis if spool=redis + extension available, else file
        if ($cacheDriver === 'auto') {
            $cacheDriver = (extension_loaded('redis')
                && $cfg->getSection('spool')->get('type') === 'redis')
                ? 'redis' : 'file';
        }

        // Try Redis cache (reuses the spool Redis connection if configured)
        $redis = ($cacheDriver === 'redis') ? $this->_connectRedis($cfg) : null;
        if ($redis !== null) {
            $redisKey = 'syslog:stats_cache:' . $cacheHash;
            if (!$refresh) {
                try {
                    $raw = $redis->get($redisKey);
                    if ($raw !== false) {
                        $data = json_decode($raw, true);
                        if (is_array($data)) {
                            foreach ($data as $k => $v) $this->view->$k = $v;
                            $ttlLeft = (int) $redis->ttl($redisKey);
                            $this->view->cacheAge = max(0, $cacheTtl - $ttlLeft);
                            $this->view->cacheDriver = 'Redis';
                            return;
                        }
                    }
                } catch (\Throwable $e) {
                    // Redis read failed — fall through to queries
                }
            }
        } elseif ($cacheDriver === 'file') {
            $cacheFile = sys_get_temp_dir() . '/syslog_stats_' . $cacheHash . '.json';
            if (!$refresh && file_exists($cacheFile) && (time() - filemtime($cacheFile)) < $cacheTtl) {
                $data = json_decode((string) file_get_contents($cacheFile), true);
                if (is_array($data)) {
                    foreach ($data as $k => $v) $this->view->$k = $v;
                    $this->view->cacheAge    = time() - (int) filemtime($cacheFile);
                    $this->view->cacheDriver = 'file';
                    return;
                }
            }
        }

        // ---- Run all queries ----

        $counts = $backend->getSummaryCounts();

        $truncExpr = $isPg
            ? "DATE_TRUNC('hour', received_at)"
            : "DATE_FORMAT(received_at, '%Y-%m-%d %H:00:00')";
        $time24h = $isPg ? "NOW() - INTERVAL '24 hours'" : "DATE_SUB(UTC_TIMESTAMP(), INTERVAL 24 HOUR)";

        $timeRows = $db->fetchAll(
            "SELECT {$truncExpr} AS bucket, COUNT(*) AS cnt
               FROM syslog_message
              WHERE received_at >= {$time24h}{$and}
              GROUP BY bucket ORDER BY bucket ASC"
        );

        $sevRows = $db->fetchAll(
            "SELECT severity, COUNT(*) AS cnt
               FROM syslog_message{$whr}
              GROUP BY severity ORDER BY severity ASC"
        );

        $hostRows = $db->fetchAll(
            "SELECT COALESCE(NULLIF(host_name,''), host_address) AS host,
                    host_address, COUNT(*) AS cnt
               FROM syslog_message{$whr}
              GROUP BY host_name, host_address
              ORDER BY cnt DESC
              LIMIT 10"
        );

        $progRows = $db->fetchAll(
            "SELECT program, COUNT(*) AS cnt
               FROM syslog_message
              WHERE program IS NOT NULL AND program != ''{$and}
              GROUP BY program ORDER BY cnt DESC LIMIT 10"
        );

        $unackedRows = $db->fetchAll(
            "SELECT COALESCE(NULLIF(host_name,''), host_address) AS host,
                    host_address, COUNT(*) AS cnt
               FROM syslog_message
              WHERE acknowledged = 0{$and}
              GROUP BY host_name, host_address
              ORDER BY cnt DESC LIMIT 10"
        );

        $truncDay = $isPg ? "DATE_TRUNC('day', received_at)" : "DATE_FORMAT(received_at, '%Y-%m-%d')";
        $time30d  = $isPg ? "NOW() - INTERVAL '30 days'" : "DATE_SUB(UTC_TIMESTAMP(), INTERVAL 30 DAY)";

        $dailyRows = $db->fetchAll(
            "SELECT {$truncDay} AS bucket, COUNT(*) AS cnt
               FROM syslog_message
              WHERE received_at >= {$time30d}{$and}
              GROUP BY bucket ORDER BY bucket ASC"
        );

        $data = [
            'total'           => (int) $counts['total'],
            'unacked'         => (int) $counts['unacked'],
            'acked'           => (int) $counts['acked'],
            'deduped'         => (int) $counts['deduped'],
            'timeData'        => array_values(array_map(
                fn($r) => ['bucket' => substr((string)$r['bucket'], 0, 16), 'cnt' => (int)$r['cnt']],
                (array)$timeRows
            )),
            'sevData'         => array_values(array_map(
                fn($r) => ['severity' => (int)$r['severity'], 'cnt' => (int)$r['cnt']],
                (array)$sevRows
            )),
            'topHosts'        => array_values(array_map(
                fn($r) => ['host' => $r['host'], 'ip' => $r['host_address'], 'cnt' => (int)$r['cnt']],
                (array)$hostRows
            )),
            'topPrograms'     => array_values(array_map(
                fn($r) => ['program' => $r['program'], 'cnt' => (int)$r['cnt']],
                (array)$progRows
            )),
            'topUnackedHosts' => array_values(array_map(
                fn($r) => ['host' => $r['host'], 'ip' => $r['host_address'], 'cnt' => (int)$r['cnt']],
                (array)$unackedRows
            )),
            'dailyData'       => array_values(array_map(
                fn($r) => ['bucket' => substr((string)$r['bucket'], 0, 10), 'cnt' => (int)$r['cnt']],
                (array)$dailyRows
            )),
        ];

        // ---- Write cache ----
        if ($redis !== null) {
            try {
                $redis->setex('syslog:stats_cache:' . $cacheHash, $cacheTtl, json_encode($data));
            } catch (\Throwable $e) {
                // ignore write failure
            }
        } else {
            @file_put_contents($cacheFile, json_encode($data));
        }

        foreach ($data as $k => $v) $this->view->$k = $v;
        $this->view->cacheAge    = 0;
        $this->view->cacheDriver = $redis !== null ? 'Redis' : 'file';
    }

    private function _connectRedis(\Icinga\Application\Config $cfg): ?\Redis
    {
        if (!extension_loaded('redis')) return null;
        if ($cfg->getSection('spool')->get('type') !== 'redis') return null;

        $sec  = $cfg->getSection('redis');
        $host = $sec->get('host', '127.0.0.1');
        $port = (int) $sec->get('port', 6382);
        $pass = $sec->get('password', '');
        $db   = (int) $sec->get('db', 1);

        try {
            $r = new \Redis();
            if (!$r->connect($host, $port, 1.5)) return null;
            if ($pass !== '') $r->auth($pass);
            $r->select($db);
            return $r;
        } catch (\Throwable $e) {
            return null;
        }
    }

    private function _flatRestriction(string $name): array
    {
        $out = [];
        foreach ($this->getRestrictions($name) as $r) {
            foreach (array_map('trim', explode(',', (string)$r)) as $v) {
                if ($v !== '') $out[] = $v;
            }
        }
        return $out;
    }
}
