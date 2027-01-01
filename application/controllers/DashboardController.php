<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Application\Config;
use Icinga\Module\Syslog\Backend\SyslogBackend;
use Icinga\Web\Controller;
use Icinga\Web\Notification;
use Icinga\Web\Url;

class DashboardController extends Controller
{
    private const RANGES = [
        '1h'  => ['mysql' => '1 HOUR',  'pg' => '1 hour',   'label' => 'Last Hour'],
        '6h'  => ['mysql' => '6 HOUR',  'pg' => '6 hours',  'label' => 'Last 6 Hours'],
        '24h' => ['mysql' => '24 HOUR', 'pg' => '24 hours', 'label' => 'Last 24 Hours'],
        '7d'  => ['mysql' => '7 DAY',   'pg' => '7 days',   'label' => 'Last 7 Days'],
    ];

    private const CATS = [
        'overview' => [
            'title' => 'Overview',
            'desc'  => 'All syslog events across all sources.',
            'color' => '#4a90d9',
            'subs'  => [],
        ],
        'firewall' => [
            'title' => 'Firewall',
            'desc'  => 'Firewall appliance events — traffic, security policies, and service logs.',
            'color' => '#e74c3c',
            'subs'  => [
                'summary' => ['title' => 'Summary',    'desc' => 'All firewall events',                      'where' => '',       'extra' => 'deny_count'],
                'traffic' => ['title' => 'Traffic Log',   'desc' => 'Permitted traffic and connection logs',                   'where' => "(message LIKE '%type=traffic%' OR message LIKE '%type=\"traffic\"%' OR message LIKE '%subtype=forward%' OR message LIKE '%subtype=\"forward\"%' OR message LIKE '%subtype=local%' OR message LIKE '%subtype=\"local\"%' OR message LIKE '%ACCEPT%IN=%' OR message LIKE '%action=accept%' OR message LIKE '%action=\"accept\"%')", 'extra' => 'src_ips'],
                'flow'    => ['title' => 'Traffic Flow',  'desc' => 'Live top connection pairs — src/dst, policy, country, firewall', 'where' => "(message LIKE '%type=traffic%' OR message LIKE '%type=\"traffic\"%' OR message LIKE '%subtype=forward%' OR message LIKE '%subtype=\"forward\"%' OR message LIKE '%subtype=local%' OR message LIKE '%subtype=\"local\"%' OR message LIKE '%ACCEPT%IN=%' OR message LIKE '%action=accept%' OR message LIKE '%action=\"accept\"%')", 'extra' => 'src_ips'],
                'utm'     => ['title' => 'UTM',         'desc' => 'Web filter, IPS, AV, and app control',   'where' => "(message LIKE '%type=utm%' OR message LIKE '%type=\"utm\"%' OR message LIKE '%webfilter%' OR message LIKE '%antivirus%' OR message LIKE '%appctrl%' OR message LIKE '%type=virus%' OR message LIKE '%type=\"virus\"%')", 'extra' => null],
                'routing' => ['title' => 'Routing',     'desc' => 'BGP, OSPF, and static routing events',   'where' => "(message LIKE '% BGP %' OR message LIKE '% OSPF %' OR message LIKE '%route%changed%' OR program IN ('bgpd','ospfd','zebra','frr','bird'))", 'extra' => null],
                'dns'     => ['title' => 'DNS',         'desc' => 'Firewall DNS relay and resolver events',  'where' => "(message LIKE '%type=dns%' OR message LIKE '%type=\"dns\"%' OR program IN ('named','unbound','dnsmasq','bind','kresd') OR (message LIKE '%dns%' AND (message LIKE '%query%' OR message LIKE '%response%' OR message LIKE '%lookup%')))", 'extra' => 'top_programs'],
                'dhcp'    => ['title' => 'DHCP',        'desc' => 'Firewall DHCP server and relay events',  'where' => "(message LIKE '%type=dhcp%' OR message LIKE '%type=\"dhcp\"%' OR program IN ('dhcpd','dhclient','kea-dhcp4','kea-dhcp6') OR message LIKE '%DHCP%')", 'extra' => 'top_programs'],
                'deny'    => ['title' => 'Deny Log',    'desc' => 'Blocked and denied connections',         'where' => "(message LIKE '%action=deny%' OR message LIKE '%action=\"deny\"%' OR message LIKE '%action=block%' OR message LIKE '%action=\"block\"%' OR message LIKE '%DENY%IN=%' OR message LIKE '%DROP%IN=%' OR message LIKE '%REJECT%IN=%')", 'extra' => 'deny_count'],
            ],
        ],
        'network' => [
            'title' => 'Network',
            'desc'  => 'Network infrastructure — switches, routers, DHCP, and DNS servers.',
            'color' => '#27ae60',
            'subs'  => [
                'summary'    => ['title' => 'Summary',    'desc' => 'All network infrastructure events',   'where' => '',       'extra' => null],
                'interfaces' => ['title' => 'Interfaces', 'desc' => 'Interface state and link changes',    'where' => "(message LIKE '%link up%' OR message LIKE '%link down%' OR message LIKE '%interface up%' OR message LIKE '%interface down%' OR message LIKE '%port%up%' OR message LIKE '%port%down%')", 'extra' => null],
                'routing'    => ['title' => 'Routing',    'desc' => 'BGP, OSPF, and routing protocol logs','where' => "(program IN ('bgpd','ospfd','zebra','bird','quagga','frr') OR message LIKE '% BGP %' OR message LIKE '% OSPF %')", 'extra' => null],
                'dns'        => ['title' => 'DNS',        'desc' => 'DNS resolver and query events',       'where' => "(program IN ('named','unbound','bind','dnsmasq','pdns','kresd','knot'))", 'extra' => 'top_programs'],
                'dhcp'       => ['title' => 'DHCP',       'desc' => 'DHCP service and lease events',       'where' => "(program IN ('dhcpd','dhclient','kea-dhcp4','kea-dhcp6','dnsmasq') OR message LIKE '%DHCP%')", 'extra' => 'top_programs'],
            ],
        ],
        'security' => [
            'title' => 'Security',
            'desc'  => 'Authentication, privilege escalation, IDS/IPS alerts, and mail security events.',
            'color' => '#e67e22',
            'subs'  => [
                'summary' => ['title' => 'Summary',       'desc' => 'All security events',                                   'where' => '',                                                                                                                                                                                              'extra' => 'unique_ips'],
                'ssh'     => ['title' => 'SSH',           'desc' => 'SSH authentication events',                              'where' => "(program = 'sshd' OR message LIKE '%SSH%failed%' OR message LIKE '%SSH%Invalid%')",                                                                                                           'extra' => 'unique_ips'],
                'sudo'    => ['title' => 'Sudo',          'desc' => 'Privilege escalation events',                            'where' => "(program IN ('sudo','su','pkexec') OR message LIKE '%COMMAND=%' OR message LIKE '%privilege%')",                                                                                               'extra' => null],
                'audit'   => ['title' => 'Audit',         'desc' => 'Linux auditd events',                                    'where' => "(program IN ('audit','auditd') OR facility = 13)",                                                                                                                                             'extra' => null],
                'ids'     => ['title' => 'IDS/IPS',       'desc' => 'Suricata, Snort, and OSSEC intrusion detection alerts',  'where' => "(program IN ('suricata','snort','ossec','ossec-hids','barnyard2') OR message LIKE '%[**]%[1:%' OR message LIKE '%Priority:%' OR message LIKE '%classification:%' OR message LIKE '%OSSEC HIDS%')", 'extra' => 'unique_ips'],
                'mailsec' => ['title' => 'Mail Security', 'desc' => 'SpamAssassin, Amavis, ClamAV, and mail security events', 'where' => "(program IN ('spamd','spamassassin','amavis','amavisd','amavisd-new','clamd','clamav') OR message LIKE '%spam%score%' OR message LIKE '%INFECTED%' OR message LIKE '%virus found%' OR message LIKE '%Blocked SPAM%')", 'extra' => 'top_programs'],
            ],
        ],
        'linux' => [
            'title' => 'Linux',
            'desc'  => 'Linux system, service, and application logs.',
            'color' => '#c0392b',
            'subs'  => [
                'summary'  => ['title' => 'Summary',   'desc' => 'All Linux events',                    'where' => '',                                                                                                                                                    'extra' => null],
                'system'   => ['title' => 'System',    'desc' => 'Kernel, systemd, and system events',  'where' => "(program IN ('kernel','systemd','systemd-journald','init','crond','atd','rsyslogd','syslogd','auditd') OR facility = 0 OR facility = 3)",                 'extra' => null],
                'programs' => ['title' => 'Programs',  'desc' => 'Application and service logs',        'where' => "(program NOT IN ('kernel','systemd','systemd-journald','init','sshd','sudo','pam_unix','audit','auditd','iptables','nftables','nft','ufw') AND program IS NOT NULL AND program != '')", 'extra' => 'top_programs'],
                'firewall' => ['title' => 'Firewall',  'desc' => 'iptables, nftables, and UFW events',  'where' => "(program IN ('iptables','ip6tables','nftables','nft','ufw','iptables-restore') OR message LIKE '%DENY%IN=%' OR message LIKE '%DROP%IN=%' OR message LIKE '%REJECT%IN=%')", 'extra' => 'deny_count'],
            ],
        ],
        'windows' => [
            'title' => 'Windows',
            'desc'  => 'Windows event log forwarding — system, security, and application events.',
            'color' => '#00BCF2',
            'subs'  => [
                'summary'  => ['title' => 'Summary',      'desc' => 'All Windows events',                  'where' => '',                                                                                                                                                                                                                           'extra' => null],
                'system'   => ['title' => 'System',       'desc' => 'Service and driver events',           'where' => "(message LIKE '%EventLog%System%' OR message LIKE '%Service Control Manager%' OR message LIKE '%Microsoft-Windows-Kernel%' OR (message LIKE '%EventID%' AND (message LIKE '%7036%' OR message LIKE '%7034%' OR message LIKE '%6008%')))", 'extra' => null],
                'security' => ['title' => 'Security',     'desc' => 'Logon, logoff, and audit events',     'where' => "(message LIKE '%EventLog%Security%' OR message LIKE '%4624%' OR message LIKE '%4625%' OR message LIKE '%4634%' OR message LIKE '%4648%' OR message LIKE '%4672%' OR message LIKE '%4740%' OR message LIKE '%Logon%Type%')",                   'extra' => 'unique_ips'],
                'apps'     => ['title' => 'Applications', 'desc' => 'Application and .NET error events',   'where' => "(message LIKE '%EventLog%Application%' OR message LIKE '%Application Error%' OR message LIKE '%NET Runtime%' OR program IN ('MSWinEventLog','WinCollect','nxlog','winlogbeat','sysmon'))",                                                      'extra' => 'top_programs'],
            ],
        ],
        'proxmox' => [
            'title' => 'Proxmox',
            'desc'  => 'VM and container lifecycle, HA, storage, and cluster events.',
            'color' => '#8e44ad',
            'subs'  => [
                'summary' => ['title' => 'Summary', 'desc' => 'All Proxmox events',                   'where' => '',                                                                                                                                              'extra' => null],
                'vms'     => ['title' => 'VMs/CTs', 'desc' => 'VM and container lifecycle events',    'where' => "(program IN ('qemu-server','lxc','vzlogd') OR message LIKE '%QEMU%' OR message LIKE '% VM %')",                                              'extra' => null],
                'cluster' => ['title' => 'Cluster', 'desc' => 'HA and corosync cluster events',       'where' => "(program IN ('ha-manager','corosync','pacemaker','pvecm','pmxcfs') OR message LIKE '%corosync%' OR message LIKE '%quorum%')",                 'extra' => null],
                'storage' => ['title' => 'Storage', 'desc' => 'Ceph and storage events',              'where' => "(program IN ('ceph','rbd','mgr','mds','osd') OR program LIKE 'ceph%' OR message LIKE '%ceph%')",                                             'extra' => null],
            ],
        ],
        'vmware' => [
            'title' => 'VMware',
            'desc'  => 'vCenter, ESXi host, and virtual machine events.',
            'color' => '#1565C0',
            'subs'  => [
                'summary' => ['title' => 'Summary', 'desc' => 'All VMware events',                    'where' => '',                                                                                                                                                                                       'extra' => null],
                'vcenter' => ['title' => 'vCenter', 'desc' => 'vCenter Server events',                'where' => "(program IN ('vpxd','vcsservicemanager','vpxd-svcs','sms','eam') OR program LIKE 'vpxd%' OR message LIKE '%vim.event%')",                                                               'extra' => null],
                'esxi'    => ['title' => 'ESXi',    'desc' => 'ESXi host and kernel events',          'where' => "(program IN ('hostd','vmkernel','dcui','vmhealthd','sfcb','vpxa','rhttpproxy') OR message LIKE '%vmkernel%' OR message LIKE '%ESXi%')",                                                 'extra' => null],
                'vms'     => ['title' => 'VMs',     'desc' => 'VM lifecycle and migration events',    'where' => "(message LIKE '%Powered On%' OR message LIKE '%Powered Off%' OR message LIKE '%Migrated%' OR message LIKE '%Suspended%' OR message LIKE '%Reconfigured%' OR message LIKE '%vMotion%')", 'extra' => null],
            ],
        ],
    ];

    public static function builtinCatDefinitions(): array { return self::CATS; }

    // -------------------------------------------------------------------------
    // Actions
    // -------------------------------------------------------------------------

    public function indexAction(): void    { $this->_loadDashboard('overview'); }
    public function firewallAction(): void { $this->_loadDashboard('firewall'); $this->_helper->viewRenderer->setScriptAction('index'); }
    public function networkAction(): void  { $this->_loadDashboard('network');  $this->_helper->viewRenderer->setScriptAction('index'); }
    public function securityAction(): void { $this->_loadDashboard('security'); $this->_helper->viewRenderer->setScriptAction('index'); }
    public function linuxAction(): void    { $this->_loadDashboard('linux');    $this->_helper->viewRenderer->setScriptAction('index'); }
    public function windowsAction(): void  { $this->_loadDashboard('windows');  $this->_helper->viewRenderer->setScriptAction('index'); }
    public function proxmoxAction(): void  { $this->_loadDashboard('proxmox');  $this->_helper->viewRenderer->setScriptAction('index'); }
    public function vmwareAction(): void   { $this->_loadDashboard('vmware');   $this->_helper->viewRenderer->setScriptAction('index'); }

    public function customAction(): void
    {
        $catKey = preg_replace('/[^a-z0-9_]/', '', strtolower(trim($this->params->get('cat', ''))));
        if ($catKey === '' || isset(self::CATS[$catKey])) {
            $this->redirectNow(Url::fromPath('syslog/dashboard'));
            return;
        }
        $customCats = $this->_loadCustomCats();
        if (!isset($customCats[$catKey])) {
            $this->redirectNow(Url::fromPath('syslog/dashboard'));
            return;
        }
        $this->_loadDashboard($catKey);
        $this->_helper->viewRenderer->setScriptAction('index');
    }

    public function savefmtAction(): void
    {
        $this->assertPermission('syslog/view');
        $cat = preg_replace('/[^a-z0-9_]/', '', strtolower(trim($this->params->get('cat', ''))));
        $sub = preg_replace('/[^a-z0-9_]/', '', strtolower(trim($this->params->get('sub', ''))));
        $fmt = trim($this->params->get('fmt', ''));

        if ($cat !== '' && $sub !== '') {
            $cfg     = Config::module('syslog');
            $current = [];
            foreach ($cfg->getSection('sub_formats') as $k => $v) {
                $current[(string)$k] = (string)$v;
            }
            if ($fmt !== '') {
                $current["{$cat}_{$sub}"] = $fmt;
            } else {
                unset($current["{$cat}_{$sub}"]);
            }
            $cfg->setSection('sub_formats', $current);
            $cfg->saveIni();
        }

        $isBuiltin = isset(self::CATS[$cat]);
        $catPath   = $cat === 'overview' ? 'syslog/dashboard'
                   : ($isBuiltin ? 'syslog/dashboard/' . $cat : 'syslog/dashboard/custom');
        $catQs     = $isBuiltin ? [] : ['cat' => $cat];
        $this->redirectNow(Url::fromPath($catPath, array_filter(array_merge($catQs, ['sub' => $sub ?: null, 'fmt' => $fmt ?: null]))));
    }

    // -------------------------------------------------------------------------
    // Config export / import
    // -------------------------------------------------------------------------

    public function exportconfigAction(): void
    {
        $this->assertPermission('syslog/view');
        $cfg      = Config::module('syslog');
        $sec      = $cfg->getSection('dashboards');
        $fmtsSec  = $cfg->getSection('sub_formats');
        $data = [
            'version'     => 2,
            'type'        => 'full-template',
            'module'      => 'syslog-dashboards',
            'exported_at' => gmdate('c'),
            'categories'  => [],
        ];
        foreach ($this->_cats() as $catKey => $cat) {
            if ($catKey === 'overview') continue;
            $catData = [
                'builtin' => isset(self::CATS[$catKey]),
                'enabled' => $sec->get($catKey, '1') !== '0',
                'title'   => $cat['title'],
                'desc'    => $cat['desc'] ?? '',
                'color'   => $cat['color'],
                'subs'    => [],
            ];
            foreach ($cat['subs'] as $subKey => $sub) {
                $cc          = $this->_getChartConfig($catKey, $subKey);
                $savedSubFmt = (string)$fmtsSec->get("{$catKey}_{$subKey}", '');
                $catData['subs'][$subKey] = [
                    'title'      => $sub['title'],
                    'desc'       => $sub['desc'] ?? '',
                    'where'      => $sub['where'],
                    'extra'      => $sub['extra'],
                    'fmt'        => $savedSubFmt ?: ($sub['fmt'] ?? ''),
                    'hostsLabel' => $cc['hostsLabel'],
                    'hostsColor' => $cc['hostsColor'],
                    'progsLabel' => $cc['progsLabel'],
                    'progsColor' => $cc['progsColor'],
                    'showFlow'   => $cc['showFlow']   ?? false,
                    'isFlowDash' => $cc['isFlowDash'] ?? false,
                ];
            }
            $data['categories'][$catKey] = $catData;
        }
        $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
        while (ob_get_level()) ob_end_clean();
        header('Content-Type: application/json; charset=utf-8');
        header('Content-Disposition: attachment; filename="syslog-dashboards-template.json"');
        header('Content-Length: ' . strlen($json));
        header('Cache-Control: no-cache, must-revalidate');
        header('Pragma: no-cache');
        echo $json;
        exit;
    }

    // -------------------------------------------------------------------------
    // Core loader
    // -------------------------------------------------------------------------

    private function _loadDashboard(string $cat): void
    {
        $this->assertPermission('syslog/view');

        $enabledCats = $this->_enabledCats();
        if ($cat !== 'overview' && !in_array($cat, $enabledCats, true)) {
            $this->redirectNow(Url::fromPath('syslog/dashboard'));
            return;
        }

        $backend = SyslogBackend::fromConfig();
        $db      = $backend->getDb();
        $isPg    = $backend->isPgsql();

        $hostRestr = $this->_flatRestriction('syslog/filter/host');
        $facRestr  = $this->_flatRestriction('syslog/filter/facility');
        $backend->setRestrictions($hostRestr, $facRestr);
        $rw = $backend->restrictionWhere();

        $range = $this->params->get('range', '1h');
        if (!array_key_exists($range, self::RANGES)) $range = '1h';
        $ri = self::RANGES[$range];

        $timeExpr = $isPg
            ? "received_at >= NOW() - INTERVAL '{$ri['pg']}'"
            : "received_at >= DATE_SUB(UTC_TIMESTAMP(), INTERVAL {$ri['mysql']})";

        $catInfo = $this->_cats()[$cat];
        $subs    = $catInfo['subs'];
        $sub     = trim($this->params->get('sub', ''));
        if ($sub === '' || !isset($subs[$sub])) {
            $sub = !empty($subs) ? (string)array_key_first($subs) : '';
        }
        $subInfo  = ($sub !== '' && isset($subs[$sub])) ? $subs[$sub] : null;
        $subWhere = $subInfo['where'] ?? '';
        $extraKey = $subInfo['extra'] ?? null;

        // Custom cat with no subs configured — render empty state without hitting the DB
        if (empty($subs) && $cat !== 'overview') {
            $v = $this->view;
            $v->category   = $cat;
            $v->catInfo    = $catInfo;
            $v->sub        = '';
            $v->subInfo    = null;
            $v->range      = $range;
            $v->rangeLabel = $ri['label'];
            $v->q          = '';
            $v->sevFilter  = '';
            $v->enabledCats = $this->_enabledCats();
            $v->total = $v->criticalCnt = $v->errorCnt = $v->warningCnt = $v->unacked = 0;
            $v->timeline = $v->sevDist = $v->topHosts = $v->topPrograms = $v->recent = [];
            $v->extraStats = [];
            $v->chartConfig = ['hostsLabel' => 'Top Sources', 'hostsColor' => '#27ae60', 'progsLabel' => 'Top Programs', 'progsColor' => '#8e44ad', 'showFlow' => false, 'isFlowDash' => false];
            $v->flowData = [];
            $v->mapModuleEnabled = false;
            $v->fmtParam = '';
            $v->savedFmt = '';
            $v->isFlowDash = false;
            $v->countryData = [];
            $v->catQs = isset(self::CATS[$cat]) ? [] : ['cat' => $cat];
            $tabs = $this->getTabs();
            foreach ($this->_cats() as $catKey => $catMeta) {
                if (!in_array($catKey, $v->enabledCats, true)) continue;
                $url = isset(self::CATS[$catKey])
                    ? Url::fromPath($catKey === 'overview' ? 'syslog/dashboard' : 'syslog/dashboard/' . $catKey)
                    : Url::fromPath('syslog/dashboard/custom', ['cat' => $catKey]);
                $tabs->add($catKey, ['label' => $this->translate($catMeta['title']), 'url' => $url]);
            }
            $tabs->activate($cat);
            return;
        }

        $q           = trim($this->params->get('q', ''));
        $searchWhere = '';
        if ($q !== '') {
            $escaped     = str_replace(['%', '_', '\\'], ['\\%', '\\_', '\\\\'], $q);
            $qt          = $db->quote("%{$escaped}%");
            $searchWhere = "(message LIKE {$qt} OR host_name LIKE {$qt} OR host_address LIKE {$qt} OR program LIKE {$qt})";
        }

        $sevFilter = trim($this->params->get('sev', ''));
        if (!in_array($sevFilter, ['critical', 'error', 'warning', 'info'], true)) $sevFilter = '';
        $sevWhere  = match($sevFilter) {
            'critical' => 'severity <= 2',
            'error'    => 'severity = 3',
            'warning'  => 'severity = 4',
            'info'     => 'severity >= 5',
            default    => '',
        };

        $catExpr    = $this->_catWhere($cat);
        $bucketExpr = $this->_bucketExpr($range, $isPg);

        $parts = [$timeExpr];
        if ($catExpr !== '')     $parts[] = $catExpr;
        if ($subWhere !== '')    $parts[] = $subWhere;
        if ($searchWhere !== '') $parts[] = $searchWhere;
        if ($sevWhere !== '')    $parts[] = $sevWhere;
        if ($rw !== '')          $parts[] = $rw;
        $baseWhere = ' WHERE ' . implode(' AND ', array_map(fn($c) => "({$c})", $parts));

        // Core queries
        $sum = $db->fetchRow(
            "SELECT COUNT(*) AS total,
                    SUM(CASE WHEN severity <= 2 THEN 1 ELSE 0 END) AS critical_cnt,
                    SUM(CASE WHEN severity  = 3 THEN 1 ELSE 0 END) AS error_cnt,
                    SUM(CASE WHEN severity  = 4 THEN 1 ELSE 0 END) AS warning_cnt,
                    SUM(CASE WHEN acknowledged = 0 THEN 1 ELSE 0 END) AS unacked
               FROM syslog_message{$baseWhere}"
        );

        $timeline = $db->fetchAll(
            "SELECT {$bucketExpr} AS bucket, COUNT(*) AS cnt
               FROM syslog_message{$baseWhere}
              GROUP BY bucket ORDER BY bucket ASC"
        );

        $sevDist = $db->fetchAll(
            "SELECT severity, COUNT(*) AS cnt
               FROM syslog_message{$baseWhere}
              GROUP BY severity ORDER BY severity ASC"
        );

        $topHosts = $db->fetchAll(
            "SELECT COALESCE(NULLIF(host_name,''), host_address) AS host,
                    host_address, COUNT(*) AS cnt
               FROM syslog_message{$baseWhere}
              GROUP BY host_name, host_address ORDER BY cnt DESC LIMIT 10"
        );

        $progParts   = array_merge($parts, ["program IS NOT NULL AND program != ''"]);
        $progWhere   = ' WHERE ' . implode(' AND ', array_map(fn($c) => "({$c})", $progParts));
        $topPrograms = $db->fetchAll(
            "SELECT program, COUNT(*) AS cnt
               FROM syslog_message{$progWhere}
              GROUP BY program ORDER BY cnt DESC LIMIT 10"
        );

        $recent = $db->fetchAll(
            "SELECT id, received_at, host_address, host_name, severity, program, message
               FROM syslog_message{$baseWhere}
              ORDER BY received_at DESC LIMIT 25"
        );

        // Extra sub-dashboard specific stats
        $extraStats = $this->_extraStats($extraKey, $db, $baseWhere, $catInfo['color']);

        // Per-category chart config (labels, colors, flow flag)
        $chartConfig = $this->_getChartConfig($cat, $sub);

        // Traffic flow data: parse srcip/dstip pairs from recent messages
        $flowData    = [];
        $countryData = [];
        if (!empty($chartConfig['showFlow'])) {
            $fd          = $this->_buildFlowData($db, $baseWhere);
            $flowData    = $fd['pairs']     ?? [];
            $countryData = $fd['countries'] ?? [];
        }

        // Map module detection
        $mapModuleEnabled = file_exists('/etc/icingaweb2/enabledModules/map');

        // User-defined message format template — URL param > sub default > saved config default
        $fmtParam = trim($this->params->get('fmt', ''));
        $savedFmt = '';
        if ($sub !== '') {
            $savedFmt = (string)Config::module('syslog')->getSection('sub_formats')->get("{$cat}_{$sub}", '');
        }
        if ($fmtParam === '' && isset($subInfo['fmt']) && $subInfo['fmt'] !== '') {
            $fmtParam = $subInfo['fmt'];
        }
        if ($fmtParam === '' && $savedFmt !== '') {
            $fmtParam = $savedFmt;
        }

        // Build view
        $v = $this->view;
        $v->category    = $cat;
        $v->catInfo     = $catInfo;
        $v->sub         = $sub;
        $v->subInfo     = $subInfo;
        $v->range       = $range;
        $v->rangeLabel  = $ri['label'];
        $v->q           = $q;
        $v->sevFilter   = $sevFilter;
        $v->enabledCats = $enabledCats;
        $v->total       = (int)($sum['total']        ?? 0);
        $v->criticalCnt = (int)($sum['critical_cnt'] ?? 0);
        $v->errorCnt    = (int)($sum['error_cnt']    ?? 0);
        $v->warningCnt  = (int)($sum['warning_cnt']  ?? 0);
        $v->unacked     = (int)($sum['unacked']      ?? 0);
        $v->timeline    = array_values(array_map(
            fn($r) => ['bucket' => (string)$r['bucket'], 'cnt' => (int)$r['cnt']],
            (array)$timeline
        ));
        $v->sevDist     = array_values(array_map(
            fn($r) => ['severity' => (int)$r['severity'], 'cnt' => (int)$r['cnt']],
            (array)$sevDist
        ));
        $v->topHosts    = array_values(array_map(
            fn($r) => ['host' => (string)$r['host'], 'ip' => (string)$r['host_address'], 'cnt' => (int)$r['cnt']],
            (array)$topHosts
        ));
        $v->topPrograms = array_values(array_map(
            fn($r) => ['program' => (string)$r['program'], 'cnt' => (int)$r['cnt']],
            (array)$topPrograms
        ));
        $v->recent           = (array)$recent;
        $v->extraStats       = $extraStats;
        $v->chartConfig      = $chartConfig;
        $v->flowData         = $flowData;
        $v->mapModuleEnabled = $mapModuleEnabled;
        $v->fmtParam         = $fmtParam;
        $v->savedFmt         = $savedFmt;
        $isBuiltinCat        = isset(self::CATS[$cat]);
        $v->isFlowDash       = !empty($chartConfig['isFlowDash']);
        $v->countryData      = $countryData;
        $v->catQs            = $isBuiltinCat ? [] : ['cat' => $cat];
        $tabs = $this->getTabs();
        foreach ($this->_cats() as $catKey => $catMeta) {
            if (!in_array($catKey, $enabledCats, true)) continue;
            $url = isset(self::CATS[$catKey])
                ? Url::fromPath($catKey === 'overview' ? 'syslog/dashboard' : 'syslog/dashboard/' . $catKey)
                : Url::fromPath('syslog/dashboard/custom', ['cat' => $catKey]);
            $tabs->add($catKey, ['label' => $this->translate($catMeta['title']), 'url' => $url]);
        }
        $tabs->activate($cat);
    }

    // -------------------------------------------------------------------------
    // Extra stats per sub-dashboard type
    // -------------------------------------------------------------------------

    private function _extraStats(?string $key, \Zend_Db_Adapter_Abstract $db, string $baseWhere, string $catColor): array
    {
        if ($key === null) return [];

        switch ($key) {
            case 'deny_count':
                $denyConds = "(message LIKE '%action=deny%' OR message LIKE '%action=block%' OR message LIKE '%DENY%IN=%' OR message LIKE '%DROP%IN=%' OR message LIKE '%REJECT%IN=%')";
                $denyWhere = $baseWhere . " AND ({$denyConds})";
                try {
                    $cnt = (int)$db->fetchOne("SELECT COUNT(*) FROM syslog_message{$denyWhere}");
                    $topDenied = $db->fetchAll(
                        "SELECT COALESCE(NULLIF(host_name,''), host_address) AS host,
                                host_address, COUNT(*) AS cnt
                           FROM syslog_message{$denyWhere}
                          GROUP BY host_name, host_address ORDER BY cnt DESC LIMIT 5"
                    );
                    return [
                        'label'    => 'Denied Events',
                        'value'    => number_format($cnt),
                        'color'    => '#e74c3c',
                        'top'      => array_values(array_map(fn($r) => ['label' => (string)$r['host'], 'cnt' => (int)$r['cnt']], (array)$topDenied)),
                        'topLabel' => 'Top Blocked Sources',
                        'topColor' => '#e74c3c',
                    ];
                } catch (\Throwable $e) {
                    return [];
                }

            case 'unique_ips':
                try {
                    $cnt = (int)$db->fetchOne("SELECT COUNT(DISTINCT host_address) FROM syslog_message{$baseWhere}");
                    $top = $db->fetchAll(
                        "SELECT COALESCE(NULLIF(host_name,''), host_address) AS host,
                                host_address, COUNT(*) AS cnt
                           FROM syslog_message{$baseWhere}
                          GROUP BY host_name, host_address ORDER BY cnt DESC LIMIT 5"
                    );
                    return [
                        'label'    => 'Unique Sources',
                        'value'    => number_format($cnt),
                        'color'    => '#e67e22',
                        'top'      => array_values(array_map(fn($r) => ['label' => (string)$r['host'], 'cnt' => (int)$r['cnt']], (array)$top)),
                        'topLabel' => 'Top Attackers',
                        'topColor' => '#e67e22',
                    ];
                } catch (\Throwable $e) {
                    return [];
                }

            case 'src_ips':
                try {
                    $top = $db->fetchAll(
                        "SELECT COALESCE(NULLIF(host_name,''), host_address) AS host,
                                host_address, COUNT(*) AS cnt
                           FROM syslog_message{$baseWhere}
                          GROUP BY host_name, host_address ORDER BY cnt DESC LIMIT 5"
                    );
                    return [
                        'label'    => 'Active Sources',
                        'value'    => (string)count((array)$top),
                        'color'    => $catColor,
                        'top'      => array_values(array_map(fn($r) => ['label' => (string)$r['host'], 'cnt' => (int)$r['cnt']], (array)$top)),
                        'topLabel' => 'Top Traffic Sources',
                        'topColor' => $catColor,
                    ];
                } catch (\Throwable $e) {
                    return [];
                }

            case 'top_programs':
                try {
                    $top = $db->fetchAll(
                        "SELECT program, COUNT(*) AS cnt
                           FROM syslog_message{$baseWhere}
                          WHERE program IS NOT NULL AND program != ''
                          GROUP BY program ORDER BY cnt DESC LIMIT 5"
                    );
                    return [
                        'label'    => 'Active Services',
                        'value'    => (string)count((array)$top),
                        'color'    => $catColor,
                        'top'      => array_values(array_map(fn($r) => ['label' => (string)$r['program'], 'cnt' => (int)$r['cnt']], (array)$top)),
                        'topLabel' => 'Top Services',
                        'topColor' => $catColor,
                    ];
                } catch (\Throwable $e) {
                    return [];
                }
        }
        return [];
    }

    // -------------------------------------------------------------------------
    // Category WHERE clauses
    // -------------------------------------------------------------------------

    private function _catWhere(string $cat): string
    {
        switch ($cat) {
            case 'overview': return '';

            case 'firewall':
                return "(
                    program IN ('fortigate','fortigate-ips','iptables','ip6tables',
                                'nftables','nft','pf','pfsense','checkpoint','asa',
                                'acl','fw','ipfw','ufw','iptables-restore',
                                'named','unbound','dnsmasq','dhcpd','dhclient',
                                'bgpd','ospfd','zebra','frr','bird')
                    OR program LIKE 'forti%'
                    OR message LIKE '%type=traffic%'
                    OR message LIKE '%type=\"traffic\"%'
                    OR message LIKE '%type=utm%'
                    OR message LIKE '%type=\"utm\"%'
                    OR message LIKE '%type=dns%'
                    OR message LIKE '%type=\"dns\"%'
                    OR message LIKE '%type=dhcp%'
                    OR message LIKE '%type=\"dhcp\"%'
                    OR message LIKE '%action=deny%'
                    OR message LIKE '%action=\"deny\"%'
                    OR message LIKE '%action=block%'
                    OR message LIKE '%action=\"block\"%'
                    OR message LIKE '%DENY%IN=%'
                    OR message LIKE '%DROP%IN=%'
                    OR message LIKE '%logid=%'
                )";

            case 'network':
                return "(
                    program IN ('dhcpd','dhclient','named','unbound','snmpd','bird',
                                'quagga','bgpd','ospfd','zebra','ntpd','chronyd',
                                'NetworkManager','networkd-dispatcher','systemd-networkd',
                                'networking','ifupdown','ifplugd','netplan',
                                'dnsmasq','pdns','kresd','knot','kea-dhcp4','kea-dhcp6','frr')
                    OR message LIKE '%link up%'
                    OR message LIKE '%link down%'
                    OR message LIKE '%interface up%'
                    OR message LIKE '%interface down%'
                    OR message LIKE '% BGP %'
                    OR message LIKE '% OSPF %'
                    OR message LIKE '%DHCP%'
                    OR message LIKE '%VLAN%'
                )";

            case 'security':
                return "(
                    program IN ('sshd','sudo','pam_unix','pam_sss','login','su',
                                'audit','auditd','polkitd','fail2ban','denyhosts',
                                'sshguard','passwd','useradd','userdel','chpasswd',
                                'pkexec','chage',
                                'suricata','snort','ossec','ossec-hids','barnyard2',
                                'spamd','spamassassin','amavis','amavisd','amavisd-new',
                                'clamd','clamav')
                    OR facility = 4
                    OR facility = 10
                    OR message LIKE '%authentication failure%'
                    OR message LIKE '%Failed password%'
                    OR message LIKE '%Invalid user%'
                    OR message LIKE '%COMMAND=%'
                    OR message LIKE '%[**]%[1:%'
                    OR message LIKE '%Priority:%'
                    OR message LIKE '%OSSEC HIDS%'
                    OR message LIKE '%spam%score%'
                    OR message LIKE '%INFECTED%'
                    OR message LIKE '%virus found%'
                    OR message LIKE '%Blocked SPAM%'
                )";

            case 'linux':
                return "(
                    program IN ('kernel','systemd','systemd-journald','init','crond',
                                'atd','rsyslogd','syslogd','auditd','cron',
                                'iptables','ip6tables','nftables','nft','ufw',
                                'postfix','nginx','apache2','httpd','mysqld',
                                'postgresql','redis-server','mongod','docker')
                    OR host_name NOT LIKE '%pve%'
                    AND (
                        facility IN (0, 1, 3, 9, 10, 15, 16, 17, 18, 19, 20, 21, 22, 23)
                        OR message LIKE '%systemd%'
                        OR message LIKE '%kernel%'
                    )
                )";

            case 'windows':
                return "(
                    program IN ('MSWinEventLog','WinCollect','nxlog','winlogbeat','sysmon','Wineventlog')
                    OR program LIKE 'MSWin%'
                    OR message LIKE '%EventCode=%'
                    OR message LIKE '%EventID=%'
                    OR message LIKE '%Logon Type%'
                    OR message LIKE '%Security ID:%'
                    OR message LIKE '%4624%'
                    OR message LIKE '%4625%'
                )";

            case 'proxmox':
                return "(
                    program IN ('pvedaemon','pvestatd','pvescheduler','qemu-server','lxc',
                                'vzlogd','ha-manager','pveproxy','pvefw','vzdump',
                                'ceph','corosync','pacemaker','rbd','pvecm','pmxcfs','mgr','mds')
                    OR program LIKE 'pve%'
                    OR host_name LIKE '%pve%'
                    OR message LIKE '%QEMU%'
                    OR message LIKE '%proxmox%'
                )";

            case 'vmware':
                return "(
                    program IN ('vpxd','vpxa','hostd','vmkernel','dcui','vmhealthd',
                                'sfcb','vcsservicemanager','vpxd-svcs','sms','eam',
                                'rhttpproxy','vmauthd','vmwarebase','vmsyslogd','vmtoolsd')
                    OR program LIKE 'vpx%'
                    OR program LIKE 'vmk%'
                    OR program LIKE 'vmw%'
                    OR host_name LIKE '%vcenter%'
                    OR host_name LIKE '%esxi%'
                    OR host_name LIKE '%vmware%'
                    OR message LIKE '%vim.event%'
                    OR message LIKE '%vmkernel%'
                )";
        }
        return '';
    }

    // -------------------------------------------------------------------------
    // Timeline bucket expression
    // -------------------------------------------------------------------------

    private function _bucketExpr(string $range, bool $isPg): string
    {
        if ($isPg) {
            return match ($range) {
                '1h'        => "TO_CHAR(DATE_TRUNC('minute', received_at), 'HH24:MI')",
                '6h', '24h' => "TO_CHAR(DATE_TRUNC('hour',   received_at), 'YYYY-MM-DD HH24:00')",
                '7d'        => "TO_CHAR(DATE_TRUNC('day',     received_at), 'YYYY-MM-DD')",
                default     => "TO_CHAR(DATE_TRUNC('hour',    received_at), 'YYYY-MM-DD HH24:00')",
            };
        }
        return match ($range) {
            '1h'        => "DATE_FORMAT(received_at, '%H:%i')",
            '6h', '24h' => "DATE_FORMAT(received_at, '%Y-%m-%d %H:00')",
            '7d'        => "DATE_FORMAT(received_at, '%Y-%m-%d')",
            default     => "DATE_FORMAT(received_at, '%Y-%m-%d %H:00')",
        };
    }

    // -------------------------------------------------------------------------
    // Per-category chart configuration
    // -------------------------------------------------------------------------

    private function _getChartConfig(string $cat, string $sub): array
    {
        // Custom cats (or imported templates) may store chart config directly in the sub
        $subInfo = $this->_cats()[$cat]['subs'][$sub] ?? null;
        if ($subInfo !== null && isset($subInfo['hostsLabel'])) {
            return [
                'hostsLabel' => (string)$subInfo['hostsLabel'],
                'hostsColor' => (string)($subInfo['hostsColor'] ?? '#27ae60'),
                'progsLabel' => (string)($subInfo['progsLabel'] ?? 'Top Programs'),
                'progsColor' => (string)($subInfo['progsColor'] ?? '#8e44ad'),
                'showFlow'   => !empty($subInfo['showFlow']),
                'isFlowDash' => !empty($subInfo['isFlowDash']),
            ];
        }
        $c = self::CATS[$cat]['color'] ?? '#4a90d9';
        switch ($cat) {
            case 'firewall':
                if ($sub === 'traffic') {
                    return ['hostsLabel' => 'Top Sources',      'hostsColor' => '#27ae60',
                            'progsLabel' => 'Top Services',     'progsColor' => '#e74c3c', 'showFlow' => true, 'isFlowDash' => false];
                }
                if ($sub === 'flow') {
                    return ['hostsLabel' => 'Top Sources',      'hostsColor' => '#27ae60',
                            'progsLabel' => 'Top Destinations', 'progsColor' => '#3498db', 'showFlow' => true, 'isFlowDash' => true];
                }
                if ($sub === 'deny') {
                    return ['hostsLabel' => 'Top Attackers',    'hostsColor' => '#e74c3c',
                            'progsLabel' => 'Attack Protocols', 'progsColor' => '#FF5722', 'showFlow' => false];
                }
                return ['hostsLabel' => 'Top Sources',  'hostsColor' => '#27ae60',
                        'progsLabel' => 'Top Programs',  'progsColor' => '#e74c3c', 'showFlow' => false];

            case 'security':
                return ['hostsLabel' => 'Top Attackers', 'hostsColor' => '#e74c3c',
                        'progsLabel' => 'Attack Vectors', 'progsColor' => '#e67e22', 'showFlow' => false];

            case 'network':
                return ['hostsLabel' => 'Top Devices', 'hostsColor' => '#27ae60',
                        'progsLabel' => 'Top Services', 'progsColor' => '#27ae60',  'showFlow' => false];

            case 'linux':
                return ['hostsLabel' => 'Top Hosts',   'hostsColor' => $c,
                        'progsLabel' => 'Top Services', 'progsColor' => $c, 'showFlow' => false];

            case 'windows':
                return ['hostsLabel' => 'Top Hosts',    'hostsColor' => $c,
                        'progsLabel' => 'Event Sources', 'progsColor' => $c, 'showFlow' => false];

            case 'proxmox':
                return ['hostsLabel' => 'Top Nodes',      'hostsColor' => $c,
                        'progsLabel' => 'Top Components',  'progsColor' => $c, 'showFlow' => false];

            case 'vmware':
                return ['hostsLabel' => 'Top Hosts',       'hostsColor' => $c,
                        'progsLabel' => 'VMware Components','progsColor' => $c, 'showFlow' => false];
        }
        return ['hostsLabel' => 'Top Sources',  'hostsColor' => '#27ae60',
                'progsLabel' => 'Top Programs', 'progsColor' => '#8e44ad', 'showFlow' => false];
    }

    private function _buildFlowData(\Zend_Db_Adapter_Abstract $db, string $baseWhere): array
    {
        try {
            $rows = $db->fetchAll(
                "SELECT message, host_name, host_address
                   FROM syslog_message{$baseWhere}
                  ORDER BY received_at DESC LIMIT 1000"
            );
            $pairs = [];
            foreach ((array)$rows as $row) {
                $msg = (string)($row['message'] ?? '');
                if (!preg_match('/srcip=(?:"?)([^\s",]+)/', $msg, $sm)) continue;
                if (!preg_match('/dstip=(?:"?)([^\s",]+)/', $msg, $dm)) continue;
                $srcip   = $sm[1];
                $dstip   = $dm[1];
                $policy  = preg_match('/policyid=(?:"?)(\d+)/',                $msg, $pm) ? $pm[1] : '';
                $country = preg_match('/dstcountry=(?:"([^"]+)"|(\S+))/',      $msg, $cm) ? ($cm[1] ?: $cm[2]) : '';
                $action  = preg_match('/action=(?:"?)([^\s",]+)/',              $msg, $am) ? $am[1] : '';
                $dstport = preg_match('/dstport=(?:"?)(\d+)/',                  $msg, $dp) ? $dp[1] : '';
                $fw      = preg_match('/devname=(?:"?)([^\s",]+)/',             $msg, $fn) ? $fn[1]
                           : (string)($row['host_name'] ?: $row['host_address']);
                $key = $srcip . '|' . $dstip . '|' . $policy;
                if (!isset($pairs[$key])) {
                    $pairs[$key] = ['srcip' => $srcip, 'dstip' => $dstip, 'dstport' => $dstport,
                                    'policy' => $policy, 'country' => '', 'fw' => $fw,
                                    'action' => $action, 'cnt' => 0];
                }
                $pairs[$key]['cnt']++;
                if (!$pairs[$key]['country'] && $country && $country !== 'Reserved') {
                    $pairs[$key]['country'] = $country;
                }
            }
            uasort($pairs, static fn($a, $b) => $b['cnt'] - $a['cnt']);

            // Build country totals from ALL pairs (before slice) for accurate geo chart
            $cc = [];
            foreach ($pairs as $p) {
                $c = $p['country'] ?? '';
                if ($c !== '' && $c !== 'Reserved') {
                    $cc[$c] = ($cc[$c] ?? 0) + $p['cnt'];
                }
            }
            arsort($cc);
            $countries = [];
            foreach (array_slice($cc, 0, 12, true) as $c => $cnt) {
                $countries[] = ['country' => $c, 'cnt' => $cnt];
            }

            $out = [];
            foreach (array_slice($pairs, 0, 15, true) as $data) {
                $label = $this->_compactIp($data['srcip']) . ' -> ' . $this->_compactIp($data['dstip']);
                $out[] = array_merge($data, ['pair' => $label]);
            }
            return ['pairs' => $out, 'countries' => $countries];
        } catch (\Throwable $e) {
            return [];
        }
    }

    private function _compactIp(string $ip): string
    {
        if (strpos($ip, ':') === false || strlen($ip) <= 15) return $ip;
        $b = @inet_pton($ip);
        if ($b !== false) {
            $can = (string)inet_ntop($b);
            if (strlen($can) <= 19) return $can;
        }
        $parts = array_values(array_filter(explode(':', $ip), 'strlen'));
        return '…:' . end($parts);
    }

    // -------------------------------------------------------------------------
    // Config helpers
    // -------------------------------------------------------------------------

    private function _enabledCats(): array
    {
        $sec  = Config::module('syslog')->getSection('dashboards');
        $cats = ['overview'];
        foreach (array_keys($this->_cats()) as $cat) {
            if ($cat === 'overview') continue;
            if ($sec->get($cat, '0') !== '0') {
                $cats[] = $cat;
            }
        }
        return $cats;
    }

    // -------------------------------------------------------------------------
    // Custom dashboard categories (stored in custom_dashboards.json)
    // -------------------------------------------------------------------------

    private ?array $mergedCats = null;

    private function _cats(): array
    {
        if ($this->mergedCats === null) {
            $this->mergedCats = array_merge(self::CATS, $this->_loadCustomCats());
        }
        return $this->mergedCats;
    }

    private function _customCatsPath(): string
    {
        return '/etc/icingaweb2/modules/syslog/custom_dashboards.json';
    }

    private function _loadCustomCats(): array
    {
        $path = $this->_customCatsPath();
        if (!file_exists($path)) return [];
        $json = @file_get_contents($path);
        if (!$json) return [];
        $raw = @json_decode($json, true);
        if (!is_array($raw)) return [];
        $cats = [];
        foreach ($raw as $key => $cat) {
            if (!is_string($key) || !is_array($cat)) continue;
            $key = preg_replace('/[^a-z0-9_]/', '', strtolower($key));
            if ($key === '' || isset(self::CATS[$key])) continue;
            $cats[$key] = [
                'title' => (string)($cat['title'] ?? $key),
                'desc'  => (string)($cat['desc']  ?? ''),
                'color' => preg_match('/^#[0-9a-fA-F]{6}$/', $cat['color'] ?? '') ? $cat['color'] : '#4a90d9',
                'subs'  => [],
            ];
            foreach ((array)($cat['subs'] ?? []) as $sk => $sub) {
                if (!is_string($sk) || !is_array($sub)) continue;
                $sk = preg_replace('/[^a-z0-9_]/', '', strtolower($sk));
                if ($sk === '') continue;
                $entry = [
                    'title' => (string)($sub['title'] ?? $sk),
                    'desc'  => (string)($sub['desc']  ?? ''),
                    'where' => (string)($sub['where'] ?? ''),
                    'extra' => in_array($sub['extra'] ?? null, ['deny_count','unique_ips','src_ips','top_programs'], true) ? $sub['extra'] : null,
                    'fmt'   => (string)($sub['fmt']   ?? ''),
                ];
                if (isset($sub['hostsLabel'])) {
                    $entry['hostsLabel'] = (string)$sub['hostsLabel'];
                    $entry['hostsColor'] = (string)($sub['hostsColor'] ?? '#27ae60');
                    $entry['progsLabel'] = (string)($sub['progsLabel'] ?? 'Top Programs');
                    $entry['progsColor'] = (string)($sub['progsColor'] ?? '#8e44ad');
                    $entry['showFlow']   = !empty($sub['showFlow']);
                    $entry['isFlowDash'] = !empty($sub['isFlowDash']);
                }
                $cats[$key]['subs'][$sk] = $entry;
            }
        }
        return $cats;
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
