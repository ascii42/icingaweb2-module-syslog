<?php

namespace Icinga\Module\Syslog;

/**
 * Pre-built filter and correlation rule sets for common vendors / platforms.
 * Rules are returned as plain arrays ready for INSERT IGNORE into the DB.
 * Conditions use the [[{field,operator,value},...],...]  group format
 * (groups OR-ed, conditions within group AND-ed).
 */
class DefaultRules
{
    // -------------------------------------------------------------------------
    // Filter rule sets
    // -------------------------------------------------------------------------

    public static function filterRules(string $vendor): array
    {
        return match ($vendor) {
            'fortigate' => self::filterFortigate(),
            'cisco'     => self::filterCisco(),
            'linux'     => self::filterLinux(),
            'windows'   => self::filterWindows(),
            default     => [],
        };
    }

    public static function severityRules(): array
    {
        return self::severityDefaults();
    }

    private static function conds(array ...$groups): string
    {
        return json_encode(array_values($groups), JSON_UNESCAPED_UNICODE);
    }

    private static function filterRow(
        string $name, string $desc, int $prio,
        string $action, ?string $param, string $conditions
    ): array {
        return [
            'name' => $name, 'description' => $desc, 'priority' => $prio,
            'enabled' => 1, 'action' => $action, 'action_param' => $param,
            'match_mode' => 'all', 'conditions' => $conditions,
        ];
    }

    // ---- FortiGate ----------------------------------------------------------

    private static function filterFortigate(): array
    {
        return [
            self::filterRow(
                'FG: Drop wireless probe spam',
                'Suppress FortiGate wireless probe-request log entries (logid 0104043682) — extremely noisy with no security value.',
                5, 'drop', null,
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'logid="0104043682"']]
                )
            ),
            self::filterRow(
                'FG: Drop wireless probe 0104043681',
                'Suppress FortiGate wireless probe-response noise.',
                5, 'drop', null,
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'logid="0104043681"']]
                )
            ),
            self::filterRow(
                'FG: Tag traffic accept',
                'Tag accepted traffic log entries for fast filtering.',
                80, 'add_tag', 'fw-accept',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'type="traffic"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'action="accept"']]
                )
            ),
            self::filterRow(
                'FG: Tag traffic deny',
                'Tag all denied traffic — fed into firewall drop storm correlation.',
                80, 'add_tag', 'fw-deny',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'action="deny"']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'action="block"']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'action="drop"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'type="traffic"']]
                )
            ),
            self::filterRow(
                'FG: Tag VPN events',
                'Mark VPN connect/disconnect/fail events.',
                80, 'add_tag', 'vpn-event',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'subtype="vpn"']]
                )
            ),
            self::filterRow(
                'FG: Tag admin/system events',
                'Mark administrative and system events (login, config change, HA).',
                80, 'add_tag', 'fw-admin',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'type="event"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'subtype="system"']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'type="event"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'subtype="ha"']]
                )
            ),
            self::filterRow(
                'FG: Tag UTM/IPS events',
                'Mark UTM inspection events (IPS, AV, Web Filter, App Control).',
                80, 'add_tag', 'fw-utm',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'type="utm"']]
                )
            ),
            self::filterRow(
                'FG: Raise severity for denies',
                'Override syslog severity to error(3) for deny/block actions so they stand out.',
                90, 'set_severity', 'error',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'action="deny"']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'action="block"']]
                )
            ),
        ];
    }

    // ---- Cisco IOS / NX-OS --------------------------------------------------

    private static function filterCisco(): array
    {
        return [
            self::filterRow(
                'Cisco: Drop CDP adjacency changes',
                'Suppress noisy CDP neighbor up/down events (%CDP-4-NATIVE_VLAN_MISMATCH etc.) — rarely actionable.',
                5, 'drop', null,
                self::conds(
                    [['field' => 'message', 'operator' => 'startswith', 'value' => '%CDP-']],
                    [['field' => 'message', 'operator' => 'startswith', 'value' => '%LLDP-']]
                )
            ),
            self::filterRow(
                'Cisco: Drop DHCP offer noise',
                'Suppress high-frequency DHCP snooping / offer log entries.',
                5, 'drop', null,
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%DHCP_SNOOPING-']],
                    [['field' => 'message', 'operator' => 'startswith', 'value' => '%DHCPD-6-']]
                )
            ),
            self::filterRow(
                'Cisco: Tag interface state',
                'Mark line protocol up/down events for interface health tracking.',
                80, 'add_tag', 'if-state',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%LINEPROTO-5-UPDOWN']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%LINK-3-UPDOWN']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%LINK-5-CHANGED']]
                )
            ),
            self::filterRow(
                'Cisco: Tag BGP events',
                'Mark BGP neighbor state changes.',
                80, 'add_tag', 'bgp-event',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%BGP-5-ADJCHANGE']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%BGP-3-NOTIFICATION']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%BGP-5-NBR_RESET']]
                )
            ),
            self::filterRow(
                'Cisco: Tag STP events',
                'Mark spanning tree topology changes — potential loop or misconfiguration indicator.',
                80, 'add_tag', 'stp-event',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%SPANTREE-']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%STP-']]
                )
            ),
            self::filterRow(
                'Cisco: Tag authentication events',
                'Mark failed login and AAA accounting events.',
                80, 'add_tag', 'cisco-auth',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%SEC_LOGIN-4-LOGIN_FAILED']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%AAA-3-']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%SEC_LOGIN-5-LOGIN_SUCCESS']]
                )
            ),
            self::filterRow(
                'Cisco: Raise severity for critical alerts',
                'Override severity for %SYS-2 (memory/malloc failures) to critical.',
                90, 'set_severity', 'critical',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%SYS-2-MALLOCFAIL']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%SYS-0-CPUHOG']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%PLATFORM-2-FANHW_FAILURE']]
                )
            ),
        ];
    }

    // ---- Linux system -------------------------------------------------------

    private static function filterLinux(): array
    {
        return [
            self::filterRow(
                'Linux: Tag OOM events',
                'Mark Out-of-Memory killer events — usually indicates memory pressure or leak.',
                70, 'add_tag', 'oom',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Out of memory']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Killed process']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'oom-kill-constraint']]
                )
            ),
            self::filterRow(
                'Linux: Tag disk I/O errors',
                'Mark block device and filesystem I/O errors — disk or controller fault indicator.',
                70, 'add_tag', 'disk-error',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'I/O error']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'blk_update_request']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'SCSI error']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EXT4-fs error']]
                )
            ),
            self::filterRow(
                'Linux: Tag kernel crash / oops',
                'Mark kernel BUG, Oops, panic, and protection fault messages.',
                70, 'add_tag', 'kernel-crash',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'kernel BUG at']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'general protection fault']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'BUG: soft lockup']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Kernel panic']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Call Trace:']]
                )
            ),
            self::filterRow(
                'Linux: Tag segfaults',
                'Mark application segmentation faults.',
                70, 'add_tag', 'segfault',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'segfault at']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'general protection']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'signal 11']]
                )
            ),
            self::filterRow(
                'Linux: Tag service failures',
                'Mark systemd service start/stop failures.',
                70, 'add_tag', 'svc-fail',
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'systemd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Failed to start']],
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'systemd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'failed with result']],
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'systemd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Main process exited']]
                )
            ),
            self::filterRow(
                'Linux: Drop audit noise',
                'Suppress low-severity kernel audit and audit daemon log entries that add little value.',
                200, 'drop', null,
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'auditd'],
                     ['field' => 'severity', 'operator' => 'gte', 'value' => '6']],
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'audit'],
                     ['field' => 'severity', 'operator' => 'gte', 'value' => '6']]
                )
            ),
        ];
    }

    // ---- Windows (via WEC / NXLog / rsyslog) --------------------------------

    private static function filterWindows(): array
    {
        return [
            self::filterRow(
                'Win: Tag logon failure (4625)',
                'Mark Windows logon failure events — feeds brute-force correlation.',
                70, 'add_tag', 'win-logon-fail',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventID: 4625']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'An account failed to log on']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventCode=4625']]
                )
            ),
            self::filterRow(
                'Win: Tag account lockout (4740)',
                'Mark account lockout events — indicates brute-force or misconfigured service.',
                70, 'add_tag', 'win-lockout',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventID: 4740']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'user account was locked']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventCode=4740']]
                )
            ),
            self::filterRow(
                'Win: Tag special privilege use (4672)',
                'Mark special privileges assigned at logon — admin activity tracking.',
                70, 'add_tag', 'win-privilege',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventID: 4672']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Special privileges assigned']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventCode=4672']]
                )
            ),
            self::filterRow(
                'Win: Tag service crashes (7034/7036)',
                'Mark Windows service unexpected termination events.',
                70, 'add_tag', 'win-svc-crash',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'service terminated unexpectedly']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventID: 7034']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventCode=7034']]
                )
            ),
            self::filterRow(
                'Win: Tag RDP logins (4624 type 10)',
                'Mark interactive remote desktop logon events.',
                70, 'add_tag', 'win-rdp',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventID: 4624'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Logon Type: 10']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventCode=4624'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'LogonType=10']]
                )
            ),
            self::filterRow(
                'Win: Tag PowerShell activity',
                'Mark Windows PowerShell execution events (4103/4104) — often used in attacks.',
                70, 'add_tag', 'win-powershell',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventID: 4103']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventID: 4104']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'ScriptBlockText']]
                )
            ),
        ];
    }

    // -------------------------------------------------------------------------
    // Correlation rule sets
    // -------------------------------------------------------------------------

    public static function correlationRules(string $vendor): array
    {
        return match ($vendor) {
            'fortigate' => self::corrFortigate(),
            'cisco'     => self::corrCisco(),
            'linux'     => self::corrLinux(),
            'windows'   => self::corrWindows(),
            'general'   => self::corrGeneral(),
            'default'   => self::corrDefault(),
            default     => [],
        };
    }

    private static function corrRow(
        string $name, string $desc, string $type,
        string $conds, int $window, int $thresh, int $cooldown,
        string $action, ?string $param, bool $notif = false,
        ?string $mitreTactic = null, ?string $mitreId = null, ?string $mitreName = null
    ): array {
        $row = [
            'name' => $name, 'description' => $desc,
            'enabled' => 1, 'corr_type' => $type,
            'conditions' => $conds,
            'window_seconds' => $window, 'threshold' => $thresh,
            'cooldown_seconds' => $cooldown,
            'action' => $action, 'action_param' => $param,
            'notif_enabled' => (int)$notif,
            'mitre_tactic'         => $mitreTactic,
            'mitre_technique_id'   => $mitreId,
            'mitre_technique_name' => $mitreName,
        ];
        return $row;
    }

    // ---- FortiGate ----------------------------------------------------------

    private static function corrFortigate(): array
    {
        return [
            self::corrRow(
                'FG: Admin login failure',
                'Multiple failed administrator logins on FortiGate — possible management-plane attack.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'type="event"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'subtype="system"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'action="login"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'status="failed"']]
                ),
                60, 3, 300, 'set_severity', 'critical'
            ),
            self::corrRow(
                'FG: VPN tunnel bounce',
                'VPN tunnel repeatedly disconnecting/reconnecting — unstable link or misconfiguration.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'subtype="vpn"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'action="tunnel-down"']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'subtype="vpn"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => '"status=down"']]
                ),
                300, 3, 600, 'tag', 'vpn-bounce'
            ),
            self::corrRow(
                'FG: IPS / exploit detection storm',
                'Flood of IPS signature triggers from the same source — active exploit attempt.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'type="utm"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'subtype="ips"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'action="dropped"']]
                ),
                60, 5, 300, 'set_severity', 'critical'
            ),
            self::corrRow(
                'FG: Config change spree',
                'Rapid administrative configuration changes — unauthorized access or misconfiguration rollout.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'type="event"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'subtype="system"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'action="edit"']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'type="event"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'subtype="system"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'action="add"']]
                ),
                120, 10, 600, 'tag', 'fw-config-change'
            ),
            self::corrRow(
                'FG: Widespread deny from same source',
                'Single source IP causing excessive firewall denials across multiple destination ports — port scan or DoS.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'action="deny"']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'action="block"']]
                ),
                30, 50, 120, 'tag', 'fw-deny-storm'
            ),
            self::corrRow(
                'FG: HA failover',
                'FortiGate HA cluster failover detected — service impact imminent.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'subtype="ha"'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'action="failover"']]
                ),
                300, 1, 1800, 'set_severity', 'critical'
            ),
        ];
    }

    // ---- Cisco IOS / NX-OS --------------------------------------------------

    private static function corrCisco(): array
    {
        return [
            self::corrRow(
                'Cisco: Interface flap storm',
                'Interface repeatedly going down — hardware fault, SFP issue, or spanning tree loop.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%LINEPROTO-5-UPDOWN'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'down']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%LINK-3-UPDOWN'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'down']]
                ),
                60, 3, 300, 'tag', 'if-flap'
            ),
            self::corrRow(
                'Cisco: BGP peer down',
                'BGP neighbor session dropped — routing instability, configuration change, or link failure.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%BGP-5-ADJCHANGE'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Down']]
                ),
                300, 1, 600, 'set_severity', 'critical'
            ),
            self::corrRow(
                'Cisco: STP topology change storm',
                'Repeated spanning tree topology changes — loop risk or flapping access port.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%SPANTREE-5-TOPOTRAP']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%SPANTREE-2-BLOCK_PVSTBPDU']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Topology change detected']]
                ),
                60, 3, 300, 'tag', 'stp-change'
            ),
            self::corrRow(
                'Cisco: Auth failure storm',
                'Multiple failed management logins on the device.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%SEC_LOGIN-4-LOGIN_FAILED']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%AAA-3-ACCT_LOW_MEM']]
                ),
                60, 5, 300, 'set_severity', 'error'
            ),
            self::corrRow(
                'Cisco: Memory / CPU critical',
                'Device reporting memory allocation failure or extreme CPU usage — imminent stability risk.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%SYS-2-MALLOCFAIL']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%SYS-0-CPUHOG']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%SYS-4-CPU_THRESHOLD']]
                ),
                60, 3, 600, 'set_severity', 'critical'
            ),
            self::corrRow(
                'Cisco: Widespread interface down',
                'Multiple different interfaces going down across the same device — power issue or card failure.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => '%LINEPROTO-5-UPDOWN'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'down']]
                ),
                120, 5, 600, 'set_severity', 'critical'
            ),
        ];
    }

    // ---- Linux system -------------------------------------------------------

    private static function corrLinux(): array
    {
        return [
            self::corrRow(
                'Linux: OOM kill loop',
                'OOM killer repeatedly terminating processes — severe and sustained memory pressure.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Killed process']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Out of memory:']]
                ),
                300, 3, 1800, 'set_severity', 'critical'
            ),
            self::corrRow(
                'Linux: Disk I/O error storm',
                'Repeated block device I/O errors — failing disk, RAID degraded, or controller fault.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'blk_update_request']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'I/O error']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'SCSI error']]
                ),
                60, 5, 300, 'set_severity', 'critical'
            ),
            self::corrRow(
                'Linux: Service crash loop',
                'Systemd service failing repeatedly — crashing application or dependency failure.',
                'threshold',
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'systemd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Failed to start']],
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'systemd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'failed with result']]
                ),
                300, 3, 900, 'tag', 'svc-crash-loop'
            ),
            self::corrRow(
                'Linux: Kernel panic / BUG',
                'Kernel BUG or general protection fault — system stability critical.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'kernel BUG at']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'general protection fault']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'BUG: soft lockup']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Kernel panic']]
                ),
                300, 1, 3600, 'set_severity', 'critical'
            ),
            self::corrRow(
                'Linux: SSH auth failure storm (PAM)',
                'Rapid PAM authentication failures via SSH — brute-force or credential spray.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'pam_unix'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'authentication failure']]
                ),
                60, 10, 300, 'tag', 'ssh-auth-storm'
            ),
            self::corrRow(
                'Linux: NFS mount failures',
                'Repeated NFS mount errors — NFS server down, network issue, or permission problem.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'nfs: server'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'not responding']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'mount.nfs: Connection timed out']]
                ),
                120, 5, 300, 'tag', 'nfs-error'
            ),
            self::corrRow(
                'Linux: RAID degraded',
                'Software RAID entering degraded state — disk failure.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'md: Disk failure']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'md/raid'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'degraded']]
                ),
                300, 1, 1800, 'set_severity', 'critical'
            ),
        ];
    }

    // ---- Windows (via WEC / NXLog / rsyslog) --------------------------------

    private static function corrWindows(): array
    {
        return [
            self::corrRow(
                'Win: Logon failure storm',
                'Multiple Windows authentication failures from the same host — brute-force or credential spray.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'An account failed to log on']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventID: 4625']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventCode=4625']]
                ),
                60, 10, 300, 'tag', 'win-login-storm'
            ),
            self::corrRow(
                'Win: Account lockout wave',
                'Multiple accounts locked across hosts — widespread attack or misconfigured service.',
                'multi_host',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'user account was locked']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventID: 4740']]
                ),
                300, 3, 600, 'set_severity', 'critical'
            ),
            self::corrRow(
                'Win: Service crash loop',
                'Windows service repeatedly crashing — unstable driver or application.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'service terminated unexpectedly']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventID: 7034']]
                ),
                300, 3, 900, 'tag', 'win-svc-crash'
            ),
            self::corrRow(
                'Win: PowerShell script block logging storm',
                'High-volume PowerShell script execution — possible malicious script/payload delivery.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'ScriptBlockText']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventID: 4104']]
                ),
                60, 20, 300, 'tag', 'win-ps-storm'
            ),
            self::corrRow(
                'Win: RDP brute-force',
                'Multiple failed RDP login attempts — remote desktop credential attack.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventID: 4625'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Logon Type: 10']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'EventCode=4625'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'LogonType=10']]
                ),
                60, 5, 300, 'set_severity', 'error'
            ),
        ];
    }

    // ---- Default baseline correlation rules (vendor-agnostic) ----------------

    private static function corrDefault(): array
    {
        return array_merge(
            [
                // ---- Authentication / access ----
                self::corrRow(
                    'Multi-host auth failure wave',
                    'The same auth failure pattern spreading across N different hosts — lateral movement, password spray, or worm.',
                    'multi_host',
                    self::conds(
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'authentication failure']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'Failed password']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'Invalid user']]
                    ),
                    300, 4, 600, 'set_severity', 'critical', false,
                    'Credential Access', 'T1110', 'Brute Force'
                ),
                self::corrRow(
                    'Cross-service brute force',
                    'Auth failures across multiple services on the same host within a short window — systematic credential attack.',
                    'threshold',
                    self::conds(
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'authentication failure']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'Failed password']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'FAILED LOGIN']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'login incorrect']]
                    ),
                    60, 15, 300, 'tag', 'cross-svc-bruteforce', false,
                    'Credential Access', 'T1110.003', 'Brute Force: Password Spraying'
                ),
                self::corrRow(
                    'Root / privileged account activity storm',
                    'Elevated rate of privileged account logins or sudo escalations — insider threat or post-compromise.',
                    'threshold',
                    self::conds(
                        [['field' => 'program', 'operator' => 'eq', 'value' => 'sudo']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'su: pam_unix'],
                         ['field' => 'message', 'operator' => 'contains', 'value' => 'session opened for user root']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'COMMAND=/bin/su']]
                    ),
                    300, 10, 900, 'tag', 'privesc-storm', false,
                    'Privilege Escalation', 'T1548', 'Abuse Elevation Control Mechanism'
                ),
                self::corrRow(
                    'New root login from unknown IP',
                    'Root login accepted — monitor for first occurrence; triggers on first event (threshold=1).',
                    'threshold',
                    self::conds(
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'Accepted'],
                         ['field' => 'message', 'operator' => 'contains', 'value' => 'root']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'session opened for user root'],
                         ['field' => 'program', 'operator' => 'eq', 'value' => 'sshd']]
                    ),
                    60, 1, 3600, 'set_severity', 'alert', false,
                    'Initial Access', 'T1078', 'Valid Accounts'
                ),
                // ---- Network / firewall ----
                self::corrRow(
                    'Port scan indicator',
                    'High volume of denied connections across different ports from the same source — reconnaissance or stealth scan.',
                    'threshold',
                    self::conds(
                        [['field' => 'message', 'operator' => 'regex', 'value' => '(DENY|DROP|REJECT).*IN=']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'action=deny']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'action=block']]
                    ),
                    30, 100, 120, 'tag', 'port-scan', false,
                    'Reconnaissance', 'T1595.001', 'Active Scanning: Scanning IP Blocks'
                ),
                self::corrRow(
                    'Multi-host firewall drop spread',
                    'Firewall drop events originating from N different sources within a window — DDoS or scan wave.',
                    'multi_host',
                    self::conds(
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'action=deny']],
                        [['field' => 'message', 'operator' => 'regex', 'value' => '(DENY|DROP).*IN=']]
                    ),
                    60, 5, 300, 'tag', 'fw-multihost-drop', false,
                    'Reconnaissance', 'T1595', 'Active Scanning'
                ),
                // ---- System health ----
                self::corrRow(
                    'Multi-service failure on same host',
                    'Multiple different services failing on the same host — systemic problem, resource exhaustion, or bad deployment.',
                    'threshold',
                    self::conds(
                        [['field' => 'program', 'operator' => 'eq', 'value' => 'systemd'],
                         ['field' => 'message', 'operator' => 'contains', 'value' => 'Failed to start']],
                        [['field' => 'program', 'operator' => 'eq', 'value' => 'systemd'],
                         ['field' => 'message', 'operator' => 'contains', 'value' => 'failed with result']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'service terminated unexpectedly']]
                    ),
                    300, 5, 900, 'set_severity', 'critical', false,
                    'Impact', 'T1499', 'Endpoint Denial of Service'
                ),
                self::corrRow(
                    'Widespread service failure',
                    'Service failures appearing on N different hosts — shared dependency (NFS, DB, DNS) or mass deployment failure.',
                    'multi_host',
                    self::conds(
                        [['field' => 'program', 'operator' => 'eq', 'value' => 'systemd'],
                         ['field' => 'message', 'operator' => 'contains', 'value' => 'Failed to start']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'service terminated unexpectedly']]
                    ),
                    300, 3, 600, 'set_severity', 'critical', false,
                    'Impact', 'T1499', 'Endpoint Denial of Service'
                ),
                self::corrRow(
                    'Repeated OOM kill',
                    'OOM killer firing multiple times on the same host — persistent memory leak or under-provisioning.',
                    'threshold',
                    self::conds(
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'Killed process']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'Out of memory:']]
                    ),
                    300, 3, 1800, 'set_severity', 'critical', false,
                    'Impact', 'T1499.004', 'Endpoint DoS: Application Exhaustion'
                ),
                self::corrRow(
                    'Disk error storm',
                    'Repeated I/O errors from same host — failing disk or RAID degradation.',
                    'threshold',
                    self::conds(
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'I/O error']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'blk_update_request']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'SCSI error']]
                    ),
                    60, 5, 300, 'set_severity', 'critical', false,
                    'Impact', 'T1485', 'Data Destruction'
                ),
                // ---- Application ----
                self::corrRow(
                    'TLS/certificate error wave',
                    'Multiple TLS errors from the same host — expired certificate, misconfiguration, or MITM attempt.',
                    'threshold',
                    self::conds(
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'SSL_ERROR']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'certificate verify failed']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'certificate has expired']],
                        [['field' => 'message', 'operator' => 'regex', 'value' => '(handshake|TLS).*(fail|error|abort)']]
                    ),
                    300, 5, 600, 'set_severity', 'error', false,
                    'Credential Access', 'T1557', 'Adversary-in-the-Middle'
                ),
                self::corrRow(
                    'Web 5xx storm',
                    'High rate of HTTP 5xx errors — backend crash, DB failure, or resource exhaustion.',
                    'threshold',
                    self::conds(
                        [['field' => 'message', 'operator' => 'regex', 'value' => '"[A-Z]+ .+ HTTP/[12](\.[01])?" 5[0-9]{2}']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => '" 500 ']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => '" 502 ']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => '" 503 ']]
                    ),
                    60, 20, 120, 'tag', 'http-5xx-storm', false,
                    'Initial Access', 'T1190', 'Exploit Public-Facing Application'
                ),
                self::corrRow(
                    'DNS SERVFAIL storm',
                    'Flood of DNS failures — resolver overload, misconfiguration, or upstream outage.',
                    'threshold',
                    self::conds(
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'SERVFAIL']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'query failed (SERVFAIL)']]
                    ),
                    60, 50, 300, 'tag', 'dns-servfail', false,
                    'Command and Control', 'T1071.004', 'Application Layer Protocol: DNS'
                ),
                self::corrRow(
                    'NTP sync lost',
                    'NTP repeatedly unable to sync — time drift risk for certificates and log correlation.',
                    'threshold',
                    self::conds(
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'unsynchronised']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'step time server']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'no servers reachable']]
                    ),
                    300, 3, 1800, 'tag', 'ntp-sync-lost', false,
                    'Defense Evasion', 'T1562', 'Impair Defenses'
                ),
                self::corrRow(
                    'Mail rejection storm',
                    'High rate of rejected/bounced mail — spam relay attempt or misconfiguration.',
                    'threshold',
                    self::conds(
                        [['field' => 'program', 'operator' => 'startswith', 'value' => 'postfix'],
                         ['field' => 'message', 'operator' => 'contains', 'value' => 'rejected']],
                        [['field' => 'program', 'operator' => 'eq', 'value' => 'sendmail'],
                         ['field' => 'message', 'operator' => 'contains', 'value' => 'rejected']]
                    ),
                    300, 20, 600, 'tag', 'mail-rejection-storm', false,
                    'Initial Access', 'T1566', 'Phishing'
                ),
                self::corrRow(
                    'Database connection failure storm',
                    'App repeatedly unable to reach the database — DB down, pool exhausted, or firewall block.',
                    'threshold',
                    self::conds(
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'Connection refused'],
                         ['field' => 'message', 'operator' => 'contains', 'value' => 'mysql']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'Connection refused'],
                         ['field' => 'message', 'operator' => 'contains', 'value' => 'postgres']],
                        [['field' => 'message', 'operator' => 'contains', 'value' => 'FATAL:  password authentication failed for user']]
                    ),
                    60, 10, 300, 'tag', 'db-conn-refused', false,
                    'Initial Access', 'T1190', 'Exploit Public-Facing Application'
                ),
            ]
        );
    }

    // ---- General additional rules -------------------------------------------

    private static function corrGeneral(): array
    {
        return [
            self::corrRow(
                'NTP sync lost',
                'NTP daemon repeatedly unable to synchronize — time drift risk affecting log correlation and certificates.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'unsynchronised']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'step time server']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'no servers reachable']]
                ),
                300, 3, 1800, 'tag', 'ntp-sync-lost'
            ),
            self::corrRow(
                'DNS SERVFAIL storm',
                'Flood of DNS SERVFAIL responses — resolver overload, misconfiguration, or upstream outage.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'SERVFAIL']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'query failed (SERVFAIL)']]
                ),
                60, 50, 300, 'tag', 'dns-servfail'
            ),
            self::corrRow(
                'TLS certificate expiry warning',
                'Any certificate expiry warning — take action before services break.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'certificate'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'expire']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'certificate has expired']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'SSL_CTX_use_certificate']]
                ),
                86400, 1, 86400, 'set_severity', 'error'
            ),
            self::corrRow(
                'DHCP pool exhaustion',
                'DHCP server reporting no free leases — network devices will fail to get IPs.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'no free leases']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'no subnet']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'DHCP pool exhausted']]
                ),
                300, 1, 1800, 'set_severity', 'error'
            ),
            self::corrRow(
                'Mail delivery failure storm',
                'Flood of rejected or bounced mail messages — spam relay attempt or misconfiguration.',
                'threshold',
                self::conds(
                    [['field' => 'program', 'operator' => 'startswith', 'value' => 'postfix'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'rejected']],
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'sendmail'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'rejected']]
                ),
                300, 20, 600, 'tag', 'mail-rejection-storm'
            ),
            self::corrRow(
                'Database connection refused storm',
                'Application repeatedly unable to connect to database — DB down, pool exhausted, or firewall block.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Connection refused'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'mysql']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Connection refused'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'postgres']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'FATAL:  password authentication failed for user']]
                ),
                60, 10, 300, 'tag', 'db-conn-refused'
            ),
            self::corrRow(
                'HTTP 5xx error storm',
                'Application server returning repeated 5xx errors — backend crash or overload.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'regex', 'value' => 'HTTP/[12](\.[01])?" 5[0-9]{2}']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '" 500 ']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '" 502 ']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => '" 503 ']]
                ),
                60, 10, 120, 'tag', 'http-5xx-storm'
            ),
            self::corrRow(
                'Widespread SSH scan',
                'SSH brute-force pattern spreading to multiple different target hosts — scanning worm or coordinated attack.',
                'multi_host',
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'sshd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Failed']]
                ),
                300, 5, 600, 'tag', 'widespread-ssh-scan'
            ),
            self::corrRow(
                'DHCP pool exhaustion',
                'DHCP server reporting no free leases — network devices will fail to get addresses.',
                'threshold',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'no free leases']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'DHCP pool exhausted']]
                ),
                300, 1, 1800, 'set_severity', 'error'
            ),
        ];
    }

    // -------------------------------------------------------------------------
    // Default severity reclassification rules (vendor-agnostic set_severity)
    // Priority range 800–890: low numbers = evaluated first; runs after vendor
    // filter rules (priority 5–200) but before catch-all log noise filters.
    // -------------------------------------------------------------------------

    private static function severityDefaults(): array
    {
        $f = function(string $name, string $desc, int $prio, string $sev, string $conds): array {
            return [
                'name' => $name, 'description' => $desc,
                'priority' => $prio, 'enabled' => 1,
                'action' => 'set_severity', 'action_param' => $sev,
                'match_mode' => 'all', 'conditions' => $conds,
            ];
        };

        return [
            // --- Promote to alert (1) ---
            $f(
                'Sev: Root login via SSH → alert',
                'Direct root login accepted over SSH — always suspicious; should use sudo.',
                800, 'alert',
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'sshd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Accepted'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'root']]
                )
            ),
            $f(
                'Sev: Kernel panic → emergency',
                'Kernel panic is an unrecoverable crash — system will stop.',
                800, 'emergency',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Kernel panic']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'kernel BUG at']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'BUG: soft lockup']]
                )
            ),
            // --- Promote to critical (2) ---
            $f(
                'Sev: OOM killer → critical',
                'OOM killer terminating processes indicates severe memory pressure.',
                810, 'critical',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'Killed process'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'oom_kill']]
                )
            ),
            $f(
                'Sev: Disk I/O error → critical',
                'Block device I/O errors indicate failing hardware.',
                810, 'critical',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'I/O error'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'sector']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'blk_update_request'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'I/O error']]
                )
            ),
            $f(
                'Sev: RAID degraded → critical',
                'Software RAID in degraded state means data redundancy is lost.',
                810, 'critical',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'md: Disk failure']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'degraded'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'md/']]
                )
            ),
            // --- Promote to error (3) ---
            $f(
                'Sev: SSH auth failure → error',
                'Failed SSH logins are often brute-force; override the default notice/info severity.',
                820, 'error',
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'sshd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Failed password']],
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'sshd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Invalid user']],
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'sshd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'authentication failure']]
                )
            ),
            $f(
                'Sev: su / sudo auth failure → error',
                'Failed privilege escalation attempt.',
                820, 'error',
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'sudo'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'authentication failure']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'FAILED su for root']]
                )
            ),
            $f(
                'Sev: Certificate expired/expiring → error',
                'TLS certificate issues cause service outages if not addressed.',
                820, 'error',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'certificate has expired']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'certificate verify failed']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'SSL_ERROR_RX_RECORD_TOO_LONG']]
                )
            ),
            $f(
                'Sev: Systemd service failed → error',
                'Service units that fail (not just stop) warrant error-level attention.',
                820, 'error',
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'systemd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'failed with result']],
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'systemd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Failed to start']]
                )
            ),
            $f(
                'Sev: FortiGate deny → error',
                'Override FortiGate traffic deny entries (sent as information) to error so they are visible.',
                830, 'error',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'action="deny"']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'action="block"']]
                )
            ),
            // --- Promote to warning (4) ---
            $f(
                'Sev: General authentication failure → warning',
                'Generic authentication failures across PAM, web, VPN — below SSH-specific rule.',
                840, 'warning',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'authentication failure']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'FAILED LOGIN']]
                )
            ),
            $f(
                'Sev: Firewall drop (iptables/nftables) → warning',
                'Explicit packet drops from local firewall rules.',
                840, 'warning',
                self::conds(
                    [['field' => 'message', 'operator' => 'regex', 'value' => '(DENY|DROP|REJECT).*IN=']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'nftables: DROP']]
                )
            ),
            // --- Promote to notice (5) ---
            $f(
                'Sev: sudo command execution → notice',
                'Successful sudo escalations should be visible for audit purposes.',
                850, 'notice',
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'sudo'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'COMMAND=']]
                )
            ),
            $f(
                'Sev: Systemd unit start/stop → notice',
                'Service lifecycle events at notice keep them visible without cluttering error/warning views.',
                855, 'notice',
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'systemd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Started']],
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'systemd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'Stopped']]
                )
            ),
            // --- Demote to debug (7) ---
            $f(
                'Sev: DHCP client noise → debug',
                'DHCP discover/offer/request/ack cycles are routine and can be demoted.',
                870, 'debug',
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'dhclient']],
                    [['field' => 'program', 'operator' => 'startswith', 'value' => 'dhcpcd']],
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'NetworkManager'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'DHCP']]
                )
            ),
            $f(
                'Sev: NTP clock adjust → debug',
                'Minor NTP time adjustments are routine; only large steps (>128ms) need attention.',
                870, 'debug',
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'ntpd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'offset']],
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'chronyd'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'offset']]
                )
            ),
            $f(
                'Sev: PAM session open/close → debug',
                'PAM session open/close events for routine services are very noisy.',
                870, 'debug',
                self::conds(
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'pam_unix'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'session opened']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'pam_unix'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'session closed']]
                )
            ),
            $f(
                'Sev: Kernel USB enumeration → debug',
                'USB device plug/unplug events are routine and should not appear in warning/error views.',
                875, 'debug',
                self::conds(
                    [['field' => 'program', 'operator' => 'eq', 'value' => 'kernel'],
                     ['field' => 'message', 'operator' => 'contains', 'value' => 'usb ']],
                    [['field' => 'message', 'operator' => 'contains', 'value' => 'USB disconnect'],
                     ['field' => 'facility', 'operator' => 'eq', 'value' => '0']]
                )
            ),
        ];
    }
}
