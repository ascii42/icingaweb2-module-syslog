<?php

namespace Icinga\Module\Syslog\Clicommands;

use Icinga\Application\Config;
use Icinga\Cli\Command;

/**
 * Setup helpers for icingaweb2-module-syslog
 *
 * Usage:
 *   icingacli syslog setup daemon        [--apply] [--start]
 *   icingacli syslog setup user          [--apply]
 *   icingacli syslog setup notifications [--apply] [--url URL]
 *   icingacli syslog setup redis         [--apply] [--password PASS]
 *   icingacli syslog setup db            [--apply]
 */
class SetupCommand extends Command
{
    /**
     * Install, configure and start the icinga-syslog systemd service.
     *
     * USAGE
     *
     *   icingacli syslog setup daemon [OPTIONS]
     *
     * OPTIONS
     *
     *   --apply    Install service file, create directories, install sudoers rule (default: dry-run)
     *   --start    Start (or restart) the service after setup (implies --apply)
     */
    public function daemonAction(): void
    {
        $apply  = $this->params->get('apply') !== null;
        $start  = $this->params->get('start')  !== null;

        // --start implies --apply
        if ($start) {
            $apply = true;
        }

        if ($apply && posix_geteuid() !== 0) {
            echo "ERROR: --apply requires root privileges (run with sudo)\n";
            exit(3);
        }

        $this->_line('=', 60);
        echo "  Syslog - Daemon Setup\n";
        $this->_line('=', 60);
        echo "\n";

        // --- PHP binary ---
        $phpBin = trim((string)shell_exec('which php 2>/dev/null'));
        if ($phpBin === '') {
            foreach (['php8.4', 'php8.3', 'php8.2', 'php8.1', 'php8.0'] as $v) {
                $bin = trim((string)shell_exec("which {$v} 2>/dev/null"));
                if ($bin !== '') { $phpBin = $bin; break; }
            }
        }
        $this->_check('PHP CLI binary', $phpBin !== '', $phpBin !== '' ? $phpBin : 'not found');
        if ($phpBin === '') {
            echo "\n  Install PHP CLI first:\n";
            echo "    Debian/Ubuntu: apt install php-cli\n";
            echo "    RHEL/Rocky:    dnf install php-cli\n\n";
            if ($apply) exit(3);
        }

        // --- icinga-syslog user + group memberships ---
        $userOk = $this->_userExists('icinga-syslog');
        $this->_check('User icinga-syslog', $userOk, $userOk ? 'exists' : 'missing - run: icingacli syslog setup user --apply');
        if ($apply && !$userOk) {
            echo "\n  ERROR: Create the service user first:\n";
            echo "    sudo icingacli syslog setup user --apply\n\n";
            exit(3);
        }

        // icingaweb2 group membership - required so the daemon can read /etc/icingaweb2/modules/syslog/
        if ($this->_groupExists('icingaweb2')) {
            $inIcingaWeb2 = $this->_userInGroup('icinga-syslog', 'icingaweb2');
            $this->_check('icinga-syslog in icingaweb2 group', $inIcingaWeb2, $inIcingaWeb2 ? 'yes' : 'no');
            if ($apply && !$inIcingaWeb2) {
                passthru('usermod -aG icingaweb2 icinga-syslog 2>&1');
                echo "    Added icinga-syslog to icingaweb2 group\n";
            } elseif (!$apply && !$inIcingaWeb2) {
                echo "    Would run: usermod -aG icingaweb2 icinga-syslog\n";
            }
        }

        // --- Config file readability pre-check ---
        $configIni = '/etc/icingaweb2/modules/syslog/config.ini';
        $configExists = file_exists($configIni);
        $this->_check('Config file exists', $configExists, $configExists ? $configIni : 'not found - configure module via IcingaWeb2 first');
        if ($configExists) {
            $configReadable = $this->_fileReadableByUser($configIni, 'icinga-syslog');
            $this->_check('Config readable by icinga-syslog', $configReadable,
                $configReadable ? 'yes' : 'no - check group membership and /etc/icingaweb2/ permissions');
            if (!$configReadable) {
                echo "\n  TIP: Verify that:\n";
                echo "    1. icinga-syslog is in the icingaweb2 group (see above)\n";
                echo "    2. /etc/icingaweb2/ directories are group-readable (mode 2750/2770)\n";
                echo "    3. config.ini has group-read permission (chmod g+r {$configIni})\n\n";
                if ($apply && $start) {
                    echo "  Aborting - daemon would fail to start with current permissions.\n\n";
                    exit(3);
                }
            }
        } elseif ($apply && $start) {
            echo "\n  ERROR: Config file missing - configure the module via IcingaWeb2 web UI first.\n\n";
            exit(3);
        }

        // --- Required runtime directories (must exist for ProtectSystem=strict) ---
        $dirs = [
            '/var/log/icinga-syslog'   => 'icinga-syslog',
            '/var/spool/icinga-syslog' => 'icinga-syslog',
            '/var/lib/icinga-syslog'   => 'icinga-syslog',
        ];
        foreach ($dirs as $dir => $owner) {
            $ok = is_dir($dir);
            $this->_check("Directory {$dir}", $ok, $ok ? 'exists' : 'missing');
            if ($apply && !$ok) {
                @mkdir($dir, 0750, true);
                $uid = (int)trim((string)shell_exec("id -u {$owner} 2>/dev/null"));
                $gid = (int)trim((string)shell_exec("id -g {$owner} 2>/dev/null"));
                @chown($dir, $uid);
                @chgrp($dir, $gid);
                @chmod($dir, 0750);
                echo "    Created: {$dir}\n";
            } elseif (!$apply && !$ok) {
                echo "    Would create: {$dir} (owner: {$owner})\n";
            }
        }

        // --- Module installed? ---
        $daemonPhp = '/usr/share/icingaweb2/modules/syslog/daemon/syslog-daemon.php';
        $modOk = file_exists($daemonPhp);
        $this->_check('Module installed', $modOk, $modOk ? dirname($daemonPhp) : 'not found at /usr/share/icingaweb2/modules/syslog/');
        if ($apply && !$modOk) {
            echo "\n  ERROR: Deploy the module first.\n\n";
            exit(3);
        }

        // --- Service file ---
        $srcSvc    = dirname(__DIR__, 2) . '/daemon/icinga-syslog.service';
        $destSvc   = '/etc/systemd/system/icinga-syslog.service';
        $wantsDir  = '/etc/systemd/system/multi-user.target.wants';
        $wantsLink = "{$wantsDir}/icinga-syslog.service";
        $svcInstalled = file_exists($destSvc);
        $wantsOk      = is_link($wantsLink) || file_exists($wantsLink);
        $this->_check('Service file', $svcInstalled, $svcInstalled ? $destSvc : 'not installed');
        $this->_check('multi-user.target.wants symlink', $wantsOk, $wantsOk ? $wantsLink : 'missing');

        if ($apply) {
            if (!$svcInstalled || $this->_svcNeedsPhpPatch($destSvc, $phpBin)) {
                $content = (string)file_get_contents($srcSvc);
                if ($phpBin !== '' && $phpBin !== '/usr/bin/php') {
                    $content = preg_replace(
                        '#(ExecStart=)/usr/bin/php\b#',
                        '$1' . $phpBin,
                        $content
                    );
                }
                file_put_contents($destSvc, $content);
                echo "    " . ($svcInstalled ? 'Updated' : 'Installed') . ": {$destSvc}\n";
                if ($phpBin !== '/usr/bin/php' && $phpBin !== '') {
                    echo "    Patched ExecStart to use: {$phpBin}\n";
                }
            }
            if (!$wantsOk) {
                @mkdir($wantsDir, 0755, true);
                symlink($destSvc, $wantsLink);
                echo "    Linked: {$wantsLink}\n";
            }
            shell_exec('systemctl daemon-reload 2>/dev/null');
        } else {
            if (!$svcInstalled) {
                echo "    Would install: {$destSvc}\n";
                if ($phpBin !== '' && $phpBin !== '/usr/bin/php') {
                    echo "    Would patch ExecStart to: {$phpBin}\n";
                }
            }
            if (!$wantsOk) {
                echo "    Would link: {$wantsLink}\n";
            }
        }

        // --- sudoers rule for IcingaWeb2 (www-data -> systemctl control without password) ---
        $sudoersFile = '/etc/sudoers.d/icinga-syslog-web';
        $sudoersOk   = file_exists($sudoersFile);
        $this->_check('sudoers rule for www-data', $sudoersOk, $sudoersOk ? $sudoersFile : 'missing - web start/stop will fail');
        if ($apply && !$sudoersOk) {
            $rule = "# Allow IcingaWeb2 (www-data) to control the syslog daemon without a password\n"
                . "www-data ALL=(root) NOPASSWD:"
                . " /bin/systemctl start icinga-syslog,"
                . " /bin/systemctl stop icinga-syslog,"
                . " /bin/systemctl restart icinga-syslog,"
                . " /bin/systemctl enable icinga-syslog,"
                . " /bin/systemctl disable icinga-syslog\n";
            file_put_contents($sudoersFile, $rule);
            chmod($sudoersFile, 0440);
            // Validate syntax - remove immediately if invalid
            exec('visudo -c -f ' . escapeshellarg($sudoersFile) . ' 2>&1', $visOut, $visRc);
            if ($visRc !== 0) {
                @unlink($sudoersFile);
                echo "    ERROR: sudoers syntax check failed - file NOT installed:\n";
                foreach ($visOut as $l) echo "      {$l}\n";
            } else {
                echo "    Installed: {$sudoersFile}\n";
            }
        } elseif (!$apply && !$sudoersOk) {
            echo "    Would install: {$sudoersFile}\n";
        }

        // --- Start ---
        $svcActive = $this->_serviceActive('icinga-syslog');
        $this->_check('Service active', $svcActive, $svcActive ? 'active' : 'inactive');

        if ($apply && $start) {
            passthru('systemctl restart icinga-syslog 2>&1');
            sleep(2);
            $ok = $this->_serviceActive('icinga-syslog');
            $this->_check('Service started', $ok, $ok ? 'active' : 'FAILED');
            if (!$ok) {
                echo "\n  Check logs: journalctl -u icinga-syslog -n 30\n\n";
                exit(2);
            }
        } elseif (!$apply && $start) {
            echo "    Would run: systemctl restart icinga-syslog\n";
        }

        echo "\n";
        $this->_line('-', 60);
        if ($apply) {
            echo "  Daemon setup complete.\n";
            if (!$start) echo "  Start with: sudo systemctl start icinga-syslog\n";
            echo "  Next: sudo icingacli syslog setup db --apply\n";
        } else {
            echo "  Dry-run complete.\n";
            echo "  Full one-shot setup:\n";
            echo "    sudo icingacli syslog setup daemon --apply --start\n";
        }
        $this->_line('-', 60);
        echo "\n";
    }

    /**
     * Create dedicated service users icinga-syslog and icinga-syslog-redis.
     *
     * USAGE
     *
     *   icingacli syslog setup user [OPTIONS]
     *
     * OPTIONS
     *
     *   --apply    Create users and directories (default: dry-run / status only)
     */
    public function userAction(): void
    {
        $apply = $this->params->get('apply') !== null;

        if ($apply && posix_geteuid() !== 0) {
            echo "ERROR: --apply requires root privileges (run with sudo)\n";
            exit(3);
        }

        $this->_line('=', 60);
        echo "  Syslog - Service User Setup\n";
        $this->_line('=', 60);
        echo "\n";

        // --- icinga-syslog (daemon user) ---
        $this->_setupUser(
            'icinga-syslog',
            '/var/lib/icinga-syslog',
            'IcingaWeb2 Syslog Daemon service account',
            $apply
        );

        // Add to icingaweb2 group so it can read /etc/icingaweb2/modules/syslog/ (drwxrws--- www-data icingaweb2)
        $inIcingaWeb2Group = $this->_userInGroup('icinga-syslog', 'icingaweb2');
        $this->_check('icinga-syslog in icingaweb2 group', $inIcingaWeb2Group, $inIcingaWeb2Group ? 'yes' : 'no');
        if ($apply && !$inIcingaWeb2Group) {
            passthru('usermod -aG icingaweb2 icinga-syslog 2>&1');
            echo "    Added icinga-syslog to icingaweb2 group\n";
        } elseif (!$apply && !$inIcingaWeb2Group) {
            echo "    Would run: usermod -aG icingaweb2 icinga-syslog\n";
        }

        // Add to icinga-notifications group if the group exists (socket auth for push)
        if ($this->_groupExists('icinga-notifications')) {
            $inNotifGroup = $this->_userInGroup('icinga-syslog', 'icinga-notifications');
            $this->_check('icinga-syslog in icinga-notifications group', $inNotifGroup, $inNotifGroup ? 'yes' : 'no');
            if ($apply && !$inNotifGroup) {
                passthru('usermod -aG icinga-notifications icinga-syslog 2>&1');
                echo "    Added icinga-syslog to icinga-notifications group\n";
            } elseif (!$apply && !$inNotifGroup) {
                echo "    Would run: usermod -aG icinga-notifications icinga-syslog\n";
            }
        }

        $dirs = [
            '/var/log/icinga-syslog'   => ['icinga-syslog',       0750],
            '/var/spool/icinga-syslog' => ['icinga-syslog',       0750],
            '/var/lib/icinga-syslog'   => ['icinga-syslog',       0750],
        ];
        foreach ($dirs as $dir => [$owner, $mode]) {
            $exists = is_dir($dir);
            $this->_check("Directory {$dir}", $exists, $exists ? 'exists' : 'missing');
            if ($apply && !$exists) {
                @mkdir($dir, $mode, true);
                $uid = (int)trim((string)shell_exec("id -u {$owner} 2>/dev/null"));
                $gid = (int)trim((string)shell_exec("id -g {$owner} 2>/dev/null"));
                @chown($dir, $uid);
                @chgrp($dir, $gid);
                @chmod($dir, $mode);
                echo "    Created: {$dir}\n";
            } elseif (!$apply && !$exists) {
                echo "    Would create: {$dir} (owner: {$owner})\n";
            }
        }

        echo "\n";

        // --- icinga-syslog-redis (Redis user) ---
        $this->_setupUser(
            'icinga-syslog-redis',
            '/var/lib/icinga-syslog-redis',
            'IcingaWeb2 Syslog Redis service account',
            $apply
        );

        $redisDirs = [
            '/var/log/icinga-syslog-redis'  => ['icinga-syslog-redis', 0750],
            '/var/lib/icinga-syslog-redis'  => ['icinga-syslog-redis', 0750],
        ];
        foreach ($redisDirs as $dir => [$owner, $mode]) {
            $exists = is_dir($dir);
            $this->_check("Directory {$dir}", $exists, $exists ? 'exists' : 'missing');
            if ($apply && !$exists) {
                @mkdir($dir, $mode, true);
                $uid = (int)trim((string)shell_exec("id -u {$owner} 2>/dev/null"));
                $gid = (int)trim((string)shell_exec("id -g {$owner} 2>/dev/null"));
                @chown($dir, $uid);
                @chgrp($dir, $gid);
                @chmod($dir, $mode);
                echo "    Created: {$dir}\n";
            } elseif (!$apply && !$exists) {
                echo "    Would create: {$dir} (owner: {$owner})\n";
            }
        }

        echo "\n";
        $this->_line('-', 60);
        if ($apply) {
            echo "  Users and directories set up.\n";
            echo "  Next: icingacli syslog setup redis --apply\n";
        } else {
            echo "  Dry-run complete. Add --apply to make changes.\n";
        }
        $this->_line('-', 60);
        echo "\n";
    }

    /**
     * Configure Icinga Notifications integration for the syslog daemon.
     *
     * USAGE
     *
     *   icingacli syslog setup notifications [OPTIONS]
     *
     * OPTIONS
     *
     *   --apply          Apply changes (add group, write config, restart daemon)
     *   --url URL        Notifications URL (default: unix:///run/icinga-notifications/api.sock)
     *   --username USER  Basic auth username (TCP transport only)
     *   --password PASS  Basic auth password (TCP transport only)
     *   --restart        Restart icinga-syslog after updating config
     */
    public function notificationsAction(): void
    {
        $apply    = $this->params->get('apply') !== null;
        $url      = $this->params->get('url', 'unix:///run/icinga-notifications/api.sock');
        $username = (string)$this->params->get('username', '');
        $password = (string)$this->params->get('password', '');
        $restart  = $this->params->get('restart') !== null;

        $daemonUser    = 'icinga-syslog';
        $notifGroup    = 'icinga-notifications';
        $configIni     = '/etc/icingaweb2/modules/syslog/config.ini';
        $daemonService = 'icinga-syslog';
        $isUnix        = str_starts_with($url, 'unix://');
        $socketPath    = $isUnix ? substr($url, 7) : '';

        if ($apply && posix_geteuid() !== 0) {
            echo "ERROR: --apply requires root privileges (run with sudo)\n";
            exit(3);
        }

        $this->_line('=', 60);
        echo "  Syslog - Icinga Notifications Setup\n";
        $this->_line('=', 60);
        echo "\n";

        // --- Step 1: icinga-notifications group ---
        $groupExists = $this->_groupExists($notifGroup);
        $this->_check("Group {$notifGroup}", $groupExists, $groupExists ? 'exists' : 'not found - is icinga-notifications installed?');
        if (!$groupExists) {
            echo "\n  Install icinga-notifications first:\n";
            echo "    https://github.com/Icinga/icinga-notifications\n\n";
            if (!$apply) {
                echo "  Continuing dry-run...\n\n";
            } else {
                exit(3);
            }
        }

        // --- Step 2: Daemon user in icinga-notifications group ---
        $inGroup = $groupExists && $this->_userInGroup($daemonUser, $notifGroup);
        $this->_check("{$daemonUser} in {$notifGroup} group", $inGroup, $inGroup ? 'yes' : 'no');
        if ($apply && $groupExists && !$inGroup) {
            passthru("usermod -aG {$notifGroup} {$daemonUser} 2>&1");
            echo "    Added {$daemonUser} to {$notifGroup} group\n";
            echo "    NOTE: Restart {$daemonService} to pick up new group membership\n";
        } elseif (!$apply && !$inGroup) {
            echo "    Would run: usermod -aG {$notifGroup} {$daemonUser}\n";
        }

        // --- Step 3: Socket / TCP reachability ---
        if ($isUnix) {
            $socketExists = file_exists($socketPath);
            $this->_check("Socket {$socketPath}", $socketExists, $socketExists ? 'exists' : 'not found - is icinga-notifications running?');
            if ($socketExists) {
                $socketWritable = is_writable($socketPath);
                $this->_check('Socket writable by daemon user', $socketWritable,
                    $socketWritable ? 'yes' : 'no - ensure icinga-notifications group can write to socket');
            }
        } else {
            $parts   = parse_url($url);
            $host    = $parts['host'] ?? '127.0.0.1';
            $port    = (int)($parts['port'] ?? 5680);
            $sock    = @fsockopen($host, $port, $errno, $errstr, 2.0);
            $connOk  = $sock !== false;
            $this->_check("TCP {$host}:{$port} reachable", $connOk, $connOk ? 'OK' : "failed: {$errstr}");
            if ($connOk) fclose($sock);
        }

        // --- Step 4: Write [notifications] section to config.ini ---
        $configHasNotif = false;
        if (file_exists($configIni)) {
            $existing = @parse_ini_file($configIni, true) ?: [];
            $configHasNotif = isset($existing['notifications']['url'])
                && $existing['notifications']['url'] === $url;
        }
        $this->_check('config.ini [notifications] url', $configHasNotif, $configHasNotif ? $url : 'not configured');

        if ($apply && !$configHasNotif) {
            $ini = @parse_ini_file($configIni, true) ?: [];
            $ini['notifications']['url'] = $url;
            if (!$isUnix && $username !== '') {
                $ini['notifications']['username']   = $username;
                $ini['notifications']['password']   = $password;
                $ini['notifications']['verify_ssl'] = '0';
            }
            $out = '';
            foreach ($ini as $section => $values) {
                $out .= "[{$section}]\n";
                if (is_array($values)) {
                    foreach ($values as $k => $v) {
                        $out .= "{$k} = \"{$v}\"\n";
                    }
                }
                $out .= "\n";
            }
            if (file_put_contents($configIni, $out) === false) {
                echo "ERROR: Cannot write {$configIni}\n";
                exit(3);
            }
            echo "    Written [notifications] url = {$url}\n";
        } elseif (!$apply && !$configHasNotif) {
            echo "    Would write: [notifications] url = {$url}\n";
        }

        // --- Step 5: Optionally restart daemon ---
        if ($apply && $restart) {
            echo "\n    Restarting {$daemonService}...\n";
            passthru("systemctl restart {$daemonService} 2>&1");
        } elseif (!$apply && $restart) {
            echo "\n    Would restart: {$daemonService}\n";
        }

        // --- Instructions ---
        echo "\n";
        $this->_line('-', 60);
        echo "  Next steps in Icinga Notifications Web:\n\n";
        echo "  1. Configuration -> Sources -> Create\n";
        if ($isUnix) {
            echo "     Listener Username : {$daemonUser}\n";
            echo "     (leave password empty - OS-user auth via socket)\n";
        } else {
            echo "     Transport  : TCP\n";
            echo "     Username   : {$username}\n";
        }
        echo "\n";
        echo "  2. Configuration -> Event Rules -> Create\n";
        echo "     Source: the source above\n";
        echo "     Tag filter (optional): syslog_rule_id = \"<rule DB id>\"\n";
        echo "     -> assign contacts and escalation channels\n";
        echo "\n";
        echo "  3. In this module: Monitoring Rules -> Edit\n";
        echo "     Enable \"Push to Icinga Notifications\"\n";
        echo "\n";
        echo "  Incidents are keyed by tag 'syslog_rule_id' (string, not int).\n";
        echo "  Event name format: \"Syslog - <rule name>\"\n";
        echo "  Severity: ok (closes incident) | warning | critical\n";
        $this->_line('-', 60);
        echo "\n";
    }

    /**
     * Configure and start a dedicated Redis instance for syslog spooling.
     *
     * USAGE
     *
     *   icingacli syslog setup redis [OPTIONS]
     *
     * OPTIONS
     *
     *   --apply             Apply configuration changes (default: dry-run / status only)
     *   --config PATH       Target redis.conf path (default: /etc/redis/icinga-syslog.conf)
     *   --port PORT         Redis port (default: 6382)
     *   --password PASS     Set requirepass in redis.conf (default: no password)
     *   --no-daemon-update  Skip updating config.ini spool/redis settings
     *   --log-file PATH     Redis log file path (default: /var/log/icinga-syslog-redis/redis.log)
     */
    public function redisAction(): void
    {
        $apply         = $this->params->get('apply') !== null;
        $redisConf     = $this->params->get('config',   '/etc/redis/icinga-syslog.conf');
        $redisPort     = (int)$this->params->get('port', 6382);
        $redisPass     = (string)$this->params->get('password', '');
        $updateDaemon  = $this->params->get('no-daemon-update') === null;
        $redisLogFile  = $this->params->get('log-file', '/var/log/icinga-syslog-redis/redis.log');
        $serviceFile   = '/etc/systemd/system/icinga-syslog-redis.service';
        $serviceName   = 'icinga-syslog-redis';
        $moduleConfDir = '/etc/icingaweb2/modules/syslog';
        $modBase       = dirname(__DIR__, 2);
        $exampleConf   = $modBase . '/daemon/syslog-redis.conf.example';
        $exampleSvc    = $modBase . '/daemon/icinga-syslog-redis.service';

        if ($apply && posix_geteuid() !== 0) {
            echo "ERROR: --apply requires root privileges (run with sudo)\n";
            exit(3);
        }

        $this->_line('=', 60);
        echo "  Syslog - Redis Spool Setup\n";
        $this->_line('=', 60);
        echo "\n";

        // --- Step 1: Redis binary ---
        $redisBin = trim((string)shell_exec('which redis-server 2>/dev/null'));
        $this->_check('redis-server installed', $redisBin !== '', $redisBin ?: 'not found');
        if ($redisBin === '') {
            echo "\n  Install Redis first:\n";
            echo "    Debian/Ubuntu:  apt-get install redis-server\n";
            echo "    RHEL/Rocky:     dnf install redis\n";
            exit(3);
        }
        $redisVersion = trim((string)shell_exec('redis-server --version 2>/dev/null'));
        echo "    Version: {$redisVersion}\n\n";

        // --- Step 2: User icinga-syslog-redis ---
        $userExists = $this->_userExists('icinga-syslog-redis');
        $this->_check('User icinga-syslog-redis', $userExists, $userExists ? 'exists' : 'missing');
        if (!$userExists) {
            if ($apply) {
                passthru('useradd --system --no-create-home --shell /usr/sbin/nologin'
                    . ' --home-dir /var/lib/icinga-syslog-redis'
                    . ' --comment "IcingaWeb2 Syslog Redis service account"'
                    . ' icinga-syslog-redis 2>&1');
                echo "    Created user icinga-syslog-redis\n";
            } else {
                echo "    Would create: system user icinga-syslog-redis\n";
            }
        }

        // Add to redis group so it can traverse /etc/redis/ (drwxrws--- redis redis)
        $inRedisGroup = $this->_userInGroup('icinga-syslog-redis', 'redis');
        $this->_check('icinga-syslog-redis in redis group', $inRedisGroup, $inRedisGroup ? 'yes' : 'no');
        if ($apply && !$inRedisGroup) {
            passthru('usermod -aG redis icinga-syslog-redis 2>&1');
            echo "    Added icinga-syslog-redis to redis group\n";
        } elseif (!$apply && !$inRedisGroup) {
            echo "    Would run: usermod -aG redis icinga-syslog-redis\n";
        }

        // --- Step 3: Directories ---
        foreach (['/var/log/icinga-syslog-redis', '/var/lib/icinga-syslog-redis'] as $dir) {
            $ok = is_dir($dir);
            $this->_check("Directory {$dir}", $ok, $ok ? 'exists' : 'missing');
            if ($apply && !$ok) {
                @mkdir($dir, 0750, true);
                $uid = (int)trim((string)shell_exec('id -u icinga-syslog-redis 2>/dev/null'));
                $gid = (int)trim((string)shell_exec('id -g icinga-syslog-redis 2>/dev/null'));
                @chown($dir, $uid);
                @chgrp($dir, $gid);
                echo "    Created: {$dir}\n";
            } elseif (!$apply && !$ok) {
                echo "    Would create: {$dir}\n";
            }
        }

        // Log file
        if ($apply && !file_exists($redisLogFile)) {
            touch($redisLogFile);
            $uid = (int)trim((string)shell_exec('id -u icinga-syslog-redis 2>/dev/null'));
            $gid = (int)trim((string)shell_exec('id -g icinga-syslog-redis 2>/dev/null'));
            @chown($redisLogFile, $uid);
            @chgrp($redisLogFile, $gid);
        }

        // --- Step 4: Redis config file ---
        $confOk = file_exists($redisConf) && $this->_confHasSyslog($redisConf, $redisPort);
        $this->_check('Redis config present', $confOk, $redisConf);
        if ($apply && !$confOk) {
            if (!file_exists($exampleConf)) {
                echo "ERROR: Example config not found at {$exampleConf}\n";
                exit(3);
            }
            $confContent = $this->_buildRedisConf($exampleConf, $redisPort, $redisPass, $redisLogFile);
            if (file_put_contents($redisConf, $confContent) === false) {
                echo "ERROR: Cannot write {$redisConf}\n";
                exit(3);
            }
            // Make conf readable by icinga-syslog-redis (dir is drwxrws--- redis redis)
            $uid = (int)trim((string)shell_exec('id -u icinga-syslog-redis 2>/dev/null'));
            @chown($redisConf, $uid);
            echo "    Written: {$redisConf}\n";
        } elseif (!$apply && !$confOk) {
            echo "    Would write: {$redisConf} (port {$redisPort})\n";
        }

        // --- Step 5: systemd service file ---
        $svcOk = file_exists($serviceFile);
        $this->_check("Service file {$serviceFile}", $svcOk, $svcOk ? 'exists' : 'missing');
        if ($apply && !$svcOk) {
            if (file_exists($exampleSvc)) {
                copy($exampleSvc, $serviceFile);
                echo "    Written: {$serviceFile}\n";
            } else {
                echo "    WARNING: Example service not found at {$exampleSvc} - write manually\n";
            }
            shell_exec('systemctl daemon-reload 2>/dev/null');
        } elseif (!$apply && !$svcOk) {
            echo "    Would install: {$serviceFile}\n";
        }

        // --- Step 6: tmpfiles.d (persist /run/icinga-syslog-redis across reboots) ---
        $tmpfilesCfg = '/etc/tmpfiles.d/icinga-syslog-redis.conf';
        $tmpfilesOk  = file_exists($tmpfilesCfg);
        $this->_check('tmpfiles.d entry', $tmpfilesOk, $tmpfilesCfg);
        if ($apply && !$tmpfilesOk) {
            file_put_contents($tmpfilesCfg, "d /run/icinga-syslog-redis 0750 icinga-syslog-redis icinga-syslog-redis -\n");
            shell_exec('systemd-tmpfiles --create ' . escapeshellarg($tmpfilesCfg) . ' 2>/dev/null');
            echo "    Written: {$tmpfilesCfg}\n";
        } elseif (!$apply && !$tmpfilesOk) {
            echo "    Would write: {$tmpfilesCfg}\n";
        }

        // --- Step 7: Enable and start service ---
        $serviceActive = $this->_serviceActive($serviceName);
        $this->_check("Service {$serviceName} active", $serviceActive, $serviceActive ? 'active' : 'inactive/not started');
        if ($apply && !$serviceActive) {
            echo "    Enabling and starting {$serviceName}...\n";
            passthru("systemctl enable {$serviceName} 2>&1");
            passthru("systemctl start {$serviceName} 2>&1");
            sleep(2);
            $serviceActive = $this->_serviceActive($serviceName);
            if (!$serviceActive) {
                echo "\nERROR: {$serviceName} failed to start. Check: journalctl -u {$serviceName}\n";
                exit(2);
            }
            echo "    Service started OK\n";
        } elseif (!$apply && !$serviceActive) {
            echo "    Would run: systemctl enable --now {$serviceName}\n";
        }

        // --- Step 8: Connection test ---
        echo "\n--- Connection test ---\n\n";
        $sock    = @fsockopen('127.0.0.1', $redisPort, $errno, $errstr, 2.0);
        $connOk  = $sock !== false;
        $this->_check("Redis responds on port {$redisPort}", $connOk, $connOk ? 'OK' : "failed: {$errstr}");
        if ($connOk) {
            stream_set_timeout($sock, 2);
            if ($redisPass !== '') {
                $this->_sockCmd($sock, ['AUTH', $redisPass]);
            }
            $pingResp = $this->_sockCmd($sock, ['PING']);
            $this->_check('PING response', $pingResp === 'PONG', (string)$pingResp);
            fclose($sock);
        }

        // --- Step 9: Update config.ini ---
        $configIni = $moduleConfDir . '/config.ini';
        if ($apply && $updateDaemon) {
            echo "\n--- Updating config.ini ---\n\n";
            $this->_updateModuleConfig($configIni, $redisPort, $redisPass);
            echo "    Updated: {$configIni}\n";
            echo "    Restart the daemon to apply: systemctl restart icinga-syslog\n";
        } elseif (!$apply && $updateDaemon) {
            echo "\n--- config.ini (would update) ---\n";
            echo "    Would set: [spool] type = redis\n";
            echo "    Would set: [redis] host = 127.0.0.1, port = {$redisPort}\n";
        }

        echo "\n";
        $this->_line('-', 60);
        if ($apply) {
            echo "  Setup complete. Test with:\n";
            echo "    icingacli syslog check host --host 127.0.0.1\n";
        } else {
            echo "  Dry-run complete. Add --apply to make changes.\n";
        }
        $this->_line('-', 60);
        echo "\n";
    }

    /**
     * Apply outstanding database schema migrations.
     *
     * USAGE
     *
     *   icingacli syslog setup db [OPTIONS]
     *
     * OPTIONS
     *
     *   --apply    Execute pending migrations (default: dry-run / status only)
     */
    public function dbAction(): void
    {
        $apply = $this->params->get('apply') !== null;
        [$pdo, $dbType] = $this->_setupDbPdo();
        $isPg = ($dbType === 'pgsql');

        $this->_line('=', 60);
        echo "  Syslog - Database Migration Check\n";
        $this->_line('=', 60);
        echo "  DB driver: {$dbType}\n\n";

        if (!$this->_tableExists($pdo, 'syslog_message', $isPg)) {
            echo "ERROR: Core table 'syslog_message' not found.\n";
            echo "       Run the schema SQL first:\n";
            echo "         mysql -u icingaweb2 icingasyslog < schema/mysql.sql\n";
            exit(3);
        }

        $pending = 0;

        // ---- syslog_correlation_rule.resolve_conditions ----
        $ok = $this->_colExists($pdo, 'syslog_correlation_rule', 'resolve_conditions', $isPg);
        $this->_check('Column syslog_correlation_rule.resolve_conditions', $ok, $ok ? 'exists' : 'missing');
        if (!$ok) {
            $pending++;
            if ($apply) {
                $pdo->exec($isPg
                    ? "ALTER TABLE syslog_correlation_rule ADD COLUMN IF NOT EXISTS resolve_conditions JSONB DEFAULT NULL"
                    : "ALTER TABLE `syslog_correlation_rule` ADD COLUMN IF NOT EXISTS `resolve_conditions` JSON DEFAULT NULL"
                );
                echo "    Applied: syslog_correlation_rule.resolve_conditions\n";
            } else {
                echo "    Would add: syslog_correlation_rule.resolve_conditions\n";
            }
        }

        // ---- syslog_monitor columns ----
        $monitorCols = [
            'passive_enabled'     => $isPg ? 'passive_enabled     SMALLINT  NOT NULL DEFAULT 0'
                                           : '`passive_enabled`     TINYINT(1) NOT NULL DEFAULT 0',
            'passive_service'     => $isPg ? 'passive_service     VARCHAR(255) DEFAULT NULL'
                                           : '`passive_service`     VARCHAR(255) DEFAULT NULL',
            'passive_output_mode' => $isPg ? 'passive_output_mode VARCHAR(20) NOT NULL DEFAULT \'summary\''
                                           : '`passive_output_mode` VARCHAR(20) NOT NULL DEFAULT \'summary\'',
            'passive_max_lines'   => $isPg ? 'passive_max_lines   SMALLINT  NOT NULL DEFAULT 10'
                                           : '`passive_max_lines`   SMALLINT NOT NULL DEFAULT 10',
            'notif_enabled'       => $isPg ? 'notif_enabled       SMALLINT  NOT NULL DEFAULT 0'
                                           : '`notif_enabled`       TINYINT(1) NOT NULL DEFAULT 0',
        ];
        foreach ($monitorCols as $col => $def) {
            $ok = $this->_colExists($pdo, 'syslog_monitor', $col, $isPg);
            $this->_check("Column syslog_monitor.{$col}", $ok, $ok ? 'exists' : 'missing');
            if (!$ok) {
                $pending++;
                if ($apply) {
                    $tbl  = $isPg ? 'syslog_monitor' : '`syslog_monitor`';
                    $ifne = $isPg ? 'IF NOT EXISTS ' : '';
                    $pdo->exec("ALTER TABLE {$tbl} ADD COLUMN {$ifne}{$def}");
                    echo "    Applied: syslog_monitor.{$col}\n";
                } else {
                    echo "    Would add: syslog_monitor.{$col}\n";
                }
            }
        }

        // ---- Performance indexes on syslog_message ----
        $indexes = [
            'idx_sev_recv'     => $isPg
                ? "CREATE INDEX IF NOT EXISTS idx_sev_recv ON syslog_message (severity, received_at)"
                : "ALTER TABLE `syslog_message` ADD INDEX IF NOT EXISTS `idx_sev_recv` (`severity`, `received_at`)",
            'idx_ack_sev_recv' => $isPg
                ? "CREATE INDEX IF NOT EXISTS idx_ack_sev_recv ON syslog_message (acknowledged, severity, received_at)"
                : "ALTER TABLE `syslog_message` ADD INDEX IF NOT EXISTS `idx_ack_sev_recv` (`acknowledged`, `severity`, `received_at`)",
            'idx_host_recv'    => $isPg
                ? "CREATE INDEX IF NOT EXISTS idx_host_recv ON syslog_message (host_address, received_at)"
                : "ALTER TABLE `syslog_message` ADD INDEX IF NOT EXISTS `idx_host_recv` (`host_address`, `received_at`)",
            'idx_prog_recv'    => $isPg
                ? "CREATE INDEX IF NOT EXISTS idx_prog_recv ON syslog_message (program, received_at)"
                : "ALTER TABLE `syslog_message` ADD INDEX IF NOT EXISTS `idx_prog_recv` (`program`(64), `received_at`)",
        ];
        foreach ($indexes as $name => $sql) {
            $ok = $this->_indexExists($pdo, 'syslog_message', $name, $isPg);
            $this->_check("Index {$name} on syslog_message", $ok, $ok ? 'exists' : 'missing');
            if (!$ok) {
                $pending++;
                if ($apply) {
                    try {
                        $pdo->exec($sql);
                        echo "    Applied: {$name}\n";
                    } catch (\PDOException $e) {
                        if (strpos($e->getMessage(), 'Duplicate') === false) throw $e;
                    }
                } else {
                    echo "    Would create: {$name}\n";
                }
            }
        }

        // ---- Index on syslog_tag.tag ----
        $ok = $this->_indexExists($pdo, 'syslog_tag', 'idx_tag', $isPg);
        $this->_check('Index idx_tag on syslog_tag', $ok, $ok ? 'exists' : 'missing');
        if (!$ok) {
            $pending++;
            if ($apply) {
                $sql = $isPg
                    ? "CREATE INDEX IF NOT EXISTS idx_tag ON syslog_tag (tag)"
                    : "ALTER TABLE `syslog_tag` ADD INDEX IF NOT EXISTS `idx_tag` (`tag`)";
                try { $pdo->exec($sql); echo "    Applied: idx_tag on syslog_tag\n"; } catch (\PDOException $e) {}
            } else {
                echo "    Would create: idx_tag on syslog_tag\n";
            }
        }

        echo "\n";
        $this->_line('-', 60);
        if ($apply) {
            echo "  Migrations applied successfully.\n";
        } elseif ($pending === 0) {
            echo "  All migrations already applied. Database is up to date.\n";
        } else {
            echo "  {$pending} migration(s) pending. Add --apply to execute.\n";
        }
        $this->_line('-', 60);
        echo "\n";
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private function _setupUser(string $user, string $home, string $comment, bool $apply): void
    {
        $exists = $this->_userExists($user);
        $this->_check("User {$user}", $exists, $exists ? 'exists' : 'missing');
        if (!$exists) {
            if ($apply) {
                passthru('useradd --system --no-create-home --shell /usr/sbin/nologin'
                    . ' --home-dir ' . escapeshellarg($home)
                    . ' --comment ' . escapeshellarg($comment)
                    . ' ' . escapeshellarg($user) . ' 2>&1');
                echo "    Created user {$user}\n";
            } else {
                echo "    Would create: system user {$user}\n";
            }
        }
    }

    private function _userExists(string $user): bool
    {
        exec('id ' . escapeshellarg($user) . ' 2>/dev/null', $out, $rc);
        return $rc === 0;
    }

    private function _groupExists(string $group): bool
    {
        exec('getent group ' . escapeshellarg($group) . ' 2>/dev/null', $out, $rc);
        return $rc === 0;
    }

    private function _userInGroup(string $user, string $group): bool
    {
        exec('id -Gn ' . escapeshellarg($user) . ' 2>/dev/null', $out, $rc);
        if ($rc !== 0) return false;
        $groups = explode(' ', trim(implode(' ', $out)));
        return in_array($group, $groups, true);
    }

    private function _setupDbPdo(): array
    {
        $cfg   = Config::module('syslog');
        $dbSec = $cfg->getSection('database');
        $type  = strtolower((string)$dbSec->get('type', 'mysql'));
        $host  = (string)$dbSec->get('host', 'localhost');
        $port  = (int)$dbSec->get('port', in_array($type, ['pgsql', 'postgresql'], true) ? 5432 : 3306);
        $name  = (string)$dbSec->get('dbname', '');
        $user  = (string)$dbSec->get('username', '');
        $pass  = (string)$dbSec->get('password', '');

        if (in_array($type, ['pgsql', 'postgresql'], true)) {
            $dsn    = "pgsql:host={$host};port={$port};dbname={$name}";
            $driver = 'pgsql';
        } else {
            $dsn    = "mysql:host={$host};port={$port};dbname={$name};charset=utf8mb4";
            $driver = 'mysql';
        }

        try {
            $pdo = new \PDO($dsn, $user, $pass, [
                \PDO::ATTR_ERRMODE            => \PDO::ERRMODE_EXCEPTION,
                \PDO::ATTR_DEFAULT_FETCH_MODE => \PDO::FETCH_ASSOC,
            ]);
            return [$pdo, $driver];
        } catch (\PDOException $e) {
            echo "ERROR: DB connection failed: " . $e->getMessage() . "\n";
            exit(3);
        }
    }

    private function _tableExists(\PDO $pdo, string $table, bool $isPg): bool
    {
        try {
            if ($isPg) {
                $stmt = $pdo->prepare("SELECT 1 FROM pg_tables WHERE tablename = ? LIMIT 1");
            } else {
                $stmt = $pdo->prepare("SELECT 1 FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ? LIMIT 1");
            }
            $stmt->execute([$table]);
            return (bool)$stmt->fetchColumn();
        } catch (\PDOException $e) {
            return false;
        }
    }

    private function _colExists(\PDO $pdo, string $table, string $column, bool $isPg): bool
    {
        try {
            if ($isPg) {
                $stmt = $pdo->prepare(
                    "SELECT 1 FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid"
                    . " WHERE c.relname = ? AND a.attname = ? AND a.attnum > 0 AND NOT a.attisdropped LIMIT 1"
                );
            } else {
                $stmt = $pdo->prepare(
                    "SELECT 1 FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ? LIMIT 1"
                );
            }
            $stmt->execute([$table, $column]);
            return (bool)$stmt->fetchColumn();
        } catch (\PDOException $e) {
            return false;
        }
    }

    private function _indexExists(\PDO $pdo, string $table, string $indexName, bool $isPg): bool
    {
        try {
            if ($isPg) {
                $stmt = $pdo->prepare("SELECT 1 FROM pg_indexes WHERE tablename = ? AND indexname = ? LIMIT 1");
                $stmt->execute([$table, $indexName]);
                return (bool)$stmt->fetchColumn();
            } else {
                $stmt = $pdo->query("SHOW INDEX FROM `{$table}` WHERE Key_name = " . $pdo->quote($indexName));
                return (bool)$stmt->fetchColumn();
            }
        } catch (\PDOException $e) {
            return false;
        }
    }

    private function _confHasSyslog(string $path, int $port): bool
    {
        $content = @file_get_contents($path);
        if ($content === false) return false;
        return strpos($content, 'locale-collate') !== false
            && strpos($content, "port {$port}") !== false;
    }

    private function _buildRedisConf(string $examplePath, int $port, string $pass, string $logFile): string
    {
        $content = (string)file_get_contents($examplePath);
        $content = preg_replace('/^port\s+\d+/m',   "port {$port}",   $content);
        $content = preg_replace('/^logfile\s+.*/m',  "logfile {$logFile}", $content);
        if ($pass !== '') {
            $content = preg_replace('/^#\s*requirepass\s+.*/m', "requirepass {$pass}", $content);
        }
        return $content;
    }

    private function _updateModuleConfig(string $path, int $port, string $pass): void
    {
        $ini = @parse_ini_file($path, true) ?: [];

        $ini['spool']['type']     = 'redis';
        $ini['spool']['dir']      = $ini['spool']['dir']      ?? '/var/spool/icinga-syslog';
        $ini['spool']['fallback'] = $ini['spool']['fallback'] ?? 'none';

        $ini['redis']['host']     = '127.0.0.1';
        $ini['redis']['port']     = (string)$port;
        $ini['redis']['password'] = $pass;
        $ini['redis']['list_key'] = $ini['redis']['list_key'] ?? 'syslog:incoming';
        $ini['redis']['db']       = $ini['redis']['db']       ?? '1';

        $out = '';
        foreach ($ini as $section => $values) {
            $out .= "[{$section}]\n";
            if (is_array($values)) {
                foreach ($values as $k => $v) {
                    $out .= "{$k} = \"{$v}\"\n";
                }
            }
            $out .= "\n";
        }
        file_put_contents($path, $out);
    }

    private function _serviceActive(string $name): bool
    {
        exec('systemctl is-active ' . escapeshellarg($name) . ' 2>/dev/null', $out, $rc);
        return $rc === 0 && trim(implode('', $out)) === 'active';
    }

    private function _serviceEnabled(string $name): bool
    {
        exec('systemctl is-enabled ' . escapeshellarg($name) . ' 2>/dev/null', $out, $rc);
        return $rc === 0 && trim(implode('', $out)) === 'enabled';
    }

    private function _svcNeedsPhpPatch(string $svcFile, string $phpBin): bool
    {
        if ($phpBin === '' || $phpBin === '/usr/bin/php') return false;
        $content = (string)@file_get_contents($svcFile);
        return strpos($content, 'ExecStart=') !== false
            && strpos($content, "ExecStart={$phpBin}") === false;
    }

    /**
     * Check whether $path is readable by $user without spawning a subprocess.
     * Walks each path component for execute (traverse) permission, then checks read on the file.
     */
    private function _fileReadableByUser(string $path, string $user): bool
    {
        $uid  = (int)trim((string)shell_exec("id -u " . escapeshellarg($user) . " 2>/dev/null"));
        $gids = array_map('intval', explode(' ', trim((string)shell_exec("id -G " . escapeshellarg($user) . " 2>/dev/null"))));

        $parts = explode('/', ltrim($path, '/'));
        $cur   = '';
        $total = count($parts);
        foreach ($parts as $i => $part) {
            $cur .= '/' . $part;
            if ($i === $total - 1) break; // last element is the file itself
            if (!$this->_pathBit($cur, $uid, $gids, 0100, 0010, 0001)) return false;
        }
        return $this->_pathBit($path, $uid, $gids, 0400, 0040, 0004);
    }

    /** Check a single unix permission bit (owner/group/other variant) against a stat result. */
    private function _pathBit(string $path, int $uid, array $gids, int $ownerBit, int $groupBit, int $otherBit): bool
    {
        $stat = @stat($path);
        if ($stat === false) return false;
        if ($uid === 0) return true;
        $mode = $stat['mode'];
        if ($stat['uid'] === $uid)                    return (bool)($mode & $ownerBit);
        if (in_array($stat['gid'], $gids, true))      return (bool)($mode & $groupBit);
        return (bool)($mode & $otherBit);
    }

    private function _check(string $label, bool $ok, string $detail = ''): void
    {
        $status = $ok ? "\033[32m[OK]\033[0m  " : "\033[33m[!!]\033[0m ";
        $suffix = $detail !== '' ? "  ({$detail})" : '';
        echo "  {$status} {$label}{$suffix}\n";
    }

    private function _line(string $char, int $len): void
    {
        echo str_repeat($char, $len) . "\n";
    }

    private function _sockCmd($sock, array $args): mixed
    {
        $cmd = '*' . count($args) . "\r\n";
        foreach ($args as $a) {
            $cmd .= '$' . strlen((string)$a) . "\r\n" . $a . "\r\n";
        }
        fwrite($sock, $cmd);
        $line = rtrim((string)fgets($sock, 4096), "\r\n");
        if ($line === '') return null;
        $type = $line[0];
        $data = substr($line, 1);
        if ($type === '+') return $data;
        if ($type === ':') return (int)$data;
        if ($type === '-') throw new \RuntimeException("Redis error: {$data}");
        if ($type === '$') {
            $len = (int)$data;
            if ($len === -1) return null;
            $bulk = '';
            $need = $len + 2;
            while (strlen($bulk) < $need) {
                $chunk = fread($sock, $need - strlen($bulk));
                if ($chunk === false || $chunk === '') break;
                $bulk .= $chunk;
            }
            return rtrim($bulk, "\r\n");
        }
        return $data;
    }
}
