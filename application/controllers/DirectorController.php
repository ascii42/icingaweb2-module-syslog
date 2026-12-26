<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Application\Config;
use Icinga\Web\Controller;
use Icinga\Web\Notification;
use Icinga\Web\Url;

class DirectorController extends Controller
{
    public function init(): void
    {
        $this->assertPermission('syslog/manage-filters');
    }

    public function indexAction(): void
    {
        $this->getTabs()
            ->add('monitor', [
                'label' => $this->translate('Monitoring Rules'),
                'url'   => Url::fromPath('syslog/monitor'),
            ])
            ->add('director', [
                'label' => $this->translate('Director Integration'),
                'url'   => Url::fromPath('syslog/director'),
            ])
            ->activate('director');

        $this->view->title = $this->translate('Icinga Director Integration');

        $cfg    = Config::module('syslog')->getSection('director');
        $dirUrl = rtrim((string)$cfg->get('url', ''), '/');
        $user   = (string)$cfg->get('username', '');
        $pass   = (string)$cfg->get('password', '');
        $ssl    = (bool)(int)$cfg->get('verify_ssl', '0');
        $token  = $user !== '' ? base64_encode($user . ':' . $pass) : '';

        $this->view->dirUrl    = $dirUrl;
        $this->view->hasConfig = $dirUrl !== '' && $user !== '';
        $this->view->commands  = $this->getCheckCommands();
        $this->view->statuses  = [];
        $this->view->connError = null;

        if ($this->view->hasConfig) {
            $statuses = [];
            foreach ($this->view->commands as $cmd) {
                $name = $cmd['name'];
                [$httpCode,] = $this->callDirector('GET', $dirUrl, $token, $ssl,
                    '/command?name=' . urlencode($name), null);
                if ($httpCode === 200) {
                    $statuses[$name] = 'exists';
                } elseif ($httpCode === 404) {
                    $statuses[$name] = 'missing';
                } elseif ($httpCode === 401 || $httpCode === 403) {
                    $this->view->connError = $this->translate('Authentication failed — check your API token.');
                    break;
                } elseif ($httpCode === 0) {
                    $this->view->connError = sprintf(
                        $this->translate('Could not reach Director at %s — check the URL and SSL setting.'),
                        $dirUrl
                    );
                    break;
                } else {
                    $statuses[$name] = 'error';
                }
            }
            $this->view->statuses = $statuses;
        }
    }

    public function pushAction(): void
    {
        $this->assertHttpMethod('POST');

        $name   = (string)($this->getRequest()->getPost('name') ?? '');
        $cfg    = Config::module('syslog')->getSection('director');
        $dirUrl = rtrim((string)$cfg->get('url', ''), '/');
        $user   = (string)$cfg->get('username', '');
        $pass   = (string)$cfg->get('password', '');
        $ssl    = (bool)(int)$cfg->get('verify_ssl', '0');
        $token  = $user !== '' ? base64_encode($user . ':' . $pass) : '';

        if ($dirUrl === '' || $user === '') {
            Notification::error($this->translate('Icinga Director is not configured. Set URL and credentials first.'));
            $this->redirectNow(Url::fromPath('syslog/config/director'));
        }

        $commands = $this->getCheckCommands();
        $cmd = null;
        foreach ($commands as $c) {
            if ($c['name'] === $name) { $cmd = $c; break; }
        }
        if ($cmd === null) {
            Notification::error(sprintf($this->translate('Unknown check command: %s'), $name));
            $this->redirectNow(Url::fromPath('syslog/director'));
        }

        [$getCode,] = $this->callDirector('GET', $dirUrl, $token, $ssl,
            '/command?name=' . urlencode($name), null);

        $method = $getCode === 200 ? 'PUT' : 'POST';
        $path   = $getCode === 200 ? '/command?name=' . urlencode($name) : '/command';

        [$httpCode, $body] = $this->callDirector($method, $dirUrl, $token, $ssl, $path, $cmd['body']);

        if ($httpCode >= 200 && $httpCode < 300) {
            Notification::success(sprintf(
                $this->translate("CheckCommand '%s' %s in Icinga Director."),
                $name,
                $getCode === 200 ? $this->translate('updated') : $this->translate('created')
            ));
        } else {
            $decoded = @json_decode($body, true);
            $msg = (is_array($decoded) && isset($decoded['message']))
                ? $decoded['message']
                : substr($body, 0, 200);
            Notification::error(sprintf($this->translate('Director API error (HTTP %d): %s'), $httpCode, $msg));
        }

        $this->redirectNow(Url::fromPath('syslog/director'));
    }

    public function deployAction(): void
    {
        $this->assertHttpMethod('POST');

        $cfg    = Config::module('syslog')->getSection('director');
        $dirUrl = rtrim((string)$cfg->get('url', ''), '/');
        $user   = (string)$cfg->get('username', '');
        $pass   = (string)$cfg->get('password', '');
        $ssl    = (bool)(int)$cfg->get('verify_ssl', '0');
        $token  = $user !== '' ? base64_encode($user . ':' . $pass) : '';

        if ($dirUrl === '' || $user === '') {
            Notification::error($this->translate('Icinga Director is not configured.'));
            $this->redirectNow(Url::fromPath('syslog/director'));
        }

        [$httpCode, $body] = $this->callDirector('POST', $dirUrl, $token, $ssl, '/config/deploy', []);

        if ($httpCode >= 200 && $httpCode < 300) {
            Notification::success($this->translate('Icinga Director deployment triggered.'));
        } else {
            $decoded = @json_decode($body, true);
            $msg = (is_array($decoded) && isset($decoded['message']))
                ? $decoded['message']
                : substr($body, 0, 200);
            Notification::error(sprintf($this->translate('Deploy failed (HTTP %d): %s'), $httpCode, $msg));
        }

        $this->redirectNow(Url::fromPath('syslog/director'));
    }

    private function getCheckCommands(): array
    {
        return [
            [
                'name'        => 'syslog_monitor',
                'passive'     => false,
                'description' => $this->translate('Check a syslog monitor rule by ID. Assign via host variable syslog_monitor_id.'),
                'body'        => [
                    'object_name' => 'syslog_monitor',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli syslog check rule',
                    'timeout'     => 60,
                    'arguments'   => [
                        '--id' => [
                            'value'       => '$syslog_monitor_id$',
                            'required'    => 'y',
                            'description' => 'Monitor rule ID from syslog_monitor table',
                        ],
                    ],
                ],
            ],
            [
                'name'        => 'syslog_host',
                'passive'     => false,
                'description' => $this->translate('Check all syslog messages from a specific host by address or FQDN. Defaults to host.address.'),
                'body'        => [
                    'object_name' => 'syslog_host',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli syslog check host',
                    'timeout'     => 60,
                    'arguments'   => [
                        '--host'     => ['value' => '$syslog_host$',     'required' => 'y'],
                        '--hours'    => ['value' => '$syslog_hours$'],
                        '--severity' => ['value' => '$syslog_severity$'],
                        '--program'  => ['value' => '$syslog_program$'],
                        '--last-only'  => ['set_if' => '$syslog_last_only$'],
                        '--reset-on-ok' => ['set_if' => '$syslog_reset_on_ok$'],
                    ],
                    'vars' => [
                        'syslog_host'         => '$host.address$',
                        'syslog_hours'        => '2',
                        'syslog_severity'     => 'warning',
                        'syslog_last_only'    => false,
                        'syslog_reset_on_ok'  => false,
                    ],
                ],
            ],
            [
                'name'        => 'syslog_incident',
                'passive'     => false,
                'description' => $this->translate('Check open (unacknowledged) incidents for a correlation rule. Assign via host variable syslog_corr_rule_id.'),
                'body'        => [
                    'object_name' => 'syslog_incident',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli syslog check incident',
                    'timeout'     => 60,
                    'arguments'   => [
                        '--id'   => ['value' => '$syslog_corr_rule_id$', 'required' => 'y'],
                        '--warn' => ['value' => '$syslog_incident_warn$'],
                        '--crit' => ['value' => '$syslog_incident_crit$'],
                    ],
                    'vars' => [
                        'syslog_corr_rule_id'  => null,
                        'syslog_incident_warn' => '1',
                        'syslog_incident_crit' => '3',
                    ],
                ],
            ],
            [
                'name'        => 'syslog_incident_host',
                'passive'     => false,
                'description' => $this->translate('Check open incidents for a specific host across all correlation rules. Assign via host.address. CRITICAL/WARNING when open incidents exist.'),
                'body'        => [
                    'object_name' => 'syslog_incident_host',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli syslog check incident',
                    'timeout'     => 60,
                    'arguments'   => [
                        '--host' => ['value' => '$syslog_incident_host$', 'required' => 'y'],
                        '--warn' => ['value' => '$syslog_incident_warn$'],
                        '--crit' => ['value' => '$syslog_incident_crit$'],
                    ],
                    'vars' => [
                        'syslog_incident_host' => '$host.address$',
                        'syslog_incident_warn' => '1',
                        'syslog_incident_crit' => '3',
                    ],
                ],
            ],
            [
                'name'        => 'syslog_incident_host_passive',
                'passive'     => true,
                'description' => $this->translate('Passive per-host incident check: submits result to Icinga2 API. Run from cron or Icinga scheduler.'),
                'body'        => [
                    'object_name' => 'syslog_incident_host_passive',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli syslog check incident --passive-only',
                    'timeout'     => 60,
                    'arguments'   => [
                        '--host'            => ['value' => '$syslog_incident_host$',     'required' => 'y'],
                        '--warn'            => ['value' => '$syslog_incident_warn$'],
                        '--crit'            => ['value' => '$syslog_incident_crit$'],
                        '--passive-host'    => ['value' => '$syslog_passive_host$'],
                        '--passive-service' => ['value' => '$syslog_passive_service$'],
                    ],
                    'vars' => [
                        'syslog_incident_host'   => '$host.address$',
                        'syslog_incident_warn'   => '1',
                        'syslog_incident_crit'   => '3',
                        'syslog_passive_host'    => '$host.name$',
                        'syslog_passive_service' => '$service.name$',
                    ],
                ],
            ],
            [
                'name'        => 'syslog_monitor_passive',
                'passive'     => true,
                'description' => $this->translate('Passive variant: submits result to Icinga2 API instead of returning exit code. Run from cron or Icinga scheduler.'),
                'body'        => [
                    'object_name' => 'syslog_monitor_passive',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli syslog check rule --passive-only',
                    'timeout'     => 60,
                    'arguments'   => [
                        '--id'              => ['value' => '$syslog_monitor_id$',      'required' => 'y'],
                        '--passive-host'    => ['value' => '$syslog_passive_host$'],
                        '--passive-service' => ['value' => '$syslog_passive_service$'],
                    ],
                    'vars' => [
                        'syslog_passive_host'    => '$host.name$',
                        'syslog_passive_service' => '$service.name$',
                    ],
                ],
            ],
            [
                'name'        => 'syslog_host_passive',
                'passive'     => true,
                'description' => $this->translate('Passive host-check variant: submits result to Icinga2 API. Run from cron or Icinga scheduler.'),
                'body'        => [
                    'object_name' => 'syslog_host_passive',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli syslog check host --passive-only',
                    'timeout'     => 60,
                    'arguments'   => [
                        '--host'            => ['value' => '$syslog_host$',            'required' => 'y'],
                        '--hours'           => ['value' => '$syslog_hours$'],
                        '--severity'        => ['value' => '$syslog_severity$'],
                        '--program'         => ['value' => '$syslog_program$'],
                        '--passive-host'    => ['value' => '$syslog_passive_host$'],
                        '--passive-service' => ['value' => '$syslog_passive_service$'],
                    ],
                    'vars' => [
                        'syslog_host'            => '$host.address$',
                        'syslog_hours'           => '2',
                        'syslog_severity'        => 'warning',
                        'syslog_passive_host'    => '$host.name$',
                        'syslog_passive_service' => '$service.name$',
                    ],
                ],
            ],
            [
                'name'        => 'syslog_satellite',
                'passive'     => false,
                'description' => $this->translate('Check satellite forwarder heartbeat beacon. Requires syslog_satellite_id host variable.'),
                'body'        => [
                    'object_name' => 'syslog_satellite',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli syslog check satellite',
                    'timeout'     => 30,
                    'arguments'   => [
                        '--satellite'    => [
                            'value'       => '$syslog_satellite_id$',
                            'required'    => 'y',
                            'description' => 'Satellite ID as configured in SATELLITE_ID on the satellite host',
                        ],
                        '--warn-minutes' => ['value' => '$syslog_satellite_warn_minutes$'],
                        '--crit-minutes' => ['value' => '$syslog_satellite_crit_minutes$'],
                    ],
                    'vars' => [
                        'syslog_satellite_id'           => null,
                        'syslog_satellite_warn_minutes' => '10',
                        'syslog_satellite_crit_minutes' => '60',
                    ],
                ],
            ],
            [
                'name'        => 'syslog_satellite_passive',
                'passive'     => true,
                'description' => $this->translate('Passive satellite-check variant: submits result to Icinga2 API. Run from cron or Icinga scheduler.'),
                'body'        => [
                    'object_name' => 'syslog_satellite_passive',
                    'object_type' => 'object',
                    'command'     => '/usr/bin/icingacli syslog check satellite --passive-only',
                    'timeout'     => 30,
                    'arguments'   => [
                        '--satellite'       => ['value' => '$syslog_satellite_id$',           'required' => 'y'],
                        '--warn-minutes'    => ['value' => '$syslog_satellite_warn_minutes$'],
                        '--crit-minutes'    => ['value' => '$syslog_satellite_crit_minutes$'],
                        '--passive-host'    => ['value' => '$syslog_passive_host$'],
                        '--passive-service' => ['value' => '$syslog_passive_service$'],
                    ],
                    'vars' => [
                        'syslog_satellite_id'           => null,
                        'syslog_satellite_warn_minutes' => '10',
                        'syslog_satellite_crit_minutes' => '60',
                        'syslog_passive_host'           => '$host.name$',
                        'syslog_passive_service'        => '$service.name$',
                    ],
                ],
            ],
        ];
    }

    private function callDirector(string $method, string $baseUrl, string $token, bool $ssl, string $path, ?array $body): array
    {
        $url      = $baseUrl . $path;
        $jsonBody = $body !== null ? json_encode($body, JSON_UNESCAPED_UNICODE) : null;

        $headers = [
            'Authorization: Basic ' . $token,
            'Accept: application/json',
        ];
        if ($jsonBody !== null) {
            $headers[] = 'Content-Type: application/json';
            $headers[] = 'Content-Length: ' . strlen($jsonBody);
        }

        $ctx = stream_context_create([
            'http' => [
                'method'        => $method,
                'header'        => implode("\r\n", $headers),
                'content'       => $jsonBody,
                'ignore_errors' => true,
                'timeout'       => 10,
            ],
            'ssl'  => [
                'verify_peer'      => $ssl,
                'verify_peer_name' => $ssl,
            ],
        ]);

        $result   = @file_get_contents($url, false, $ctx);
        $httpCode = 0;
        foreach ($http_response_header ?? [] as $h) {
            if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) { $httpCode = (int)$m[1]; break; }
        }

        return [$httpCode, $result !== false ? (string)$result : ''];
    }
}
