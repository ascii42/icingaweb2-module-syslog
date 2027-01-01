<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Application\Config;
use Icinga\Module\Syslog\Backend\SyslogBackend;
use Icinga\Module\Syslog\DefaultRules;
use Icinga\Web\Controller;
use Icinga\Web\Notification;
use Icinga\Web\Url;

class CorrelationController extends Controller
{
    /** @var SyslogBackend */
    protected $backend;

    public function init(): void
    {
        $this->assertPermission('syslog/view');
        $this->backend = SyslogBackend::fromConfig();
    }

    public function indexAction(): void
    {
        $this->getTabs()->add('correlation', [
            'label' => $this->translate('Correlation Rules'),
            'url'   => Url::fromPath('syslog/correlation'),
        ])->activate('correlation');

        $this->view->rules              = $this->backend->fetchCorrelationRules();
        $this->view->canManage          = $this->hasPermission('syslog/manage-correlation');
        $this->view->configuredPollers  = $this->detectConfiguredPollers();
    }

    public function editAction(): void
    {
        $this->assertPermission('syslog/manage-correlation');
        $id   = $this->params->get('id') !== null ? (int)$this->params->get('id') : null;
        $rule = $id !== null ? $this->backend->fetchCorrelationRule($id) : null;

        $this->view->title = $id !== null
            ? $this->translate('Edit Correlation Rule')
            : $this->translate('Add Correlation Rule');
        $this->view->rule  = $rule;

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();
            $name = trim($post['name'] ?? '');

            if ($name === '') {
                Notification::error($this->translate('Rule name is required.'));
                $this->redirectNow($id !== null
                    ? Url::fromPath('syslog/correlation/edit', ['id' => $id])
                    : Url::fromPath('syslog/correlation/edit'));
                return;
            }

            // Build condition groups from 2D POST arrays
            $groups = [];
            foreach ((array)($post['cond_field'] ?? []) as $gIdx => $gFields) {
                $group = [];
                foreach ((array)$gFields as $i => $field) {
                    if (empty($field)) continue;
                    $group[] = [
                        'field'    => $field,
                        'operator' => $post['cond_operator'][$gIdx][$i] ?? 'eq',
                        'value'    => $post['cond_value'][$gIdx][$i]    ?? '',
                    ];
                }
                if (!empty($group)) $groups[] = $group;
            }
            if (empty($groups)) {
                $groups = [[['field' => '', 'operator' => 'eq', 'value' => '']]];
            }

            // Build resolve condition groups
            $resolveGroups = [];
            foreach ((array)($post['res_cond_field'] ?? []) as $gIdx => $gFields) {
                $group = [];
                foreach ((array)$gFields as $i => $field) {
                    if (empty($field)) continue;
                    $group[] = [
                        'field'    => $field,
                        'operator' => $post['res_cond_operator'][$gIdx][$i] ?? 'eq',
                        'value'    => $post['res_cond_value'][$gIdx][$i]    ?? '',
                    ];
                }
                if (!empty($group)) $resolveGroups[] = $group;
            }

            $corrTypes = ['threshold', 'burst', 'multi_host', 'coherent'];
            $actions   = ['tag', 'set_severity', 'notify'];

            $data = [
                'name'                 => $name,
                'description'          => trim($post['description'] ?? ''),
                'enabled'              => empty($post['enabled']) ? 0 : 1,
                'corr_type'            => in_array($post['corr_type'] ?? '', $corrTypes, true)
                                           ? $post['corr_type'] : 'threshold',
                'conditions'           => json_encode($groups, JSON_UNESCAPED_UNICODE),
                'window_seconds'       => max(1, (int)($post['window_seconds']   ?? 60)),
                'threshold'            => max(1, (int)($post['threshold']        ?? 5)),
                'cooldown_seconds'     => max(0, (int)($post['cooldown_seconds'] ?? 300)),
                'action'               => in_array($post['action'] ?? '', $actions, true)
                                           ? $post['action'] : 'notify',
                'action_param'         => trim($post['action_param'] ?? '') ?: null,
                'notif_enabled'        => empty($post['notif_enabled']) ? 0 : 1,
                'mitre_tactic'         => trim($post['mitre_tactic'] ?? '') ?: null,
                'mitre_technique_id'   => trim($post['mitre_technique_id'] ?? '') ?: null,
                'mitre_technique_name' => trim($post['mitre_technique_name'] ?? '') ?: null,
                'resolve_conditions'   => !empty($resolveGroups)
                                           ? json_encode($resolveGroups, JSON_UNESCAPED_UNICODE)
                                           : null,
                'created_by'           => $this->Auth()->getUser()->getUsername(),
                'updated_by'           => $this->Auth()->getUser()->getUsername(),
            ];

            $this->backend->saveCorrelationRule($data, $id);
            Notification::success($this->translate('Correlation rule saved.'));
            $this->redirectNow(Url::fromPath('syslog/correlation'));
        }
    }

    public function loaddefaultsAction(): void
    {
        $this->assertPermission('syslog/manage-correlation');
        $this->assertHttpMethod('POST');
        $vendor = $this->getRequest()->getPost('vendor', '');
        $rules  = DefaultRules::correlationRules($vendor);
        if (empty($rules)) {
            $this->redirectNow(Url::fromPath('syslog/correlation'));
            return;
        }
        $n = $this->backend->loadDefaultCorrelationRules($rules, $this->Auth()->getUser()->getUsername());
        $this->redirectNow(Url::fromPath('syslog/correlation', ['_msg' => "{$n} rule(s) loaded for {$vendor}"]));
    }

    public function loadcorrdefaultsAction(): void
    {
        $this->assertPermission('syslog/manage-correlation');
        $this->assertHttpMethod('POST');
        $rules = DefaultRules::correlationRules('default');
        $n     = $this->backend->loadDefaultCorrelationRules($rules, $this->Auth()->getUser()->getUsername());
        $this->redirectNow(Url::fromPath('syslog/correlation', ['_msg' => "{$n} default correlation rule(s) loaded"]));
    }

    public function deleteAction(): void
    {
        $this->assertPermission('syslog/manage-correlation');
        $this->assertHttpMethod('POST');
        $this->backend->deleteCorrelationRule((int)$this->params->getRequired('id'));
        $this->redirectNow(Url::fromPath('syslog/correlation'));
    }

    public function toggleAction(): void
    {
        $this->assertPermission('syslog/manage-correlation');
        $this->assertHttpMethod('POST');
        $id      = (int)$this->params->getRequired('id');
        $enabled = (int)$this->params->get('enabled', '1');
        $this->backend->toggleCorrelationRule($id, (bool)$enabled);
        $this->redirectNow(Url::fromPath('syslog/correlation'));
    }

    public function exportAction(): void
    {
        $this->assertPermission('syslog/manage-correlation');
        $rules = $this->backend->fetchCorrelationRules();
        $export = array_map(function (array $r): array {
            return [
                'name'                 => $r['name'],
                'description'          => $r['description'] ?? '',
                'enabled'              => (int) $r['enabled'],
                'corr_type'            => $r['corr_type'],
                'conditions'           => $r['conditions'],
                'window_seconds'       => (int) $r['window_seconds'],
                'threshold'            => (int) $r['threshold'],
                'cooldown_seconds'     => (int) $r['cooldown_seconds'],
                'action'               => $r['action'],
                'action_param'         => $r['action_param'],
                'notif_enabled'        => (int) $r['notif_enabled'],
                'mitre_tactic'         => $r['mitre_tactic'] ?? null,
                'mitre_technique_id'   => $r['mitre_technique_id'] ?? null,
                'mitre_technique_name' => $r['mitre_technique_name'] ?? null,
                'resolve_conditions'   => $r['resolve_conditions'] ?? null,
            ];
        }, $rules);
        $payload = json_encode([
            'type'        => 'syslog-correlation-rules',
            'version'     => 1,
            'exported_at' => date('c'),
            'rules'       => $export,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        $this->_helper->layout->disableLayout();
        $this->_helper->viewRenderer->setNoRender(true);
        $this->getResponse()
            ->setHeader('Content-Type', 'application/json; charset=utf-8', true)
            ->setHeader('Content-Disposition', 'attachment; filename="syslog-correlation-rules.json"', true)
            ->setHeader('Content-Length', (string) strlen($payload), true)
            ->setBody($payload);
    }

    public function importAction(): void
    {
        $this->assertPermission('syslog/manage-correlation');
        $this->assertHttpMethod('POST');

        $tmpName = $_FILES['rulefile']['tmp_name'] ?? '';
        if (empty($tmpName) || !is_readable($tmpName)) {
            Notification::error($this->translate('No file uploaded.'));
            $this->redirectNow(Url::fromPath('syslog/correlation'));
            return;
        }

        $data = json_decode(file_get_contents($tmpName), true);
        if (!is_array($data) || ($data['type'] ?? '') !== 'syslog-correlation-rules' || empty($data['rules'])) {
            Notification::error($this->translate('Invalid correlation rules export file.'));
            $this->redirectNow(Url::fromPath('syslog/correlation'));
            return;
        }

        $n = $this->backend->loadDefaultCorrelationRules($data['rules'], $this->Auth()->getUser()->getUsername());
        Notification::success(sprintf($this->translate('%d rule(s) imported (duplicates skipped).'), $n));
        $this->redirectNow(Url::fromPath('syslog/correlation'));
    }

    // -------------------------------------------------------------------------
    // External import: Splunk saved searches / Wazuh detection rules
    // -------------------------------------------------------------------------

    public function importfromAction(): void
    {
        $this->assertPermission('syslog/manage-correlation');
        $this->assertHttpMethod('POST');

        $source = $this->getRequest()->getPost('source', '');

        if (preg_match('/^splunk(?:_[a-z0-9_-]+)?$/i', $source)) {
            [$imported, $skipped, $error] = $this->importFromSplunk($source);
        } elseif (preg_match('/^wazuh(?:_[a-z0-9_-]+)?$/i', $source)) {
            [$imported, $skipped, $error] = $this->importFromWazuh($source);
        } else {
            Notification::error($this->translate('Unknown or unsupported import source.'));
            $this->redirectNow(Url::fromPath('syslog/correlation'));
            return;
        }

        if ($error !== null) {
            Notification::error($error);
            $this->redirectNow(Url::fromPath('syslog/correlation'));
            return;
        }

        Notification::success(sprintf(
            $this->translate('Imported %d rule(s) from %s (%d skipped as duplicates).'),
            $imported,
            $source,
            $skipped
        ));
        $this->redirectNow(Url::fromPath('syslog/correlation'));
    }

    /**
     * Return configured external pollers that can appear in the import panel.
     *
     * @return array<int,array{section:string,type:string,display:string,can_import:bool}>
     */
    private function detectConfiguredPollers(): array
    {
        $cfg   = Config::module('syslog');
        $types = ['elasticsearch','graylog','splunk','qradar','logrhythm','sentinel','trellix','opsanio','generic','wazuh'];
        $regex = '/^(' . implode('|', $types) . ')(?:_([a-z0-9_-]+))?$/i';
        $pollers = [];
        foreach ($cfg as $sectionName => $section) {
            if (!preg_match($regex, (string)$sectionName, $m)) continue;
            if ($section->get('enabled', '0') !== '1') continue;
            $type = strtolower($m[1]);
            $inst = (isset($m[2]) && $m[2] !== '') ? $m[2] : '';
            $pollers[] = [
                'section'    => (string)$sectionName,
                'type'       => $type,
                'display'    => ucfirst($type) . ($inst !== '' ? " ({$inst})" : ''),
                'can_import' => in_array($type, ['splunk', 'wazuh'], true),
            ];
        }
        return $pollers;
    }

    /**
     * Fetch saved searches from Splunk and import as correlation rules.
     * Returns [imported, skipped, errorMessage|null].
     *
     * @return array{int,int,string|null}
     */
    private function importFromSplunk(string $sectionName = 'splunk'): array
    {
        $cfg = Config::module('syslog');

        // Try the specified section first; fall back to first enabled splunk_* section
        $splunkCfg = null;
        $sec = $cfg->getSection($sectionName);
        if ($sec && $sec->get('enabled', '0') === '1') {
            $splunkCfg = $sec;
        }
        if ($splunkCfg === null) {
            foreach ($cfg as $sName => $section) {
                if (preg_match('/^splunk(?:_[a-z0-9_-]+)?$/i', (string)$sName)
                    && $section->get('enabled', '0') === '1'
                ) {
                    $splunkCfg = $section;
                    break;
                }
            }
        }
        if ($splunkCfg === null) {
            return [0, 0, $this->translate('No enabled Splunk poller section found in config.ini ([splunk_…] with enabled=1).')];
        }

        $host   = trim($splunkCfg->get('host', 'localhost'));
        $port   = (int)$splunkCfg->get('port', 8089);
        $scheme = trim($splunkCfg->get('scheme', 'https'));
        $user   = trim($splunkCfg->get('username', ''));
        $pass   = $splunkCfg->get('password', '');
        $token  = trim($splunkCfg->get('token', ''));

        $auth = $token !== ''
            ? 'Authorization: Bearer ' . $token
            : ($user !== '' ? 'Authorization: Basic ' . base64_encode("{$user}:{$pass}") : '');

        $url = "{$scheme}://{$host}:{$port}/services/saved/searches"
             . '?output_mode=json&count=50&search=is_scheduled%3D1+OR+alert.track%3D1';

        $headers = ['Accept: application/json'];
        if ($auth !== '') $headers[] = $auth;

        $ctx = stream_context_create([
            'http' => [
                'method'        => 'GET',
                'header'        => implode("\r\n", $headers),
                'ignore_errors' => true,
                'timeout'       => 10,
            ],
            'ssl' => ['verify_peer' => false, 'verify_peer_name' => false],
        ]);

        $raw  = @file_get_contents($url, false, $ctx);
        $code = 0;
        foreach ($http_response_header ?? [] as $h) {
            if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) { $code = (int)$m[1]; break; }
        }

        if ($raw === false || $code === 0) {
            return [0, 0, $this->translate('Could not connect to Splunk API — check host/port in config.ini.')];
        }
        if ($code === 401 || $code === 403) {
            return [0, 0, sprintf($this->translate('Splunk API returned HTTP %d — check credentials.'), $code)];
        }
        if ($code !== 200) {
            return [0, 0, sprintf($this->translate('Splunk API returned HTTP %d.'), $code)];
        }

        $data = @json_decode((string)$raw, true);
        if (!is_array($data) || !isset($data['entry'])) {
            return [0, 0, $this->translate('Unexpected Splunk API response format.')];
        }

        // Collect existing names with the "Splunk: " prefix to detect duplicates
        $existing = $this->fetchExistingImportedNames('Splunk: ');

        $rules   = [];
        $skipped = 0;
        foreach ($data['entry'] as $entry) {
            $title  = trim($entry['name'] ?? $entry['content']['title'] ?? '');
            if ($title === '') continue;

            $ruleName = 'Splunk: ' . $title;
            if (isset($existing[$ruleName])) {
                $skipped++;
                continue;
            }

            $search   = trim($entry['content']['search'] ?? '');
            $desc     = trim($entry['content']['description'] ?? $entry['content']['search'] ?? '');

            $conditions = $this->splunkSearchToConditions($search);

            $rules[] = [
                'name'             => $ruleName,
                'description'      => $desc !== '' ? substr($desc, 0, 500) : null,
                'enabled'          => 1,
                'corr_type'        => 'threshold',
                'conditions'       => json_encode($conditions, JSON_UNESCAPED_UNICODE),
                'window_seconds'   => 3600,
                'threshold'        => 1,
                'cooldown_seconds' => 300,
                'action'           => 'notify',
                'action_param'     => null,
                'notif_enabled'    => 0,
                'mitre_tactic'     => null,
                'mitre_technique_id'   => null,
                'mitre_technique_name' => null,
            ];
        }

        if (empty($rules)) {
            return [0, $skipped, null];
        }

        $imported = $this->backend->loadDefaultCorrelationRules(
            $rules,
            $this->Auth()->getUser()->getUsername()
        );
        return [$imported, $skipped, null];
    }

    /**
     * Fetch detection rules from Wazuh and import as correlation rules.
     * Returns [imported, skipped, errorMessage|null].
     *
     * @return array{int,int,string|null}
     */
    private function importFromWazuh(string $sectionName = 'wazuh'): array
    {
        $cfg = Config::module('syslog');

        // Try the specified section first; fall back to first wazuh_* section with a host
        $wazuhCfg = $cfg->getSection($sectionName);
        if (!$wazuhCfg || $wazuhCfg->get('host', '') === '') {
            foreach ($cfg as $sName => $section) {
                if (preg_match('/^wazuh(?:_[a-z0-9_-]+)?$/i', (string)$sName)
                    && $section->get('host', '') !== ''
                ) {
                    $wazuhCfg = $section;
                    break;
                }
            }
        }

        $host   = trim($wazuhCfg ? $wazuhCfg->get('host', '') : '');
        $port   = (int)($wazuhCfg ? $wazuhCfg->get('port', 55000) : 55000);
        $scheme = trim($wazuhCfg ? $wazuhCfg->get('scheme', 'https') : 'https');
        $user   = trim($wazuhCfg ? $wazuhCfg->get('username', '') : '');
        $pass   = $wazuhCfg ? $wazuhCfg->get('password', '') : '';
        $token  = trim($wazuhCfg ? $wazuhCfg->get('token', '') : '');
        $minLvl = (int)($wazuhCfg ? $wazuhCfg->get('min_level', 10) : 10);

        if ($host === '') {
            return [0, 0, $this->translate('No Wazuh host configured. Add a [wazuh] section to config.ini with host=…')];
        }

        // Wazuh API uses JWT — if a static token is provided use it directly,
        // otherwise obtain one via POST /security/user/authenticate.
        if ($token === '' && $user !== '') {
            $authUrl = "{$scheme}://{$host}:{$port}/security/user/authenticate";
            $authCtx = stream_context_create([
                'http' => [
                    'method'        => 'POST',
                    'header'        => 'Authorization: Basic ' . base64_encode("{$user}:{$pass}"),
                    'ignore_errors' => true,
                    'timeout'       => 8,
                ],
                'ssl' => ['verify_peer' => false, 'verify_peer_name' => false],
            ]);
            $authRaw  = @file_get_contents($authUrl, false, $authCtx);
            $authCode = 0;
            foreach ($http_response_header ?? [] as $h) {
                if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) { $authCode = (int)$m[1]; break; }
            }
            if ($authCode !== 200 || $authRaw === false) {
                return [0, 0, sprintf(
                    $this->translate('Wazuh authentication failed (HTTP %d). Check [wazuh] credentials.'),
                    $authCode
                )];
            }
            $authData = @json_decode((string)$authRaw, true);
            $token    = $authData['data']['token'] ?? '';
            if ($token === '') {
                return [0, 0, $this->translate('Wazuh authentication did not return a token.')];
            }
        }

        if ($token === '') {
            return [0, 0, $this->translate('No Wazuh credentials configured. Set token= or username=/password= in [wazuh].')];
        }

        // Fetch rules filtered by minimum level
        $url = "{$scheme}://{$host}:{$port}/rules?limit=500&level={$minLvl}-15";
        $ctx = stream_context_create([
            'http' => [
                'method'        => 'GET',
                'header'        => "Authorization: Bearer {$token}\r\nAccept: application/json",
                'ignore_errors' => true,
                'timeout'       => 10,
            ],
            'ssl' => ['verify_peer' => false, 'verify_peer_name' => false],
        ]);

        $raw  = @file_get_contents($url, false, $ctx);
        $code = 0;
        foreach ($http_response_header ?? [] as $h) {
            if (preg_match('/^HTTP\/[\d.]+\s+(\d+)/', $h, $m)) { $code = (int)$m[1]; break; }
        }

        if ($raw === false || $code === 0) {
            return [0, 0, $this->translate('Could not connect to Wazuh API — check host/port in config.ini.')];
        }
        if ($code === 401 || $code === 403) {
            return [0, 0, sprintf($this->translate('Wazuh API returned HTTP %d — check credentials.'), $code)];
        }
        if ($code !== 200) {
            return [0, 0, sprintf($this->translate('Wazuh API returned HTTP %d.'), $code)];
        }

        $data = @json_decode((string)$raw, true);
        $items = $data['data']['affected_items'] ?? null;
        if (!is_array($items)) {
            return [0, 0, $this->translate('Unexpected Wazuh API response format.')];
        }

        $existing = $this->fetchExistingImportedNames('Wazuh: ');

        $rules   = [];
        $skipped = 0;
        foreach ($items as $item) {
            $desc  = trim($item['description'] ?? '');
            $level = (int)($item['level'] ?? 0);
            if ($desc === '' || $level < $minLvl) continue;

            $ruleName = 'Wazuh: ' . $desc;
            // Truncate long descriptions used as rule names
            if (strlen($ruleName) > 240) {
                $ruleName = substr($ruleName, 0, 237) . '...';
            }
            if (isset($existing[$ruleName])) {
                $skipped++;
                continue;
            }

            $conditions = [[['field' => 'message', 'operator' => 'contains', 'value' => $desc]]];

            $rules[] = [
                'name'             => $ruleName,
                'description'      => sprintf('Wazuh rule ID %s, level %d', $item['id'] ?? '?', $level),
                'enabled'          => 1,
                'corr_type'        => 'threshold',
                'conditions'       => json_encode($conditions, JSON_UNESCAPED_UNICODE),
                'window_seconds'   => 3600,
                'threshold'        => 1,
                'cooldown_seconds' => 300,
                'action'           => 'notify',
                'action_param'     => null,
                'notif_enabled'    => 0,
                'mitre_tactic'     => isset($item['mitre']['tactic'][0]) ? $item['mitre']['tactic'][0] : null,
                'mitre_technique_id'   => isset($item['mitre']['id'][0]) ? $item['mitre']['id'][0] : null,
                'mitre_technique_name' => isset($item['mitre']['technique'][0]) ? $item['mitre']['technique'][0] : null,
            ];
        }

        if (empty($rules)) {
            return [0, $skipped, null];
        }

        $imported = $this->backend->loadDefaultCorrelationRules(
            $rules,
            $this->Auth()->getUser()->getUsername()
        );
        return [$imported, $skipped, null];
    }

    /**
     * Return a lookup map (name => true) of existing correlation rules
     * whose names start with the given prefix.
     */
    private function fetchExistingImportedNames(string $prefix): array
    {
        $existing = [];
        foreach ($this->backend->fetchCorrelationRules() as $r) {
            if (str_starts_with($r['name'], $prefix)) {
                $existing[$r['name']] = true;
            }
        }
        return $existing;
    }

    /**
     * Best-effort: extract quoted strings and bare keywords from a Splunk
     * search query and return a single condition group of `message contains`
     * conditions (AND-joined).  Falls back to a single catch-all if the
     * query is empty or too generic.
     *
     * @return array<int,array<int,array{field:string,operator:string,value:string}>>
     */
    private function splunkSearchToConditions(string $search): array
    {
        // Strip leading SPL commands (index=…, source=…, sourcetype=…, host=…, earliest=…)
        $search = preg_replace('/\b(index|source|sourcetype|host|earliest|latest)\s*=\s*\S+/i', '', $search) ?? $search;
        // Strip pipe-delimited transforms (| stats …)
        $search = preg_replace('/\|.*$/s', '', $search) ?? $search;
        $search = trim($search);

        $keywords = [];

        // Quoted phrases first
        if (preg_match_all('/"([^"]{2,})"/', $search, $m)) {
            foreach ($m[1] as $phrase) {
                $phrase = trim($phrase);
                if ($phrase !== '') $keywords[] = $phrase;
            }
        }

        // Bare alpha keywords (length >= 4, not Splunk operators)
        $stopWords = ['AND', 'OR', 'NOT', 'search', 'head', 'table', 'sort', 'eval', 'stats', 'where'];
        if (preg_match_all('/\b([a-zA-Z_][a-zA-Z0-9_]{3,})\b/', $search, $m)) {
            foreach ($m[1] as $w) {
                if (!in_array(strtoupper($w), array_map('strtoupper', $stopWords), true)) {
                    $keywords[] = $w;
                }
            }
        }

        // Deduplicate, limit to 5
        $keywords = array_values(array_unique(array_slice($keywords, 0, 5)));

        if (empty($keywords)) {
            // Fallback: empty condition row (user must fill in manually)
            return [[['field' => 'message', 'operator' => 'contains', 'value' => '']]];
        }

        $group = array_map(static fn(string $kw): array => [
            'field'    => 'message',
            'operator' => 'contains',
            'value'    => $kw,
        ], $keywords);

        return [$group];
    }
}
