<?php

namespace Icinga\Module\Syslog\Controllers;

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

        $this->view->rules     = $this->backend->fetchCorrelationRules();
        $this->view->canManage = $this->hasPermission('syslog/manage-correlation');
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
}
