<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Module\Syslog\Backend\SyslogBackend;
use Icinga\Module\Syslog\DefaultRules;
use Icinga\Web\Controller;
use Icinga\Web\Notification;
use Icinga\Web\Url;

class FilterController extends Controller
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
        $this->getTabs()->add('filter', [
            'label' => $this->translate('Filter Rules'),
            'url'   => Url::fromPath('syslog/filter'),
        ])->activate('filter');
        $this->view->title     = $this->translate('Filter Rules');
        $this->view->rules     = $this->backend->fetchFilterRules();
        $this->view->canManage = $this->hasPermission('syslog/manage-filters');
    }

    public function addAction(): void
    {
        $this->assertPermission('syslog/manage-filters');
        $this->getTabs()->add('filter', [
            'label' => $this->translate('Filter Rules'),
            'url'   => Url::fromPath('syslog/filter'),
        ])->activate('filter');
        $this->view->title  = $this->translate('Add Filter Rule');
        $this->view->ruleId = null;
        $this->view->error  = null;

        $fromEvent = $this->params->get('from_event') !== null
            ? (int) $this->params->get('from_event')
            : null;

        if ($fromEvent !== null) {
            $msg = $this->backend->fetchMessage($fromEvent);
            if ($msg !== null) {
                $conditions = [];
                if (!empty($msg['program'])) {
                    $conditions[] = ['field' => 'program', 'operator' => 'eq', 'value' => $msg['program']];
                }
                if (!empty($msg['host_address'])) {
                    $conditions[] = ['field' => 'host_address', 'operator' => 'eq', 'value' => $msg['host_address']];
                }
                $this->view->rule = [
                    'name'         => sprintf($this->translate('Filter for %s'), $msg['program'] ?: $msg['host_address']),
                    'description'  => sprintf($this->translate('Auto-created from message #%d'), $fromEvent),
                    'priority'     => 100,
                    'enabled'      => 1,
                    'action'       => 'drop',
                    'action_param' => null,
                    'match_mode'   => 'all',
                    'conditions'   => $conditions,
                ];
            } else {
                $this->view->rule = null;
            }
        } else {
            $this->view->rule = null;
        }

        $this->_handleFilterForm(null);
        $this->render('edit');
    }

    public function editAction(): void
    {
        $this->assertPermission('syslog/manage-filters');
        $id   = (int) $this->params->getRequired('id');
        $rule = $this->backend->fetchFilterRule($id);
        if ($rule === null) $this->httpNotFound($this->translate('Rule not found'));

        $this->getTabs()->add('filter', [
            'label' => $this->translate('Filter Rules'),
            'url'   => Url::fromPath('syslog/filter'),
        ])->activate('filter');
        $this->view->title  = $this->translate('Edit Filter Rule');
        $this->view->rule   = $rule;
        $this->view->ruleId = $id;
        $this->_handleFilterForm($id, $rule);
    }

    public function deleteAction(): void
    {
        $this->assertPermission('syslog/manage-filters');
        $this->assertHttpMethod('POST');
        $this->backend->deleteFilterRule((int) $this->params->getRequired('id'));
        $this->redirectNow(Url::fromPath('syslog/filter'));
    }

    public function createfromselectedAction(): void
    {
        $this->assertPermission('syslog/manage-filters');

        $raw = $this->getRequest()->getPost('ids');
        if (is_array($raw)) {
            $ids = array_values(array_filter(array_map('intval', $raw)));
        } else {
            $ids = array_values(array_filter(array_map('intval', explode(',', (string)$raw))));
        }

        $conditions = [];
        $seen = [];
        foreach ($ids as $msgId) {
            $msg = $this->backend->fetchMessage($msgId);
            if ($msg === null) continue;
            $key = ($msg['program'] ?: '') . '|' . ($msg['host_address'] ?: '');
            if (isset($seen[$key])) continue;
            $seen[$key] = true;
            if (!empty($msg['program'])) {
                $conditions[] = ['field' => 'program', 'operator' => 'eq', 'value' => $msg['program']];
            } else {
                $conditions[] = ['field' => 'host_address', 'operator' => 'eq', 'value' => $msg['host_address']];
            }
        }
        if (empty($conditions)) {
            $this->redirectNow(Url::fromPath('syslog/filter/add'));
            return;
        }

        if (count($conditions) === 1 && !empty($ids)) {
            $msg = $this->backend->fetchMessage($ids[0]);
            if ($msg !== null && !empty($msg['host_address'])) {
                $existing = $conditions[0];
                if ($existing['field'] === 'program') {
                    $conditions[] = ['field' => 'host_address', 'operator' => 'eq', 'value' => $msg['host_address']];
                }
            }
        }

        $allSameField = count(array_unique(array_column($conditions, 'field'))) === 1;
        $matchMode = ($allSameField && count($conditions) > 1) ? 'any' : 'all';

        $this->getTabs()->add('filter', [
            'label' => $this->translate('Filter Rules'),
            'url'   => Url::fromPath('syslog/filter'),
        ])->activate('filter');
        $this->view->title  = $this->translate('Add Filter Rule');
        $this->view->error  = null;
        $this->view->ruleId = null;
        $this->view->rule   = [
            'name'        => sprintf($this->translate('Filter for %d message(s)'), count($ids)),
            'description' => sprintf($this->translate('Auto-created from message IDs: %s'), implode(', ', $ids)),
            'priority'    => 100,
            'enabled'     => 1,
            'action'      => 'drop',
            'action_param'=> null,
            'match_mode'  => $matchMode,
            'conditions'  => $conditions,
        ];
        $this->_handleFilterForm(null);
        $this->render('edit');
    }

    public function loaddefaultsAction(): void
    {
        $this->assertPermission('syslog/manage-filters');
        $this->assertHttpMethod('POST');
        $vendor = $this->getRequest()->getPost('vendor', '');
        $rules  = DefaultRules::filterRules($vendor);
        if (empty($rules)) {
            $this->redirectNow(Url::fromPath('syslog/filter'));
            return;
        }
        $n = $this->backend->loadDefaultFilterRules($rules, $this->Auth()->getUser()->getUsername());
        $this->redirectNow(Url::fromPath('syslog/filter', ['_msg' => "{$n} rule(s) loaded for {$vendor}"]));
    }

    public function loadseveritydefaultsAction(): void
    {
        $this->assertPermission('syslog/manage-filters');
        $this->assertHttpMethod('POST');
        $rules = DefaultRules::severityRules();
        $n     = $this->backend->loadDefaultFilterRules($rules, $this->Auth()->getUser()->getUsername());
        $this->redirectNow(Url::fromPath('syslog/filter', ['_msg' => "{$n} default severity rule(s) loaded"]));
    }

    public function toggleAction(): void
    {
        $this->assertPermission('syslog/manage-filters');
        $this->assertHttpMethod('POST');
        $id      = (int) $this->params->getRequired('id');
        $enabled = (bool) $this->params->get('enabled', 1);
        $this->backend->toggleFilterRule($id, $enabled);
        $this->redirectNow(Url::fromPath('syslog/filter'));
    }

    public function exportAction(): void
    {
        $this->assertPermission('syslog/manage-filters');
        $rules = $this->backend->fetchFilterRules();
        $export = array_map(function (array $r): array {
            return [
                'name'        => $r['name'],
                'description' => $r['description'] ?? '',
                'priority'    => (int) $r['priority'],
                'enabled'     => (int) $r['enabled'],
                'action'      => $r['action'],
                'action_param'=> $r['action_param'],
                'match_mode'  => $r['match_mode'] ?? 'all',
                'conditions'  => $r['conditions'],
            ];
        }, $rules);
        $payload = json_encode([
            'type'        => 'syslog-filter-rules',
            'version'     => 1,
            'exported_at' => date('c'),
            'rules'       => $export,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        $this->_helper->layout->disableLayout();
        $this->_helper->viewRenderer->setNoRender(true);
        $this->getResponse()
            ->setHeader('Content-Type', 'application/json; charset=utf-8', true)
            ->setHeader('Content-Disposition', 'attachment; filename="syslog-filter-rules.json"', true)
            ->setHeader('Content-Length', (string) strlen($payload), true)
            ->setBody($payload);
    }

    public function importAction(): void
    {
        $this->assertPermission('syslog/manage-filters');
        $this->assertHttpMethod('POST');

        $tmpName = $_FILES['rulefile']['tmp_name'] ?? '';
        if (empty($tmpName) || !is_readable($tmpName)) {
            Notification::error($this->translate('No file uploaded.'));
            $this->redirectNow(Url::fromPath('syslog/filter'));
            return;
        }

        $data = json_decode(file_get_contents($tmpName), true);
        if (!is_array($data) || ($data['type'] ?? '') !== 'syslog-filter-rules' || empty($data['rules'])) {
            Notification::error($this->translate('Invalid filter rules export file.'));
            $this->redirectNow(Url::fromPath('syslog/filter'));
            return;
        }

        $n = $this->backend->loadDefaultFilterRules($data['rules'], $this->Auth()->getUser()->getUsername());
        Notification::success(sprintf($this->translate('%d rule(s) imported (duplicates skipped).'), $n));
        $this->redirectNow(Url::fromPath('syslog/filter'));
    }

    private function _handleFilterForm(?int $id, array $rule = []): void
    {
        if (!$this->getRequest()->isPost()) {
            return;
        }
        $post = $this->getRequest()->getPost();

        // Build array-of-groups from POST: cond_field[gIdx][], cond_operator[gIdx][], cond_value[gIdx][]
        $groups      = [];
        $postFields  = $post['cond_field']    ?? [];
        $postOps     = $post['cond_operator'] ?? [];
        $postValues  = $post['cond_value']    ?? [];
        foreach ($postFields as $gIdx => $gFields) {
            $group = [];
            foreach ((array)$gFields as $i => $field) {
                if (empty($field)) continue;
                $group[] = [
                    'field'    => $field,
                    'operator' => $postOps[$gIdx][$i]    ?? 'eq',
                    'value'    => $postValues[$gIdx][$i] ?? '',
                ];
            }
            if (!empty($group)) $groups[] = $group;
        }

        // Derive match_mode for daemon backward compat: 1 group = all, multiple = any
        $matchMode = count($groups) > 1 ? 'any' : 'all';

        $data = [
            'name'         => trim($post['name'] ?? ''),
            'description'  => trim($post['description'] ?? ''),
            'priority'     => (int)($post['priority'] ?? 100),
            'enabled'      => isset($post['enabled']) ? 1 : 0,
            'action'       => $post['action'] ?? 'drop',
            'action_param' => trim($post['action_param'] ?? ''),
            'match_mode'   => $matchMode,
            'conditions'   => json_encode($groups, JSON_UNESCAPED_UNICODE),
            'updated_by'   => $this->Auth()->getUser()->getUsername(),
        ];
        if ($id === null) {
            $data['created_by'] = $data['updated_by'];
        }

        if ($data['name'] === '' || empty($groups)) {
            $this->view->error = $this->translate('Name and at least one condition are required.');
            return;
        }

        $this->backend->saveFilterRule($data, $id);
        $this->redirectNow(Url::fromPath('syslog/filter'));
    }
}
