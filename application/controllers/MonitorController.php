<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Module\Syslog\Backend\SyslogBackend;
use Icinga\Web\Controller;
use Icinga\Web\Notification;
use Icinga\Web\Url;

class MonitorController extends Controller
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
        $this->getTabs()
            ->add('monitor', [
                'label' => $this->translate('Monitoring Rules'),
                'url'   => Url::fromPath('syslog/monitor'),
            ])
            ->add('director', [
                'label' => $this->translate('Director Integration'),
                'url'   => Url::fromPath('syslog/director'),
            ])
            ->activate('monitor');

        $this->view->title     = $this->translate('Monitoring Rules');
        $this->view->rules     = $this->backend->fetchMonitorRules();
        $this->view->canManage = $this->hasPermission('syslog/manage-filters');
    }

    public function editAction(): void
    {
        $this->assertPermission('syslog/manage-filters');
        $id   = $this->params->get('id') !== null ? (int) $this->params->get('id') : null;
        $rule = $id !== null ? $this->backend->fetchMonitorRule($id) : null;

        $this->view->title = $id !== null
            ? $this->translate('Edit Monitor Rule')
            : $this->translate('Add Monitor Rule');
        $this->view->rule  = $rule;

        if ($this->getRequest()->isPost()) {
            $post = $this->getRequest()->getPost();

            $rawPatterns = trim($post['host_patterns'] ?? '');
            $patterns    = array_values(array_filter(
                array_map('trim', explode("\n", $rawPatterns))
            ));
            $name = trim($post['name'] ?? '');

            if (empty($patterns) || $name === '') {
                Notification::error($this->translate('Rule name and at least one host pattern are required.'));
                $this->redirectNow($id !== null
                    ? Url::fromPath('syslog/monitor/edit', ['id' => $id])
                    : Url::fromPath('syslog/monitor/edit')
                );
                return;
            }

            $condGroups = [];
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
                if (!empty($group)) $condGroups[] = $group;
            }

            $severities = ['emergency', 'alert', 'critical', 'error', 'warning', 'notice', 'info', 'debug'];
            $outputModes = ['summary', 'detailed', 'last'];
            $data = [
                'name'                => $name,
                'description'         => trim($post['description'] ?? ''),
                'host_patterns'       => json_encode($patterns, JSON_UNESCAPED_UNICODE),
                'program_filter'      => trim($post['program_filter'] ?? '') ?: null,
                'min_severity'        => in_array($post['min_severity'] ?? '', $severities, true)
                                          ? $post['min_severity'] : 'warning',
                'lookback_hours'      => max(1, (int)($post['lookback_hours'] ?? 2)),
                'auto_ok_after_hours' => max(0, (int)($post['auto_ok_after_hours'] ?? 0)),
                'only_unacked'        => empty($post['only_unacked']) ? 0 : 1,
                'enabled'             => empty($post['enabled']) ? 0 : 1,
                'passive_enabled'     => empty($post['passive_enabled']) ? 0 : 1,
                'passive_service'     => trim($post['passive_service'] ?? '') ?: null,
                'passive_output_mode' => in_array($post['passive_output_mode'] ?? '', $outputModes, true)
                                          ? $post['passive_output_mode'] : 'summary',
                'passive_max_lines'   => max(1, min(50, (int)($post['passive_max_lines'] ?? 10))),
                'notif_enabled'       => empty($post['notif_enabled']) ? 0 : 1,
                'conditions'          => empty($condGroups) ? null : json_encode($condGroups, JSON_UNESCAPED_UNICODE),
                'created_by'          => $this->Auth()->getUser()->getUsername(),
                'updated_by'          => $this->Auth()->getUser()->getUsername(),
            ];

            $this->backend->saveMonitorRule($data, $id);
            Notification::success($this->translate('Monitor rule saved.'));
            $this->redirectNow(Url::fromPath('syslog/monitor'));
        }
    }

    public function deleteAction(): void
    {
        $this->assertPermission('syslog/manage-filters');
        $this->assertHttpMethod('POST');
        $this->backend->deleteMonitorRule((int) $this->params->getRequired('id'));
        $this->redirectNow(Url::fromPath('syslog/monitor'));
    }
}
