<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Module\Syslog\Backend\SyslogBackend;
use Icinga\Web\Controller;
use Icinga\Web\Notification;
use Icinga\Web\Url;

class IncidentController extends Controller
{
    /** @var SyslogBackend */
    protected $backend;

    public function init(): void
    {
        $this->assertPermission('syslog/view');
        $this->backend = SyslogBackend::fromConfig();
    }

    private function setupTabs(string $active): void
    {
        $this->getTabs()
            ->add('incidents', [
                'label' => $this->translate('Incidents'),
                'url'   => Url::fromPath('syslog/incident'),
            ])
            ->add('stats', [
                'label' => $this->translate('Statistics'),
                'url'   => Url::fromPath('syslog/incident/stats'),
            ])
            ->add('mitre', [
                'label' => $this->translate('MITRE ATT&CK'),
                'url'   => Url::fromPath('syslog/incident/mitre'),
            ])
            ->activate($active);
    }

    public function indexAction(): void
    {
        $this->setupTabs('incidents');

        $params  = $this->getRequest()->getParams();
        $filters = [];
        foreach (['rule_name', 'corr_type', 'severity', 'source_host', 'acknowledged', 'timerange'] as $k) {
            if (isset($params[$k]) && $params[$k] !== '') {
                $filters[$k] = $params[$k];
            }
        }

        $page    = max(1, (int)$this->params->get('page', 1));
        $perPage = 50;
        $offset  = ($page - 1) * $perPage;

        $this->view->incidents   = $this->backend->fetchCorrelationEvents($filters, $offset, $perPage);
        $this->view->total       = $this->backend->countCorrelationEvents($filters);
        $this->view->summary     = $this->backend->getIncidentSummary();
        $this->view->ruleNames   = $this->backend->getDistinctIncidentRuleNames();
        $this->view->filters     = $filters;
        $this->view->page        = $page;
        $this->view->perPage     = $perPage;
        $this->view->canManage   = $this->hasPermission('syslog/manage-correlation');
    }

    public function showAction(): void
    {
        $id  = (int)$this->params->getRequired('id');
        $inc = $this->backend->fetchCorrelationEvent($id);
        if ($inc === null) $this->httpNotFound($this->translate('Incident not found'));

        $this->getTabs()->add('incidents', [
            'label' => $this->translate('Incidents'),
            'url'   => Url::fromPath('syslog/incident'),
        ])->activate('incidents');

        $rule = null;
        if (!empty($inc['rule_id'])) {
            $rule = $this->backend->fetchCorrelationRule((int)$inc['rule_id']);
        }

        $this->view->incident  = $inc;
        $this->view->corrRule  = $rule;
        $this->view->canManage = $this->hasPermission('syslog/manage-correlation');
    }

    public function statsAction(): void
    {
        $this->setupTabs('stats');

        $this->view->summary   = $this->backend->getIncidentSummary();
        $this->view->perDay    = $this->backend->getIncidentPerDay(14);
        $this->view->topRules  = $this->backend->getIncidentTopRules(30, 10);
        $this->view->topHosts  = $this->backend->getIncidentTopHosts(30, 10);
    }

    public function mitreAction(): void
    {
        $this->setupTabs('mitre');

        $rows = $this->backend->getMitreIncidents();

        $byTactic = [];
        foreach ($rows as $row) {
            $tactic  = $row['tactic'];
            $techKey = ($row['technique_id'] ?? '') ?: '';
            if (!isset($byTactic[$tactic])) {
                $byTactic[$tactic] = [];
            }
            if (!isset($byTactic[$tactic][$techKey])) {
                $byTactic[$tactic][$techKey] = [
                    'technique_name' => $row['technique_name'],
                    'rules'          => [],
                ];
            }
            $byTactic[$tactic][$techKey]['rules'][] = $row;
        }

        $this->view->byTactic = $byTactic;
        $this->view->summary  = $this->backend->getIncidentSummary();
    }

    public function acknowledgeAction(): void
    {
        $this->assertPermission('syslog/acknowledge');
        $this->assertHttpMethod('POST');
        $id = (int)$this->params->getRequired('id');
        $this->backend->acknowledgeCorrelationEvent($id, $this->Auth()->getUser()->getUsername());
        $this->redirectNow(Url::fromPath('syslog/incident'));
    }

    public function ackallAction(): void
    {
        $this->assertPermission('syslog/acknowledge');
        $this->assertHttpMethod('POST');
        $post    = $this->getRequest()->getPost();
        $filters = [];
        foreach (['rule_name', 'corr_type', 'severity', 'source_host', 'timerange'] as $k) {
            if (isset($post[$k]) && $post[$k] !== '') $filters[$k] = $post[$k];
        }
        $filters['acknowledged'] = '0';
        $n = $this->backend->acknowledgeAllCorrelationEvents($filters, $this->Auth()->getUser()->getUsername());
        Notification::success(sprintf($this->translate('%d incident(s) acknowledged.'), $n));
        $this->redirectNow(Url::fromPath('syslog/incident'));
    }

    public function deleteAction(): void
    {
        $this->assertPermission('syslog/manage-correlation');
        $this->assertHttpMethod('POST');
        $this->backend->deleteCorrelationEvent((int)$this->params->getRequired('id'));
        $this->redirectNow(Url::fromPath('syslog/incident'));
    }
}
