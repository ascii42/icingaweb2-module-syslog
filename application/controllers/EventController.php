<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Application\Config;
use Icinga\Module\Syslog\Backend\SyslogBackend;
use Icinga\Web\Controller;
use Icinga\Web\Url;

class EventController extends Controller
{
    /** @var SyslogBackend */
    protected $backend;

    public function init(): void
    {
        $this->assertPermission('syslog/view');
        $this->backend = SyslogBackend::fromConfig();
        $this->backend->setRestrictions(
            $this->_flatRestriction('syslog/filter/host'),
            $this->_flatRestriction('syslog/filter/facility')
        );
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

    public function chartjsAction(): void
    {
        $this->_helper->layout()->disableLayout();
        $this->_helper->viewRenderer->setNoRender(true);
        $file = realpath(dirname(__DIR__, 2) . '/public/js/chart.umd.min.js');
        if ($file === false || !file_exists($file)) {
            $this->getResponse()->setHttpResponseCode(404);
            return;
        }
        $this->getResponse()
            ->setHeader('Content-Type', 'application/javascript', true)
            ->setHeader('Cache-Control', 'public, max-age=604800', true)
            ->setBody(file_get_contents($file));
    }

    public function indexAction(): void
    {
        $this->getTabs()->add('events', [
            'label' => $this->translate('Events'),
            'url'   => Url::fromPath('syslog/event'),
        ])->activate('events');

        $this->view->title = $this->translate('Syslog Events');

        $params  = $this->getRequest()->getParams();
        $filters = [];
        foreach (['host_address', 'host_name', 'facility', 'severity', 'program', 'acknowledged', 'source'] as $col) {
            if (isset($params[$col]) && $params[$col] !== '') {
                $filters[$col] = $params[$col];
            }
        }
        $search  = $this->params->get('q', null);
        $page    = max(1, (int) $this->params->get('page', 1));
        $perPage = max(10, min(500, (int) $this->params->get('limit', 50)));

        $select = $this->backend->selectMessages($filters, $search);

        $cap   = 50001;
        $total = $this->backend->countMessages($filters, $search, $cap);
        $capped = ($total >= $cap);
        if ($capped) $total = $cap - 1; // show "50000+"

        $select->limit($perPage, ($page - 1) * $perPage);

        $this->view->messages    = $this->backend->getDb()->fetchAll($select);
        $this->view->total       = $total;
        $this->view->totalCapped = $capped;
        $this->view->page        = $page;
        $this->view->perPage     = $perPage;
        $this->view->totalPages  = (int) ceil($total / $perPage);
        $this->view->filters     = $filters;
        $this->view->search      = $search;
        $this->view->canAck           = $this->hasPermission('syslog/acknowledge');
        $this->view->canDelete        = $this->hasPermission('syslog/delete');
        $this->view->canManageFilters = $this->hasPermission('syslog/manage-filters');
        $this->view->inSearch         = (bool) $this->params->get('_in_search', false);
        $this->view->chartData        = $this->view->inSearch ? [] : $this->backend->selectMessageChart($filters, $search);
        $this->view->availableSources = $this->getAvailableSources();
        $this->view->activeSource     = $filters['source'] ?? '';
    }

    public function showAction(): void
    {
        $this->getTabs()->add('events', [
            'label' => $this->translate('Events'),
            'url'   => Url::fromPath('syslog/event'),
        ])->activate('events');

        $id  = (int) $this->params->getRequired('id');
        $msg = $this->backend->fetchMessage($id);
        if ($msg === null) {
            $this->httpNotFound($this->translate('Message not found'));
        }
        $this->view->title   = sprintf($this->translate('Syslog #%d'), $id);
        $this->view->message = $msg;
        $this->view->canAck           = $this->hasPermission('syslog/acknowledge');
        $this->view->canDelete        = $this->hasPermission('syslog/delete');
        $this->view->canManageFilters = $this->hasPermission('syslog/manage-filters');
    }

    public function acknowledgeAction(): void
    {
        $this->assertPermission('syslog/acknowledge');
        $this->assertHttpMethod('POST');
        $id  = (int) $this->params->getRequired('id');
        $ack = (int) $this->params->get('ack', 1);
        if ($ack) {
            $this->backend->acknowledgeMessage($id, $this->Auth()->getUser()->getUsername());
        } else {
            $this->backend->unacknowledgeMessage($id);
        }
        $this->redirectNow(Url::fromPath('syslog/event'));
    }

    public function deleteAction(): void
    {
        $this->assertPermission('syslog/delete');
        $this->assertHttpMethod('POST');
        $this->backend->deleteMessage((int) $this->params->getRequired('id'));
        $this->redirectNow(Url::fromPath('syslog/event'));
    }

    public function mergeAction(): void
    {
        $this->assertPermission('syslog/delete');
        $this->assertHttpMethod('POST');
        $raw = $this->getRequest()->getPost('ids');
        $ids = is_array($raw)
            ? array_filter(array_map('intval', $raw))
            : array_filter(array_map('intval', explode(',', (string)$raw)));
        if (count($ids) >= 2) {
            $this->backend->mergeMessages(array_values($ids));
        }
        $this->redirectNow(Url::fromPath('syslog/event'));
    }

    public function bulkdeleteAction(): void
    {
        $this->assertPermission('syslog/delete');
        $this->assertHttpMethod('POST');
        $raw = $this->getRequest()->getPost('ids');
        $ids = is_array($raw)
            ? array_filter(array_map('intval', $raw))
            : array_filter(array_map('intval', explode(',', (string)$raw)));
        if (!empty($ids)) $this->backend->deleteMessages($ids);
        $this->redirectNow(Url::fromPath('syslog/event'));
    }

    public function bulkacknowledgeAction(): void
    {
        $this->assertPermission('syslog/acknowledge');
        $this->assertHttpMethod('POST');
        $raw = $this->getRequest()->getPost('ids');
        $ids = is_array($raw)
            ? array_filter(array_map('intval', $raw))
            : array_filter(array_map('intval', explode(',', (string)$raw)));
        if (!empty($ids)) $this->backend->acknowledgeMessages($ids, $this->Auth()->getUser()->getUsername());
        $this->redirectNow(Url::fromPath('syslog/event'));
    }

    public function acknowledgeallAction(): void
    {
        $this->assertPermission('syslog/acknowledge');
        $this->assertHttpMethod('POST');
        $post    = $this->getRequest()->getPost();
        $filters = [];
        foreach (['host_address', 'host_name', 'facility', 'severity', 'program'] as $col) {
            if (!empty($post[$col])) $filters[$col] = $post[$col];
        }
        $search = !empty($post['q']) ? $post['q'] : null;
        $this->backend->acknowledgeAllMessages($filters, $search, $this->Auth()->getUser()->getUsername());
        $this->redirectNow(Url::fromPath('syslog/event'));
    }

    public function deleteallAction(): void
    {
        $this->assertPermission('syslog/delete');
        $this->assertHttpMethod('POST');
        $post    = $this->getRequest()->getPost();
        $filters = [];
        foreach (['host_address', 'host_name', 'facility', 'severity', 'program', 'acknowledged'] as $col) {
            if (isset($post[$col]) && $post[$col] !== '') $filters[$col] = $post[$col];
        }
        $search = !empty($post['q']) ? $post['q'] : null;
        $this->backend->deleteAllMessages($filters, $search);
        $this->redirectNow(Url::fromPath('syslog/event'));
    }

    private function getAvailableSources(): array
    {
        $sources = [];

        // Registered satellites from DB
        try {
            $rows = $this->backend->getDb()->fetchAll(
                'SELECT satellite_id, display_name FROM syslog_satellite ORDER BY satellite_id'
            );
            foreach ($rows as $row) {
                $label = $row['display_name'] ?: $row['satellite_id'];
                $sources[] = [
                    'value' => 'satellite:' . $row['satellite_id'],
                    'label' => $this->translate('Satellite') . ': ' . $label,
                ];
            }
        } catch (\Exception $e) {}

        // Enabled pollers from config
        try {
            $cfg   = Config::module('syslog');
            $regex = '/^(elasticsearch|graylog|splunk|qradar|logrhythm|sentinel|trellix|opsanio|generic)(?:_([a-z0-9_-]+))?$/i';
            foreach ($cfg as $sectionName => $section) {
                if (!preg_match($regex, (string)$sectionName, $m)) continue;
                if ($section->get('enabled', '0') !== '1') continue;
                $type    = strtolower($m[1]);
                $name    = (isset($m[2]) && $m[2] !== '') ? $m[2] : 'default';
                $display = ucfirst($type) . ($name !== 'default' ? " ({$name})" : '');
                $sources[] = [
                    'value' => 'poller:' . $sectionName,
                    'label' => $this->translate('Poller') . ': ' . $display,
                ];
            }
        } catch (\Exception $e) {}

        return $sources;
    }
}
