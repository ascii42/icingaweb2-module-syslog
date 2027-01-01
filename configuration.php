<?php

/** @var \Icinga\Application\Modules\Module $this */

$this->provideConfigTab('config', [
    'title' => $this->translate('Configuration'),
    'url'   => 'config',
]);

$this->provideNavigationItem('syslog-event-list', $this->translate('Syslog Messages'));

$section = $this->menuSection('Syslog', [
    'icon'     => 'list',
    'priority' => 61,
]);
$section->add($this->translate('Dashboards'), [
    'url'      => 'syslog/dashboard',
    'priority' => 5,
]);
$section->add($this->translate('Events'), [
    'url'      => 'syslog/event',
    'priority' => 10,
]);
$section->add($this->translate('Filter Rules'), [
    'url'      => 'syslog/filter',
    'priority' => 20,
]);
$section->add($this->translate('Incidents'), [
    'url'      => 'syslog/incident',
    'priority' => 15,
]);
$section->add($this->translate('Access Control'), [
    'url'      => 'syslog/acl',
    'priority' => 30,
]);
$section->add($this->translate('Monitoring Rules'), [
    'url'      => 'syslog/monitor',
    'priority' => 40,
]);
$section->add($this->translate('Correlation Rules'), [
    'url'      => 'syslog/correlation',
    'priority' => 45,
]);
$section->add($this->translate('Statistics'), [
    'url'      => 'syslog/stats',
    'priority' => 50,
]);

$this->providePermission(
    'syslog/view',
    $this->translate('Allow viewing received syslog messages')
);
$this->providePermission(
    'syslog/acknowledge',
    $this->translate('Allow acknowledging syslog messages')
);
$this->providePermission(
    'syslog/delete',
    $this->translate('Allow deleting syslog messages from the event list')
);
$this->providePermission(
    'syslog/manage-filters',
    $this->translate('Allow creating, editing, and deleting filter rules')
);
$this->providePermission(
    'syslog/manage-correlation',
    $this->translate('Allow creating, editing, and deleting correlation rules')
);
$this->providePermission(
    'syslog/ingest',
    $this->translate('Allow posting syslog messages via the HTTP ingest API (satellite forwarders)')
);
$this->providePermission(
    'syslog/download',
    $this->translate('Allow downloading satellite daemon files (setup script, receiver, beacon)')
);

$this->provideRestriction(
    'syslog/filter/host',
    $this->translate('Restrict the event list to messages from these hosts (comma-separated, wildcards allowed)')
);
$this->provideRestriction(
    'syslog/filter/facility',
    $this->translate('Restrict the event list to messages with these syslog facilities (comma-separated)')
);

$this->provideSearchUrl(
    $this->translate('Syslog'),
    'syslog/event?q=%s&_in_search=1',
    61
);
