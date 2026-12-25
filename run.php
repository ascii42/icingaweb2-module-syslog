<?php

/** @var \Icinga\Application\Modules\Module $this */
// IcingaWeb2 automatically registers library/Syslog as Icinga\Module\Syslog
// via Module::register() -> ClassLoader::registerNamespace(). No manual setup needed.

$this->provideHook('health', 'Health');
$this->provideHook('Notifications/V2/SyslogSource');
