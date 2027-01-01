<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Web\Controller;

class DownloadController extends Controller
{
    private static array $ALLOWED = [
        'syslog-satellite-setup.sh',
        'syslog-receiver.py',
        'syslog-beacon.py',
        'icinga-syslog-beacon.service',
        'icinga-syslog-beacon.timer',
        'icinga-syslog-receiver.service',
    ];

    public function init(): void
    {
        $this->assertPermission('syslog/download');
    }

    /**
     * Serve a file from the module's daemon/ directory.
     *
     * GET syslog/download/daemon-file?file=filename
     * Requires: Authorization: Basic ... and Accept: application/json
     */
    public function daemonFileAction(): void
    {
        $this->_helper->layout()->disableLayout();
        $this->_helper->viewRenderer->setNoRender(true);

        $file = $this->params->get('file', '');

        if (!in_array($file, self::$ALLOWED, true)) {
            $this->getResponse()->setHttpResponseCode(404);
            $this->getResponse()->setBody("Not found\n");
            return;
        }

        $path = realpath(dirname(__DIR__, 2) . '/daemon/' . $file);

        if ($path === false || !file_exists($path)) {
            $this->getResponse()->setHttpResponseCode(404);
            $this->getResponse()->setBody("Not found\n");
            return;
        }

        $ext = pathinfo($file, PATHINFO_EXTENSION);
        $contentType = match ($ext) {
            'py'   => 'text/x-python',
            'sh'   => 'text/x-sh',
            default => 'text/plain',
        };

        $this->getResponse()
            ->setHeader('Content-Type', $contentType . '; charset=utf-8', true)
            ->setHeader('Content-Disposition', 'attachment; filename="' . $file . '"', true)
            ->setBody(file_get_contents($path));
    }
}
