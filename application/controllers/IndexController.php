<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Web\Controller;
use Icinga\Web\Url;

class IndexController extends Controller
{
    public function indexAction(): void
    {
        $this->redirectNow(Url::fromPath('syslog/event'));
    }
}
