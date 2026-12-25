<?php

namespace Icinga\Module\Syslog\Controllers;

use Icinga\Module\Syslog\Backend\SyslogBackend;
use Icinga\Web\Controller;
use Icinga\Web\Url;

class AclController extends Controller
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
        $this->getTabs()->add('acl', [
            'label' => $this->translate('Access Control'),
            'url'   => Url::fromPath('syslog/acl'),
        ])->activate('acl');

        $this->view->title     = $this->translate('Access Control');
        $this->view->canManage = $this->hasPermission('syslog/manage-filters');

        if ($this->getRequest()->isPost() && $this->view->canManage) {
            $post = $this->getRequest()->getPost();
            $type = $post['rule_type'] ?? '';
            $val  = trim($post['rule_value'] ?? '');
            $pri  = (int)($post['rule_priority'] ?? 10);

            $typeMap = [
                'allow_ip'      => ['host_address', 'accept'],
                'allow_program' => ['program',      'accept'],
                'block_ip'      => ['host_address', 'drop'],
                'block_program' => ['program',      'drop'],
            ];

            if ($val !== '' && isset($typeMap[$type])) {
                [$field, $action] = $typeMap[$type];
                $typeLabel = match($type) {
                    'allow_ip'      => 'Allow IP ',
                    'allow_program' => 'Allow program ',
                    'block_ip'      => 'Block IP ',
                    'block_program' => 'Block program ',
                    default         => 'ACL ',
                };
                $this->_createRule($field, $val, $action, 'ACL: ' . $typeLabel . $val, $pri);
            }

            $this->redirectNow(Url::fromPath('syslog/acl'));
        }

        $allRules   = $this->backend->fetchFilterRules();
        $ipAllow    = [];
        $progAllow  = [];
        $ipBlock    = [];
        $progBlock  = [];
        $otherRules = [];

        foreach ($allRules as $rule) {
            if (!in_array($rule['action'], ['accept', 'drop'], true)) {
                continue;
            }
            $conditions = is_string($rule['conditions'])
                ? (json_decode($rule['conditions'], true) ?? [])
                : (array) $rule['conditions'];

            if (count($conditions) === 1) {
                $field = $conditions[0]['field'] ?? '';
                if ($field === 'host_address') {
                    if ($rule['action'] === 'accept') $ipAllow[] = $rule;
                    else $ipBlock[] = $rule;
                    continue;
                }
                if ($field === 'program') {
                    if ($rule['action'] === 'accept') $progAllow[] = $rule;
                    else $progBlock[] = $rule;
                    continue;
                }
            }
            $otherRules[] = $rule;
        }

        $this->view->ipAllow    = $ipAllow;
        $this->view->progAllow  = $progAllow;
        $this->view->ipBlock    = $ipBlock;
        $this->view->progBlock  = $progBlock;
        $this->view->otherRules = $otherRules;
    }

    public function deleteAction(): void
    {
        $this->assertPermission('syslog/manage-filters');
        $this->assertHttpMethod('POST');
        $this->backend->deleteFilterRule((int) $this->params->getRequired('id'));
        $this->redirectNow(Url::fromPath('syslog/acl'));
    }

    public function toggleAction(): void
    {
        $this->assertPermission('syslog/manage-filters');
        $this->assertHttpMethod('POST');
        $id      = (int) $this->params->getRequired('id');
        $enabled = (bool) $this->params->get('enabled', 1);
        $this->backend->toggleFilterRule($id, $enabled);
        $this->redirectNow(Url::fromPath('syslog/acl'));
    }

    private function _createRule(string $field, string $value, string $action,
                                  string $name, int $priority): void
    {
        if ($value === '*') {
            $operator = 'regex';
            $value    = '.*';
        } elseif (substr($value, -2) === '.*') {
            $operator = 'startswith';
            $value    = substr($value, 0, -1);
        } elseif (preg_match('|^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}/24$|', $value, $m)) {
            $operator = 'startswith';
            $value    = $m[1] . '.';
        } elseif (preg_match('|^(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}/16$|', $value, $m)) {
            $operator = 'startswith';
            $value    = $m[1] . '.';
        } elseif (strpos($value, '*') !== false || strpos($value, '%') !== false) {
            $operator = 'regex';
            $value    = str_replace(['*', '%'], '.*', preg_quote($value, '/'));
        } else {
            $operator = 'eq';
        }

        $this->backend->saveFilterRule([
            'name'         => $name,
            'description'  => '',
            'priority'     => $priority,
            'enabled'      => 1,
            'action'       => $action,
            'action_param' => null,
            'conditions'   => json_encode([[
                'field'    => $field,
                'operator' => $operator,
                'value'    => $value,
            ]], JSON_UNESCAPED_UNICODE),
            'created_by'   => $this->Auth()->getUser()->getUsername(),
            'updated_by'   => $this->Auth()->getUser()->getUsername(),
        ], null);
    }
}
