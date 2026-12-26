<?php

namespace Icinga\Module\Syslog\ProvidedHook\Notifications\V2;

use ArrayIterator;
use Icinga\Module\Notifications\Hook\V2\SourceHook;
use Icinga\Module\Syslog\Backend\SyslogBackend;
use ipl\Html\Attributes;
use ipl\Html\HtmlElement;
use ipl\Html\Text;
use ipl\Html\ValidHtml;
use ipl\I18n\Translation;
use ipl\Stdlib\Filter\Chain;
use ipl\Stdlib\Filter\Condition;
use ipl\Web\Control\SearchBar\SearchException;
use ipl\Web\Url;
use ipl\Web\Widget\Icon;
use ipl\Web\Widget\Link;
use ipl\Web\Widget\StateBall;
use Throwable;
use Traversable;

class SyslogSource implements SourceHook
{
    use Translation;

    private array $allowedColumns = [];

    public function __construct()
    {
        $this->allowedColumns = [
            'event_type'              => $this->translate('Event Type'),
            // Syslog message columns (event_type = message)
            'host_name'               => $this->translate('Host Name'),
            'host_address'            => $this->translate('Host Address'),
            'program'                 => $this->translate('Program'),
            'facility'                => $this->translate('Facility'),
            'severity'                => $this->translate('Severity'),
            'syslog_rule_id'          => $this->translate('Rule ID'),
            // Correlation incident columns (event_type = incident)
            'source_host'             => $this->translate('Source Host'),
            'corr_type'               => $this->translate('Correlation Type'),
            'syslog_incident_rule_id' => $this->translate('Incident Rule ID'),
            // Close event reason (present on severity=ok close events)
            'close_reason'            => $this->translate('Close Reason'),
        ];
    }

    public function getSourceLabel(): string
    {
        return 'Syslog';
    }

    public function getSourceIcon(): Icon
    {
        return new Icon('align-left');
    }

    public function assertValidCondition(Condition $condition): void
    {
        if (! isset($this->allowedColumns[$condition->getColumn()])) {
            throw new SearchException(sprintf(
                $this->translate('"%s" is not a valid filter column'),
                $condition->getColumn()
            ));
        }
    }

    public function enrichCondition(Condition $condition): void
    {
        $col = $condition->getColumn();
        if (isset($this->allowedColumns[$col])) {
            $condition->metaData()->set('columnLabel', $this->allowedColumns[$col]);
        }
    }

    public function getJsonPaths(string ...$columns): array
    {
        $paths = [];
        foreach ($columns as $col) {
            $paths[$col] = [$col];
        }
        return $paths;
    }

    public function getEventTypes(): array
    {
        return [
            'message'  => $this->translate('Syslog'),
            'incident' => $this->translate('Incident'),
        ];
    }

    public function getValueSuggestions(string $column, string $searchTerm, Chain $searchFilter): Traversable
    {
        // Completer.js wraps the search term in wildcards (e.g. '' -> '*', 'foo' -> '*foo*')
        $needle = trim($searchTerm, '*');

        $staticValues = match ($column) {
            'event_type' => ['message', 'incident'],
            'severity'   => ['debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency'],
            'facility'   => [
                'kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news',
                'uucp', 'cron', 'authpriv', 'ftp',
                'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7',
            ],
            'corr_type'    => ['threshold', 'burst', 'multi_host', 'coherent'],
            'close_reason' => ['housekeeping', 'deleted', 'ack', 'auto_resolve'],
            default        => null,
        };

        if ($staticValues !== null) {
            $result = [];
            foreach ($staticValues as $v) {
                if ($needle === '' || stripos($v, $needle) !== false) {
                    $result[] = ['search' => $v, 'label' => $v];
                }
            }
            return new ArrayIterator($result);
        }

        // Dynamic values from the syslog DB for free-text columns
        [$table, $dbColumn] = match ($column) {
            'host_name', 'host_address', 'program' => ['syslog_message', $column],
            'source_host'                           => ['syslog_correlation_event', $column],
            default                                 => [null, null],
        };

        if ($table === null) {
            return new ArrayIterator([]);
        }

        try {
            $db = SyslogBackend::fromConfig()->getDb();
            $select = $db->select()
                ->distinct()
                ->from($table, [$dbColumn])
                ->where("{$dbColumn} IS NOT NULL");
            if ($needle !== '') {
                $select->where("{$dbColumn} LIKE ?", '%' . $needle . '%');
            }
            $select->order($dbColumn)->limit(50);

            $result = [];
            foreach ($db->fetchCol($select) as $v) {
                $result[] = ['search' => $v, 'label' => $v];
            }
            return new ArrayIterator($result);
        } catch (Throwable) {
            return new ArrayIterator([]);
        }
    }

    public function getColumnSuggestions(string $searchTerm): Traversable
    {
        $needle = trim($searchTerm, '*');
        $result = [];
        foreach ($this->allowedColumns as $col => $label) {
            if ($needle === ''
                || stripos($col, $needle) !== false
                || stripos($label, $needle) !== false
            ) {
                $result[] = ['search' => $col, 'label' => $label, 'group' => null];
            }
        }
        return new ArrayIterator($result);
    }

    public function createObjectLink(array $idTags): ?ValidHtml
    {
        try {
            $db = SyslogBackend::fromConfig()->getDb();
            if (($idTags['event_type'] ?? 'message') === 'incident') {
                return $this->buildIncidentCard($idTags, $db);
            }
            return $this->buildMessageCard($idTags, $db);
        } catch (Throwable) {
            return null;
        }
    }

    private function buildMessageCard(array $idTags, $db): ?ValidHtml
    {
        $hostAddress = $idTags['host_address'] ?? null;
        if ($hostAddress === null) return null;

        $select = $db->select()
            ->from('syslog_message', ['id', 'severity', 'program', 'message', 'host_name', 'host_address'])
            ->where('host_address = ?', $hostAddress)
            ->order('received_at DESC')
            ->limit(1);

        $program = $idTags['program'] ?? null;
        if ($program !== null && $program !== '') {
            $select->where('program = ?', $program);
        }

        $row = $db->fetchRow($select);
        if ($row === false) return null;

        $sevInt     = max(0, min(7, (int)($row['severity'] ?? 6)));
        $sevName    = self::SEV_NAMES[$sevInt];
        $stateClass = $sevInt <= 3 ? 'critical' : ($sevInt === 4 ? 'warning' : 'ok');

        $msgId  = (int)$row['id'];
        $hname  = (string)($row['host_name'] ?? $row['host_address'] ?? $hostAddress);
        $output = rtrim(strtok((string)($row['message'] ?? ''), "\n"));
        if ($output === '') $output = '(no message)';

        $subjectLink = new Link(
            $this->translate('Syslog'),
            Url::fromPath('syslog/event/show', ['id' => $msgId]),
            ['class' => 'subject']
        );
        $hostLink = new Link(
            $hname,
            Url::fromPath('syslog/event', ['host_address' => $hostAddress]),
            ['class' => 'subject']
        );

        return $this->buildCard($stateClass, strtoupper($sevName), $subjectLink, $hostLink, $output);
    }

    private function buildIncidentCard(array $idTags, $db): ?ValidHtml
    {
        $ruleId     = $idTags['syslog_incident_rule_id'] ?? null;
        $sourceHost = $idTags['source_host']             ?? null;
        if ($ruleId === null && $sourceHost === null) return null;

        $select = $db->select()
            ->from('syslog_correlation_event', ['id', 'rule_name', 'event_count', 'window_seconds', 'severity', 'source_host'])
            ->order('fired_at DESC')
            ->limit(1);

        if ($ruleId !== null)     $select->where('rule_id = ?', (int)$ruleId);
        if ($sourceHost !== null) $select->where('source_host = ?', $sourceHost);

        $row = $db->fetchRow($select);
        if ($row === false) return null;

        $sevInt     = max(0, min(7, (int)($row['severity'] ?? 2)));
        $sevName    = self::SEV_NAMES[$sevInt];
        $stateClass = $sevInt <= 3 ? 'critical' : ($sevInt === 4 ? 'warning' : 'ok');

        $incId  = (int)$row['id'];
        $host   = (string)($row['source_host'] ?? $sourceHost ?? 'unknown');
        $count  = (int)($row['event_count']    ?? 1);
        $window = (int)($row['window_seconds'] ?? 0);
        $rname  = (string)($row['rule_name']   ?? '');

        $subjectLink = new Link(
            $this->translate('Syslog Incident'),
            Url::fromPath('syslog/incident/show', ['id' => $incId]),
            ['class' => 'subject']
        );
        $hostLink = new Link(
            $host,
            Url::fromPath('syslog/incident', ['source_host' => $host]),
            ['class' => 'subject']
        );

        return $this->buildCard(
            $stateClass,
            strtoupper($sevName),
            $subjectLink,
            $hostLink,
            trim("{$rname} {$count} matching events in {$window}s window")
        );
    }

    private function buildCard(
        string $stateClass, string $stateLabel,
        Link $subjectLink, Link $hostLink, string $output
    ): HtmlElement {
        $titleEl = new HtmlElement('div', Attributes::create(['class' => 'title']));
        $titleEl->addHtml(
            $subjectLink,
            Text::create(' ' . $this->translate('on') . ' '),
            $hostLink,
            Text::create(' is '),
            new HtmlElement('span', Attributes::create(['class' => 'state-text']), Text::create($stateLabel))
        );

        $visual = new HtmlElement('div', Attributes::create(['class' => 'visual']),
            new StateBall($stateClass, StateBall::SIZE_BIG)
        );
        $main = new HtmlElement('div', Attributes::create(['class' => 'main']),
            new HtmlElement('header', null,
                $titleEl,
                new HtmlElement('section', Attributes::create(['class' => 'caption']), Text::create($output))
            )
        );

        return new HtmlElement(
            'div',
            Attributes::create(['class' => ['item-layout', 'minimal-item-layout']]),
            $visual,
            $main
        );
    }

    private const SEV_NAMES = [
        0 => 'emergency', 1 => 'alert',   2 => 'critical', 3 => 'error',
        4 => 'warning',   5 => 'notice',  6 => 'info',     7 => 'debug',
    ];
}
