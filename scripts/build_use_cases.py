#!/usr/bin/env python3
"""Writes docs/use-cases.md from playbooks.yaml: what each playbook does, the operations it chains and the smallest set of scopes it needs."""

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
from build_info import HIDDEN, OPERATIONS, SCOPES, needs  # noqa: E402

BOOKS = ROOT / 'crowdstrike-falcon-v2/playbooks'


def of(step):
    """The scopes of one step. A command needs what its level needs."""
    name, given = step['operation'], step.get('params') or {}
    always, more = needs(name)
    found = set(always)
    if name in ('run_command', 'get_command_result') and str(given.get('command', 'runscript')).startswith('runscript'):
        found.add('Real time response: WRITE')
    if name == 'call_api':
        found.add(SCOPES['%s %s' % (given['method'], given['path'])])
    for scope, when in more:
        if (when.startswith('a host') and ('host' in given or 'hosts' in given)) or (when.startswith('Values') and 'values' in given) or when.startswith('Indicator and Host') and 'value' in given:
            found.add(scope)
    return found


def main():
    books = yaml.safe_load((BOOKS / 'playbooks.yaml').read_text())['playbooks']
    used = {}
    out = ['# Use cases', '', 'The connector ships the collection "Sample - CrowdStrike Falcon v2". Each playbook does one job end to end and writes a plain-language `summary`.',
           'Run it from the Execute menu of an open alert: it takes the host, file or alert from there and writes its result on the alert as a comment. Playbooks that',
           'cut off, block, release or delete something ask a person first; a no ends the playbook without a change. Clone a playbook before you change it.', '',
           'The scopes are the smallest set for that playbook, from the scope CrowdStrike documents for each call. They are not verified one by one on a real tenant yet.', '']
    for book in books:
        steps = [s for s in book['steps'] if s['type'] == 'connector']
        chain = list(dict.fromkeys(s['operation'] for s in steps))
        scopes = set().union(*(of(s) for s in steps))
        for name in chain:
            used.setdefault(name, []).append(book['name'])
        out += ['## ' + book['name'], '', book['description'], '', '- **Chains:** ' + ', '.join(OPERATIONS[n][0] for n in chain),
                '- **Read scopes:** ' + (', '.join(sorted(s for s in scopes if s.endswith('READ'))) or 'none'), '- **Write scopes:** ' + (', '.join(sorted(s for s in scopes if s.endswith('WRITE'))) or 'none'),
                '- **Asks a person:** ' + ('yes' if any(s['type'] == 'manual_input' for s in book['steps']) else 'no'), '']
    used.setdefault('fetch_alerts', []).append('Data Ingestion')
    out += ['## Data Ingestion', '', 'Creates a FortiSOAR alert for each new Falcon alert, on a schedule. Open the connector and choose *Configure CrowdStrike Falcon Alert Ingestion*.', '',
            '- **Chains:** Fetch Alerts', '- **Read scopes:** Alerts: READ', '- **Write scopes:** none', '- **Asks a person:** no', '', '## Which use case uses which operation', '', '| Operation | Used by |', '|---|---|']
    missing = [n for n in OPERATIONS if n not in HIDDEN and n not in used]
    out += ['| %s | %s |' % (OPERATIONS[n][0], '<br>'.join(used[n])) for n in OPERATIONS if n in used] + ['']
    (ROOT / 'docs/use-cases.md').write_text('\n'.join(out), encoding='ascii')
    if missing:
        sys.exit('No use case uses: ' + ', '.join(missing))
    print(len(books), 'use cases,', len(used), 'operations')


if __name__ == '__main__':
    main()
