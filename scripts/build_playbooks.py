#!/usr/bin/env python3
"""Compiles playbooks.yaml and ingestion.yaml into playbooks/playbooks.json. Needs fsr-playbooks (fsrpb) in the Python that runs it.

The compiler checks every step against a catalog of connectors. This one is added to a private copy of that catalog first, so that a wrong operation
or field is an error."""
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONNECTOR = ROOT / 'crowdstrike-falcon-v2'
BOOKS = CONNECTOR / 'playbooks'
FSRPB = str(Path(sys.executable).with_name('fsrpb'))


def catalog():
    import fsr_playbooks
    home = Path(fsr_playbooks.__file__).resolve().parent
    return next(p for p in (home / 'data/fsr_reference.db', home.parent / 'data/fsr_reference.db') if p.exists())


def run(*command, cwd):
    done = subprocess.run(command, capture_output=True, text=True, cwd=cwd)
    said = done.stdout + done.stderr
    if done.returncode:
        sys.exit(said)
    return said


def main():
    version = json.loads((CONNECTOR / 'info.json').read_text())['version']
    with tempfile.TemporaryDirectory() as folder:
        store = Path(folder) / 'catalog.db'
        shutil.copy(catalog(), store)
        run(sys.executable, '-B', str(BOOKS / 'ingestion_spec.py'), cwd=folder)
        run(FSRPB, '--db', str(store), 'provision', str(CONNECTOR), '--db', str(store), '--force', cwd=folder)
        books = []
        for name in ('ingestion', 'playbooks'):
            out = Path(folder) / (name + '.json')
            print(run(FSRPB, '--db', str(store), 'compile', str(BOOKS / (name + '.yaml')), '-o', str(out), cwd=folder).strip())
            books.append(json.loads(out.read_text()))
    # One collection: the ingestion wizard looks for "Sample - <label>" and the tag dataingestion on its playbooks.
    whole, uses = books
    keep, more = whole['data'][0], uses['data'][0]
    keep['workflows'] += more['workflows']
    keep['description'] = more['description'] + ' The playbooks whose names start with > are the data ingestion; the Data Ingestion wizard copies them.'
    text = json.dumps(whole, indent=2)
    for flow in more['workflows']:  # a playbook knows its collection by address
        assert flow.get('collection') is None or isinstance(flow['collection'], str)
    text = text.replace(more['uuid'], keep['uuid']) if more.get('uuid') and keep.get('uuid') else text
    text = re.sub(r'"lastModifyDate": \d+', '"lastModifyDate": 1767225600', text)  # the same source gives the same file
    whole = json.loads(text)
    for flow in whole['data'][0]['workflows']:
        for step in flow['steps']:
            arguments = step.get('arguments') or {}
            if arguments.get('connector') == 'crowdstrike-falcon-v2':
                arguments['version'], arguments['config'] = version, ''
    (BOOKS / 'playbooks.json').write_text(json.dumps(whole, indent=2) + '\n', encoding='ascii')
    print(len(whole['data'][0]['workflows']), 'playbooks')


if __name__ == '__main__':
    main()
