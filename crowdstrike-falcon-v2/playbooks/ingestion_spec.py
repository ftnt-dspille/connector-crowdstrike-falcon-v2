#!/usr/bin/env python3
"""Generates ingestion.yaml, the three Data Ingestion playbooks, with the ingestion template of fsr-playbooks.
Run it through scripts/build_playbooks.sh; never edit ingestion.yaml.

One FortiSOAR alert per Falcon alert, keyed on its composite ID. Fetch Alerts reads all pages of the window and returns flat fields. A run that
finds more than Maximum Records Per Run fails instead of dropping alerts. Status is set only when the alert is created, so that reading a window
again never undoes the work of an analyst. An alert that is closed in Falcon by then starts as Closed."""
import json
from pathlib import Path

import yaml
from fsr_playbooks.ingestion_template import IngestionSpec, _Dumper, ingestion_template

HERE = Path(__file__).resolve().parent
LABEL = 'CrowdStrike Falcon v2'


def item(name):
    return "{{ vars.item.%s | default('', true) }}" % name


SAMPLE = {
    'composite_id': '00000000000000000000000000000000:ind:00000000000000000000000000000001:1000000001-1-1000001', 'display_name': 'Office Started Hidden PowerShell',
    'description': 'Word started PowerShell with a hidden window and an encoded command.', 'severity': 70, 'severity_name': 'High', 'status': 'new', 'product': 'epp', 'type': 'ldt',
    'tactic': 'Execution', 'tactic_id': 'TA0002', 'technique': 'PowerShell', 'technique_id': 'T1059.001', 'objective': 'Follow Through', 'scenario': 'suspicious_activity',
    'filename': 'powershell.exe', 'filepath': 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'cmdline': 'powershell.exe -WindowStyle Hidden -EncodedCommand <removed>',
    'sha256': '0' * 64, 'md5': '', 'user_name': 'j.doe', 'falcon_host_link': 'https://falcon.crowdstrike.com/', 'created_timestamp': '2026-01-01T00:00:00Z',
    'updated_timestamp': '2026-01-01T00:00:00Z', 'host_id': '00000000000000000000000000000001', 'hostname': 'wks-0142', 'host_ip': '192.0.2.21', 'host_external_ip': '198.51.100.10',
    'host_mac': '02-00-5e-10-00-01', 'host_platform': 'Windows', 'created_epoch': 1767225600, 'seen_epoch': 1767225600, 'raw': {}}

ROWS = [('Tactic and technique', '{{ vars.item.tactic | e }} ({{ vars.item.tactic_id | e }}), {{ vars.item.technique | e }} ({{ vars.item.technique_id | e }})'),
        ('Host', '{{ vars.item.hostname | e }}, {{ vars.item.host_ip | e }}, {{ vars.item.host_platform | e }}'), ('User', '{{ vars.item.user_name | e }}'),
        ('File', '{{ vars.item.filepath | e }}'), ('Command line', '{{ vars.item.cmdline | truncate(2000) | e }}'), ('SHA256', '{{ vars.item.sha256 | e }}'), ('Alert ID', '{{ vars.item.composite_id | e }}'),
        ('In Falcon', '<a href="{{ vars.item.falcon_host_link | e }}">Open the alert</a>')]
DESCRIPTION = '<p>{{ vars.item.description | e }}</p><table>%s</table>' % ''.join('<tr><td><b>%s</b></td><td>%s</td></tr>' % row for row in ROWS)

FIELDS = [
    {'title': 'Minimum Severity', 'name': 'minimum_severity', 'type': 'select', 'options': ['Informational', 'Low', 'Medium', 'High', 'Critical'], 'value': 'Informational',
     'required': False, 'editable': True, 'visible': True, 'tooltip': 'Only alerts of this severity and above.'},
    {'title': 'Products', 'name': 'product', 'type': 'text', 'value': '', 'required': False, 'editable': True, 'visible': True,
     'tooltip': '(Optional) Only alerts of these Falcon products, separated by commas, for example epp, idp. Empty: all.'},
    {'title': 'More Conditions (FQL)', 'name': 'fql', 'type': 'text', 'value': '', 'required': False, 'editable': True, 'visible': True,
     'tooltip': '(Optional) Further conditions in Falcon Query Language.'}]


def spec():
    version = json.loads((HERE.parent / 'info.json').read_text())['version']
    return IngestionSpec(
        slug='crowdstrike-falcon-v2', label=LABEL, module='alerts', records_path='alerts', source_id_field='composite_id', source_id_prefix='crowdstrike-',
        name_template="{{ (vars.item.display_name ~ ' on ' ~ vars.item.hostname if vars.item.hostname else vars.item.display_name) | truncate(250) }}",
        description_template=DESCRIPTION, severity_field='severity_name',
        severity_map={'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low', 'informational': 'Minimal'}, default_severity='Medium',
        extra_fields={'sourceTool': 'CrowdStrike Falcon', 'hostName': item('hostname'), 'hostIPAddress': item('host_ip'), 'hostMACAddress': item('host_mac'),
                      'deviceUID': item('host_id'), 'userName': item('user_name'), 'fileName': item('filename'), 'filePath': item('filepath'), 'fileHash': item('sha256'),
                      'commandLine': item('cmdline'), 'mitreattackid': item('technique_id'), 'mitreTechnique': item('technique'),
                      'alertDetectionDate': item('created_epoch'), 'sourcedata': '{{ vars.item.raw | toJSON }}'},
        create_only_fields={'state': "{{ 'AlertState' | picklist('New') }}",
                            'status': "{{ ('AlertStatus' | picklist('Closed' if vars.item.status == 'closed' else 'Open'))['@id'] }}"},
        sample_record=SAMPLE, backfill_days=7, max_items=1000, lag_seconds=60, version=version, collection='Sample - %s - %s' % (LABEL, version),
        fetch_connector='crowdstrike-falcon-v2', fetch_operation='fetch_alerts',
        fetch_params={'since': '{{ vars.window_from }}', 'time_field': 'Created', 'minimum_severity': "{{ vars.minimum_severity | default('', true) }}",
                      'product': "{{ vars.product | default('', true) }}", 'filter': "{{ vars.fql | default('', true) }}", 'max_alerts': '{{ (vars.max_items | int) + 1 }}'},
        fetch_start_fields=FIELDS, fetch_description='Reads the alerts that Falcon created since the last run.',
        fetch_comment='Asks for one alert more than the maximum, so that the next step sees when there are too many.')


if __name__ == '__main__':
    text = yaml.dump(ingestion_template(spec()), Dumper=_Dumper, sort_keys=False, allow_unicode=False, width=140)
    (HERE / 'ingestion.yaml').write_text('# Generated by ingestion_spec.py. Do not edit.\n' + text, encoding='ascii')
