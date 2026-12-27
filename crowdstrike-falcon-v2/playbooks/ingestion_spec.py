#!/usr/bin/env python3
"""Generates ingestion.yaml, the three Data Ingestion playbooks, with the ingestion template of fsr-playbooks.
Run it through scripts/build_playbooks.sh; never edit ingestion.yaml.

One FortiSOAR alert per Falcon alert, keyed on its composite ID. Fetch Alerts reads all pages of the window and returns flat fields. A run that
finds more than Maximum Records Per Run fails instead of dropping alerts. Status is set only when the alert is created, so that reading a window
again never undoes the work of an analyst. The same goes for severity, type and kill chain phase. An alert that is closed in Falcon by then starts as Closed."""
import importlib
import json
import sys
import types
from pathlib import Path

import yaml
from fsr_playbooks.ingestion_template import IngestionSpec, _Dumper, ingestion_template

HERE = Path(__file__).resolve().parent
LABEL = 'CrowdStrike Falcon v2'


def item(name):
    return "{{ vars.item.%s | default('', true) }}" % name


def sample():
    """The record of the mapping page: what Fetch Alerts makes of one invented alert, so that it always has every field."""
    stub = types.ModuleType('connectors.core.connector')
    stub.ConnectorError, stub.get_logger = ValueError, None
    for name in ('connectors', 'connectors.core'):
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules.setdefault('connectors.core.connector', stub)
    package = types.ModuleType('falcon_sample')
    package.__path__ = [str(HERE.parent)]
    sys.modules['falcon_sample'] = package
    flat = importlib.import_module('falcon_sample.alert_view').flat
    word = {'filename': 'WINWORD.EXE', 'filepath': 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE', 'cmdline': 'WINWORD.EXE "Overdue invoice.docm"',
            'local_process_id': '6120', 'user_name': 'j.doe'}
    row = flat({
        'composite_id': '%s:ind:%s1:1000000001-1-1000001' % ('0' * 32, '0' * 31), 'display_name': 'Office Started Hidden PowerShell',
        'description': 'Word started PowerShell with a hidden window.', 'severity': 70, 'severity_name': 'High', 'status': 'new', 'product': 'epp', 'type': 'ldt',
        'tactic': 'Execution', 'tactic_id': 'TA0002', 'technique': 'PowerShell', 'technique_id': 'T1059.001', 'objective': 'Follow Through', 'scenario': 'suspicious_activity',
        'filename': 'powershell.exe', 'filepath': 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'cmdline': 'powershell.exe -WindowStyle Hidden -File invoice.ps1',
        'sha256': '0' * 64, 'md5': '0' * 32, 'user_name': 'j.doe', 'local_process_id': '7304', 'process_id': '41209975', 'parent_details': word,
        'falcon_host_link': 'https://falcon.crowdstrike.com/', 'timestamp': '2026-01-01T00:00:00Z', 'created_timestamp': '2026-01-01T00:00:00Z', 'updated_timestamp': '2026-01-01T00:00:00Z',
        'source_products': ['Falcon Insight'], 'priority_value': 88, 'priority_explanation': ['Detection type rarity: High'], 'confidence': 80,
        'pattern_disposition_description': 'Detection, standard detection.', 'pattern_disposition_details': {'detect': True},
        'network_accesses': [{'remote_address': '203.0.113.45', 'remote_port': '443', 'protocol': 'TCP'}], 'dns_requests': [{'domain_name': 'download.example.net'}],
        'device': {'device_id': '%s1' % ('0' * 31), 'hostname': 'wks-0142', 'local_ip': '192.0.2.21', 'external_ip': '198.51.100.10', 'mac_address': '02-00-5e-10-00-01',
                   'platform_name': 'Windows', 'os_version': 'Windows 11', 'product_type_desc': 'Workstation', 'machine_domain': 'corp.example.com', 'status': 'normal'}})
    return dict(row, raw={})


def choice(name, field, otherwise=None):
    """A picklist value as its address. A value that this FortiSOAR does not have becomes the other one, or the field stays empty."""
    first = "('%s' | picklist(vars.item.%s))" % (name, field)
    if otherwise:
        return "{{ (%s or ('%s' | picklist('%s')))['@id'] }}" % (first, name, otherwise)
    return "{{ (%s or {}).get('@id', '') if vars.item.%s else '' }}" % (first, field)


FIELDS = [
    {'title': 'Minimum Severity', 'name': 'minimum_severity', 'type': 'select', 'options': ['Informational', 'Low', 'Medium', 'High', 'Critical'], 'value': 'Informational',
     'required': False, 'editable': True, 'visible': True, 'tooltip': 'Only alerts of this severity and above.'},
    {'title': 'Products', 'name': 'product', 'type': 'text', 'value': '', 'required': False, 'editable': True, 'visible': True,
     'tooltip': '(Optional) Only alerts of these Falcon products, separated by commas, for example epp, idp. Empty: all.'},
    {'title': 'More Conditions (FQL)', 'name': 'fql', 'type': 'text', 'value': '', 'required': False, 'editable': True, 'visible': True,
     'tooltip': '(Optional) Further conditions in Falcon Query Language.'}]


SEVERITY = ("{{ ((vars.item.severity_name | string | lower | resolveRange(vars.severity_map)) or ('Severity' | picklist('Medium'))) }}")


def spec():
    version = json.loads((HERE.parent / 'info.json').read_text())['version']
    return IngestionSpec(
        slug='crowdstrike-falcon-v2', label=LABEL, module='alerts', records_path='alerts', source_id_field='composite_id', source_id_prefix='crowdstrike-',
        name_template="{{ (vars.item.display_name ~ ' on ' ~ vars.item.device_label if vars.item.device_label else vars.item.display_name) | truncate(250) }}",
        description_template='{{ vars.item.description_html }}', severity_field='severity_name',
        severity_map={'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low', 'informational': 'Minimal'}, default_severity='Medium',
        extra_fields={
            'source': item('reported_by'), 'sourceTool': 'CrowdStrike Falcon', 'sourceType': item('product'), 'rule': item('display_name'),
            # A number field: FortiSOAR creates an alert with empty text in it, and then fails to update that alert.
            'priorityWeight': "{{ vars.item.priority | default(0, true) | int }}", 'mitreattackid': item('technique_id'), 'mitreTechnique': item('technique'),
            'hostName': item('hostname'), 'computerName': item('hostname'), 'hostIPAddress': item('host_ip'), 'hostMACAddress': item('host_mac'), 'deviceUID': item('host_id'),
            'deviceType': choice('AssetCategory', 'device_type'), 'domain': item('host_domain'), 'userName': item('user_name'), 'userDetails': item('user_principal'),
            'sourceIp': item('source_ip'), 'destinationIp': item('destination_ip'), 'destinationPort': item('destination_port'), 'destinationDomain': item('first_domain'),
            'fileName': item('filename'), 'filePath': item('filepath'), 'fileHash': item('sha256'), 'commandLine': item('cmdline'), 'decodedCommandLine': item('decoded_cmdline'),
            'processName': item('process_name'), 'processId': item('process_id'), 'processGuid': item('process_guid'), 'processTree': item('process_tree'),
            'parentProcessName': item('parent_name'), 'parentProcessPid': item('parent_process_id'), 'parentProcessCmdLine': item('parent_cmdline'),
            'alertDetectionDate': item('created_epoch'), 'eventTime': item('seen_epoch'), 'sourcedata': '{{ vars.item.raw | toJSON }}'},
        create_only_fields={
            # Enrichment and analysts change these: a later read of the same alert must not set them back.
            'severity': SEVERITY,
            'type': choice('AlertType', 'alert_type', 'Other / Unknown'), 'killChainPhase': choice('KillChainPhases', 'kill_chain_phase', 'Not Applicable'),
            'state': "{{ 'AlertState' | picklist('New') }}",
                            'status': "{{ ('AlertStatus' | picklist('Closed' if vars.item.status == 'closed' else 'Open'))['@id'] }}"},
        sample_record=sample(), backfill_days=7, max_items=1000, lag_seconds=60, version=version, collection='Sample - %s - %s' % (LABEL, version),
        fetch_connector='crowdstrike-falcon-v2', fetch_operation='fetch_alerts',
        fetch_params={'since': '{{ vars.window_from }}', 'time_field': 'Updated', 'minimum_severity': "{{ vars.minimum_severity | default('', true) }}",
                      'product': "{{ vars.product | default('', true) }}", 'filter': "{{ vars.fql | default('', true) }}", 'max_alerts': '{{ (vars.max_items | int) + 1 }}'},
        fetch_start_fields=FIELDS, fetch_description='Reads the alerts that are new or have changed in Falcon since the last run.',
        fetch_comment='Asks for one alert more than the maximum, so that the next step sees when there are too many.')


if __name__ == '__main__':
    books = ingestion_template(spec())
    steps = [step for book in books['playbooks'] for step in book['steps'] if step['name'] == 'Create Record']
    for step in steps:  # the template refreshes severity on every read, whatever create_only_fields says
        kept = step['fields']['__fieldsToUpdate'].replace("'severity', ", '')
        assert kept != step['fields']['__fieldsToUpdate']
        step['fields']['__fieldsToUpdate'] = kept
    assert len(steps) == 1
    text = yaml.dump(books, Dumper=_Dumper, sort_keys=False, allow_unicode=False, width=140)
    (HERE / 'ingestion.yaml').write_text('# Generated by ingestion_spec.py. Do not edit.\n' + text, encoding='ascii')
