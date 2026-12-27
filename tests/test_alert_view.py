"""The fields and the description that Fetch Alerts prepares, and the mapping that takes them. Offline."""
import base64
import re
from pathlib import Path

import yaml

from conftest import part

BOOKS = Path(__file__).resolve().parent.parent / 'crowdstrike-falcon-v2' / 'playbooks'


def flat(**alert):
    return part('alert_view').flat({'composite_id': 'x', **alert})


def test_the_mapping_only_uses_fields_that_are_always_there():
    steps = [s for b in yaml.safe_load((BOOKS / 'ingestion.yaml').read_text())['playbooks'] for s in b['steps'] if s['name'] == 'Create Record']
    fields, row = steps[0]['fields'], flat()
    assert set(re.findall(r'vars\.item\.(\w+)', str(fields))) <= set(row)
    assert not [k for k, v in row.items() if k != 'raw' and (v is None or isinstance(v, (dict, list)))]
    for kept in ('severity', 'type', 'killChainPhase', 'status', 'state'):  # what an analyst changes stays
        assert "'%s'" % kept not in fields['__fieldsToUpdate'] and kept in fields
    assert '| int }}' in fields['priorityWeight']  # empty text in a number field breaks the update of an alert


def test_a_command_is_decoded_only_when_it_is_text():
    code = base64.b64encode('Get-Date; whoami'.encode('utf-16-le')).decode()
    assert flat(cmdline='powershell.exe -nop -enc ' + code)['decoded_cmdline'] == 'Get-Date; whoami'
    assert flat(cmdline='powershell.exe -EncodedCommand ' + base64.b64encode(bytes(range(200, 240))).decode())['decoded_cmdline'] == ''
    assert flat(cmdline='tool.exe -export aaaaaaaaaaaaaaaaaaaaaaaa')['decoded_cmdline'] == ''


def test_blocked_is_said_only_when_the_sensor_stopped_it():
    def said(words='', **details):
        return flat(pattern_disposition_description=words, pattern_disposition_details=details)['outcome']
    assert said(process_blocked=True) == 'Blocked' and said(quarantine_file=True) == 'Blocked'
    assert said(policy_disabled=True, fs_operation_blocked=True) == 'Not blocked'
    assert said('Detection, process would have been blocked if related prevention policy setting was enabled.', detect=True) == 'Not blocked'
    assert said(kill_process=True, kill_action_failed=True) == 'Not blocked'
    assert said('Detection, standard detection.', detect=True) == 'Detected only' and flat()['outcome'] == ''


def test_the_far_end_of_an_incoming_connection_is_the_source():
    call = {'remote_address': '203.0.113.77', 'remote_port': '53122', 'local_port': '22', 'protocol': 'TCP'}
    device = {'device': {'hostname': 'srv', 'local_ip': '192.0.2.41'}}
    came = flat(network_accesses=[dict(call, connection_direction='1')], **device)
    assert (came['source_ip'], came['destination_ip'], came['destination_port']) == ('203.0.113.77', '192.0.2.41', '22')
    went = flat(network_accesses=[dict(call, remote_address='10.0.0.5'), dict(call, connection_direction='0')], **device)
    assert (went['source_ip'], went['destination_ip'], went['destination_port']) == ('192.0.2.41', '203.0.113.77', '53122')


def test_type_phase_and_severity():
    assert flat(display_name='TCP Beaconing to an address', tactic='Command and Control')['alert_type'] == 'Beaconing'
    assert flat(tactic='Lateral Movement')['alert_type'] == 'Lateral Movement' and flat()['alert_type'] == 'Other / Unknown'
    assert flat(tactic='Command and Control')['kill_chain_phase'] == 'Command & Control'
    assert [flat(severity=n)['severity_name'] for n in (95, 60, 45, 20, 5)] == ['Critical', 'High', 'Medium', 'Low', 'Informational']
    assert flat(type='signal')['severity_name'] == 'Low' and flat()['severity_name'] == 'Medium'


def test_the_description_is_safe_and_hides_the_link_from_the_search_for_indicators():
    link = 'https://falcon.example.com/unified-detections/' + 'a1' * 16
    page = flat(description='<script>alert(1)</script>', filename='<b>.exe', cmdline='"><img src=x>', falcon_host_link=link)['description_html']
    assert '<script' not in page and '<img' not in page and '&lt;script&gt;' in page
    assert 'a1a1a1' not in page and 'falcon.example.com' not in page and 'Open in Falcon' in page
    assert 'Open in Falcon' not in flat(falcon_host_link='javascript:alert(1)')['description_html']


def test_a_network_alert_says_what_happened_and_fits_on_the_page():
    """The page cuts a description after about 250 characters. Alerts of FortiNDR bring a name, an address and the link of a MITRE page."""
    words = part('network_words')
    why = ['[MOD] Category could not be assigned an ML score', '[MOD] Detection type rarity: Medium (top 52%, last seen 21 hours ago)']
    base = {'product': 'thirdparty', 'source_products': ['Fortinet Fortindr'], 'source_ips': ['198.51.100.200'], 'severity': 50, 'status': 'new',
            'description': 'https://attack.mitre.org/techniques/T1105', 'priority_value': 100, 'priority_explanation': why}

    def text(**more):
        page = flat(**{**base, **more})['description_html']
        assert 'attack.mitre' not in page and 'ML score' not in page
        return re.sub(r'\s+', ' ', re.sub('<[^>]+>', ' ', page)).replace('&nbsp;', ' ')
    shown = text(display_name='Executable Retrieved with Minimal HTTP Headers', tactic='Command and Control')
    assert '198.51.100.200 fetched a program' in shown.replace('  ', ' ') and 'Check: ' in shown
    assert 'Seen now and then, last seen 21 hours ago, priority 100 of 100' in shown
    for did, check in [r[1:] for r in words.BY_NAME] + list(words.BY_TACTIC.values()):
        assert len(did + check) <= 150, did
    assert 'matched this detection' in text(display_name='Test rule 2')
    assert 'They wrote this' in text(display_name='Test rule 2', description='They wrote this')
