"""Every operation against a Falcon that remembers. FALCON_SCHEMAS=<file> writes the shapes of the answers for build_info.py."""
import json
import os
import time

import pytest
import requests
from conftest import ROOT, part

INFO = json.loads((ROOT / 'crowdstrike-falcon-v2/info.json').read_text())
VISIBLE = {o['operation'] for o in INFO['operations'] if o['visible']}
ANSWERS = {}
BOB = 'f040f4fb1bdff7b4f046a4cdd6115769'
UPDATER = 'cf1aed8dcc0cec78b607ba685124b43f03b25f77be04d8b4eefe5d1516848e31'
Error = part('client').ConnectorError
MODELS = part('typed.falcon').OPERATION_MODELS


def shape(value):
    if isinstance(value, dict):
        return {k: shape(v) for k, v in value.items()}
    if isinstance(value, list):
        merged = {}
        for row in value:
            if isinstance(row, dict):
                merged.update({k: v for k, v in row.items() if v not in (None, '', [], {}) or k not in merged})
        return [shape(merged)] if merged else []
    return ''


def test_every_operation_has_a_model():
    assert VISIBLE == set(MODELS)


@pytest.fixture
def run(run):
    def go(operation, **params):
        known = {p['name'] for p in fields(operation)}
        assert set(params) <= known, 'not a field of %s: %s' % (operation, set(params) - known)
        answer = run(operation, **params)
        if operation in MODELS:
            MODELS[operation].model_validate(answer)
        if len(json.dumps(shape(answer), default=str)) > len(json.dumps(ANSWERS.get(operation, {}))):
            ANSWERS[operation] = shape(answer)
        return answer
    return go


def fields(operation):
    todo = list(next(o for o in INFO['operations'] if o['operation'] == operation)['parameters'])
    while todo:
        one = todo.pop()
        yield one
        for more in (one.get('onchange') or {}).values():
            todo += more


@pytest.fixture(scope='module', autouse=True)
def every_operation_was_run(pack):
    yield
    assert VISIBLE - set(ANSWERS) == set()
    if os.environ.get('FALCON_SCHEMAS'):
        with open(os.environ['FALCON_SCHEMAS'], 'w') as handle:
            json.dump(ANSWERS, handle, indent=1, sort_keys=True)


def alert(run, name='Malware Contacts Known Address'):
    return next(a for a in run('search_alerts')['alerts'] if a['display_name'] == name)


def test_health_needs_a_working_sign_in(config):
    check = part('operations').check_health
    assert check(config) is True
    with pytest.raises(Error, match='refused the sign-in'):
        check(dict(config, base_url=config['base_url'] + '/nowhere'))
    with pytest.raises(Error, match='Client ID and Client Secret'):
        check(dict(config, client_secret=''))


@pytest.mark.parametrize('status', [429, 503])
def test_a_busy_service_is_not_called_a_wrong_secret(config, monkeypatch, status):
    client = part('client')

    class Answer(object):
        status_code, headers, text, content = status, {}, '', b'{}'

        def json(self):
            return {'errors': [{'code': status, 'message': 'API rate limit exceeded.'}]}

    monkeypatch.setattr(client.requests, 'request', lambda *a, **k: Answer())
    monkeypatch.setattr(client.time, 'sleep', lambda seconds: None)
    with pytest.raises(Error, match='busy or unavailable') as caught:
        part('operations').check_health(dict(config, client_id='somebody-else'))
    assert 'Client Secret' not in str(caught.value)


def test_alerts_are_found_by_each_condition(run):
    everything = run('search_alerts')
    assert everything['total'] == len(everything['alerts']) >= 8
    for params, right in [
            ({'minimum_severity': 'High'}, lambda a: a['severity'] >= 60), ({'status': ['New', 'In Progress']}, lambda a: a['status'] in ('new', 'in_progress')),
            ({'tactic': 'Execution'}, lambda a: a['tactic'] == 'Execution'), ({'technique': 'Power*'}, lambda a: a['technique'] == 'PowerShell'),
            ({'hostname': 'wks-*'}, lambda a: a.get('device', {}).get('hostname', '').startswith('wks-')), ({'created_after': '1h'}, None),
            ({'filter': "severity:<30,severity:>70", 'status': ['New']}, lambda a: a['status'] == 'new' and not 30 <= a['severity'] <= 70)]:
        found = run('search_alerts', **params)
        assert found['total'] == sum(1 for a in everything['alerts'] if right(a)) if right else found['total'] < everything['total'], params
        assert not right or all(right(a) for a in found['alerts'])
    pages = [run('search_alerts', limit=3, offset=o)['alerts'] for o in (0, 3)]
    assert [a['composite_id'] for p in pages for a in p] == [a['composite_id'] for a in everything['alerts'][:6]]
    assert run('search_alerts', query='no such text anywhere') == {'alerts': [], 'total': 0, 'filter': '', 'errors': []}


def test_an_empty_field_is_no_condition(run):
    """The playbook editor and the ingestion wizard hand over every field that was left empty as an empty text."""
    for name in ('search_alerts', 'fetch_alerts', 'search_hosts', 'search_indicators', 'search_cases', 'search_quarantined_files'):
        empty = {p['name']: '' for p in fields(name)}
        key = 'count' if name == 'fetch_alerts' else 'total'
        assert run(name, **empty)[key] == run(name)[key] > 0


def test_alert_ids_that_do_not_exist_are_reported(run):
    known = alert(run)['composite_id']
    found = run('get_alerts', alert_ids=[known, 'nope'])
    assert [a['composite_id'] for a in found['alerts']] == [known] and 'nope' in found['errors'][0]['message']
    with pytest.raises(Error, match='nope'):
        run('get_alerts', alert_ids='nope')


def test_alerts_change_together_and_read_back(run):
    ids = [a['composite_id'] for a in run('search_alerts', limit=2)['alerts']]
    done = run('update_alerts', alert_ids=','.join(ids), status='In Progress', assigned_to='Alice Adams (alice.adams@contoso.example)', add_tags='soar, triage',
               comment="It's being looked at")
    assert done['updated'] == 2
    for row in run('get_alerts', alert_ids=ids)['alerts']:
        assert row['status'] == 'in_progress' and row['assigned_to_uid'] == 'alice.adams@contoso.example' and {'soar', 'triage'} <= set(row['tags'])
        assert row['comments'][-1]['value'] == "It's being looked at"
    assert run('search_alerts', assigned_to='alice.adams@contoso.example', status=['In Progress'])['total'] >= 2
    run('update_alerts', alert_ids=ids, unassign=True, remove_tags='triage', visibility='Hide')
    row = run('get_alerts', alert_ids=ids[0])['alerts'][0]
    assert row['assigned_to_uid'] is None and 'triage' not in row['tags'] and row['show_in_ui'] is False
    assert ids[0] not in [a['composite_id'] for a in run('search_alerts')['alerts']]
    assert ids[0] in [a['composite_id'] for a in run('search_alerts', include_hidden=True)['alerts']]
    for bad, text in [({}, 'Nothing to change'), ({'status': 'Done'}, 'must be one of'), ({'assigned_to': 'x@example.com', 'unassign': True}, 'not both'),
                      ({'assigned_to': 'nobody@example.com'}, 'not found')]:
        with pytest.raises(Error, match=text):
            run('update_alerts', alert_ids=ids, **bad)


def test_fetch_reads_all_pages_oldest_first_and_is_flat(run, monkeypatch):
    everything = run('fetch_alerts', since='30d')
    assert everything['count'] == len(everything['alerts']) >= 8 and everything['more'] is False
    times = [a['created_epoch'] for a in everything['alerts']]
    assert times == sorted(times) and all(isinstance(t, int) for t in times)
    for row in everything['alerts']:
        assert not [k for k, v in row.items() if k != 'raw' and (v is None or isinstance(v, (dict, list)))]
        assert row['severity_name']
        if 'device' in row['raw']:
            assert row['hostname'] == row['raw']['device']['hostname']
        else:  # an alert of another vendor, which names only the source
            assert row['host_ip'] == row['raw']['source_endpoint_address_ip4'] and row['hostname'] in ('', 'lab-seedbox')
    some = run('fetch_alerts', since='30d', max_alerts=3)
    assert some['count'] == 3 and some['more'] is True
    assert run('fetch_alerts', since=str(times[-1]))['alerts'][-1]['composite_id'] == everything['alerts'][-1]['composite_id']
    assert run('fetch_alerts', since=str(int(time.time()) + 3600))['count'] == 0
    assert run('fetch_alerts', since='30d', minimum_severity='High')['count'] == sum(a['severity'] >= 60 for a in everything['alerts'])


def test_fetch_follows_the_paging_token(config, monkeypatch):
    operations, asked = part('operations'), []
    call = part('client').Falcon.call

    def small(self, method, path, params=None, body=None, **more):
        if path == '/alerts/combined/alerts/v1':
            asked.append(body.get('after'))
            body = dict(body, limit=min(body['limit'], 3))
        return call(self, method, path, params, body, **more)
    monkeypatch.setattr(part('client').Falcon, 'call', small)
    rows = operations.fetch_alerts(config, {'since': '30d'})['alerts']
    assert len(asked) == 5 and asked[0] is None and len({r['composite_id'] for r in rows}) == len(rows) == 15


def test_hosts_are_found_and_named_in_any_way(run):
    everything = run('search_hosts')
    assert everything['total'] == 8
    assert {h['hostname'] for h in run('search_hosts', platform='Linux')['hosts']} == {'srv-web01'}
    assert [h['hostname'] for h in run('search_hosts', ip_address='192.0.2.21')['hosts']] == ['wks-bbrooks']
    assert run('search_hosts', hostname='wks-*')['total'] == 3
    in_group = run('search_hosts', host_group='Workstations (cb861ede876de0faa98406e7d4205aa3)')
    assert in_group['total'] == run('search_hosts', host_group='Workstations')['total'] > 0
    first = run('search_hosts', limit=5)
    assert len(first['hosts'] + run('search_hosts', limit=5, next=first['next'])['hosts']) == 8
    for name in ('wks-bbrooks', '192.0.2.21', BOB, BOB.upper()):
        found = run('get_host', host=name)
        assert found['host']['device_id'] == BOB and found['online_state'] == 'online'
    with pytest.raises(Error, match='No host has'):
        run('get_host', host='nope')
    with pytest.raises(Error, match='Use the host ID'):
        run('get_host', host='198.51.100.10')  # the office's address, shared by many


def test_host_history(run):
    assert run('get_host_history', hosts='wks-bbrooks', kind='Logins')['hosts'][0]['recent_logins'][0]['user_name'] == 'bob.brooks'
    assert run('get_host_history', hosts='wks-bbrooks', kind='Network Addresses')['hosts'][0]['history'][0]['ip_address'] == '192.0.2.21'


def test_containment_waits_and_leaves_contained_hosts_alone(run):
    done = run('contain_hosts', hosts='wks-bbrooks', wait_seconds=5)
    assert done['finished'] and done['requested'] == 1 and done['hosts'][0]['status_before'] == 'normal' and done['hosts'][0]['status'] == 'contained'
    assert run('search_hosts', containment='Contained')['total'] == 1
    assert run('contain_hosts', hosts='wks-bbrooks')['requested'] == 0
    offline = run('contain_hosts', hosts='wks-cchen', wait_seconds=0)
    assert offline['finished'] is False and offline['hosts'][0]['status'] == 'containment_pending'
    assert run('lift_containment', hosts='wks-bbrooks', wait_seconds=5)['hosts'][0]['status'] == 'normal'
    with pytest.raises(Error, match='Nothing was changed'):
        run('contain_hosts', hosts=['wks-bbrooks', '0' * 32])
    assert run('get_host', host='wks-bbrooks')['host']['status'] == 'normal'


def test_tags_and_groups(run):
    done = run('update_host_tags', hosts='wks-bbrooks', action='Add', tags='under-review')
    assert done['hosts'][0]['updated'] and run('search_hosts', tags='FalconGroupingTags/under-review')['total'] == 1
    run('update_host_tags', hosts='wks-bbrooks', action='Remove', tags='FalconGroupingTags/under-review')
    assert run('search_hosts', tags='FalconGroupingTags/under-review')['total'] == 0
    static = next(g for g in run('list_host_groups')['host_groups'] if g['group_type'] == 'static')
    run('update_host_group', host_group=static['name'], action='Add', hosts='wks-bbrooks, wks-eevans')
    assert {'wks-bbrooks', 'wks-eevans'} <= {h['hostname'] for h in run('search_hosts', host_group=static['id'])['hosts']}
    run('update_host_group', host_group=static['id'], action='Remove', hosts='wks-bbrooks')
    assert 'wks-bbrooks' not in {h['hostname'] for h in run('search_hosts', host_group=static['id'])['hosts']}
    assert run('list_host_groups', name=static['name'][:4] + '*')['total'] >= 1
    with pytest.raises(Error, match='No host group'):
        run('update_host_group', host_group='nope', hosts='wks-bbrooks')


def test_indicators_from_creation_to_deletion(run):
    values = ['bad.example.com', '203.0.113.99', 'a' * 64]
    made = run('create_indicators', values='\n'.join(values), action='Detect Only', severity='High', expiration='30d', tags='soar', source='FortiSOAR', description='test')
    assert made['created'] == 3 and {i['type'] for i in made['indicators']} == {'domain', 'ipv4', 'sha256'} and all(i['applied_globally'] for i in made['indicators'])
    assert made['indicators'][0]['expiration'] > time.strftime('%Y-%m-%d')
    assert run('search_indicators', source='FortiSOAR')['total'] == run('search_indicators', values=values)['total'] == 3
    assert run('update_indicators', values='a' * 64, action='Block', severity='Critical')['indicators'][0]['action'] == 'prevent'
    assert run('search_indicators', action='Block', severity='Critical', type='sha256')['total'] == 1
    for bad, text in [({'values': 'x.example.org', 'action': 'Block'}, 'can only be detected'), ({'values': 'not an indicator'}, 'is not a SHA256'),
                      ({'values': 'bad.example.com'}, 'uplicate')]:
        with pytest.raises(Error, match=text):
            run('create_indicators', **dict({'severity': 'High'}, **bad))
    with pytest.raises(Error, match='Nothing to change'):
        run('update_indicators', values='bad.example.com')
    with pytest.raises(Error, match='no indicator for never.example.com'):
        run('delete_indicators', values='bad.example.com,never.example.com')
    assert run('delete_indicators', values=values)['deleted'] == 3
    assert run('search_indicators', values=values)['total'] == 0


def test_who_has_seen_an_indicator(run):
    seen = run('find_hosts_by_indicator', value=UPDATER)
    assert seen['host_count'] == len(seen['hosts']) >= 1 and seen['type'] == 'sha256'
    assert run('find_hosts_by_indicator', value='never-seen.example.com') == {'type': 'domain', 'value': 'never-seen.example.com', 'host_count': 0, 'host_ids': [], 'hosts': []}
    host = seen['host_ids'][0]
    found = run('get_processes', value=UPDATER, host=host)
    assert found['total'] >= 1 and all(p['device_id'] == host for p in found['processes'])
    assert run('get_processes', process_ids=[p['process_id'] for p in found['processes']])['total'] == found['total']
    assert run('get_processes', value='never-seen.example.com', host=host)['total'] == 0


def test_commands_use_the_lowest_level_and_close_their_session(run, config):
    level = part('operations')._level
    assert [level(c) for c in ('ps', 'reg query HKLM', 'reg delete X', 'kill 4', 'runscript -CloudFile="A"', 'runscript -Raw=```x```', 'put a')] == \
        ['Read', 'Read', 'Active Responder', 'Active Responder', 'Active Responder', 'Administrator', 'Administrator']
    done = run('run_command', host='wks-bbrooks', command='ps')
    assert done['succeeded'] and done['level'] == 'Read' and 'PID' in done['stdout'] and done['session_closed']
    with pytest.raises(Error, match='ession not found'):
        run('close_session', session_id=done['session_id'])
    assert run('run_command', host='wks-bbrooks', command='runscript -CloudFile="CollectTriage"')['succeeded']
    failed = run('run_command', host='wks-bbrooks', command='filehash C:\\nope')
    assert failed['complete'] and not failed['succeeded'] and 'cannot find' in failed['stderr']
    kept = run('run_command', host='wks-bbrooks', command='ipconfig', keep_session=True)
    assert kept['session_closed'] is False and run('close_session', session_id=kept['session_id'])['closed']
    with pytest.raises(Error, match='higher real time response role'):
        run('run_command', host='wks-bbrooks', command='kill 1', level='Read')


def test_a_command_waits_for_an_offline_host(run, server, config):
    with pytest.raises(Error, match='Queue if Offline'):
        run('run_command', host='wks-cchen', command='ps')
    queued = run('run_command', host='wks-cchen', command='ps', queue_offline=True)
    assert queued['queued'] and not queued['complete'] and not queued['session_closed']
    ask = {'cloud_request_id': queued['cloud_request_id'], 'level': queued['level'], 'session_id': queued['session_id']}
    assert run('get_command_result', **ask)['complete'] is False
    token = part('client').Falcon(config)._token()
    assert requests.post(server + '/__mock/devices/%s/online' % queued['host_id'], headers={'Authorization': 'Bearer ' + token}, timeout=5).ok
    got = run('get_command_result', **ask)
    assert got['complete'] and got['session_closed'] and 'PID' in got['stdout']


def test_a_file_comes_as_an_attachment(run, monkeypatch):
    saved = []
    monkeypatch.setattr(part('soar'), 'save_file', lambda *a: saved.append(a) or {'@id': '/api/3/attachments/1', 'name': a[0]})
    path = 'C:\\Users\\bob.brooks\\Downloads\\Overdue invoice.docm'
    got = run('get_file', host='wks-bbrooks', path=path)
    assert saved[0][0] == 'Overdue invoice.docm.7z' and saved[0][1].startswith(b'7z') and got['attachment']['@id'] and got['session_closed'] and len(got['sha256']) == 64
    with pytest.raises(Error, match='did not hand the file over'):
        run('get_file', host='wks-bbrooks', path='C:\\nope.txt')
    assert len(saved) == 1


def test_scripts_and_put_files(run):
    assert run('list_response_files', kind='Custom Scripts', name='Collect*')['files'][0]['name'] == 'CollectTriage'
    assert run('list_response_files', kind='Put Files')['files'][0]['name'] == 'triage-tool.exe'
    assert run('list_response_files', kind='Falcon Scripts') == {'kind': 'falcon-scripts', 'files': [], 'total': 0}


def test_quarantine(run):
    file = run('search_quarantined_files', state='Quarantined', hostname='srv-*')['files'][0]
    assert run('update_quarantined_files', file_ids=file['id'], action='Release')['updated'] == 1
    assert run('search_quarantined_files', sha256=file['sha256'], state='Released')['files'][0]['id'] == file['id']
    run('update_quarantined_files', file_ids=file['id'], action='Quarantine Again')
    with pytest.raises(Error, match='Action'):
        run('update_quarantined_files', file_ids=file['id'], action='Burn')


def test_a_scan_finds_and_quarantines(run):
    made = run('start_scan', hosts='wks-bbrooks', file_paths='C:\\Users\\*')
    done = run('get_scan', scan_id=made['scan_id'], wait_seconds=5)
    assert done['finished'] and done['status'] == 'completed' and done['scan']['filecount']['malicious'] == 1
    assert run('search_quarantined_files', hostname='wks-bbrooks', sha256=UPDATER)['total'] == 1
    for bad, text in [({'file_paths': 'C:\\*'}, 'Give Hosts'), ({'hosts': 'wks-bbrooks'}, 'File Paths'),
                      ({'hosts': 'wks-bbrooks', 'file_paths': 'C:\\*', 'detection_level': 'Cautious', 'prevention_level': 'Aggressive'}, 'cannot be higher')]:
        with pytest.raises(Error, match=text):
            run('start_scan', **bad)
    with pytest.raises(Error, match='nope'):
        run('get_scan', scan_id='nope')


def test_vulnerabilities(run):
    found = run('search_vulnerabilities', cve_ids='cve-2021-44228')
    assert found['total'] >= 1 and all(v['cve']['id'] == 'CVE-2021-44228' and v['host_info'] for v in found['vulnerabilities'])
    everything = run('search_vulnerabilities', status=['Open'], limit=2)
    rest = run('search_vulnerabilities', status=['Open'], limit=5000, next=everything['next'])
    assert len(everything['vulnerabilities'] + rest['vulnerabilities']) == everything['total']
    assert run('search_vulnerabilities', host='srv-web01')['total'] >= 1
    with pytest.raises(Error, match='at least one condition'):
        run('search_vulnerabilities')


def test_a_case_from_opening_to_closing(run):
    ids = [a['composite_id'] for a in run('search_alerts', limit=2)['alerts']]
    made = run('create_case', name='Test case', severity='High', alert_ids=ids[0], assigned_to='alice.adams@contoso.example', tags='soar')
    case = made['case_id']
    assert made['case']['severity'] == 60 and made['case']['status'] == 'new' and made['case']['assigned_to']['uid'] == 'alice.adams@contoso.example'
    done = run('update_case', case_id=case, status='Closed', severity='85', alert_ids=ids[1], comment='Finished', add_tags='done', remove_tags='soar', unassign=True)
    assert done['case']['status'] == 'closed' and done['case']['severity'] == 85 and done['case']['tags'] == ['done'] and done['case']['assigned_to'] is None
    got = run('get_case', case_id=case)
    assert [a['id'] for a in got['case']['evidence']['alerts']] == ids and got['comments'][0]['text'] == 'Finished'
    assert run('search_cases', status=['Closed'], name='Test*', minimum_severity='Critical')['cases'][0]['id'] == case
    for operation, bad, text in [('get_case', {'case_id': 'nope'}, 'nope'), ('update_case', {'case_id': case}, 'Nothing to change'), ('update_case', {'case_id': 'nope', 'comment': 'x'}, 'nope'),
                                 ('create_case', {'name': 'x', 'assigned_to': 'nobody@example.com'}, 'No Falcon user'), ('create_case', {'name': 'x', 'alert_ids': 'nope'}, 'nope')]:
        with pytest.raises(Error, match=text):
            run(operation, **bad)


def test_events(run):
    found = run('search_events', query='#event_simpleName=ProcessRollup2 ComputerName="wks-bbrooks"', start='7d')
    assert found['complete'] and found['returned'] == found['matched'] >= 1 and all(e['ComputerName'] == 'wks-bbrooks' for e in found['events'])
    cut = run('search_events', query='#event_simpleName=ProcessRollup2', start='30d', limit=1)
    assert cut['returned'] == 1 and cut['more'] is True
    assert run('search_events', query='ComputerName=nope')['events'] == []
    with pytest.raises(Error, match='does not know'):
        run('search_events', query='groupBy(aid)')


def test_users_lists_and_any_call(run, config):
    assert run('list_users')['total'] == 3 and run('list_users', email='alice.adams@contoso.example')['users'][0]['first_name'] == 'Alice'
    execute = part('connector').CrowdStrikeFalconV2().execute
    assert 'Alice Adams (alice.adams@contoso.example)' in execute(config, 'get_user_options', {})
    assert 'Workstations (cb861ede876de0faa98406e7d4205aa3)' in execute(config, 'get_host_group_options', {})
    got = run('call_api', method='GET', path='/devices/queries/devices/v1', query={'filter': "hostname:'wks-bbrooks'"})
    assert got['resources'] == [BOB]
    for bad in ('https://example.com/x', '//example.com/x', '/x?y=1'):
        with pytest.raises(Error, match='Path starts with'):
            run('call_api', path=bad)


def test_hosts_removed_since_do_not_hide_who_saw_an_indicator(monkeypatch):
    client = part('client')

    def call(self, method, path, *rest, **more):
        if path == '/devices/entities/devices/v2':
            raise client.FalconError('No matching device found', 404)
        return {'resources': [{'device_count': 1}] if 'aggregates' in path else ['a' * 32]}
    monkeypatch.setattr(client.Falcon, 'call', call)
    config = {'cloud': 'US-2', 'client_id': 'demo', 'client_secret': 'not-a-secret'}
    seen = part('operations').find_hosts_by_indicator(config, {'value': '192.0.2.8'})
    assert seen['host_count'] == 1 and seen['host_ids'] == ['a' * 32] and seen['hosts'] == []


def test_an_alert_of_another_vendor_names_its_source():
    flat = part('alert_view').flat({'composite_id': 'x', 'product': 'thirdparty', 'source_hosts': ['fw-01'], 'source_endpoint_address_ip4': '192.0.2.7'})
    assert (flat['hostname'], flat['host_ip'], flat['host_id']) == ('fw-01', '192.0.2.7', '')
    assert part('alert_view').flat({'composite_id': 'x', 'source_hosts': []})['hostname'] == ''


# ---- scripts on hosts

UPDATER_FILE = 'C:\\Users\\bob.brooks\\AppData\\Local\\Temp\\updater.exe'


def test_output_that_arrives_bit_by_bit_is_not_repeated(run):
    got = run('run_script', hosts='wks-bbrooks, srv-web01', script='line one\nline two')
    assert got['all_finished'] and got['finished'] == 2
    for r in got['results']:
        assert r['stdout'].count('The mock does not run scripts') == 1 and 'FSR-EXIT' not in r['stdout']
    assert {r['hostname']: r['exit_code'] for r in got['results']} == {'wks-bbrooks': None, 'srv-web01': 0}


def test_a_script_on_hosts_that_cannot_run_it(run):
    got = run('run_script', hosts='wks-bbrooks, srv-web01, wks-cchen', script='dir', platform='Windows')
    assert [r['state'] for r in got['results']] == ['finished', 'failed', 'offline'] and not got['all_finished']
    assert 'for Windows' in got['results'][1]['stderr']
    assert run('run_script', hosts='wks-cchen', script='dir', queue_offline=True)['queued'] == 1
    with pytest.raises(Error, match='Script is required'):
        run('run_script', hosts='wks-bbrooks', script=' ')
    with pytest.raises(Error, match='backticks'):
        run('run_script', hosts='wks-bbrooks', script='```')


def test_a_host_is_looked_over_cleaned_up_and_clean(run):
    seen = run('triage_host', host='wks-bbrooks')
    assert seen['worst'] == 'Critical' and seen['outside_addresses'] == ['203.0.113.45'] and len(seen['processes']) == 2
    assert [c['action'] for c in seen['clean_up']] == ['Remove Run Key', 'Remove Scheduled Task', 'Stop Process', 'Remove File', 'Remove File']
    wrong = run('clean_up_host', host='wks-bbrooks', action='Stop Process', target='7716', check='svchost.exe')
    assert not wrong['done'] and wrong['steps'][0]['result'] == 'refused'
    for c in seen['clean_up']:
        assert run('clean_up_host', host='wks-bbrooks', action=c['action'], target=c['target'], check=c['check'])['done'], c
    after = run('triage_host', host='wks-bbrooks')
    assert after['findings'] == [] and after['worst'] == '' and len(after['persistence']) == 1
    assert run('clean_up_host', host='wks-bbrooks', action='Stop Process', target='7716')['done']  # it is gone, as wanted


def test_what_is_removed_comes_back_as_a_copy(run):
    key = next(c for c in run('triage_host', host='wks-bbrooks')['clean_up'] if c['action'] == 'Remove Run Key')
    got = run('clean_up_host', host='wks-bbrooks', action=key['action'], target=key['target'], check=key['check'])
    assert UPDATER_FILE in got['backup'][0]['content']


def test_a_file_is_found_live(run):
    got = run('find_on_hosts', hosts='wks-bbrooks, srv-files01, wks-cchen, mac-design01', value='updater.*')
    assert got['looked_for'] == 'name' and got['found_on'] == ['wks-bbrooks'] and got['not_searched'] == ['wks-cchen', 'mac-design01']
    file = got['hosts'][0]['files'][0]
    assert got['hosts'][0]['processes'][0]['pid'] == '7716'
    assert run('find_on_hosts', hosts='wks-bbrooks', value=file['sha256'].upper())['looked_for'] == 'sha256'
    assert run('find_on_hosts', hosts='wks-bbrooks', value=UPDATER_FILE)['looked_for'] == 'path'


@pytest.mark.parametrize('given,says', [
    ({'action': 'Remove File', 'target': UPDATER_FILE}, 'needs the SHA256'), ({'action': 'Stop Process', 'target': 'updater.exe'}, 'process ID'),
    ({'action': 'Remove Cron Line', 'target': '/etc/crontab', 'check': 'x'}, 'does not exist on Windows'), ({'action': 'Remove Run Key', 'target': 'Updater'}, 'registry key'),
    ({'action': 'Format', 'target': 'C'}, 'must be one of')])
def test_clean_up_refuses_what_is_not_clear(run, given, says):
    with pytest.raises(Error, match=says):
        run('clean_up_host', host='wks-bbrooks', **given)


def test_a_local_user_is_locked_and_unlocked(run):
    assert run('clean_up_host', host='wks-bbrooks', action='Disable Local User', target='helpdesk')['steps'][0]['result'] == 'locked'
    assert run('clean_up_host', host='wks-bbrooks', action='Enable Local User', target='helpdesk')['steps'][0]['result'] == 'unlocked'
    assert not run('clean_up_host', host='wks-bbrooks', action='Disable Local User', target='nobody')['done']


ON_CALL = 'Notify the on-call team'


def test_a_workflow_is_started_and_its_output_comes_back(run, config):
    flows = {f['name']: f for f in run('list_workflows')['workflows']}
    assert flows[ON_CALL]['on_demand'] and flows[ON_CALL]['required_inputs'] == ['message'] and flows[ON_CALL]['inputs'] == ['host_name', 'message']
    assert run('list_workflows', name='*critical*')['workflows'][0]['on_demand'] is False
    assert run('list_workflows', name=ON_CALL)['total'] == 1
    choice = '%s (%s)' % (ON_CALL, flows[ON_CALL]['id'])
    assert choice in part('connector').CrowdStrikeFalconV2().execute(config, 'get_workflow_options', {})
    got = run('start_workflow', workflow=choice, inputs={'message': 'hello'}, source_url='https://fortisoar.example.com/alert', key='k1')
    assert got['succeeded'] and got['output'] == {'notified': '2'} and got['run']['trigger']['source_event_url'] == 'https://fortisoar.example.com/alert'
    assert run('start_workflow', workflow=ON_CALL, inputs='{"message": "hello"}', key='k1')['execution_id'] == got['execution_id']
    assert run('get_workflow_run', execution_id=got['execution_id'])['finished']


@pytest.mark.parametrize('workflow,inputs,says', [
    (ON_CALL, {}, 'needs these inputs: message'), (ON_CALL, '[1]', 'must be a JSON object'), ('Old weekly report', {}, 'switched off'),
    ('New critical detection to chat', {}, 'starts by itself'), ('nothing like it', {}, 'No workflow'), ('', {}, 'is required')])
def test_a_workflow_that_cannot_be_started(run, workflow, inputs, says):
    before = run('list_workflow_runs')['total']
    with pytest.raises(Error, match=says):
        run('start_workflow', workflow=workflow, inputs=inputs)
    assert run('list_workflow_runs')['total'] == before


def test_a_failed_run_is_found_and_retried(run):
    failed = run('start_workflow', workflow='Create a change request', inputs={'title': 'x'})
    assert not failed['succeeded'] and failed['can_retry'] and failed['failed_actions'] == ['Create request'] and 'did not answer' in failed['message']
    seen = run('list_workflow_runs', status='Failed', started_after='1h')
    assert [r['execution_id'] for r in seen['runs']] == [failed['execution_id']] and seen['failed'] == 1
    assert run('update_workflow_run', execution_id=failed['execution_id'], action='Retry')['succeeded']
    assert run('list_workflow_runs', workflow='Create a change request', status='Failed')['total'] == 0
    with pytest.raises(Error):
        run('update_workflow_run', execution_id=failed['execution_id'], action='Cancel')


def test_a_workflow_is_switched_off_and_on(run):
    got = run('update_workflow', workflow='New critical detection to chat', action='Disable')
    assert got['was_enabled'] and got['workflow']['enabled'] is False
    assert run('update_workflow', workflow='New critical detection to chat', action='Enable')['workflow']['enabled']


def test_a_run_that_falcon_does_not_show_yet(monkeypatch):
    ops = part('operations')
    err = ops.FalconError('not found')
    err.status = 404
    falcon = type('F', (), {'call': lambda *a, **k: (_ for _ in ()).throw(err)})()
    assert ops._run(falcon, 'x', True) == {'execution_id': 'x', 'status': 'In progress', 'finished': False}
    with pytest.raises(ops.FalconError):
        ops._run(falcon, 'x')
