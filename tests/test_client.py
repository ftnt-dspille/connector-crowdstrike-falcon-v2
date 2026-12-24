"""What Falcon does on a bad day, answered by a stand-in for the HTTP library. Needs no server."""
import json
import re

import pytest
import requests
from conftest import ROOT, part

client, values = part('client'), part('values')
CONFIG = {'cloud': 'https://api.us-2.crowdstrike.com', 'client_id': 'id', 'client_secret': 'top-secret'}


@pytest.fixture
def falcon(monkeypatch):
    """Answers one after another: (status, body, headers). The token is always given out."""
    todo, sent, slept = [], [], []

    def request(method, url, **more):
        sent.append((method, url, more))
        status, body, headers = (201, {'access_token': 'token-%d' % len(sent), 'expires_in': 1799}, {}) if url.endswith('/oauth2/token') else todo.pop(0)
        answer = requests.Response()
        answer.status_code, answer._content = status, body if isinstance(body, bytes) else json.dumps(body).encode()
        answer.headers.update(headers)
        return answer
    monkeypatch.setattr(client.requests, 'request', request)
    monkeypatch.setattr(client.time, 'sleep', slept.append)
    one = client.Falcon(CONFIG)
    one.todo, one.sent, one.slept = todo, sent, slept
    return one


def refused(message, code=400):
    return {'errors': [{'code': code, 'message': message}], 'resources': []}


OK = {'resources': [1], 'errors': []}


def test_one_token_serves_many_calls(falcon):
    falcon.todo += [(200, OK, {})] * 2
    falcon.call('GET', '/a')
    client.Falcon(CONFIG).call('GET', '/a')
    assert [u for _, u, _ in falcon.sent].count('https://api.us-2.crowdstrike.com/oauth2/token') == 1


def test_a_revoked_token_is_replaced_once(falcon):
    falcon.todo += [(401, refused('expired', 401), {}), (200, OK, {})]
    assert falcon.call('GET', '/a') == OK
    falcon.todo += [(401, refused('expired', 401), {})] * 2
    with pytest.raises(client.FalconError, match='HTTP 401'):
        falcon.call('GET', '/a')


def test_rate_limit_waits_as_long_as_falcon_says(falcon, monkeypatch):
    monkeypatch.setattr(client.time, 'time', lambda: 1000.0)
    falcon.todo += [(429, {}, {'X-Ratelimit-Retryafter': '1007'}), (200, OK, {})]
    falcon.call('POST', '/a', body={})
    assert falcon.slept == [7]
    falcon.todo += [(429, {}, {'X-Ratelimit-Retryafter': '9000'})]
    with pytest.raises(client.FalconError, match='limiting requests'):
        falcon.call('GET', '/a')


def test_a_change_is_not_repeated_after_a_server_error(falcon):
    falcon.todo += [(503, {}, {}), (200, OK, {})]
    assert falcon.call('GET', '/a') == OK
    falcon.todo += [(503, {}, {})]
    with pytest.raises(client.FalconError, match='HTTP 503'):
        falcon.call('POST', '/contain', body={})
    assert falcon.todo == []


def test_a_missing_scope_is_named(falcon):
    falcon.todo += [(403, refused('access denied, authorization failed', 403), {})]
    with pytest.raises(client.FalconError, match='lacks a scope: Hosts: WRITE'):
        falcon.call('POST', '/a', scope='Hosts: WRITE')


def test_errors_with_no_result_are_failures_whatever_the_status(falcon):
    falcon.todo += [(200, refused('nothing was done'), {})]
    with pytest.raises(client.FalconError, match='nothing was done'):
        falcon.call('PATCH', '/a')
    both = {'resources': [1], 'errors': [{'code': 404, 'message': 'x'}]}
    falcon.todo += [(200, both, {}), (404, both, {}), (204, b'', {}), (200, b'<html>', {})]
    assert falcon.call('GET', '/a') == falcon.call('GET', '/a') == both
    assert falcon.call('DELETE', '/a') == {'resources': [], 'errors': []}
    with pytest.raises(client.ConnectorError, match='did not answer'):
        falcon.call('GET', '/a')


def test_secrets_stay_out_of_logs_and_errors(falcon, caplog):
    caplog.set_level('DEBUG')
    falcon.todo += [(400, refused('bad'), {})]
    with pytest.raises(client.FalconError) as err:
        falcon.call('GET', '/a', {'filter': 'private'})
    assert not re.search('top-secret|token-|private', caplog.text + str(err.value))


def test_the_cloud_or_a_custom_url():
    assert client.base_url({'cloud': 'https://api.eu-1.crowdstrike.com', 'base_url': 'ignored'}) == 'https://api.eu-1.crowdstrike.com'
    assert client.base_url({'cloud': 'Custom URL', 'base_url': 'falcon.example.com/'}) == 'https://falcon.example.com'
    with pytest.raises(client.ConnectorError):
        client.base_url({'cloud': 'Custom URL'})


def test_filters_cannot_be_broken_out_of():
    assert values.equals('hostname', "x'+status:'new") == "hostname:'x\\'+status:\\'new'" or values.equals('hostname', ["x'+status:'new"]) == "hostname:'x\\'+status:\\'new'"
    assert values.equals('a', ['x\\', 'y']) == "a:['x\\\\','y']"
    assert values.all_of("a:'1'", "b:'x,y'", "c:1,d:2", '') == "a:'1'+b:'x,y'+(c:1,d:2)"
    assert values.like('h', 'wks-*') == "h:*'wks-*'" and values.like('h', 'wks') == "h:'wks'"


def test_times_and_indicators():
    assert values.moment('1700000000', 'T') == values.moment('1700000000000', 'T') == '2023-11-14T22:13:20Z'
    assert values.moment('2026-01-02T03:04:05.678+01:00', 'T') == '2026-01-02T02:04:05Z' and values.epoch('2023-11-14T22:13:20.123456789Z') == 1700000000
    with pytest.raises(client.ConnectorError):
        values.moment('soon', 'T')
    assert [values.indicator_type(v) for v in ('A' * 64, 'b' * 32, '10.0.0.1', '2001:db8::1', 'a-b.example.com')] == ['sha256', 'md5', 'ipv4', 'ipv6', 'domain']


def test_the_definition_and_the_code_agree():
    info = json.loads((ROOT / 'crowdstrike-falcon-v2/info.json').read_text())
    assert {o['operation'] for o in info['operations']} == set(part('operations').OPERATIONS)
    text = (ROOT / 'crowdstrike-falcon-v2/release_notes.md').read_text() + (ROOT / 'README.md').read_text()
    assert info['version'] in text
    for path in (ROOT / 'crowdstrike-falcon-v2').rglob('*'):
        if path.suffix in ('.py', '.json', '.md', '.yaml'):
            path.read_text(encoding='ascii')
