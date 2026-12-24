"""Reads from a real Falcon tenant and changes nothing there. Skipped unless CS_CLIENT_ID and CS_CLIENT_SECRET are set, with CS_BASE_URL for the cloud.

An operation whose scope the API client lacks is reported as skipped, with the name of the scope."""
import os

import pytest
from conftest import part

MODELS = part('typed.falcon').OPERATION_MODELS
pytestmark = pytest.mark.skipif(not (os.environ.get('CS_CLIENT_ID') and os.environ.get('CS_CLIENT_SECRET')), reason='CS_CLIENT_ID and CS_CLIENT_SECRET are not set')
READS = [('search_alerts', {'limit': 5}), ('fetch_alerts', {'since': '7d', 'max_alerts': 5}), ('search_hosts', {'limit': 5}), ('list_host_groups', {'limit': 5}),
         ('search_indicators', {'limit': 5}), ('list_response_files', {'kind': 'Custom Scripts'}), ('search_quarantined_files', {'limit': 5}),
         ('search_vulnerabilities', {'filter': "status:'open'", 'limit': 5}), ('search_cases', {'limit': 5}), ('list_users', {'limit': 5}),
         ('search_events', {'query': '* | head(5)', 'view': 'All', 'start': '1h', 'limit': 5}), ('call_api', {'method': 'GET', 'path': '/devices/queries/devices/v1', 'query': {'limit': 1}})]


@pytest.fixture
def live():
    config = {'cloud': 'Custom URL', 'base_url': os.environ.get('CS_BASE_URL') or 'https://api.crowdstrike.com', 'client_id': os.environ['CS_CLIENT_ID'],
              'client_secret': os.environ['CS_CLIENT_SECRET'], 'verify_ssl': True}
    connector = part('connector').CrowdStrikeFalconV2()

    def go(operation, **params):
        try:
            answer = connector.execute(config, operation, params)
        except part('client').ConnectorError as error:
            if 'lacks a scope' in str(error):
                pytest.skip(str(error)[:200])
            raise
        MODELS[operation].model_validate(answer)
        return answer
    return go


@pytest.mark.parametrize('operation, params', READS, ids=[name for name, _ in READS])
def test_reads(live, operation, params):
    live(operation, **params)


def test_one_host_in_detail(live):
    hosts = live('search_hosts', limit=1)['hosts']
    if not hosts:
        pytest.skip('the tenant has no hosts')
    host = hosts[0]['device_id']
    assert live('get_host', host=host)['host']['device_id'] == host
    live('get_host_history', hosts=host, kind='Logins', limit=5)


def test_one_alert_in_detail(live):
    alerts = live('search_alerts', limit=1)['alerts']
    if not alerts:
        pytest.skip('the tenant has no alerts')
    assert live('get_alerts', alert_ids=alerts[0]['composite_id'])['alerts']
