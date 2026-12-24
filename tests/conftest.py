"""The connector runs against mockpack's CrowdStrike pack, a stateful Falcon over real HTTP.

Set MOCKPACK_CROWDSTRIKE_PACK to the folder of that pack (packs/crowdstrike-falcon in the mockpack repository) with mockpack installed.
Without it only the tests that need no server run. No FortiSOAR is needed: tests/stubs stands in for its SDK."""
import importlib
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / 'tests/stubs')]


def part(name):
    return importlib.import_module('crowdstrike-falcon-v2.' + name)


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    part('client')._tokens.clear()
    monkeypatch.setattr(part('operations'), 'PAUSE', 0.02)


@pytest.fixture(scope='session')
def pack():
    path = os.environ.get('MOCKPACK_CROWDSTRIKE_PACK')
    if not path:
        pytest.skip('MOCKPACK_CROWDSTRIKE_PACK is not set')
    return path


@pytest.fixture
def server(pack, monkeypatch):
    from mockpack.server.testing import serve_in_thread
    monkeypatch.setattr('mockpack.extensions.crowdstrike.SETTLE_SECONDS', 0)
    with serve_in_thread([pack]) as base:
        yield base + '/crowdstrike-falcon'


@pytest.fixture
def config(server):
    return {'cloud': 'Custom URL', 'base_url': server, 'client_id': 'demo', 'client_secret': 'not-a-secret', 'verify_ssl': True}


@pytest.fixture
def run(config):
    connector = part('connector').CrowdStrikeFalconV2()
    return lambda operation, **params: connector.execute(config, operation, params)
