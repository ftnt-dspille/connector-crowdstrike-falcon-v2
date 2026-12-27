"""One function per operation. Lists come back under a name (alerts, hosts, ...) with `total`, the number that match in Falcon.
Ids that do not exist are listed in `errors`; when none exists, the operation fails with Falcon's text."""
import json
import re
import time

from connectors.core.connector import ConnectorError, get_logger

from . import remote, soar
from .alert_view import flat
from .client import Falcon, FalconError
from .values import (HOST_ID, SEVERITY, UUID, all_of, blank, epoch, equals, indicator_type, like, many, moment, number, picked, since, text, yes)

logger = get_logger('crowdstrike-falcon-v2')

STATUS = {'New': 'new', 'In Progress': 'in_progress', 'Reopened': 'reopened', 'Closed': 'closed'}
PAUSE = 2  # seconds between two looks at something that is not finished
OFFLINE = 40407


def _choice(value, choices, name, default=None):
    """A choice as shown, or Falcon's own word for it."""
    if blank(value):
        return default
    for shown, sent in choices.items():
        if str(value).strip().lower() in (shown.lower(), str(sent).lower()):
            return sent
    raise ConnectorError('%s must be one of: %s.' % (name, ', '.join(choices)))


def _errors(body):
    return [{'code': e.get('code'), 'message': e.get('message'), 'id': e.get('id') or ''} for e in body.get('errors') or []]


def _total(body, rows):
    total = ((body.get('meta') or {}).get('pagination') or {}).get('total')
    return total if isinstance(total, int) else len(rows)


def _wait(look, done, seconds):
    """Look until `done` or until the time is over. The last thing seen."""
    end = time.time() + seconds
    seen = look()
    while not done(seen) and time.time() < end:
        time.sleep(min(PAUSE, max(end - time.time(), 0.05)))
        seen = look()
    return seen


def _page(params, most):
    return number(params.get('limit'), 'Limit', 100, 1, most), number(params.get('offset'), 'Offset', 0, 0)


# ---- names to ids

def _host_id(falcon, value):
    """The id of a host given by id, hostname or IP address. Refuses a name that fits more than one host."""
    value = picked(value)
    if not value:
        raise ConnectorError('Host is required.')
    if HOST_ID.match(value.lower()):
        return value.lower()
    where = 'local_ip:%s,external_ip:%s' % (("'%s'" % value,) * 2) if re.match(r'^[\d.]+$|^[0-9a-f:]*:[0-9a-f:]+$', value, re.I) \
        else equals('hostname', [value])
    found = falcon.call('GET', '/devices/queries/devices/v1', {'filter': where, 'limit': 5, 'sort': 'last_seen.desc'},
                        scope='Hosts: READ').get('resources') or []
    if len(found) != 1:
        raise ConnectorError('No host has the ID, name or address "%s".' % value if not found else
                             '%d or more hosts have the name or address "%s": %s. Use the host ID.' % (len(found), value, ', '.join(found)))
    return found[0]


def _host_ids(falcon, params, most):
    return list(dict.fromkeys(_host_id(falcon, h) for h in many(params.get('hosts'), 'Hosts', True, most)))


def _user_id(falcon, value):
    value = picked(value)
    if UUID.match(value):
        return value.lower()
    found = falcon.call('GET', '/user-management/queries/users/v1', {'filter': equals('uid', [value]), 'limit': 2},
                        scope='User management: READ').get('resources') or []
    if not found:
        raise ConnectorError('No Falcon user has the email address "%s".' % value)
    return found[0]


def _group_ids(falcon, values):
    out = []
    for value in values:
        value = picked(value)
        if not HOST_ID.match(value.lower()):
            found = falcon.call('GET', '/devices/queries/host-groups/v1', {'filter': equals('name', [value.lower()]), 'limit': 2},
                                scope='Host groups: READ').get('resources') or []
            if len(found) != 1:
                raise ConnectorError('%s host group is called "%s".' % ('No' if not found else 'More than one', value))
            value = found[0]
        out.append(value.lower())
    return out


# ---- alerts

def _alerts(falcon, ids):
    if not ids:
        return [], []
    body = falcon.call('POST', '/alerts/entities/alerts/v2', body={'composite_ids': ids}, scope='Alerts: READ', safe=True)
    rows = {a.get('composite_id'): a for a in body.get('resources') or []}
    return [rows[i] for i in ids if i in rows], _errors(body)


def search_alerts(config, params):
    falcon = Falcon(config)
    limit, offset = _page(params, 1000)
    severity = _choice(params.get('minimum_severity'), SEVERITY, 'Minimum Severity')
    status = [_choice(s, STATUS, 'Status') for s in many(params.get('status'))]
    where = all_of(equals('status', status), 'severity:>=%d' % severity if severity else '',
                   like('device.hostname', params.get('hostname')), like('tactic', params.get('tactic')), like('technique', params.get('technique')),
                   equals('product', params.get('product')), equals('assigned_to_uid', picked(params.get('assigned_to'))),
                   since('created_timestamp', params.get('created_after'), 'Created After'),
                   since('created_timestamp', params.get('created_before'), 'Created Before', '<'), params.get('filter'))
    body = falcon.call('GET', '/alerts/queries/alerts/v2', {
        'filter': where, 'q': params.get('query'), 'sort': params.get('sort') or 'created_timestamp|desc', 'limit': limit, 'offset': offset,
        'include_hidden': 'true' if yes(params.get('include_hidden')) else 'false'}, scope='Alerts: READ')
    ids = body.get('resources') or []
    rows, errors = _alerts(falcon, ids)
    return {'alerts': rows, 'total': _total(body, ids), 'filter': where, 'errors': errors}


def get_alerts(config, params):
    rows, errors = _alerts(Falcon(config), many(params.get('alert_ids'), 'Alert IDs', True, 1000))
    return {'alerts': rows, 'total': len(rows), 'errors': errors}


def update_alerts(config, params):
    falcon = Falcon(config)
    ids = many(params.get('alert_ids'), 'Alert IDs', True, 1000)
    status, assign = _choice(params.get('status'), STATUS, 'Status'), str(params.get('assigned_to') or '').strip()
    if assign and yes(params.get('unassign')):
        raise ConnectorError('Give Assign To or Unassign, not both.')
    actions = [('update_status', status)] if status else []
    if assign:
        who = picked(assign)
        actions.append(('assign_to_uuid', who) if UUID.match(who) else ('assign_to_user_id', who))
    elif yes(params.get('unassign')):
        actions.append(('unassign', ''))
    actions += [('add_tag', t) for t in many(params.get('add_tags'))] + [('remove_tag', t) for t in many(params.get('remove_tags'))]
    if not blank(params.get('comment')):
        actions.append(('append_comment', str(params['comment'])))
    shown = _choice(params.get('visibility'), {'Show': 'true', 'Hide': 'false'}, 'Visibility')
    if shown:
        actions.append(('show_in_ui', shown))
    if not actions:
        raise ConnectorError('Nothing to change: give a status, a user, a tag, a comment or a visibility.')
    body = falcon.call('PATCH', '/alerts/entities/alerts/v3', scope='Alerts: WRITE', body={
        'composite_ids': ids, 'action_parameters': [{'name': n, 'value': v} for n, v in actions]})
    changed = ((body.get('meta') or {}).get('writes') or {}).get('resources_affected')
    return {'updated': changed if isinstance(changed, int) else len(ids), 'alert_ids': ids, 'changes': [n for n, _ in actions], 'errors': _errors(body)}


def fetch_alerts(config, params):
    """For Data Ingestion: every alert changed or created since a time, oldest first, across all pages."""
    falcon = Falcon(config)
    most = number(params.get('max_alerts'), 'Maximum Alerts', 1000, 1, 10000)
    field = _choice(params.get('time_field'), {'Created': 'created_timestamp', 'Updated': 'updated_timestamp'}, 'Time Field', 'created_timestamp')
    severity = _choice(params.get('minimum_severity'), SEVERITY, 'Minimum Severity')
    where = all_of(since(field, params.get('since') or '24h', 'Since'), 'severity:>=%d' % severity if severity else '',
                   equals('product', params.get('product')), params.get('filter'))
    rows, after, more = [], None, False
    while True:
        ask = {'filter': where, 'sort': field + '|asc', 'limit': min(1000, most - len(rows))}
        if after:
            ask['after'] = after
        body = falcon.call('POST', '/alerts/combined/alerts/v1', body=ask, scope='Alerts: READ', safe=True)
        page = body.get('resources') or []
        rows += page
        after = ((body.get('meta') or {}).get('pagination') or {}).get('after')
        more = bool(after and page)
        if not more or len(rows) >= most:
            break
    return {'alerts': [flat(a) for a in rows], 'count': len(rows), 'more': more, 'filter': where}


# ---- hosts

def search_hosts(config, params):
    falcon = Falcon(config)
    limit, _ = _page(params, 5000)
    groups = _group_ids(falcon, many(params.get('host_group')))
    address = str(params.get('ip_address') or '').strip()
    where = all_of(like('hostname', params.get('hostname')), all_of("local_ip:'%s',external_ip:'%s'" % (address, address)) if address else '',
                   equals('platform_name', params.get('platform')), equals('status', _choice(params.get('containment'), CONTAINMENT, 'Containment')),
                   like('last_login_user', params.get('last_login_user')), equals('groups', groups), equals('tags', params.get('tags')),
                   since('last_seen', params.get('last_seen_after'), 'Last Seen After'),
                   since('last_seen', params.get('last_seen_before'), 'Last Seen Before', '<'), params.get('filter'))
    body = falcon.call('GET', '/devices/combined/devices/v1', {'filter': where, 'limit': limit, 'offset': params.get('next'),
                                                               'sort': params.get('sort') or 'last_seen.desc'}, scope='Hosts: READ')
    rows = body.get('resources') or []
    return {'hosts': rows, 'total': _total(body, rows), 'next': ((body.get('meta') or {}).get('pagination') or {}).get('next') or '', 'filter': where}


CONTAINMENT = {'Normal': 'normal', 'Containment Pending': 'containment_pending', 'Contained': 'contained', 'Lift Pending': 'lift_containment_pending'}


def _hosts(falcon, ids):
    return falcon.call('POST', '/devices/entities/devices/v2', body={'ids': ids}, scope='Hosts: READ', safe=True)


def get_host(config, params):
    falcon = Falcon(config)
    found = _host_id(falcon, params.get('host'))
    host = _hosts(falcon, [found])['resources'][0]
    state = (falcon.call('GET', '/devices/entities/online-state/v1', {'ids': found}, scope='Hosts: READ').get('resources') or [{}])[0]
    return {'host': host, 'online_state': state.get('state') or 'unknown'}


def get_host_history(config, params):
    falcon = Falcon(config)
    ids = _host_ids(falcon, params, 10)
    kind = _choice(params.get('kind'), {'Logins': 'logins', 'Network Addresses': 'addresses'}, 'History Of', 'logins')
    if kind == 'logins':
        body = falcon.call('POST', '/devices/combined/devices/login-history/v2', {
            'limit': number(params.get('limit'), 'Limit', 100, 1, 100), 'from': moment(params.get('from'), 'From'),
            'to': moment(params.get('to'), 'To')}, {'ids': ids}, scope='Hosts: READ', safe=True)
    else:
        body = falcon.call('POST', '/devices/combined/devices/network-address-history/v1', body={'ids': ids}, scope='Hosts: READ', safe=True)
    return {'kind': kind, 'hosts': body.get('resources') or [], 'errors': _errors(body)}


def _containment(config, params, action, goal, pending):
    falcon = Falcon(config)
    ids = _host_ids(falcon, params, 100)
    before = {h['device_id']: h.get('status') for h in _hosts(falcon, ids).get('resources') or []}
    missing = [i for i in ids if i not in before]
    if missing:
        raise ConnectorError('No host has the ID %s. Nothing was changed.' % ', '.join(missing))
    todo = [i for i in ids if before[i] not in (goal, pending)]
    if todo:
        falcon.call('POST', '/devices/entities/devices-actions/v2', {'action_name': action}, {'ids': todo}, scope='Hosts: WRITE')
    seconds = number(params.get('wait_seconds'), 'Wait', 60, 0, 600)
    rows = _wait(lambda: _hosts(falcon, ids).get('resources') or [], lambda r: all(h.get('status') == goal for h in r), seconds)
    hosts = [{'device_id': h['device_id'], 'hostname': h.get('hostname'), 'status_before': before[h['device_id']], 'status': h.get('status')} for h in rows]
    return {'hosts': hosts, 'requested': len(todo), 'finished': all(h['status'] == goal for h in hosts)}


def contain_hosts(config, params):
    return _containment(config, params, 'contain', 'contained', 'containment_pending')


def lift_containment(config, params):
    return _containment(config, params, 'lift_containment', 'normal', 'lift_containment_pending')


def update_host_tags(config, params):
    falcon = Falcon(config)
    ids = _host_ids(falcon, params, 1000)
    action = _choice(params.get('action'), {'Add': 'add', 'Remove': 'remove'}, 'Action', 'add')
    prefix = 'FalconGroupingTags/'
    tags = [t if t.startswith(prefix) else prefix + t for t in many(params.get('tags'), 'Tags', True)]
    body = falcon.call('PATCH', '/devices/entities/devices/tags/v1', body={'action': action, 'device_ids': ids, 'tags': tags}, scope='Hosts: WRITE')
    return {'action': action, 'tags': tags, 'hosts': body.get('resources') or [], 'errors': _errors(body)}


def list_host_groups(config, params):
    limit, offset = _page(params, 500)
    where = all_of(like('name', str(params.get('name') or '').lower()), params.get('filter'))
    body = Falcon(config).call('GET', '/devices/combined/host-groups/v1', {'filter': where, 'limit': limit, 'offset': offset, 'sort': 'name.asc'},
                               scope='Host groups: READ')
    rows = body.get('resources') or []
    return {'host_groups': rows, 'total': _total(body, rows)}


def update_host_group(config, params):
    falcon = Falcon(config)
    group = _group_ids(falcon, [text(params, 'host_group', 'Host Group')])[0]
    ids = _host_ids(falcon, params, 500)
    action = _choice(params.get('action'), {'Add': 'add-hosts', 'Remove': 'remove-hosts'}, 'Action', 'add-hosts')
    body = falcon.call('POST', '/devices/entities/host-group-actions/v1', {'action_name': action}, {
        'ids': [group], 'action_parameters': [{'name': 'filter', 'value': '(device_id:[%s])' % ','.join("'%s'" % i for i in ids)}]},
        scope='Host groups: WRITE')
    return {'host_group': (body.get('resources') or [{}])[0], 'action': action, 'host_ids': ids}


# ---- indicators

IOC_ACTIONS = {'Detect Only': 'detect', 'Block': 'prevent', 'Block, Hide Detection': 'prevent_no_ui', 'Allow': 'allow', 'No Action': 'no_action'}
IOC_SEVERITY = {s: s.lower() for s in SEVERITY}


def search_indicators(config, params):
    limit, offset = _page(params, 2000)
    where = all_of(equals('type', params.get('type')), equals('value', [v.lower() for v in many(params.get('values'))]),
                   equals('action', _choice(params.get('action'), IOC_ACTIONS, 'Action')), equals('severity', _choice(params.get('severity'), IOC_SEVERITY, 'Severity')),
                   equals('source', params.get('source')), equals('tags', params.get('tags')), params.get('filter'))
    body = Falcon(config).call('GET', '/iocs/combined/indicator/v1', {'filter': where, 'limit': limit, 'offset': offset,
                                                                       'sort': params.get('sort') or 'modified_on.desc'}, scope='IOC Management: READ')
    rows = body.get('resources') or []
    return {'indicators': rows, 'total': _total(body, rows), 'filter': where}


def _rule(falcon, params):
    """The parts of an indicator that create and update share. Only what is given."""
    out = {'action': _choice(params.get('action'), IOC_ACTIONS, 'Action'), 'severity': _choice(params.get('severity'), IOC_SEVERITY, 'Severity'),
           'platforms': [p.lower() for p in many(params.get('platforms'))], 'description': params.get('description'), 'source': params.get('source'),
           'tags': many(params.get('tags')), 'expiration': _expires(params.get('expiration'))}
    groups = many(params.get('host_groups'))
    if groups:
        out.update({'host_groups': _group_ids(falcon, groups), 'applied_globally': False})
    elif params.get('applies_to') == 'All Hosts':
        out['applied_globally'] = True
    return {k: v for k, v in out.items() if not blank(v)}


def _expires(value):
    """A date, or a number of days or hours from now such as 30d."""
    ahead = re.match(r'^\s*(\d+)\s*([dh])\s*$', str(value or ''), re.I)
    if ahead:
        return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + int(ahead.group(1)) * (86400 if ahead.group(2).lower() == 'd' else 3600)))
    return moment(value, 'Expiration')


def create_indicators(config, params):
    falcon = Falcon(config)
    values = many(params.get('values'), 'Values', True, 200)
    rule = _rule(falcon, dict(params, action=params.get('action') or 'Detect Only', platforms=params.get('platforms') or ['Windows', 'Mac', 'Linux']))
    if rule['action'] in ('prevent', 'detect', 'prevent_no_ui') and 'severity' not in rule:
        rule['severity'] = 'medium'
    if 'applied_globally' not in rule:
        rule['applied_globally'] = True
    rows = []
    for value in values:
        kind = indicator_type(value)
        if kind in ('domain', 'ipv4', 'ipv6') and rule['action'] in ('prevent', 'prevent_no_ui'):
            raise ConnectorError('CrowdStrike cannot block "%s": addresses and domains can only be detected. Use Detect Only. Nothing was created.' % value)
        rows.append(dict(rule, type=kind, value=value.lower()))
    body = falcon.call('POST', '/iocs/entities/indicators/v1', {'ignore_warnings': 'true' if yes(params.get('ignore_warnings')) else None},
                       {'comment': params.get('comment') or 'Created by FortiSOAR', 'indicators': rows}, scope='IOC Management: WRITE')
    made = body.get('resources') or []
    return {'indicators': made, 'created': len(made), 'errors': _errors(body)}


def _indicator_ids(falcon, params):
    """Indicators given by id, or by their value."""
    ids, values = many(params.get('indicator_ids')), many(params.get('values'))
    if values:
        body = falcon.call('GET', '/iocs/combined/indicator/v1', {'filter': equals('value', [v.lower() for v in values]), 'limit': 2000}, scope='IOC Management: READ')
        found = body.get('resources') or []
        missing = [v for v in values if v.lower() not in {str(f.get('value')).lower() for f in found}]
        if missing:
            raise ConnectorError('CrowdStrike has no indicator for %s. Nothing was changed.' % ', '.join(missing))
        ids += [f['id'] for f in found]
    if not ids:
        raise ConnectorError('Give Indicator IDs or Values.')
    return list(dict.fromkeys(ids))


def update_indicators(config, params):
    falcon = Falcon(config)
    rule = _rule(falcon, params)
    if not rule:
        raise ConnectorError('Nothing to change: give an action, a severity, an expiration or another field.')
    body = falcon.call('PATCH', '/iocs/entities/indicators/v1', body={
        'comment': params.get('comment') or 'Updated by FortiSOAR', 'indicators': [dict(rule, id=i) for i in _indicator_ids(falcon, params)]}, scope='IOC Management: WRITE')
    rows = body.get('resources') or []
    return {'indicators': rows, 'updated': len(rows), 'errors': _errors(body)}


def delete_indicators(config, params):
    falcon = Falcon(config)
    ids = _indicator_ids(falcon, params)
    body = falcon.call('DELETE', '/iocs/entities/indicators/v1', {'ids': ids, 'comment': params.get('comment') or 'Deleted by FortiSOAR'},
                       scope='IOC Management: WRITE')
    gone = body.get('resources') or ids
    return {'deleted': len(gone), 'indicator_ids': gone, 'errors': _errors(body)}


def _nothing_seen(send):
    """Falcon answers 404 when no host has seen the indicator. That is a result, not a failure."""
    try:
        return send()
    except FalconError as err:
        if err.status == 404:
            return {'resources': []}
        raise


def find_hosts_by_indicator(config, params):
    falcon = Falcon(config)
    value = text(params, 'value', 'Indicator').lower()
    kind, limit = indicator_type(value), number(params.get('limit'), 'Limit', 100, 1, 100)
    ask = {'type': kind, 'value': value}
    counts = _nothing_seen(lambda: falcon.call('GET', '/iocs/aggregates/indicators/device-count/v1', ask, scope='IOC Management: READ')).get('resources') or []
    count = (counts[0].get('device_count') or 0) if counts else 0
    ids = (_nothing_seen(lambda: falcon.call('GET', '/iocs/queries/indicators/devices/v1', dict(ask, limit=limit), scope='IOC Management: READ')).get('resources')
           or []) if count else []
    # Falcon remembers hosts that were removed since, and answers 404 when none of them is left.
    hosts = (_nothing_seen(lambda: _hosts(falcon, ids)).get('resources') or []) if ids else []
    return {'type': kind, 'value': value, 'host_count': count, 'host_ids': ids, 'hosts': hosts}


def get_processes(config, params):
    falcon = Falcon(config)
    ids = many(params.get('process_ids'), 'Process IDs', False, 100)
    if not ids:
        value = text(params, 'value', 'Process IDs, or Indicator and Host,').lower()
        found = _nothing_seen(lambda: falcon.call('GET', '/iocs/queries/indicators/processes/v1', {
            'type': indicator_type(value), 'value': value, 'device_id': _host_id(falcon, params.get('host')),
            'limit': number(params.get('limit'), 'Limit', 50, 1, 100)}, scope='IOC Management: READ'))
        ids = found.get('resources') or []
    if not ids:
        return {'processes': [], 'total': 0, 'errors': []}
    body = falcon.call('GET', '/processes/entities/processes/v1', {'ids': ids}, scope='IOCs (Indicators of Compromise): READ')
    rows = body.get('resources') or []
    return {'processes': rows, 'total': len(rows), 'errors': _errors(body)}


# ---- real time response

READ = {'cat', 'cd', 'clear', 'csrutil', 'env', 'eventlog', 'filehash', 'getsid', 'help', 'history', 'ifconfig', 'ipconfig', 'ls', 'mount',
        'netstat', 'ps', 'reg query', 'users'}
ADMIN = {'put', 'put-and-run', 'run', 'falconscript'}
LEVELS = {'Read': '/real-time-response/entities/command/v1', 'Active Responder': '/real-time-response/entities/active-responder-command/v1',
          'Administrator': '/real-time-response/entities/admin-command/v1'}
RTR = {'Read': 'Real time response: READ', 'Active Responder': 'Real time response: WRITE', 'Administrator': 'Real time response (admin): WRITE'}


def _level(command):
    """The lowest level that may run a command."""
    base = command.split()[0].lower()
    if base in READ or ' '.join(command.lower().split()[:2]) in READ:
        return 'Read'
    return 'Administrator' if base in ADMIN or (base == 'runscript' and '-raw' in command.lower()) else 'Active Responder'


def _open(falcon, host, queue):
    try:
        body = falcon.call('POST', '/real-time-response/entities/sessions/v1', body={'device_id': host, 'origin': 'FortiSOAR', 'queue_offline': queue},
                           scope=RTR['Read'])
    except FalconError as err:
        if err.code == OFFLINE:
            raise FalconError('The host is offline. Turn on Queue if Offline to run the command when it comes back.', err.status, err.code)
        raise
    return body['resources'][0]['session_id']


def _close(falcon, session):
    """Falcon ends an idle session by itself after 10 minutes, so a failure here is not worth losing a result."""
    try:
        falcon.call('DELETE', '/real-time-response/entities/sessions/v1', {'session_id': session}, scope=RTR['Read'])
        return True
    except ConnectorError as err:
        logger.warning('The real time response session was not closed: %s', err)
        return False


def _start(falcon, host, session, command, level):
    """Starts a command. A sensor that is just connecting again gets two more tries; Falcon has not passed the command on then."""
    for left in (2, 1, 0):
        try:
            return falcon.call('POST', LEVELS[level], scope=RTR[level], body={
                'device_id': host, 'session_id': session, 'base_command': command.split()[0], 'command_string': command})['resources'][0]
        except FalconError as err:
            if not left or 'sensor comms' not in str(err):
                raise
            time.sleep(PAUSE * 3)


def _result(falcon, request, level, seconds):
    """The output of a command. From part 0 Falcon returns everything so far, so each look replaces the one before."""
    seen = _wait(lambda: (falcon.call('GET', LEVELS[level], {'cloud_request_id': request, 'sequence_id': 0}, scope=RTR[level]).get('resources') or [{}])[0],
                 lambda r: r.get('complete'), seconds)
    return {'complete': bool(seen.get('complete')), 'stdout': seen.get('stdout') or '', 'stderr': seen.get('stderr') or ''}


def run_command(config, params):
    falcon = Falcon(config)
    host, command = _host_id(falcon, params.get('host')), text(params, 'command', 'Command')
    level = params.get('level')
    level = level if level in LEVELS else _level(command)
    queue, seconds = yes(params.get('queue_offline')), number(params.get('wait_seconds'), 'Wait', 60, 0, 600)
    session = _open(falcon, host, queue)
    queued = keep = False
    try:
        started = _start(falcon, host, session, command, level)
        queued = bool(started.get('queued_command_offline'))
        got = {'complete': False, 'stdout': '', 'stderr': ''} if queued else _result(falcon, started['cloud_request_id'], level, seconds)
        # A command that still runs, or waits for its host, needs its session.
        keep = queued or not got['complete'] or yes(params.get('keep_session'))
    finally:
        closed = False if keep else _close(falcon, session)
    return dict(got, host_id=host, command=command, level=level, cloud_request_id=started['cloud_request_id'], session_id=session,
                queued=queued, session_closed=closed, succeeded=got['complete'] and not got['stderr'])


def get_command_result(config, params):
    falcon = Falcon(config)
    level = params.get('level')
    if level not in LEVELS:
        raise ConnectorError('Level must be one of: %s. Run Command returns it.' % ', '.join(LEVELS))
    got = _result(falcon, text(params, 'cloud_request_id', 'Request ID'), level, number(params.get('wait_seconds'), 'Wait', 0, 0, 600))
    session = text(params, 'session_id', 'Session ID', False)
    closed = _close(falcon, session) if session and got['complete'] else False
    got['stdout'], code = remote.exit_code(got['stdout'])  # of Run Script on Hosts
    return dict(got, level=level, cloud_request_id=params['cloud_request_id'], session_closed=closed, exit_code=code,
                succeeded=got['complete'] and not code and (code == 0 or not got['stderr']))


def get_file(config, params):
    """Copies a file from a host into FortiSOAR. Falcon packs it as a 7z archive with the password "infected"."""
    falcon = Falcon(config)
    host, path = _host_id(falcon, params.get('host')), text(params, 'path', 'File Path')
    seconds = number(params.get('wait_seconds'), 'Wait', 120, 1, 1800)
    session = _open(falcon, host, False)
    try:
        started = _start(falcon, host, session, 'get "%s"' % path.strip('"'), 'Active Responder')
        got = _result(falcon, started['cloud_request_id'], 'Active Responder', seconds)
        if got['stderr']:
            raise ConnectorError('The host did not hand the file over: %s' % got['stderr'].strip())

        def look():
            rows = falcon.call('GET', '/real-time-response/entities/file/v2', {'session_id': session}, scope=RTR['Active Responder']).get('resources') or []
            return next((f for f in rows if f.get('cloud_request_id') == started['cloud_request_id']), {})
        file = _wait(look, lambda f: f.get('sha256') and f.get('complete') is not False, seconds)
        if not file.get('sha256') or file.get('complete') is False:
            raise ConnectorError('The upload of the file from the host was not finished after %d seconds. Raise Wait for a large file.' % seconds)
        name = re.split(r'[\\/]', path.strip('"'))[-1]
        content = falcon.call('GET', '/real-time-response/entities/extracted-file-contents/v1', {
            'session_id': session, 'sha256': file['sha256'], 'filename': name + '.7z'}, raw=True, scope=RTR['Active Responder'])
    finally:
        closed = _close(falcon, session)
    record = soar.save_file(name + '.7z', content, 'From host %s: %s. Password: infected' % (host, path))
    return {'host_id': host, 'path': path, 'sha256': file['sha256'], 'size': file.get('size'), 'archive_name': name + '.7z', 'archive_password': 'infected',
            'attachment': record, 'session_closed': closed}


def _on_hosts(falcon, ids, build, seconds, queue=False):
    """Runs a script on each host. `build` makes the command for a platform. One host that fails does not stop the others."""
    known = {h['device_id']: h for h in _hosts(falcon, ids).get('resources') or []}

    def one(host):
        seen = known.get(host) or {}
        out = {'host_id': host, 'hostname': seen.get('hostname') or '', 'platform': seen.get('platform_name') or '', 'state': 'failed', 'exit_code': None,
               'stdout': '', 'stderr': '', 'cloud_request_id': '', 'session_id': ''}
        session = None
        try:
            if not seen:
                raise ConnectorError('No host has the ID %s.' % host)
            session = _open(falcon, host, queue)
            started = _start(falcon, host, session, build(seen.get('platform_name')), 'Administrator')
            out.update(cloud_request_id=started['cloud_request_id'], session_id=session)
            if started.get('queued_command_offline'):
                session = None  # the command needs its session when the host is back
                return dict(out, state='queued')
            got = _result(falcon, started['cloud_request_id'], 'Administrator', seconds + 30)
            stdout, code = remote.exit_code(got['stdout'])
            state = 'finished' if got['complete'] and not code and (code == 0 or not got['stderr']) else 'failed' if got['complete'] else 'running'
            if state == 'running':
                session = None
            return dict(out, state=state, exit_code=code, stdout=stdout, stderr=got['stderr'])
        except (ConnectorError, ValueError) as err:
            return dict(out, state='offline' if getattr(err, 'code', 0) == OFFLINE else 'failed', stderr=str(err))
        finally:
            if session:
                _close(falcon, session)
    return remote.at_once(one, ids)


def run_script(config, params):
    falcon = Falcon(config)
    script, seconds = str(params.get('script') or '').replace('\r\n', '\n'), number(params.get('timeout_seconds'), 'Timeout', 60, 5, 600)
    if not script.strip():
        raise ConnectorError('Script is required.')
    given = params.get('arguments')
    arguments = [str(a) for a in given] if isinstance(given, list) else [a for a in str(given or '').splitlines() if a]
    if '```' in script + ''.join(arguments):
        raise ConnectorError('A script or argument must not have three backticks in a row: Falcon ends the script there.')
    only = _choice(params.get('platform'), {'Any': '', 'Windows': 'Windows', 'Linux': 'Linux', 'Mac': 'Mac'}, 'Script Is For', '')

    def build(platform):
        if only and platform != only:
            raise ConnectorError('Not run: the script is for %s, the host runs %s.' % (only, platform))
        return remote.command(script, arguments, platform, seconds)
    out = _on_hosts(falcon, _host_ids(falcon, params, 100), build, seconds, yes(params.get('queue_offline')))
    count = {s: sum(r['state'] == s for r in out) for s in ('finished', 'failed', 'offline', 'queued', 'running')}
    return dict(count, results=out, all_finished=count['finished'] == len(out))


def _bundled(falcon, ids, name, arguments, seconds, fields=None):
    def build(platform):
        if platform not in ('Windows', 'Linux'):
            raise ConnectorError('There is no %s script for %s hosts. Use Run Script on Hosts with your own.' % (name, platform))
        return remote.command(remote.bundled(name, platform), arguments(platform) if callable(arguments) else arguments, platform, seconds)
    out = _on_hosts(falcon, ids, build, seconds)
    for r in out:
        r['rows'], done = remote.rows(r.pop('stdout'), fields)
        if r['state'] == 'finished' and not done:
            r.update(state='failed', stderr=r['stderr'] or 'The script did not get to its end.')
    return out


def triage_host(config, params):
    falcon = Falcon(config)
    got = _bundled(falcon, [_host_id(falcon, params.get('host'))], 'triage', [str(number(params.get('days'), 'Days', 3, 1, 90))], 240)[0]
    if got['state'] != 'finished':
        raise ConnectorError('%s was not looked over (%s): %s' % (got['hostname'] or got['host_id'], got['state'], got['stderr'] or 'no answer in time'))
    found = got['rows']
    issues = remote.findings(found)
    return dict({k: got[k] for k in ('host_id', 'hostname', 'platform')}, system=(found.get('host') or [{}])[0], findings=issues, finding_count=len(issues),
                worst=issues[0]['severity'] if issues else '', clean_up=remote.clean_up(issues), outside_addresses=remote.outside_addresses(found), **{many_: found.get(one, []) for one, many_ in remote.KINDS.items()})


def find_on_hosts(config, params):
    falcon, value = Falcon(config), text(params, 'value', 'File or Process')
    ids, what, folders = _host_ids(falcon, params, 100), remote.what_is(value), many(params.get('folders'), 'Folders', False, 20)
    out = _bundled(falcon, ids, 'find', lambda platform: [what, value, (';' if platform == 'Windows' else ':').join(folders)], 300, remote.FOUND)
    hosts = [dict({k: r[k] for k in ('host_id', 'hostname', 'platform', 'state')}, error=r['stderr'] if r['state'] != 'finished' else '',
                  files=r['rows'].get('file', []), processes=r['rows'].get('process', []), found=bool(r['rows'])) for r in out]
    return {'looked_for': what, 'value': value, 'hosts': hosts, 'found_on': [h['hostname'] or h['host_id'] for h in hosts if h['found']],
            'not_searched': [h['hostname'] or h['host_id'] for h in hosts if h['state'] != 'finished']}


CLEAN_UP = {'Stop Process': 'kill', 'Remove File': 'file', 'Remove Service': 'service', 'Remove Cron Line': 'cron', 'Remove Scheduled Task': 'task', 'Remove Run Key': 'run_key',
            'Disable Local User': 'disable_user', 'Enable Local User': 'enable_user'}


def clean_up_host(config, params):
    falcon = Falcon(config)
    action, target, check = _choice(params.get('action'), CLEAN_UP, 'Action'), text(params, 'target', 'Target'), str(params.get('check') or '').strip()
    if not action:
        raise ConnectorError('Action is required.')
    if action == 'file' and remote.what_is(check) != 'sha256':
        raise ConnectorError('Remove File needs the SHA256 of the file, so that no other file is removed.')
    if action in ('cron', 'run_key') and not check:
        raise ConnectorError('Give the cron line to remove.' if action == 'cron' else 'Give the registry key that has the entry.')
    if action == 'kill' and not target.isdigit():
        raise ConnectorError('Stop Process needs a process ID.')
    wrong = {'cron': 'Windows', 'task': 'Linux', 'run_key': 'Linux'}.get(action)

    def arguments(platform):
        if platform == wrong:
            raise ConnectorError('%s does not exist on %s.' % (params['action'], platform))
        return [action, target, check]
    got = _bundled(falcon, [_host_id(falcon, params.get('host'))], 'remediate', arguments, 90)[0]
    steps = got['rows'].get('step', [])
    if got['state'] != 'finished' or not steps:
        raise ConnectorError('Nothing is known to have changed on %s (%s): %s' % (got['hostname'] or got['host_id'], got['state'], got['stderr'] or 'the script reported no step'))
    return dict({k: got[k] for k in ('host_id', 'hostname', 'platform')}, action=params['action'], target=target, steps=steps,
                done=not any(s['result'] in ('refused', 'failed') for s in steps), backup=remote.unpack(got['rows'].get('backup', [])))


def list_response_files(config, params):
    falcon = Falcon(config)
    kinds = {'Custom Scripts': 'scripts', 'Put Files': 'put-files', 'Falcon Scripts': 'falcon-scripts'}
    kind = _choice(params.get('kind'), kinds, 'Kind', 'scripts')
    limit, offset = _page(params, 100)
    body = falcon.call('GET', '/real-time-response/queries/%s/v1' % kind, {
        'filter': all_of(like('name', params.get('name')), params.get('filter')), 'limit': limit, 'offset': offset}, scope=RTR['Administrator'])
    ids = body.get('resources') or []
    rows = falcon.call('GET', '/real-time-response/entities/%s/v1' % kind, {'ids': ids}, scope=RTR['Administrator']).get('resources') or [] if ids else []
    return {'kind': kind, 'files': rows, 'total': _total(body, ids)}


def close_session(config, params):
    falcon, session = Falcon(config), text(params, 'session_id', 'Session ID')
    falcon.call('DELETE', '/real-time-response/entities/sessions/v1', {'session_id': session}, scope=RTR['Read'])
    return {'session_id': session, 'closed': True}


# ---- quarantine, scans, vulnerabilities

def search_quarantined_files(config, params):
    falcon = Falcon(config)
    limit, offset = _page(params, 500)
    where = all_of(equals('state', str(params.get('state') or '').lower()), equals('sha256', [v.lower() for v in many(params.get('sha256'))]),
                   like('hostname', params.get('hostname')), like('username', params.get('username')), params.get('filter'))
    body = falcon.call('GET', '/quarantine/queries/quarantined-files/v1', {'filter': where, 'limit': limit, 'offset': offset,
                                                                            'sort': params.get('sort') or 'date_updated|desc'}, scope='Quarantined Files: READ')
    ids = body.get('resources') or []
    rows = falcon.call('POST', '/quarantine/entities/quarantined-files/GET/v1', body={'ids': ids}, scope='Quarantined Files: READ',
                       safe=True).get('resources') or [] if ids else []
    return {'files': rows, 'total': _total(body, ids), 'filter': where}


def update_quarantined_files(config, params):
    ids = many(params.get('file_ids'), 'File IDs', True, 100)
    action = _choice(params.get('action'), {'Release': 'release', 'Quarantine Again': 'unrelease', 'Delete': 'delete'}, 'Action')
    if not action:
        raise ConnectorError('Action is required.')
    body = Falcon(config).call('PATCH', '/quarantine/entities/quarantined-files/v1', scope='Quarantined Files: WRITE', body={
        'ids': ids, 'action': action, 'comment': params.get('comment') or 'Changed by FortiSOAR'})
    return {'file_ids': ids, 'action': action, 'updated': len(ids), 'errors': _errors(body)}


def _scan(falcon, found):
    rows = falcon.call('GET', '/ods/entities/scans/v1', {'ids': found}, scope='On-demand scans (ODS): READ').get('resources') or []
    if not rows:
        raise ConnectorError('CrowdStrike has no scan with the ID "%s".' % found)
    return rows[0]


FINISHED = ('completed', 'failed', 'canceled', 'cancelled', 'partially_completed')


def start_scan(config, params):
    falcon = Falcon(config)
    ids, groups = many(params.get('hosts')), many(params.get('host_groups'))
    if not ids and not groups:
        raise ConnectorError('Give Hosts or Host Groups.')
    levels = {'Disabled': 0, 'Cautious': 1, 'Moderate': 2, 'Aggressive': 3, 'Extra Aggressive': 4}
    detect = _choice(params.get('detection_level'), levels, 'Detection Level', 2)
    prevent = _choice(params.get('prevention_level'), levels, 'Prevention Level', 2)
    if prevent > detect:
        raise ConnectorError('Prevention Level cannot be higher than Detection Level.')
    body = {'hosts': [_host_id(falcon, h) for h in ids], 'host_groups': _group_ids(falcon, groups), 'file_paths': many(params.get('file_paths')),
            'scan_exclusions': many(params.get('exclusions')), 'initiated_from': 'cloud_adhoc', 'description': params.get('description') or 'Started by FortiSOAR',
            'cpu_priority': _choice(params.get('cpu_use'), {'Up to 1%': 1, 'Up to 25%': 2, 'Up to 50%': 3, 'Up to 75%': 4, 'Up to 100%': 5}, 'CPU Use', 2),
            'quarantine': yes(params.get('quarantine', True)), 'endpoint_notification': yes(params.get('notify_user')),
            'max_duration': number(params.get('max_hours'), 'Maximum Hours', 2, 0, 24), 'pause_duration': 2,
            'sensor_ml_level_detection': detect, 'sensor_ml_level_prevention': prevent, 'cloud_ml_level_detection': detect, 'cloud_ml_level_prevention': prevent}
    if not body['file_paths']:
        raise ConnectorError('File Paths is required, for example C:\\Users\\*.')
    made = falcon.call('POST', '/ods/entities/scans/v1', body={k: v for k, v in body.items() if v != []}, scope='On-demand scans (ODS): WRITE').get('resources') or {}
    made = made[0] if isinstance(made, list) and made else made
    return {'scan_id': made.get('id'), 'status': made.get('status'), 'scan': made}


def get_scan(config, params):
    falcon, found = Falcon(config), text(params, 'scan_id', 'Scan ID')
    scan = _wait(lambda: _scan(falcon, found), lambda s: s.get('status') in FINISHED, number(params.get('wait_seconds'), 'Wait', 0, 0, 1800))
    return {'scan_id': found, 'status': scan.get('status'), 'finished': scan.get('status') in FINISHED, 'scan': scan}


def search_vulnerabilities(config, params):
    falcon = Falcon(config)
    host = params.get('host')
    where = all_of(equals('cve.id', [c.upper() for c in many(params.get('cve_ids'))]), equals('aid', [] if blank(host) else [_host_id(falcon, host)]),
                   equals('status', [s.lower() for s in many(params.get('status'))]), equals('cve.severity', [s.upper() for s in many(params.get('severity'))]),
                   "cve.is_cisa_kev:true" if yes(params.get('known_exploited')) else '', params.get('filter'))
    if not where:
        raise ConnectorError('Give at least one condition, for example a CVE, a host or a status. CrowdStrike does not list everything.')
    body = falcon.call('GET', '/spotlight/combined/vulnerabilities/v1', {
        'filter': where, 'limit': number(params.get('limit'), 'Limit', 100, 1, 5000), 'after': params.get('next'),
        'sort': params.get('sort') or 'updated_timestamp|desc', 'facet': ['cve', 'host_info', 'remediation']}, scope='Vulnerabilities: READ')
    rows = body.get('resources') or []
    return {'vulnerabilities': rows, 'total': _total(body, rows), 'next': ((body.get('meta') or {}).get('pagination') or {}).get('after') or '', 'filter': where}


# ---- cases

CASES = 'Cases: READ'
CASES_WRITE = 'Cases: WRITE'


def _cases(falcon, ids):
    return falcon.call('POST', '/cases/entities/cases/v2', body={'ids': ids}, scope=CASES, safe=True) if ids else {}


def search_cases(config, params):
    falcon = Falcon(config)
    limit, offset = _page(params, 500)
    severity = _choice(params.get('minimum_severity'), SEVERITY, 'Minimum Severity')
    where = all_of(equals('status', [_choice(s, STATUS, 'Status') for s in many(params.get('status'))]), 'severity:>=%d' % severity if severity else '',
                   like('name', params.get('name')), equals('tags', params.get('tags')), since('created_timestamp', params.get('created_after'), 'Created After'),
                   params.get('filter'))
    body = falcon.call('GET', '/cases/queries/cases/v1', {'filter': where, 'q': params.get('query'), 'limit': limit, 'offset': offset,
                                                           'sort': params.get('sort') or 'created_timestamp|desc'}, scope=CASES)
    ids = body.get('resources') or []
    return {'cases': _cases(falcon, ids).get('resources') or [], 'total': _total(body, ids), 'filter': where}


def _case(falcon, found):
    rows = _cases(falcon, [found]).get('resources') or []
    if not rows:
        raise ConnectorError('CrowdStrike has no case with the ID "%s".' % found)
    return rows[0]


def get_case(config, params):
    falcon, found = Falcon(config), text(params, 'case_id', 'Case ID')
    case = _case(falcon, found)
    notes = falcon.call('GET', '/cases/combined/case-comments/v1', {'case_id': found, 'limit': 100}, scope=CASES).get('resources') or []
    return {'case': case, 'comments': notes}


def _points(value):
    """A severity by name, or as Falcon's number from 1 to 100."""
    return number(value, 'Severity', None, 1, 100) if re.match(r'^\d+$', str(value or '')) else _choice(value, SEVERITY, 'Severity')


def create_case(config, params):
    falcon, assign = Falcon(config), params.get('assigned_to')
    body = {'name': text(params, 'name', 'Name'), 'description': text(params, 'description', 'Description', False), 'severity': _points(params.get('severity')) or 40,
            'status': _choice(params.get('status'), STATUS, 'Status', 'new'), 'tags': many(params.get('tags')),
            'assigned_to_user_uuid': '' if blank(assign) else _user_id(falcon, assign)}
    alerts = many(params.get('alert_ids'), 'Alert IDs', False, 100)
    if alerts:
        body['evidence'] = {'alerts': [{'id': i} for i in alerts]}
    answer = falcon.call('PUT', '/cases/entities/cases/v2', body={k: v for k, v in body.items() if not blank(v)}, scope=CASES_WRITE)
    made = (answer.get('resources') or [{}])[0]
    return {'case_id': made.get('id'), 'case': made, 'errors': _errors(answer)}


def update_case(config, params):
    falcon, found, assign = Falcon(config), text(params, 'case_id', 'Case ID'), params.get('assigned_to')
    fields = {'name': params.get('name'), 'description': params.get('description'), 'status': _choice(params.get('status'), STATUS, 'Status'),
              'severity': _points(params.get('severity')), 'assigned_to_user_uuid': '' if blank(assign) else _user_id(falcon, assign)}
    fields = {k: v for k, v in fields.items() if not blank(v)}
    if yes(params.get('unassign')):
        if 'assigned_to_user_uuid' in fields:
            raise ConnectorError('Give Assign To or Unassign, not both.')
        fields['remove_user_assignment'] = True
    alerts, add, remove = many(params.get('alert_ids'), 'Alert IDs', False, 100), many(params.get('add_tags')), many(params.get('remove_tags'))
    comment, done = params.get('comment'), []
    if not (fields or alerts or add or remove or not blank(comment)):
        raise ConnectorError('Nothing to change: give a status, a severity, a user, a tag, an alert or a comment.')
    _case(falcon, found)
    # The comment and evidence come first: a closed case should already hold them.
    steps = [(alerts, 'alerts', 'POST', '/cases/entities/alert-evidence/v2', None, {'id': found, 'alerts': [{'id': i} for i in alerts]}),
             (not blank(comment), 'comment', 'POST', '/cases/entities/case-comments/v1', None, {'case_id': found, 'text': str(comment), 'text_type': 'text'}),
             (add, 'tags added', 'POST', '/cases/entities/case-tags/v1', None, {'id': found, 'tags': add}),
             (remove, 'tags removed', 'DELETE', '/cases/entities/case-tags/v1', {'id': found, 'tag': remove}, None),
             (fields, ', '.join(fields), 'PATCH', '/cases/entities/cases/v2', None, {'id': found, 'fields': fields})]
    for wanted, what, method, path, query, body in steps:
        if wanted:
            try:
                falcon.call(method, path, query, body, scope=CASES_WRITE)
            except FalconError as err:
                raise FalconError('%s Changed before that: %s.' % (err, ', '.join(done) or 'nothing'), err.status, err.code)
            done.append(what)
    return {'case_id': found, 'changes': done, 'case': _case(falcon, found)}


# ---- event search

VIEWS = {'All': 'search-all', 'Falcon': 'investigate_view', 'Third Party': 'third-party', 'IT Automation': 'falcon_for_it_view', 'Forensics': 'forensics_view'}


def search_events(config, params):
    falcon, query = Falcon(config), text(params, 'query', 'Query')
    view = params.get('view') or 'All'
    path = '/humio/api/v1/repositories/%s/queryjobs' % (VIEWS.get(view) or str(view).strip())
    limit, seconds = number(params.get('limit'), 'Limit', 200, 1, 10000), number(params.get('wait_seconds'), 'Wait', 120, 1, 1800)

    def when(value, default):
        value = str(value or '').strip() or default
        if re.match(r'^(now|\d+\s*(s|m|h|d|w|mon|y|[a-z]+))$', value, re.I):
            return value
        return epoch(moment(value, 'Start or End')) * 1000
    job = falcon.call('POST', path, scope='NGSIEM: WRITE', body={
        'queryString': query, 'start': when(params.get('start'), '1d'), 'end': when(params.get('end'), 'now'), 'isLive': False})
    found = job.get('id')
    if not found:
        raise ConnectorError('CrowdStrike did not start the search. Check the query.')
    seen = {}
    try:
        seen = _wait(lambda: falcon.call('GET', '%s/%s' % (path, found), scope='NGSIEM: READ'), lambda s: s.get('done') or s.get('cancelled'), seconds)
    finally:
        if not seen.get('done'):
            try:
                falcon.call('DELETE', '%s/%s' % (path, found), scope='NGSIEM: WRITE')
            except ConnectorError as err:
                logger.warning('The search was not stopped: %s', err)
    events = seen.get('events') or []
    facts = seen.get('metaData') or {}
    return {'events': events[:limit], 'returned': min(len(events), limit), 'complete': bool(seen.get('done')),
            'matched': facts.get('eventCount', len(events)), 'more': len(events) > limit or bool(facts.get('extraData', {}).get('hasMoreEvents') == 'true')}


# ---- users and everything else

def list_users(config, params):
    falcon = Falcon(config)
    limit, offset = _page(params, 500)
    where = all_of(equals('uid', params.get('email')), params.get('filter'))
    body = falcon.call('GET', '/user-management/queries/users/v1', {'filter': where, 'limit': limit, 'offset': offset}, scope='User management: READ')
    ids = body.get('resources') or []
    rows = falcon.call('POST', '/user-management/entities/users/GET/v1', body={'ids': ids}, scope='User management: READ',
                       safe=True).get('resources') or [] if ids else []
    return {'users': rows, 'total': _total(body, ids)}


def call_api(config, params):
    path = text(params, 'path', 'Path')
    if not path.startswith('/') or path.startswith('//') or '?' in path:
        raise ConnectorError('Path starts with / and has no server name and no ?. Put what follows the ? into Query.')
    method = str(params.get('method') or 'GET').upper()
    if method not in ('GET', 'POST', 'PATCH', 'PUT', 'DELETE'):
        raise ConnectorError('Method must be GET, POST, PATCH, PUT or DELETE.')
    for key in ('query', 'body'):
        if not blank(params.get(key)) and not isinstance(params[key], (dict, list)):
            raise ConnectorError('%s must be JSON.' % key.capitalize())
    return Falcon(config).call(method, path, params.get('query') or None, params.get('body') or None)


# Lists for the fields of other operations. Whoever lacks the scope still can type a value.

def _options(send):
    try:
        return send()
    except ConnectorError as err:
        logger.warning('No choices: %s', err)
        return []


def get_user_options(config, params):
    return _options(lambda: ['%s %s (%s)' % (u.get('first_name') or '', u.get('last_name') or '', u.get('uid')) for u in list_users(config, {'limit': 500})['users']])


def get_workflow_options(config, params):
    return _options(lambda: ['%s (%s)' % (d['name'], d['id']) for d in list_workflows(config, {'limit': 500, 'on_demand_only': True, 'enabled_only': True})['workflows']])


def get_host_group_options(config, params):
    return _options(lambda: ['%s (%s)' % (g.get('name'), g.get('id')) for g in list_host_groups(config, {'limit': 500})['host_groups']])


# ---- Fusion workflows

RUN_ENDED = ('completed', 'failed', 'cancelled', 'canceled')
STARTS_ITSELF = ('signal', 'scheduled')  # any other kind of trigger is left for Falcon to accept or refuse
WORKFLOW = {'read': 'Workflow: READ', 'write': 'Workflow: WRITE'}


def _workflow_row(d):
    trigger = d.get('trigger') or {}
    schema = trigger.get('parameters') or {}
    return dict(d, on_demand=str(trigger.get('type') or '').replace('-', ' ').lower() == 'on demand', inputs=sorted(schema.get('properties') or {}),
                required_inputs=schema.get('required') or [])


def _workflows(falcon, query=None, limit=500, offset=0, sort='name.asc'):
    body = falcon.call('GET', '/workflows/combined/definitions/v1', {'filter': query, 'limit': limit, 'offset': offset, 'sort': sort}, scope=WORKFLOW['read'])
    return [_workflow_row(d) for d in body.get('resources') or []], _total(body, body.get('resources') or [])


def _workflow(falcon, value):
    """One workflow given by ID or exact name."""
    whole = str(value or '').strip()
    if not whole:
        raise ConnectorError('Workflow is required.')
    value = picked(whole) if HOST_ID.match(picked(whole).lower()) else whole  # a name may hold brackets itself
    if HOST_ID.match(value.lower()):  # an ID looks like that of a host: 32 hexadecimal digits
        rows = _workflows(falcon, equals('id', [value.lower()]))[0]
    else:  # Falcon finds a name only as name.raw; the exact one is picked here
        rows = [d for d in _workflows(falcon, like('name.raw', '*%s*' % value.strip('*')))[0] if d['name'].lower() == value.lower()]
    if len(rows) != 1:
        raise ConnectorError('%s workflow has the ID or name "%s".' % ('No' if not rows else 'More than one', value) + (' Use its ID.' if rows else ''))
    return rows[0]


def list_workflows(config, params):
    limit, offset = _page(params, 500)
    name = params.get('name')
    kept, total = _workflows(Falcon(config), all_of(like('name.raw', name), 'enabled:true' if yes(params.get('enabled_only')) else None, params.get('filter')), limit, offset)
    if yes(params.get('on_demand_only')):
        kept = [d for d in kept if d['on_demand']]
        total = len(kept)
    return {'workflows': kept, 'total': total}


def _run(falcon, run_id, just_started=False):
    try:
        row = (falcon.call('GET', '/workflows/entities/execution-results/v1', {'ids': [run_id]}, scope=WORKFLOW['read']).get('resources') or [{}])[0]
    except FalconError as err:
        if not (just_started and err.status == 404):
            raise
        row = {}  # Falcon does not show the run yet
    ended = str(row.get('end_timestamp') or '')
    return dict({'execution_id': run_id, 'status': 'In progress'}, **row, finished=str(row.get('status')).lower() in RUN_ENDED or bool(ended and not ended.startswith('0001')))


def _json_object(value, name):
    if blank(value):
        return {}
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            pass
    if not isinstance(value, dict):
        raise ConnectorError('%s must be a JSON object, such as {"message": "hello"}.' % name)
    return value


def _run_result(row):
    failed = [a.get('name') for a in row.get('activities') or [] if str(a.get('status')).lower() == 'failed']
    return {'execution_id': row.get('execution_id'), 'workflow': row.get('definition_name'), 'status': row.get('status'), 'finished': row['finished'],
            'succeeded': str(row.get('status')).lower() == 'completed', 'output': row.get('output_data') or {}, 'message': row.get('summary') or '', 'failed_actions': failed,
            'can_retry': bool(row.get('retryable')), 'run': {k: v for k, v in row.items() if k != 'finished'}}


def start_workflow(config, params):
    falcon = Falcon(config)
    flow, given = _workflow(falcon, params.get('workflow')), _json_object(params.get('inputs'), 'Inputs')
    kind = (flow.get('trigger') or {}).get('type')
    if str(kind).lower() in STARTS_ITSELF:
        raise ConnectorError('The workflow "%s" starts by itself (%s). Only one with an on-demand trigger can be started from here.' % (
            flow['name'], kind))
    if not flow.get('enabled'):
        raise ConnectorError('The workflow "%s" is switched off in Falcon.' % flow['name'])
    missing = [k for k in flow['required_inputs'] if blank(given.get(k))]
    if missing:
        raise ConnectorError('The workflow "%s" needs these inputs: %s.' % (flow['name'], ', '.join(missing)))
    query = {'definition_id': [flow['id']], 'key': text(params, 'key', 'Key', False), 'source_event_url': text(params, 'source_url', 'Source Link', False)}
    # Repeated after a lost answer only with a key, which Falcon uses to tell a repeat: without one the workflow could run twice.
    started = falcon.call('POST', '/workflows/entities/execute/v1', query, body=given, scope=WORKFLOW['write'], safe=bool(query['key'])).get('resources') or []
    if not started:
        raise ConnectorError('Falcon did not say which run it started for "%s".' % flow['name'])
    row = _wait(lambda: _run(falcon, started[0], True), lambda r: r['finished'], number(params.get('wait_seconds'), 'Wait', 60, 0, 1800))
    return dict(_run_result(row), workflow=flow['name'], workflow_id=flow['id'])


def get_workflow_run(config, params):
    falcon, run_id = Falcon(config), text(params, 'execution_id', 'Execution ID')
    return _run_result(_wait(lambda: _run(falcon, run_id), lambda r: r['finished'], number(params.get('wait_seconds'), 'Wait', 0, 0, 1800)))


def list_workflow_runs(config, params):
    """Falcon has no filter for the status or the time of a run, so the newest ones are read and picked here."""
    falcon = Falcon(config)
    flow = _workflow(falcon, params['workflow'])['id'] if not blank(params.get('workflow')) else None
    wanted = {s.lower() for s in many(params.get('status'), 'Status', False)}
    after = epoch(moment(params.get('started_after'), 'Started After')) or 0
    limit, rows, seen, total = number(params.get('limit'), 'Limit', 100, 1, 500), [], 0, 0
    while seen < 2000 and len(rows) < limit:
        body = falcon.call('GET', '/workflows/combined/executions/v1', {'filter': equals('definition_id', [flow]) if flow else None, 'limit': 100, 'offset': seen,
                                                                       'sort': 'start_timestamp.desc'}, scope=WORKFLOW['read'])
        page = body.get('resources') or []
        total, seen = _total(body, page), seen + len(page)
        young = [r for r in page if (epoch(r.get('start_timestamp')) or 0) >= after]
        rows += [r for r in young if not wanted or str(r.get('status')).lower() in wanted]
        if not page or len(young) < len(page) or seen >= total:
            break
    return {'runs': rows[:limit], 'total': len(rows[:limit]), 'looked_at': seen, 'failed': sum(str(r.get('status')).lower() == 'failed' for r in rows[:limit])}


def update_workflow_run(config, params):
    falcon, run_id = Falcon(config), text(params, 'execution_id', 'Execution ID')
    action = _choice(params.get('action'), {'Retry': 'resume', 'Cancel': 'cancel'}, 'Action')
    if not action:
        raise ConnectorError('Action is required.')
    falcon.call('POST', '/workflows/entities/execution-actions/v1', {'action_name': action}, body={'ids': [run_id]}, scope=WORKFLOW['write'])
    return _run_result(_wait(lambda: _run(falcon, run_id), lambda r: r['finished'], number(params.get('wait_seconds'), 'Wait', 60, 0, 1800)))


def update_workflow(config, params):
    falcon = Falcon(config)
    flow, action = _workflow(falcon, params.get('workflow')), _choice(params.get('action'), {'Enable': 'enable', 'Disable': 'disable', 'Stop All Runs': 'cancel'}, 'Action')
    if not action:
        raise ConnectorError('Action is required.')
    falcon.call('POST', '/workflows/entities/definition-actions/v1', {'action_name': action}, body={'ids': [flow['id']]}, scope=WORKFLOW['write'])
    return {'workflow': _workflow(falcon, flow['id']), 'was_enabled': bool(flow.get('enabled'))}


OPERATIONS = {f.__name__: f for f in (
    search_alerts, get_alerts, update_alerts, fetch_alerts, search_hosts, get_host, get_host_history, contain_hosts, lift_containment,
    update_host_tags, list_host_groups, update_host_group, search_indicators, create_indicators, update_indicators, delete_indicators,
    find_hosts_by_indicator, get_processes, run_command, get_command_result, get_file, run_script, triage_host, find_on_hosts, clean_up_host,
    list_response_files, close_session, search_quarantined_files, update_quarantined_files, start_scan, get_scan, search_vulnerabilities, search_cases,
    get_case, create_case, update_case, search_events, list_users,
    list_workflows, start_workflow, get_workflow_run, list_workflow_runs, update_workflow_run, update_workflow, call_api, get_user_options, get_host_group_options, get_workflow_options)}


def check_health(config):
    """Signs in and reads one row. A client without scopes for alerts and hosts still signs in, so say what is missing."""
    falcon = Falcon(config)
    refused = []
    for path, scope in (('/alerts/queries/alerts/v2', 'Alerts: READ'), ('/devices/queries/devices/v1', 'Hosts: READ')):
        try:
            falcon.call('GET', path, {'limit': 1}, scope=scope)
            return True
        except FalconError as err:
            if err.status != 403:
                raise
            refused.append(scope)
    raise ConnectorError('The sign-in works, but the API client has neither the scope %s.' % ' nor '.join(refused))
