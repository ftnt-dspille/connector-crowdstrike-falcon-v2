"""One Falcon alert as flat fields that a FortiSOAR alert can take, and as an HTML description.
Every field is always there and is text or a number, so that a mapping never meets a missing key."""
import base64
import binascii
import ipaddress
import re
from html import escape

from .values import epoch

ENCODED = re.compile(r'(?i)(?:^|\s)[-/]e(?:nc?|ncodedcommand|c)?\s+["\']?([A-Za-z0-9+/]{16,}={0,2})')
LEVELS = [(80, 'Critical'), (60, 'High'), (40, 'Medium'), (20, 'Low'), (0, 'Informational')]
COLORS = {'Critical': '#b3261e', 'High': '#c2570c', 'Medium': '#8a6100', 'Low': '#2f6f4f', 'Informational': '#4a5568'}
STOPPED = {'process_blocked': 'process blocked', 'kill_process': 'process ended', 'kill_parent': 'parent process ended', 'kill_subprocess': 'child process ended',
           'operation_blocked': 'operation blocked', 'fs_operation_blocked': 'file operation blocked', 'registry_operation_blocked': 'registry change blocked',
           'quarantine_file': 'file quarantined', 'quarantine_machine': 'host isolated', 'suspend_process': 'process suspended', 'suspend_parent': 'parent process suspended'}
# Tactic -> alert type and kill chain phase, both by the names that FortiSOAR ships with.
TACTICS = {'reconnaissance': ('Reconnaissance', 'Reconnaissance'), 'discovery': ('Reconnaissance', 'Actions on Objectives'), 'resource development': ('MITRE ATT&CK', 'Weaponization'),
           'initial access': ('MITRE ATT&CK', 'Delivery'), 'execution': ('MITRE ATT&CK', 'Exploitation'), 'persistence': ('MITRE ATT&CK', 'Installation'),
           'privilege escalation': ('MITRE ATT&CK', 'Exploitation'), 'defense evasion': ('MITRE ATT&CK', 'Installation'),
           'credential access': ('MITRE ATT&CK', 'Actions on Objectives'), 'lateral movement': ('Lateral Movement', 'Actions on Objectives'),
           'collection': ('MITRE ATT&CK', 'Actions on Objectives'), 'command and control': ('Command and Control', 'Command & Control'),
           'exfiltration': ('Data Exfiltration', 'Actions on Objectives'), 'impact': ('MITRE ATT&CK', 'Actions on Objectives'), 'malware': ('Malware', 'Installation')}
NAMES = [('beacon', 'Beaconing'), ('ransom', 'Ransomware'), ('exfiltrat', 'Data Exfiltration'), ('brute.?force|password guess|password spray', 'Brute Force Attempts'),
         ('phish', 'Phishing'), ('trojan|malware|webshell|web shell|botnet', 'Malware'), ('bittorrent|peer.to.peer|crypto.?min', 'Policy Violation')]
DEVICES = {'workstation': 'Desktop', 'server': 'Server', 'domain controller': 'Domain Controller', 'mobile': 'Mobile Device'}


def pick(row, *path):
    """The value at a path as text or a number. Empty text when it is missing or not a single value."""
    for key in path:
        row = row.get(key) if isinstance(row, dict) else None
    return row if isinstance(row, (str, int, float)) and not isinstance(row, bool) else ''


def first(row, *keys):
    """The first value of the first of these fields that has one: a field is a value or a list of values."""
    for key in keys:
        found = row.get(key)
        for value in found if isinstance(found, list) else [found]:
            if value and isinstance(value, str):
                return value
    return ''


def rows(alert, key):
    found = alert.get(key)
    return [r for r in found if isinstance(r, dict)] if isinstance(found, list) else []


def unique(values):
    return list(dict.fromkeys(str(v) for v in values if v not in (None, '')))


def severity(alert):
    """Falcon's own word. The signals behind an automated lead have none: Low, because the lead itself is the alert."""
    if pick(alert, 'severity_name'):
        return pick(alert, 'severity_name')
    level = alert.get('severity')
    if isinstance(level, (int, float)) and level > 0:
        return next(name for least, name in LEVELS if level >= least)
    return 'Low' if pick(alert, 'type') == 'signal' else 'Medium'


def decoded(command):
    """The text of PowerShell's -EncodedCommand, or empty text."""
    found = ENCODED.search(command or '')
    if not found:
        return ''
    code = found.group(1).rstrip('=')
    try:
        said = base64.b64decode(code + '=' * (-len(code) % 4), validate=True).decode('utf-16-le')
    except (binascii.Error, ValueError):
        return ''
    return said if said and all(c.isprintable() or c in '\r\n\t' for c in said) and sum(c.isascii() for c in said) > len(said) * 0.8 else ''


def outcome(alert):
    """(Blocked | Not blocked | Detected only | empty, what the sensor did in words)."""
    details = alert.get('pattern_disposition_details') if isinstance(alert.get('pattern_disposition_details'), dict) else {}
    said = str(pick(alert, 'pattern_disposition_description')).rstrip('.')
    did = [words for key, words in STOPPED.items() if details.get(key) is True]
    if details.get('policy_disabled') is True or 'would have been blocked' in said:
        return 'Not blocked', "Reported only: this protection is off in the host's prevention policy"
    if details.get('kill_action_failed') is True or details.get('response_action_failed') is True:
        return 'Not blocked', 'The sensor tried to stop it and failed'
    if did:
        return 'Blocked', ', '.join(did).capitalize()
    return ('Detected only', said or 'The sensor reported it and stopped nothing') if details or said else ('', '')


def outside(address):
    try:
        found = ipaddress.ip_address(str(address))
    except ValueError:
        return False
    # Addresses kept for documentation count as outside: they stand for public ones in examples.
    inside = found.is_loopback or found.is_link_local or found.is_multicast or found.is_unspecified
    return not inside and not any(found in net for net in PRIVATE if net.version == found.version)


PRIVATE = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7', 'fe80::/10')]


def processes(alert):
    """The process tree from the oldest to the one that raised the alert: (name, process id, command line, user)."""
    found = []
    for step in (alert.get('grandparent_details'), alert.get('parent_details'), alert):
        name = pick(step, 'filename') if isinstance(step, dict) else ''
        if name:
            found.append((name, pick(step, 'local_process_id'), pick(step, 'cmdline'), pick(step, 'user_name')))
    return found


def flat(alert):
    """The fields for the mapping. The whole alert is in `raw`."""
    device = alert.get('device') if isinstance(alert.get('device'), dict) else {}
    out = {k: pick(alert, k) for k in ('composite_id', 'display_name', 'description', 'severity', 'status', 'product', 'type', 'tactic', 'tactic_id', 'technique',
                                       'technique_id', 'objective', 'scenario', 'filename', 'filepath', 'cmdline', 'sha256', 'md5', 'sha1', 'user_name',
                                       'falcon_host_link', 'created_timestamp', 'updated_timestamp', 'assigned_to_name', 'confidence', 'user_principal')}
    out['display_name'] = out['display_name'] or pick(alert, 'name') or 'CrowdStrike alert'
    out['severity_name'] = severity(alert)
    out.update({'host_id': pick(device, 'device_id') or pick(alert, 'agent_id'), 'hostname': pick(device, 'hostname'), 'host_ip': pick(device, 'local_ip'),
                'host_external_ip': pick(device, 'external_ip'), 'host_mac': pick(device, 'mac_address'), 'host_platform': pick(device, 'platform_name'),
                'host_os': pick(device, 'os_version'), 'host_domain': pick(device, 'machine_domain') or pick(alert, 'logon_domain'),
                'host_site': pick(device, 'site_name'), 'host_status': pick(device, 'status'), 'host_kind': pick(device, 'product_type_desc'),
                'device_type': DEVICES.get(str(pick(device, 'product_type_desc')).lower(), '')})
    if not pick(device, 'hostname'):  # alerts of other vendors have no device, only the addresses and names of the source
        out['hostname'] = first(alert, 'source_hosts', 'host_names')
        out['host_ip'] = out['host_ip'] or first(alert, 'source_endpoint_address_ip4', 'local_address_ip4', 'source_ips')
    makers = ['FortiNDR' if v.lower() == 'fortinet fortindr' else v for v in unique(alert.get('source_products') or [])]
    out['reported_by'] = ', '.join(makers) or 'CrowdStrike Falcon'
    name, tactic = str(out['display_name']).lower(), str(out['tactic']).lower()
    kind, phase = TACTICS.get(tactic, ('Other / Unknown', 'Not Applicable'))
    if out['scenario'] == 'known_malware':
        kind = 'Malware'
    out['alert_type'] = next((shown for words, shown in NAMES if re.search(words, name)), kind)
    out['kill_chain_phase'] = phase
    attacks = rows(alert, 'mitre_attack')
    out['technique_ids'] = ', '.join(unique([out['technique_id']] + [pick(a, 'technique_id') for a in attacks]))
    out['techniques'] = ', '.join(unique([out['technique']] + [pick(a, 'technique') for a in attacks]))

    parent = alert.get('parent_details') if isinstance(alert.get('parent_details'), dict) else {}
    out.update({'process_id': pick(alert, 'local_process_id'), 'process_guid': pick(alert, 'triggering_process_graph_id') or pick(alert, 'process_id'),
                'process_name': out['filename'], 'parent_name': pick(parent, 'filename'), 'parent_process_id': pick(parent, 'local_process_id'),
                'parent_cmdline': pick(parent, 'cmdline'), 'decoded_cmdline': decoded(out['cmdline']),
                'process_tree': '\n'.join('%s%s%s' % ('    ' * i, n, ': ' + str(c) if c else '') for i, (n, _, c, _) in enumerate(processes(alert)))})
    out['outcome'], out['outcome_detail'] = outcome(alert)
    calls = [n for n in rows(alert, 'network_accesses') if outside(n.get('remote_address'))]
    calls = calls or ([{'remote_address': alert['ioc_value']}] if alert.get('ioc_type') in ('ipv4', 'ipv6') and outside(alert.get('ioc_value')) else [])
    out.update({'source_ip': first(alert, 'source_endpoint_address_ip4', 'source_ips') or out['host_ip'], 'remote_ip': pick(calls[0], 'remote_address') if calls else '',
                'remote_port': str(pick(calls[0], 'remote_port')) if calls else '', 'remote_ips': ', '.join(unique(n.get('remote_address') for n in calls)),
                'domains': ', '.join(unique(d.get('domain_name') for d in rows(alert, 'dns_requests')))})
    if calls and str(calls[0].get('connection_direction')) == '1' and out['host_ip']:  # it came in: the far end is the source
        out.update({'source_ip': out['remote_ip'], 'destination_ip': out['host_ip'], 'destination_port': str(pick(calls[0], 'local_port'))})
    else:
        out.update({'destination_ip': out['remote_ip'], 'destination_port': out['remote_port']})
    out['priority'] = alert['priority_value'] if isinstance(alert.get('priority_value'), int) else ''
    out['priority_reasons'] = '; '.join(re.sub(r'^\[\w+\]\s*', '', str(r)) for r in alert.get('priority_explanation') or [])
    out['created_epoch'] = epoch(alert.get('created_timestamp'))
    out['updated_epoch'] = epoch(alert.get('updated_timestamp'))
    out['seen_epoch'] = epoch(alert.get('timestamp') or alert.get('created_timestamp'))
    out['description_html'] = html(alert, out)
    out['raw'] = alert
    return out


# ---- the description

def _code(value, most=1500):
    value = str(value)
    return '<code style="background-color:transparent;color:inherit;padding:0;word-break:break-all">%s</code>' % escape(value if len(value) <= most else value[:most] + ' ...')


def _chip(words, color):
    return '<span style="background-color:%s;color:#ffffff;padding:2px 8px;border-radius:10px;font-weight:bold">%s</span>' % (color, escape(str(words)))


def _table(lines):
    lines = [(name, value) for name, value in lines if value]
    return '<table style="width:100%%">%s</table>' % ''.join(
        '<tr><td style="width:150px;vertical-align:top;padding:3px 8px">%s</td><td style="padding:3px 8px">%s</td></tr>' % line for line in lines) if lines else ''


def _hidden(link):
    """A link as character codes. FortiSOAR reads the text of a description for indicators and would take the customer ID in the link for a file hash."""
    return ''.join('&#%d;' % ord(c) for c in link)


def _joined(*values):
    return escape(', '.join(unique(values)))


def _tree(alert, a):
    """Every process under its parent, with its command line. The page cuts a long description, so this stays short."""
    steps, out = processes(alert), []
    for i, (name, number, command, user) in enumerate(steps):
        about = 'process %s%s' % (number, ', ' + str(user) if user and user != a['user_name'] else '') if number else ''
        line = '%s<b>%s</b>%s' % ('&#8627; ' if i else '', escape(str(name)), ' <small>(%s)</small>' % escape(about) if about else '')
        if command and str(command).strip('"').lower() not in (str(name).lower(), ''):
            line += '<br>' + _code(command, 400)
        if i == len(steps) - 1 and a['decoded_cmdline']:
            line += '<br><b>Decoded:</b> ' + _code(a['decoded_cmdline'], 800)
        out.append('<div style="padding-left:%dpx;margin-bottom:4px">%s</div>' % (i * 20, line))
    return '<p><b>What ran</b></p>' + ''.join(out) if out else ''


def html(alert, a):
    """What an analyst asks first: how bad, was it stopped, who and where, what ran, whom did it talk to. Parts without data are left out."""
    chips = [_chip(a['severity_name'], COLORS.get(a['severity_name'], '#4a5568'))]
    if a['outcome']:
        chips.append(_chip(a['outcome'], '#2f6f4f' if a['outcome'] == 'Blocked' else '#b3261e' if a['outcome'] == 'Not blocked' else '#8a6100'))
    if a['host_status'] not in ('', 'normal'):
        chips.append(_chip('Host ' + str(a['host_status']).replace('_', ' '), '#1f5fa8'))
    link = str(a['falcon_host_link'])
    head = '<p>%s &nbsp;Reported by <b>%s</b>%s</p>' % (' '.join(chips), escape(a['reported_by']), ' &nbsp;<a href="%s" target="_blank" rel="noopener">Open in Falcon</a>' % _hidden(
        link) if link.startswith('https://') else '')
    story = []  # the page cuts after a few lines: who, where and what the sensor did come before the vendor's text
    place = _joined(a['host_ip'] if a['hostname'] else '', a['host_os'] or a['host_platform'], a['host_kind'], a['host_domain'])
    where = '<b>%s</b>%s' % (escape(str(a['hostname'] or a['host_ip'])), ' (%s)' % place if place else '') if a['hostname'] or a['host_ip'] else ''
    if where:
        user = str(a['user_name'])
        who = 'The computer account on ' if user.endswith('$') else '<b>%s</b> on ' % escape(user) if user else 'Device: '
        story.append(who + where
                     + ('' if a['host_id'] else '. The alert names no CrowdStrike sensor; the playbook Investigate looks for one by the address'))
    if a['outcome_detail']:
        story.append('Sensor: ' + escape(a['outcome_detail']))
    if a['description']:
        story.append(escape(str(a['description'])))
    pairs = [(a['technique'], a['technique_id'])] + [(pick(m, 'technique'), pick(m, 'technique_id')) for m in rows(alert, 'mitre_attack')]
    techniques = unique('%s (%s)' % pair if pair[1] else pair[0] for pair in pairs if pair[0])
    calls = unique('%s %s:%s %s' % ('from' if str(n.get('connection_direction')) == '1' else 'to', n.get('remote_address'), n.get('remote_port'), n.get('protocol') or '')
                   for n in rows(alert, 'network_accesses'))
    files = unique(str(f.get('filepath') or '').rstrip('\\/') + ('/' if str(f.get('filepath')).startswith('/') else '\\') + str(f.get('filename')) for f in rows(alert, 'files_written'))
    facts = _table([
        ('Tactic', _joined('%s (%s)' % (a['tactic'], a['tactic_id']) if a['tactic_id'] else a['tactic'])), ('Technique', escape(', '.join(techniques))),
        ('Connections', _some(calls)), ('Names looked up', _some(unique(d.get('domain_name') for d in rows(alert, 'dns_requests')))), ('Files written', _some(files)),
        ('File', _code(a['filepath']) if a['filepath'] else ''), ('SHA256', _code(a['sha256']) if a['sha256'] else ''),
        ('File is seen', _joined('in your company: %s' % alert['local_prevalence'] if pick(alert, 'local_prevalence') else '',
                                 'worldwide: %s' % alert['global_prevalence'] if pick(alert, 'global_prevalence') else '')),
        ('Known indicator', _joined(alert.get('ioc_type'), alert.get('ioc_value'), alert.get('ioc_description')) if pick(alert, 'ioc_value') else ''),
        ('Priority', _joined('%s of 100' % a['priority'] if a['priority'] != '' else '', a['priority_reasons'])),
        ('Confidence', escape('%s of 100' % a['confidence']) if a['confidence'] != '' else ''),
        ("Falcon's words", escape(str(pick(alert, 'pattern_disposition_description')))), ('Site', escape(str(a['host_site']))),
        ('State in Falcon', _joined(str(a['status']).replace('_', ' '), 'assigned to %s' % a['assigned_to_name'] if a['assigned_to_name'] else ''))])
    return head + ''.join('<p>%s</p>' % line for line in story) + _tree(alert, a) + '<p><b>Details</b></p>' + facts


def _some(values, most=8):
    more = len(values) - most
    return '<br>'.join(_code(v, 300) for v in values[:most]) + ('<br>and %d more' % more if more > 0 else '')
