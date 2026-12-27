"""One Falcon alert as flat fields that a FortiSOAR alert can take, and as an HTML description.
Every field is always there and is text or a number, so that a mapping never meets a missing key."""
import base64
import binascii
import ipaddress
import re
from html import escape

from .network_words import meaning, rarity
from .values import epoch

ENCODED = re.compile(r'(?i)(?:^|\s)[-/]e(?:nc?|ncodedcommand|c)?\s+["\']?([A-Za-z0-9+/]{16,}={0,2})')
LEVELS = [(80, 'Critical'), (60, 'High'), (40, 'Medium'), (20, 'Low'), (0, 'Informational')]
COLORS = {'Critical': '#d9363e', 'High': '#f0762a', 'Medium': '#e3a008', 'Low': '#2f9e6f', 'Informational': '#718096'}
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
    out['first_domain'] = out['domains'].split(', ')[0]
    out['device_label'] = out['hostname'] or (out['host_ip'] if out['product'] == 'thirdparty' else '')
    out['description_html'] = html(alert, out)
    out['raw'] = alert
    return out


# ---- the description: the same card as the one of the FortiNDR Cloud connector, so that alerts of both look alike in FortiSOAR.
# Inline styles only, and colors that work on the dark and the light theme. The page cuts a description after 50 words.

MUTED = 'opacity:.7'
LINE = '1px solid rgba(128,140,160,.35)'
MONO = 'font-family:SFMono-Regular,Menlo,Consolas,monospace;font-size:12px'
OUTCOMES = {'Blocked': '#2f9e6f', 'Not blocked': '#d9363e', 'Detected only': '#8a6100'}


def _code(value, most=1500):
    value = str(value)
    return '<span style="%s;word-break:break-all">%s</span>' % (MONO, escape(value if len(value) <= most else value[:most] + ' ...'))


def _pill(words, color=''):
    look = 'background:%s;color:#fff;border:1px solid %s' % (color, color) if color else 'background:rgba(128,140,160,.16);border:' + LINE
    return '<span style="display:inline-block;padding:2px 10px;margin:0 6px 4px 0;border-radius:999px;font-size:12px;font-weight:600;%s">%s</span>' % (look, escape(str(words)))


def _link(address, shown, style):
    """A link as character codes. FortiSOAR reads the text of a description for indicators and would take the customer ID in the link for a file hash."""
    return '<a href="%s" target="_blank" rel="noopener" style="%s">%s</a>' % (''.join('&#%d;' % ord(c) for c in address), style, shown)


def _joined(*values):
    return escape(', '.join(unique(values)))


def _section(title, body):
    return ('<div style="margin-top:14px"><div style="margin:0 0 6px 0;font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;%s">%s</div>%s</div>'
            % (MUTED, title, body)) if body else ''


def _facts(lines):
    return ''.join('<tr><td style="border:0;padding:4px 14px 4px 0;white-space:nowrap;vertical-align:top;%s">%s</td>'
                   '<td style="border:0;padding:4px 16px 4px 0;vertical-align:top;word-break:break-word">%s</td></tr>' % (MUTED, name, value) for name, value in lines if value)


def _table(lines):
    body = _facts(lines)
    return '<table style="border:0;border-collapse:collapse;font-size:13px;width:auto">%s</table>' % body if body else ''


def _tree(alert, a):
    """Every process under its parent, with its command line."""
    steps, out = processes(alert), []
    for i, (name, number, command, user) in enumerate(steps):
        about = 'process %s%s' % (number, ', ' + str(user) if user and user != a['user_name'] else '') if number else ''
        line = '%s<b>%s</b>%s' % ('&#8627; ' if i else '', escape(str(name)), ' <span style="font-size:12px;%s">%s</span>' % (MUTED, escape(about)) if about else '')
        if command and str(command).strip('"').lower() not in (str(name).lower(), ''):
            line += '<div>%s</div>' % _code(command, 400)
        if i == len(steps) - 1 and a['decoded_cmdline']:
            line += '<div><b>Decoded:</b> %s</div>' % _code(a['decoded_cmdline'], 800)
        out.append('<div style="padding-left:%dpx;margin-bottom:6px;font-size:13px">%s</div>' % (i * 20, line))
    return ''.join(out)


def _indicators(alert, a):
    """(kind, value) of what an analyst looks up elsewhere: addresses, names, files."""
    found = [('address', n.get('remote_address')) for n in rows(alert, 'network_accesses') if outside(n.get('remote_address'))]
    found += [('domain', d.get('domain_name')) for d in rows(alert, 'dns_requests')] + [('sha256', a['sha256'])]
    if pick(alert, 'ioc_value'):
        found.append((str(pick(alert, 'ioc_type')).replace('hash_', '') or 'indicator', alert['ioc_value']))
    done = {}
    for kind, value in found:
        if value:
            done.setdefault(str(value), kind)
    return [(kind, value) for value, kind in done.items()]


def _utc(stamp):
    return str(stamp)[:19].replace('T', ' ') if re.match(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d', str(stamp)) else ''


def html(alert, a):
    """How bad, was it stopped, what happened, what to check, who and where, what ran, what to look up. Parts without data are left out."""
    color = COLORS.get(a['severity_name'], '#718096')
    network = not processes(alert) and pick(alert, 'product') == 'thirdparty'
    pairs = [(a['technique'], a['technique_id'])] + [(pick(m, 'technique'), pick(m, 'technique_id')) for m in rows(alert, 'mitre_attack')]
    techniques = unique(number for _, number in pairs if re.fullmatch(r'T\d{4}(\.\d{3})?', str(number)))
    pills = [_pill(a['severity_name'], color)]
    if a['outcome']:
        pills.append(_pill(a['outcome'], OUTCOMES[a['outcome']]))
    if a['host_status'] not in ('', 'normal'):
        pills.append(_pill('Host ' + str(a['host_status']).replace('_', ' '), '#1f5fa8'))
    pills += [_pill(x) for x in (a['tactic'], rarity(a['priority_reasons']).split(',')[0], '' if a['status'] in ('', 'new') else str(a['status']).replace('_', ' ').capitalize()) if x]
    pills += [_link('https://attack.mitre.org/techniques/%s/' % t.replace('.', '/'), _pill(t), 'text-decoration:none;color:inherit') for t in techniques[:3]]
    link = str(a['falcon_host_link'])
    top = ('<div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:6px 24px"><div style="font-size:16px;font-weight:700">%s</div>%s</div>'
           '<div style="margin-top:8px">%s</div>') % (escape(str(a['display_name'])), _link(link, 'Open in&nbsp;Falcon&nbsp;&#8599;', 'font-size:13px;font-weight:600;white-space:nowrap')
                                                     if link.startswith('https://') else '', ''.join(pills))

    said = '' if str(a['description']).startswith(('http://', 'https://')) else str(a['description'])  # FortiNDR sends only the address of a MITRE page
    did, check = meaning(a['display_name'], a['tactic']) if network else ('', '')
    device = ' '.join(x for x in (_code(a['host_ip']) if a['host_ip'] else '', escape(str(a['hostname']))) if x)
    story = ['%s %s.' % (device or 'The device', did) if did else '', escape(said), '' if network else a['outcome_detail'] and escape(a['outcome_detail']) + '.']
    story = ''.join('<div style="margin-top:6px">%s</div>' % line for line in story if line)
    seen = {k: str(pick(alert, k)) for k in ('local_prevalence', 'global_prevalence')}
    last = rarity(a['priority_reasons']).partition(', ')[2]
    about = [('Reported by', escape(a['reported_by'])), ('Priority', '%s of 100' % a['priority'] if a['priority'] != '' else ''), ('Last one like it', escape(last.replace('last seen ', ''))),
             ('System', _joined(a['host_os'] or a['host_platform'], a['host_kind'], a['host_domain'], a['host_site'])), ('Assigned to', escape(str(a['assigned_to_name'])))]
    detection = [('Device', '' if did and device else device), ('User', escape(str(a['user_name']))), ('Seen (UTC)', _utc(alert.get('timestamp') or a['created_timestamp']))]
    if network:  # nothing ran that Falcon knows of, so all of it goes together
        detection, about = detection + about, []

    found = _indicators(alert, a)
    cells = ''.join('<tr><td style="padding:5px 12px 5px 8px;border:0;border-top:%s;white-space:nowrap;width:1%%;%s">%s</td><td style="padding:5px 8px;border:0;border-top:%s">%s</td></tr>'
                    % (LINE, MUTED, escape(kind), LINE, _code(value, 300)) for kind, value in found[:12])
    more = '<div style="padding:6px 8px;%s">+%d more in Falcon</div>' % (MUTED, len(found) - 12) if len(found) > 12 else ''
    lookup = '<table style="border-collapse:collapse;width:auto;font-size:13px;border:%s">%s</table>%s' % (LINE, cells, more) if found else ''

    calls = unique('%s %s:%s %s' % ('from' if str(n.get('connection_direction')) == '1' else 'to', n.get('remote_address'), n.get('remote_port'), n.get('protocol') or '')
                   for n in rows(alert, 'network_accesses'))
    files = unique(str(f.get('filepath') or '').rstrip('\\/') + ('/' if str(f.get('filepath')).startswith('/') else '\\') + str(f.get('filename')) for f in rows(alert, 'files_written'))
    rest = _table(about + [
        ('File', _code(a['filepath']) if a['filepath'] else ''),
        ('File is seen', _joined('%s in your company' % seen['local_prevalence'] if seen['local_prevalence'] else '', '%s worldwide' % seen['global_prevalence'] if seen['global_prevalence'] else '')),
        ('Files written', _some(files)), ('Connections', _some(calls)), ('Technique', _joined(*[name for name, _ in pairs if name]))])
    return ('<div style="font-family:inherit;font-size:14px;line-height:1.4;border-left:4px solid %s;padding:4px 0 4px 14px;width:auto">%s</div>' % (
        color, top + story + _section('What to check', escape(check)) + _section('Detection', _table(detection)) + _section('What ran', _tree(alert, a))
        + _section('Indicators (%d)' % len(found), lookup) + _section('More', rest)))


def _some(values, most=8):
    more = len(values) - most
    return '<br>'.join(_code(v, 300) for v in values[:most]) + ('<br>and %d more' % more if more > 0 else '')
