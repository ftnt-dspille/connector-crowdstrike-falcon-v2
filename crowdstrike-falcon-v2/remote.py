"""Scripts on hosts through real time response: your own, and the ones in host_scripts that look a host over, search it or clean it up."""
import base64
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PureWindowsPath

HERE = Path(__file__).resolve().parent / 'host_scripts'
END = 'FSR-EXIT'
TEMP = re.compile(r'^(/tmp/|/var/tmp/|/dev/shm/)|\\(temp|public|downloads)\\|\\appdata\\(local\\temp|roaming)\\', re.I)
FETCH = re.compile(r'(curl|wget)\b[^|;]*[|;]\s*(sudo\s+)?(ba|z|da)?sh\b|/dev/tcp/|base64\s+(-d|--decode)|-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|downloadstring|invoke-webrequest'
                   r'|\biwr\b|frombase64string|mshta|\bnc\b.*\s-e\b', re.I)
SENSOR = re.compile('falcon-sensor|csfalcon', re.I)  # talks to CrowdStrike all the time
FIELDS = {'host': ('os', 'version', 'started', 'seen'), 'process': ('pid', 'parent_pid', 'user', 'started', 'name', 'command', 'path'),
          'connection': ('protocol', 'state', 'local', 'remote', 'pid', 'process'), 'session': ('user', 'terminal', 'since', 'source'),
          'login': ('user', 'kind', 'time', 'source'), 'persistence': ('type', 'name', 'command', 'location', 'changed'),
          'file': ('path', 'size', 'changed', 'owner', 'sha256'), 'step': ('result', 'target', 'detail'), 'backup': ('target', 'content')}
FOUND = {'process': ('pid', 'user', 'path', 'command'), 'file': FIELDS['file']}
KINDS = {'process': 'processes', 'connection': 'connections', 'session': 'sessions', 'login': 'logins', 'persistence': 'persistence', 'file': 'files'}


def bundled(name, platform):
    path = HERE / ('%s.%s' % (name, 'ps1' if platform == 'Windows' else 'sh'))
    return path.read_text(encoding='ascii')


def command(script, arguments, platform, seconds):
    """The runscript command for a script and its arguments. The arguments are quoted here, so that no value can become code."""
    if '```' in script or any('```' in a for a in arguments):
        raise ValueError('A script or argument must not have three backticks in a row: Falcon ends the script there.')
    if platform == 'Windows':
        body = '& {\n%s\n} %s' % (script, ' '.join("'%s'" % re.sub("(['\u2018\u2019\u201a\u201b])", r'\1\1', a) for a in arguments))
    else:
        body = '(\nset -- %s\n%s\n)\nprintf \'\\n%s\\t%%s\\n\' "$?"' % (' '.join("'%s'" % a.replace("'", "'\\''") for a in arguments), script, END)
    return 'runscript -Raw=```%s``` -Timeout=%d' % (body, seconds)


def exit_code(output):
    """The output without the line that tells the exit code, and that code. None: the script did not get to its end, or the host is a Windows host."""
    text, mark, code = output.rpartition('\n%s\t' % END)
    return (text, int(code.strip())) if mark and code.strip().isdigit() else (output, None)


def rows(output, fields=None):
    """What a bundled script printed, by kind. `complete` is False when its last line is missing."""
    out, complete = {}, False
    for line in output.splitlines():
        kind, *values = line.split('\t')[1:] if line.startswith('FSR\t') else ['']
        names = (fields or FIELDS).get(kind)
        if kind == 'end':
            complete = True
        elif names:
            out.setdefault(kind, []).append(dict(zip(names, values + [''] * len(names))))
    return out, complete


def _outside(address):
    from .alert_view import outside
    host = address.rpartition(':')[0].strip('[]').split('%')[0]
    return host if outside(host.replace('::ffff:', '')) else ''


def _started_from_temp(command_line):
    words = command_line.split()
    if words and re.match(r'^([\d*/,-]+|@\w+)$', words[0]):  # a cron line: when, who, what
        words = words[1 if words[0].startswith('@') else 5:]
    return any(TEMP.search(w.strip('"\'')) for w in words[:4])


def findings(found):
    """What deserves a look, worst first. `action`, `target` and `check` are what Clean Up Host takes to remove it."""
    out = []

    def add(level, why, kind, what, action='', target='', check=''):
        out.append({'severity': level, 'reason': why, 'kind': kind, 'what': what, 'action': action, 'target': target, 'check': check})
    talks = {}
    for c in found.get('connection', []):
        if _outside(c['remote']):
            talks.setdefault(c['pid'], []).append(c['remote'])
    for p in found.get('process', []):
        path = p['path'].replace(' (deleted)', '')
        name = path.replace('\\', '/').rsplit('/', 1)[-1] or p['name']
        if p['path'].endswith(' (deleted)') and TEMP.search(path):
            why = 'Runs from a temporary folder, and its file was deleted'
        elif TEMP.search(path) or _started_from_temp(p['command']):
            why = 'Runs from a temporary or download folder'
        elif FETCH.search(p['command']) and 'FSR' not in p['command']:
            why = 'Its command line downloads or decodes code'
        else:
            continue
        there = list(dict.fromkeys(talks.get(p['pid'], [])))
        add('Critical' if there else 'High', why + (', and talks to %s' % ', '.join(there[:3]) if there else ''), 'process',
            '%s (%s)%s: %s' % (name, p['pid'], ' by ' + p['user'] if p['user'] else '', p['command'].strip()), 'Stop Process', p['pid'], name)
    for p in found.get('persistence', []):
        why = 'Starts something from a temporary or download folder' if _started_from_temp(p['command']) else 'Its command downloads or decodes code' if FETCH.search(p['command']) else \
            'Loads a library into every process' if p['type'] == 'preload' else ''
        if why:
            action, target, check = {'cron': ('Remove Cron Line', p['location'], p['command']), 'service': ('Remove Service', p['name'], ''),
                                     'task': ('Remove Scheduled Task', p['name'], ''), 'run_key': ('Remove Run Key', p['name'], p['location'])}.get(p['type'], ('', '', ''))
            add('High', why, 'persistence', '%s %s: %s' % (p['type'].replace('_', ' '), p['name'], p['command']), action, target, check)
    for f in found.get('file', []):
        if TEMP.search(f['path']):
            add('Medium', 'New program, script or macro document in a temporary or download folder', 'file', '%s (%s bytes%s)' % (f['path'], f['size'], ', owner ' + f['owner'] if f['owner'] else ''), 'Remove File', f['path'], f['sha256'])
    order = ['Critical', 'High', 'Medium']
    return sorted(out, key=lambda f: order.index(f['severity']))


def clean_up(issues):
    """The findings that can be removed, in the order that works: first what starts a program again, then the program, then its file."""
    order = ['persistence', 'process', 'file']
    return sorted((i for i in issues if i['action']), key=lambda i: order.index(i['kind']))


def outside_addresses(found):
    return list(dict.fromkeys(a for a in (_outside(c['remote']) for c in found.get('connection', []) if not SENSOR.search(c['process'])) if a))


def what_is(value):
    """sha256, path or name."""
    if re.fullmatch(r'[0-9a-fA-F]{64}', value):
        return 'sha256'
    return 'path' if '/' in value or PureWindowsPath(value).drive else 'name'


def unpack(rows_of_backup):
    """The backup of what was removed, as text again."""
    out = []
    for b in rows_of_backup:
        try:
            out.append({'target': b['target'], 'content': base64.b64decode(b['content'], validate=True).decode('utf-8', 'replace')})
        except ValueError:
            out.append(b)
    return out


def at_once(work, items, most=8):
    with ThreadPoolExecutor(most) as pool:
        return list(pool.map(work, items))
