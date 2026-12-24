"""Turns what a person types into what Falcon wants: lists, dates, filters."""
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone

from connectors.core.connector import ConnectorError

HOST_ID = re.compile(r'^[0-9a-f]{32}$')
UUID = re.compile(r'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$', re.I)
PICKED = re.compile(r'\(([^()\s]+)\)\s*$')  # a choice of a dropdown: "Workstations (cb861ede...)"
RELATIVE = re.compile(r'^(?:now-|last\s*)?(\d+)\s*(m|h|d|w)$', re.I)
SEVERITY = {'Informational': 1, 'Low': 20, 'Medium': 40, 'High': 60, 'Critical': 80}


def blank(value):
    return value is None or value == '' or value == [] or value == {}


def many(value, name='', need=False, most=None):
    """A list, from a list, a JSON list or text separated by commas or lines. Keeps the order, drops repeats."""
    if isinstance(value, str) and value.strip().startswith('['):
        try:
            value = json.loads(value)
        except ValueError:
            pass
    if blank(value):
        items = []
    elif isinstance(value, (list, tuple)):
        items = [str(v).strip() for v in value]
    else:
        items = [part.strip() for part in re.split(r'[,\n]', str(value))]
    items = list(dict.fromkeys(i for i in items if i))
    if need and not items:
        raise ConnectorError('%s is required.' % name)
    if most and len(items) > most:
        raise ConnectorError('%s: at most %d at once, not %d.' % (name, most, len(items)))
    return items


def text(params, key, name, need=True):
    value = params.get(key)
    value = '' if value is None else str(value).strip()
    if need and not value:
        raise ConnectorError('%s is required.' % name)
    return value


def number(value, name, default, least=1, most=None):
    if blank(value):
        return default
    try:
        value = int(value)
    except (TypeError, ValueError):
        raise ConnectorError('%s must be a number, not "%s".' % (name, value))
    if value < least or (most is not None and value > most):
        raise ConnectorError('%s must be %s.' % (name, 'between %d and %d' % (least, most) if most is not None else 'at least %d' % least))
    return value


def yes(value):
    return value is True or str(value).strip().lower() in ('true', 'yes', '1')


def picked(value):
    """The id in a dropdown's choice, or the text itself."""
    value = str(value or '').strip()
    found = PICKED.search(value)
    return found.group(1) if found else value


def moment(value, name):
    """A date, epoch seconds or milliseconds, or 24h, 7d, "last 24h" as an ISO time in UTC."""
    if blank(value):
        return None
    value = str(value).strip()
    ago = RELATIVE.match(value)
    if ago:
        unit = {'m': 'minutes', 'h': 'hours', 'd': 'days', 'w': 'weeks'}[ago.group(2).lower()]
        found = datetime.now(timezone.utc) - timedelta(**{unit: int(ago.group(1))})
    elif re.match(r'^\d{9,13}(\.\d+)?$', value):
        seconds = float(value)
        found = datetime.fromtimestamp(seconds / 1000 if seconds > 1e11 else seconds, timezone.utc)
    else:
        try:
            found = datetime.fromisoformat(re.sub(r'\.\d+', '', value).replace('Z', '+00:00'))
        except ValueError:
            raise ConnectorError('%s is not a date, nor a period such as 24h or 7d: "%s".' % (name, value))
        found = found.replace(tzinfo=timezone.utc) if found.tzinfo is None else found.astimezone(timezone.utc)
    return found.strftime('%Y-%m-%dT%H:%M:%SZ')


def epoch(value):
    """Epoch seconds of one of Falcon's times, or '' when there is none. FortiSOAR's date fields take this."""
    try:
        return int(datetime.fromisoformat(re.sub(r'\.\d+', '', str(value)).replace('Z', '+00:00')).timestamp())
    except ValueError:
        return ''


# Falcon Query Language. A value stands in single quotes, with quotes and backslashes in it escaped.

def quoted(value):
    return "'%s'" % str(value).replace('\\', '\\\\').replace("'", "\\'")


def equals(field, values):
    """field:'a', or field:['a','b'] for any of them. Nothing for no value."""
    values = many(values)
    if not values:
        return ''
    return '%s:%s' % (field, quoted(values[0]) if len(values) == 1 else '[%s]' % ','.join(quoted(v) for v in values))


def like(field, value):
    """A text that may hold * as a wildcard."""
    if blank(value):
        return ''
    return '%s:%s%s' % (field, '*' if '*' in str(value) else '', quoted(str(value).strip()))


def since(field, value, name, sign='>='):
    when = moment(value, name)
    return "%s:%s'%s'" % (field, sign, when) if when else ''


def all_of(*parts):
    """Joins conditions with AND. A filter that holds its own OR (a comma outside of quotes and brackets) is put in brackets."""
    return '+'.join('(%s)' % p if _has_or(p) else p for p in (str(p or '').strip() for p in parts) if p)


def _has_or(part):
    bare = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", '', part)
    while re.search(r'\[[^\[\]]*\]|\([^()]*\)', bare):
        bare = re.sub(r'\[[^\[\]]*\]|\([^()]*\)', '', bare)
    return ',' in bare


def indicator_type(value):
    """sha256, md5, ipv4, ipv6 or domain, from the look of the value."""
    value = value.strip()
    if re.match(r'^[0-9a-fA-F]{64}$', value):
        return 'sha256'
    if re.match(r'^[0-9a-fA-F]{32}$', value):
        return 'md5'
    try:
        return 'ipv%d' % ipaddress.ip_address(value).version
    except ValueError:
        pass
    if re.match(r'^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$', value, re.I):
        return 'domain'
    raise ConnectorError('"%s" is not a SHA256, an MD5, an IP address or a domain. Those are the kinds CrowdStrike takes.' % value)
