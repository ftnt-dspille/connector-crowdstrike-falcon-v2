"""Everything that is sent to CrowdStrike goes through Falcon.call: sign-in, retries and error texts live here."""
import hashlib
import threading
import time

import requests
from connectors.core.connector import ConnectorError, get_logger

logger = get_logger('crowdstrike-falcon-v2')

TIMEOUT = 60
ATTEMPTS = 4
LONGEST_WAIT = 60
EARLY = 60  # seconds before its end that a token is replaced

# One token per API client and worker process, instead of one per operation.
_tokens = {}
_lock = threading.Lock()


class FalconError(ConnectorError):
    """Falcon's refusal. `status` is the HTTP status, `code` the first error code in the answer."""

    def __init__(self, message, status=0, code=0):
        super().__init__(message)
        self.status = status
        self.code = code


def base_url(config):
    cloud = (config.get('cloud') or '').strip()
    url = (config.get('base_url') or '').strip() if cloud in ('', 'Custom URL') else cloud
    if not url:
        raise ConnectorError('Choose the CrowdStrike cloud, or enter a Base URL.')
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    return url.rstrip('/')


def _errors(body):
    found = body.get('errors') if isinstance(body, dict) else None
    return [e for e in found or [] if isinstance(e, dict)]


class Falcon(object):
    def __init__(self, config):
        self.base = base_url(config)
        self.client_id = (config.get('client_id') or '').strip()
        self.secret = (config.get('client_secret') or '').strip()
        self.member = (config.get('member_cid') or '').strip()
        self.verify = config.get('verify_ssl') is not False
        if not self.client_id or not self.secret:
            raise ConnectorError('Client ID and Client Secret are required.')
        self.key = hashlib.sha256('\n'.join((self.base, self.client_id, self.secret, self.member)).encode()).hexdigest()

    def _send(self, method, path, **kwargs):
        try:
            return requests.request(method, self.base + path, timeout=TIMEOUT, verify=self.verify, **kwargs)
        except requests.exceptions.SSLError:
            raise ConnectorError('The certificate of %s is not trusted. Clear "Verify SSL" only for a server you know.' % self.base)
        except requests.exceptions.RequestException as err:
            raise ConnectorError('Cannot reach %s: %s' % (self.base, type(err).__name__))

    def _token(self):
        with _lock:
            token, ends = _tokens.get(self.key, ('', 0))
            if token and time.time() < ends:
                return token
            form = {'client_id': self.client_id, 'client_secret': self.secret}
            if self.member:
                form['member_cid'] = self.member
            answer = self._retry(lambda: self._send('POST', '/oauth2/token', data=form), safe=True)
            body = self._json(answer)
            if answer.status_code not in (200, 201) or not body.get('access_token'):
                texts = '; '.join(str(e.get('message')) for e in _errors(body)) or 'HTTP %s' % answer.status_code
                if answer.status_code == 429 or answer.status_code >= 500:
                    raise FalconError('CrowdStrike is busy or unavailable, so the sign-in failed: %s. Try again in a few '
                                      'minutes.' % texts.rstrip('.'), answer.status_code)
                raise FalconError('CrowdStrike refused the sign-in: %s. Check the Client ID, the Client Secret and that the cloud is '
                                  'the one shown as Base URL in the Falcon console.' % texts, answer.status_code)
            _tokens[self.key] = (body['access_token'], time.time() + max(int(body.get('expires_in') or 1799) - EARLY, 30))
            return body['access_token']

    @staticmethod
    def _json(answer):
        try:
            body = answer.json()
        except ValueError:
            body = None
        return body if isinstance(body, dict) else {}

    @staticmethod
    def _wait(answer, attempt):
        """How long to wait: X-Ratelimit-Retryafter holds a time in epoch seconds, Retry-After a number of seconds."""
        for name, shift in (('X-Ratelimit-Retryafter', time.time()), ('Retry-After', 0)):
            try:
                return max(float(answer.headers.get(name)) - shift, 0.5)
            except (TypeError, ValueError):
                continue
        return 2 ** attempt

    def _retry(self, send, safe):
        """Again after 429, and after 502 to 504 when repeating the call changes nothing (`safe`)."""
        for attempt in range(1, ATTEMPTS + 1):
            answer = send()
            if answer.status_code != 429 and not (safe and answer.status_code in (502, 503, 504)):
                break
            wait = self._wait(answer, attempt)
            if attempt == ATTEMPTS or wait > LONGEST_WAIT:
                break
            time.sleep(wait)
        return answer

    def call(self, method, path, params=None, body=None, raw=False, scope='', safe=None):
        """One call. Falcon's JSON answer, or the bytes with `raw`. Anything Falcon refuses raises FalconError."""
        params = {k: v for k, v in (params or {}).items() if v is not None and v != '' and v != []}
        safe = method == 'GET' if safe is None else safe
        for again in (True, False):
            token = self._token()
            headers = {'Authorization': 'Bearer ' + token, 'Accept': '*/*' if raw else 'application/json'}
            answer = self._retry(lambda: self._send(method, path, params=params, json=body, headers=headers), safe)
            if answer.status_code != 401 or not again:
                break
            with _lock:  # the token was revoked before its end
                if _tokens.get(self.key, ('',))[0] == token:
                    _tokens.pop(self.key)
        logger.info('%s %s: HTTP %s', method, path, answer.status_code)
        if raw and answer.ok:
            return answer.content
        if answer.status_code == 204 or (answer.ok and not answer.content):
            return {'resources': [], 'errors': []}
        parsed = self._json(answer)
        errors = _errors(parsed)
        # With ids that exist and ids that do not, Falcon answers with both resources and errors: that is an answer.
        if answer.ok and not (errors and not parsed.get('resources')):
            if not parsed:
                raise ConnectorError('%s did not answer %s as CrowdStrike does. Check the cloud or Base URL.' % (self.base, path))
            return parsed
        if parsed.get('resources') and errors and answer.status_code == 404:
            return parsed
        raise self._refusal(answer, method, path, errors, scope)

    @staticmethod
    def _refusal(answer, method, path, errors, scope):
        status = answer.status_code
        code = errors[0].get('code') if errors else 0
        text = '; '.join(str(e.get('message') or e.get('code')) for e in errors[:5]) or (answer.reason or '')
        if status == 403 and 'policy' not in text:  # a host's response policy can refuse too
            text += '. The API client lacks a scope%s. Add it in the Falcon console under Support and resources, API clients and keys' % (
                ': ' + scope if scope else '')
        elif status == 429:
            text = 'CrowdStrike is limiting requests. Try again in a minute'
        return FalconError('CrowdStrike refused %s %s (HTTP %s): %s.' % (method, path, status, text.rstrip('.')), status,
                           code if isinstance(code, int) else 0)
