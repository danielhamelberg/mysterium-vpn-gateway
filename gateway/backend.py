"""Pinned mystvpn command adapter; private output never enters status/logs."""
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time
from urllib.parse import urlsplit

from network import Firewall, iface_name, run
from rotation import BackendError


class ActivationLines:
    """Only emit complete activation URLs, regardless of pipe read boundaries."""
    def __init__(self):
        self.pending = ''

    def feed(self, chunk, final=False):
        self.pending += chunk.decode('utf-8', errors='replace')
        lines = self.pending.split('\n')
        self.pending = '' if final else lines.pop()
        urls = []
        for line in lines:
            for url in re.findall(r'https://[^\s\x1b]+', line):
                parsed = urlsplit(url)
                if parsed.netloc == 'app.mysteriumvpn.com' and parsed.path == '/oauth/authorize':
                    urls.append(url)
        return urls


def parse_countries(text):
    text = re.sub(r'\x1b\[[0-9;]*m', '', text)
    count = re.search(r'Available countries \((\d+)\) for IP type: residential', text)
    if not count:
        raise ValueError('unsupported_country_output')
    result = []
    for line in text.splitlines():
        # Table columns use at least two spaces; country names use single spaces.
        result.extend(re.findall(r'(?:^|\s{2,})([A-Z]{2})\s{2,}', line))
    result = sorted(set(result))
    if len(result) != int(count.group(1)):
        raise ValueError('incomplete_country_output')
    return result


def classify_error(text):
    if re.search(r'authentication (required|expired|failed)|HTTP status 401|token not found', text, re.I):
        return BackendError('needs_auth')
    if re.search(r'HTTP status (402|403)|subscription.*required|limit.*exceeded', text, re.I):
        return BackendError('account_error')
    if '429' in text or 'too many requests' in text.lower():
        return BackendError('rate_limited', retry_after=60)
    return BackendError('client_failed')


class Backend:
    def __init__(self, firewall=None):
        self.firewall = firewall or Firewall()
        self.state_dir = Path(os.environ.get('XDG_CONFIG_HOME', '/state')) / 'mystvpn'

    def _command(self, args, timeout):
        if timeout <= 0:
            raise BackendError('deadline')
        env = dict(os.environ, MYSTVPN_DEBUG='false', NO_COLOR='1')
        proc = subprocess.Popen(['/usr/bin/mystvpn', *args], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, env=env, start_new_session=True)
        try:
            out, err = proc.communicate(timeout=min(timeout, 90))
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.communicate()
            raise BackendError('client_timeout') from None
        if proc.returncode:
            raise classify_error(out + err)
        return out

    def block(self):
        self.firewall.block()

    def allow(self, interface, lease_seconds):
        self.firewall.allow(interface, lease_seconds)

    def connect(self, country, city, timeout):
        self._command(['connect', '--country', country, '--city', city, '--ip-type', 'residential'], timeout)
        try:
            session = json.loads((self.state_dir / 'session.json').read_text())
            interface = iface_name(Path(session['config_path']).stem)
            return {k: session[k] for k in ('exit_ip', 'country', 'ip_type')} | {'interface': interface}
        except (OSError, ValueError, KeyError):
            raise BackendError('invalid_session') from None

    def countries(self, timeout):
        try:
            return parse_countries(self._command(['countries', '--ip-type', 'residential'], timeout))
        except ValueError:
            raise BackendError('country_parse_failed') from None

    def verify(self, session, timeout):
        deadline = time.monotonic() + min(timeout, 25)
        for url in ('https://api.ipify.org', 'https://checkip.amazonaws.com'):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                result = run(['setpriv', '--reuid=10001', '--regid=10001', '--clear-groups',
                              '--no-new-privs', 'curl', '-4', '--fail', '--silent', '--show-error',
                              '--noproxy', '*', '--proto', '=https', '--connect-timeout', '5',
                              '--max-time', str(min(10, remaining)), url], timeout=remaining)
                observed = str(ipaddress.IPv4Address(result.stdout.strip()))
                handshake = run(['wg', 'show', iface_name(session['interface']), 'latest-handshakes'], timeout=3)
                stamps = [int(line.split()[-1]) for line in handshake.stdout.splitlines()]
                if not stamps or not all(0 <= time.time() - stamp <= 180 for stamp in stamps):
                    raise BackendError('stale_handshake')
                return observed
            except (ValueError, subprocess.SubprocessError, BackendError):
                continue
        raise BackendError('verification_failed')

    def disconnect(self, timeout):
        self.block()
        try:
            if (self.state_dir / 'session.json').exists():
                self._command(['disconnect'], timeout)
        finally:
            # Remove any orphan interface even if the client lost its session file.
            for file in Path('/run/vpn/wireguard').glob('mvpn-*.conf'):
                run(['ip', 'link', 'del', iface_name(file.stem)], check=False)
                file.unlink(missing_ok=True)
            self.firewall.clear_candidate()

    def auth(self, emit, timeout=310):
        # Stream ONLY the expected activation URL directly to the requesting
        # operator; it is never retained by the server or Docker logs.
        import selectors
        proc = subprocess.Popen(['/usr/bin/mystvpn', 'auth'], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT,
                                env=dict(os.environ, MYSTVPN_DEBUG='false', NO_COLOR='1'),
                                start_new_session=True)
        output = []
        activation = ActivationLines()
        deadline = time.monotonic() + timeout
        selector = selectors.DefaultSelector()
        selector.register(proc.stdout, selectors.EVENT_READ)
        try:
            while time.monotonic() < deadline:
                if not selector.select(timeout=min(1, max(0, deadline-time.monotonic()))):
                    continue
                chunk = os.read(proc.stdout.fileno(), 8192)
                if not chunk:
                    for url in activation.feed(b'', final=True):
                        emit({'event': 'auth_url', 'url': url})
                    break
                line = chunk.decode('utf-8', errors='replace')
                output.append(line)
                for url in activation.feed(chunk):
                    emit({'event': 'auth_url', 'url': url})
            if proc.poll() is None:
                proc.wait(timeout=max(0.1, deadline-time.monotonic()))
            if proc.returncode:
                raise classify_error(''.join(output))
            emit({'event': 'auth_complete'})
        except subprocess.TimeoutExpired:
            raise BackendError('auth_timeout') from None
        finally:
            selector.close()
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
