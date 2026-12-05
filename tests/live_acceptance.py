"""Opt-in live subscription test. Requires completed vpnctl auth.

Performs a real rotation, keeps the gateway/workload running and records only
hashed public IPs, equality results and nonsecret controller metadata.
"""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]


def compose(*args, timeout=650):
    result = subprocess.run(['docker', 'compose', *args], cwd=ROOT,
                            capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError('compose command failed: ' + ' '.join(args[:4]))
    return result.stdout.strip()


def status():
    return json.loads(compose('exec', '-T', 'vpn', 'vpnctl', 'status', '--json'))


def workload_ip():
    return compose('exec', '-T', 'workload', 'curl', '-4', '--fail', '--silent',
                   '--noproxy', '*', '--connect-timeout', '5', '--max-time', '15', 'https://api.ipify.org')


def main():
    initial = status()
    if not initial['ready']:
        raise RuntimeError('Gateway must be authenticated and ready first')
    compose('up', '-d', 'workload')
    before = workload_ip()
    if before != initial['observed_ip']:
        raise RuntimeError('Workload IP does not match verified gateway')
    gateway_id = compose('ps', '-q', 'vpn')
    started = time.monotonic()
    # The same explicit country can still trigger automatic fallback.
    final = json.loads(compose('exec', '-T', 'vpn', 'vpnctl', 'rotate'))
    after = workload_ip()
    checks = {
        'gateway_ready_before_and_after': initial['ready'] and final['ready'],
        'workload_matches_verified_exit_before': before == initial['observed_ip'],
        'workload_matches_verified_exit_after': after == final['observed_ip'],
        'exit_ip_changed': before != after,
        'gateway_container_unchanged': gateway_id == compose('ps', '-q', 'vpn'),
    }
    receipt = {
        'scope': 'live Mysterium subscription and separate unprivileged Compose workload',
        'passed': all(checks.values()), 'checks': checks,
        'ip_before_sha256': hashlib.sha256(before.encode()).hexdigest(),
        'ip_after_sha256': hashlib.sha256(after.encode()).hexdigest(),
        'country_before': initial['current_country'], 'country_after': final['current_country'],
        'attempts': final['attempts'], 'elapsed_seconds': round(time.monotonic()-started, 2),
        'image_id': subprocess.check_output(['docker', 'inspect', '--format', '{{.Image}}', gateway_id], text=True).strip(),
        'classification_evidence': 'residential and country requested/provider-reported; egress and change independently observed',
    }
    output = ROOT / 'evidence/live-acceptance.json'
    output.write_text(json.dumps(receipt, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(receipt, indent=2))
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())
