"""Opt-in live disconnect/restart test; preserves credentials, recreates workload."""
import hashlib
import json
from pathlib import Path
import subprocess
import time

from live_acceptance import ROOT, compose, status, workload_ip


def wait_status():
    for _ in range(40):
        try:
            return status()
        except RuntimeError:
            time.sleep(0.5)
    raise RuntimeError('Controller did not restart')


def main():
    initial = status()
    if not initial['observed_ip']:
        raise RuntimeError('A previously verified connection is required')
    stopped = json.loads(compose('exec', '-T', 'vpn', 'vpnctl', 'disconnect'))
    attempt = subprocess.run(['docker', 'compose', 'exec', '-T', 'workload', 'curl', '-4',
                              '--silent', '--fail', '--noproxy', '*', '--max-time', '3', 'https://api.ipify.org'],
                             cwd=ROOT, capture_output=True, text=True, timeout=10)
    # Compose otherwise restarts dependents and waits for service_healthy; an
    # explicitly disconnected gateway is intentionally unhealthy.
    compose('restart', '--no-deps', 'vpn')
    restarted = wait_status()
    connected = json.loads(compose('exec', '-T', 'vpn', 'vpnctl', 'connect'))
    # Restarted gateway namespaces and retained workload namespaces must be
    # explicitly reconciled. The old workload was blocked before restart.
    compose('up', '-d', '--force-recreate', '--no-deps', 'workload')
    observed = workload_ip()
    checks = {
        'explicit_disconnect_disables_recovery': not stopped['enabled'] and not stopped['ready'],
        'workload_blocked_after_disconnect': attempt.returncode != 0 and not attempt.stdout.strip(),
        'restart_preserves_stopped_intent': not restarted['enabled'] and not restarted['ready'],
        'restart_preserves_verified_baseline': restarted['observed_ip'] == initial['observed_ip'],
        'resume_requires_different_ip': connected['ready'] and connected['observed_ip'] != initial['observed_ip'],
        'recreated_workload_uses_verified_tunnel': observed == connected['observed_ip'],
    }
    receipt = {'scope': 'live explicit disconnect, gateway restart and coordinated workload recreation',
               'passed': all(checks.values()), 'checks': checks,
               'ip_before_sha256': hashlib.sha256(initial['observed_ip'].encode()).hexdigest(),
               'ip_after_sha256': hashlib.sha256(observed.encode()).hexdigest(),
               'country_after': connected['current_country'], 'attempts': connected['attempts']}
    (ROOT / 'evidence/lifecycle-acceptance.json').write_text(json.dumps(receipt, indent=2)+'\n', encoding='utf-8')
    print(json.dumps(receipt, indent=2))
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
