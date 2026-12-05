"""Namespace-local routing and a firewall independent of wg-quick lifecycle."""
import json
import re
import subprocess

TABLE = 'vpn_guard'
ROUTE_TABLE = '51820'
PROBE_UID = 10001


def run(args, *, input=None, timeout=15, check=True):
    return subprocess.run(args, input=input, text=True, capture_output=True,
                          timeout=timeout, check=check)


def nft(script):
    run(['nft', '-f', '-'], input=script)


def iface_name(value):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,15}', value):
        raise ValueError('invalid_interface')
    return value


class Firewall:
    def initialize(self):
        # Existing rules survive process restart until this atomic replacement.
        exists = run(['nft', 'list', 'table', 'inet', TABLE], check=False).returncode == 0
        prefix = f'delete table inet {TABLE}\n' if exists else ''
        nft(prefix + '''table inet vpn_guard {
 set ready { type ifname; flags timeout; }
 set candidate { type ifname; }
 set endpoints { type ipv4_addr . inet_service; }
 chain output {
  type filter hook output priority -150; policy drop;
  meta nfproto ipv6 counter drop
  meta mark 51820 ip daddr . udp dport @endpoints counter accept
  meta skuid 0 oifname "lo" accept
  meta skuid 0 ct state established,related accept
  meta skuid 0 tcp dport { 443, 53 } accept
  meta skuid 0 udp dport 53 accept
  ip daddr 127.0.0.0/8 counter drop
  meta skuid 10001 oifname @candidate counter accept
  meta skuid != 0 oifname @ready counter accept
  counter drop
 }
 chain input {
  type filter hook input priority -150; policy drop;
  meta nfproto ipv6 drop
  iifname "lo" accept
  ct state established,related accept
 }
 chain forward {
  type filter hook forward priority -150; policy drop;
 }
}
''')
        # Specific rules precede ordinary routing. An unreachable default prevents
        # non-root traffic falling through to main when the tunnel disappears.
        for priority in ('90', '100', '110'):
            while run(['ip', 'rule', 'del', 'priority', priority], check=False).returncode == 0:
                pass
        run(['ip', 'route', 'replace', 'unreachable', 'default', 'metric', '32760', 'table', ROUTE_TABLE])
        run(['ip', 'rule', 'add', 'priority', '90', 'fwmark', ROUTE_TABLE, 'lookup', 'main'])
        run(['ip', 'rule', 'add', 'priority', '100', 'uidrange', '0-0', 'lookup', 'main'])
        run(['ip', 'rule', 'add', 'priority', '110', 'lookup', ROUTE_TABLE])

    def block(self):
        nft('flush set inet vpn_guard ready\n')

    def candidate(self, interface, endpoint):
        interface = iface_name(interface)
        address, port = endpoint  # Sanitizer has validated address and port.
        nft('flush set inet vpn_guard candidate\n'
            'flush set inet vpn_guard endpoints\n'
            f'add element inet vpn_guard endpoints {{ {address} . {port} }}\n'
            f'add element inet vpn_guard candidate {{ "{interface}" }}\n')

    def clear_candidate(self):
        nft('flush set inet vpn_guard candidate\nflush set inet vpn_guard endpoints\n')

    def allow(self, interface, lease_seconds):
        interface = iface_name(interface)
        lease = int(lease_seconds)
        if not 1 <= lease <= 3600:
            raise ValueError('invalid_lease')
        nft('flush set inet vpn_guard ready\n'
            f'add element inet vpn_guard ready {{ "{interface}" timeout {lease}s }}\n')

    def ready(self):
        data = json.loads(run(['nft', '-j', 'list', 'set', 'inet', TABLE, 'ready']).stdout)
        return any(item.get('set', {}).get('elem') for item in data['nftables'])

    def preflight(self):
        run(['ip', 'link', 'add', 'vpn-preflight', 'type', 'wireguard'])
        run(['ip', 'link', 'del', 'vpn-preflight'])
