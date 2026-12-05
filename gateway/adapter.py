"""Restricted wg-quick adapter. No execution of provider-supplied hooks."""
import ipaddress
import os
from pathlib import Path
import re
import sys

from network import Firewall, iface_name, run


def sanitize_config(text):
    sections = {'Interface': {}, 'Peer': {}}
    seen_sections = set()
    section = None
    permitted = {
        'Interface': {'PrivateKey', 'Address', 'DNS', 'MTU', 'ListenPort'},
        'Peer': {'PublicKey', 'PresharedKey', 'Endpoint', 'AllowedIPs', 'PersistentKeepalive'},
    }
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('['):
            section = line[1:-1]
            if line != f'[{section}]' or section not in sections or section in seen_sections:
                raise ValueError('unsupported_section')
            seen_sections.add(section)
            continue
        if section is None or '=' not in line:
            raise ValueError('invalid_config')
        key, value = (s.strip() for s in line.split('=', 1))
        if key not in permitted[section] or key in sections[section] or not value:
            raise ValueError('unsupported_config_key')
        sections[section][key] = value
    interface, peer = sections['Interface'], sections['Peer']
    if not all(k in interface for k in ('PrivateKey', 'Address')) or not all(k in peer for k in ('PublicKey', 'Endpoint', 'AllowedIPs')):
        raise ValueError('incomplete_config')
    address, sep, port_text = peer['Endpoint'].rpartition(':')
    endpoint = ipaddress.IPv4Address(address)
    if not sep or not endpoint.is_global or not port_text.isdigit() or not 1 <= int(port_text) <= 65535:
        raise ValueError('unsupported_endpoint')
    routes = [ipaddress.ip_network(x.strip()) for x in peer['AllowedIPs'].split(',')]
    covered = sum(net.num_addresses for net in ipaddress.collapse_addresses(net for net in routes if net.version == 4))
    # The provider's full-internet config may exclude its control servers using
    # hundreds of CIDRs. Root-only policy routing already supplies that bypass;
    # application traffic must never inherit provider bypass routes.
    if covered < (2 ** 32) * 0.99:
        raise ValueError('unsupported_routes')
    addresses = [ipaddress.ip_interface(x.strip()) for x in interface['Address'].split(',')]
    ipv4 = [str(x) for x in addresses if x.version == 4]
    if not ipv4:
        raise ValueError('missing_ipv4_address')
    interface['Address'] = ', '.join(ipv4)
    interface.pop('DNS', None)
    for key, lower, upper in [('MTU', 576, 9000), ('ListenPort', 1, 65535)]:
        if key in interface and (not interface[key].isdigit() or not lower <= int(interface[key]) <= upper):
            raise ValueError('invalid_numeric_setting')
    if 'PersistentKeepalive' in peer and (not peer['PersistentKeepalive'].isdigit() or not 0 <= int(peer['PersistentKeepalive']) <= 65535):
        raise ValueError('invalid_keepalive')
    peer['AllowedIPs'] = '0.0.0.0/0'
    interface['Table'] = '51820'
    interface['FwMark'] = '51820'
    # Maintain an idle tunnel so handshake freshness is meaningful.
    peer['PersistentKeepalive'] = '25'
    result = ''
    for section, entries in sections.items():
        result += f'[{section}]\n' + ''.join(f'{k} = {v}\n' for k, v in entries.items())
    return result, (str(endpoint), int(port_text))


def main():
    try:
        action, source = sys.argv[1:]
        if action not in ('up', 'down'):
            raise ValueError('unsupported_action')
        source = Path(source)
        allowed = Path(os.environ.get('XDG_CONFIG_HOME', '/state')) / 'mystvpn/wireguard/configs'
        if source.parent.resolve() != allowed.resolve() or source.is_symlink() or not re.fullmatch(r'mvpn-[\w-]+\.conf', source.name):
            raise ValueError('unmanaged_config')
        interface = iface_name(source.stem)
        runtime = Path('/run/vpn/wireguard')
        runtime.mkdir(mode=0o700, parents=True, exist_ok=True)
        safe_path = runtime / source.name
        firewall = Firewall()
        firewall.block()
        if action == 'up':
            clean, endpoint = sanitize_config(source.read_text())
            safe_path.write_text(clean)
            safe_path.chmod(0o600)
            firewall.candidate(interface, endpoint)
            try:
                # stdout/stderr must never expose the private configuration.
                run(['/usr/bin/wg-quick', 'up', str(safe_path)], timeout=30)
            except Exception:
                run(['/usr/bin/wg-quick', 'down', str(safe_path)], timeout=15, check=False)
                firewall.clear_candidate()
                raise
        else:
            if safe_path.exists():
                run(['/usr/bin/wg-quick', 'down', str(safe_path)], timeout=15, check=False)
                safe_path.unlink(missing_ok=True)
            else:
                run(['ip', 'link', 'del', interface], check=False)
            firewall.clear_candidate()
        return 0
    except Exception:
        print('container tunnel adapter failed; traffic remains blocked', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
