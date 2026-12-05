import sys
import unittest
import ipaddress
import tempfile
from unittest.mock import Mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'gateway'))
from adapter import sanitize_config
from backend import Backend, parse_countries, classify_error

CONFIG = '''[Interface]
PrivateKey = secret
Address = 10.7.0.2/32
DNS = 10.7.0.1
[Peer]
PublicKey = peer
Endpoint = 93.184.216.34:51820
AllowedIPs = 0.0.0.0/0, ::/0
'''

class AdapterTests(unittest.TestCase):
    def test_config_uses_managed_table_and_ignores_remote_dns_ipv6(self):
        text, endpoint = sanitize_config(CONFIG)
        self.assertEqual(endpoint, ('93.184.216.34', 51820))
        self.assertIn('Table = 51820', text)
        self.assertIn('FwMark = 51820', text)
        self.assertNotIn('DNS', text)
        self.assertNotIn('::/0', text)
        self.assertIn('AllowedIPs = 0.0.0.0/0', text)

    def test_reject_hooks_and_unsafe_config(self):
        for key in ['PreUp', 'PostUp', 'PreDown', 'PostDown', 'SaveConfig', 'Table', 'FwMark']:
            with self.subTest(key=key), self.assertRaises(ValueError):
                sanitize_config(CONFIG.replace('DNS =', key+' ='))
        for endpoint in ['127.0.0.1:123', '10.0.0.1:53', '[::1]:12', 'host.example:443', '1.2.3.4:0']:
            with self.subTest(endpoint=endpoint), self.assertRaises(ValueError):
                sanitize_config(CONFIG.replace('93.184.216.34:51820', endpoint))

    def test_duplicate_peer_and_nondefault_routes_rejected(self):
        with self.assertRaises(ValueError):
            sanitize_config(CONFIG + '\n[Peer]\nPublicKey = other\n')
        with self.assertRaises(ValueError):
            sanitize_config(CONFIG.replace('0.0.0.0/0, ::/0', '10.0.0.0/8'))

    def test_provider_cidr_exclusion_list_normalizes_to_full_tunnel(self):
        # Real service excludes several control-plane addresses via a long CIDR
        # list. Our separate root routing policy provides those exceptions.
        routes = ipaddress.ip_network('0.0.0.0/0').address_exclude(ipaddress.ip_network('93.184.216.34/32'))
        value = ', '.join(str(net) for net in routes) + ', ::/1, 8000::/1'
        clean, _ = sanitize_config(CONFIG.replace('0.0.0.0/0, ::/0', value))
        self.assertIn('AllowedIPs = 0.0.0.0/0', clean)

    def test_country_table_parsing_is_pinned_to_actual_cli_format(self):
        self.assertEqual(parse_countries('Available countries (4) for IP type: residential\n\nCODE  COUNTRY       CODE  COUNTRY\nBE    Belgium       NL    Netherlands\nDE    Germany       US    United States\n'), ['BE','DE','NL','US'])
        self.assertEqual(parse_countries('Available countries (0) for IP type: residential\n'), [])
        with self.assertRaises(ValueError):
            parse_countries('unexpected NL response')

    def test_error_classification_never_exposes_input(self):
        self.assertEqual(classify_error('secret HTTP status 401 token').code, 'needs_auth')
        self.assertEqual(classify_error('HTTP status 429').retry_after, 60)
        self.assertEqual(classify_error('HTTP status 402').code, 'account_error')
        self.assertNotIn('secret', str(classify_error('secret unrecognized failure')))

    def test_disconnect_without_upstream_session_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            firewall = Mock()
            backend = Backend(firewall)
            backend.state_dir = Path(directory)
            backend._command = Mock(side_effect=AssertionError('must not call upstream without a session'))
            backend.disconnect(timeout=20)
            backend.disconnect(timeout=20)
            self.assertEqual(firewall.block.call_count, 2)
            self.assertEqual(firewall.clear_candidate.call_count, 2)
            backend._command.assert_not_called()

if __name__ == '__main__':
    unittest.main()
