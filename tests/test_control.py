import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'gateway'))
from server import settings_from_env, validate_request

class ControlTests(unittest.TestCase):
    def test_defaults_and_custom_settings(self):
        self.assertEqual(settings_from_env({}).initial_country, 'NL')
        self.assertEqual(settings_from_env({'VPN_COUNTRY': 'de', 'VPN_ALLOW_OTHER_COUNTRIES': 'false'}).initial_country, 'DE')
        self.assertFalse(settings_from_env({'VPN_ALLOW_OTHER_COUNTRIES': 'false'}).allow_other_countries)

    def test_invalid_settings_fail_before_network_enabled(self):
        for env in [{'VPN_COUNTRY':'bad'}, {'VPN_HEALTH_INTERVAL':'nan'}, {'VPN_ALLOW_OTHER_COUNTRIES':'maybe'}, {'VPN_ROTATION_INTERVAL':'-2'}]:
            with self.subTest(env=env), self.assertRaises(ValueError):
                settings_from_env(env)

    def test_only_declared_commands_and_options(self):
        self.assertEqual(validate_request({'command':'rotate','country':'nl'}), {'command':'rotate','country':'NL'})
        for request in [{'command':'shell'}, {'command':'auth','country':'NL'}, {'command':'rotate','city':'x\nPostUp=evil'}, {'command':'rotate','extra':'oops'}, []]:
            with self.subTest(request=request), self.assertRaises(ValueError):
                validate_request(request)

if __name__ == '__main__':
    unittest.main()
