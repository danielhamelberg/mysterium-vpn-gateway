import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'gateway'))
from backend import ActivationLines


class AuthStreamTests(unittest.TestCase):
    URL = 'https://app.mysteriumvpn.com/oauth/authorize?client_id=cli&request_id=fixture-only&response_type=activation_none'

    def test_every_split_position_emits_complete_url_once(self):
        for position in range(1, len(self.URL)):
            with self.subTest(position=position):
                parser = ActivationLines()
                self.assertEqual(parser.feed(self.URL[:position].encode()), [])
                self.assertEqual(parser.feed((self.URL[position:]+'\n').encode()), [self.URL])
                self.assertEqual(parser.feed(b'', final=True), [])

    def test_final_unterminated_line_and_non_url_text(self):
        parser = ActivationLines()
        self.assertEqual(parser.feed(('Open URL:\n'+self.URL).encode()), [])
        self.assertEqual(parser.feed(b'', final=True), [self.URL])

    def test_unexpected_host_or_path_never_emitted(self):
        parser = ActivationLines()
        self.assertEqual(parser.feed(b'https://app.mysteriumvpn.com.evil.example/oauth/authorize\nhttps://app.mysteriumvpn.com/other\n'), [])


if __name__ == '__main__':
    unittest.main()
