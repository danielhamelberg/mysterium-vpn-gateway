"""Rotation contracts; fake backend never represents live provider acceptance."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from gateway.rotation import BackendError, RotationController, Settings


class Clock:
    now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class Backend:
    def __init__(self):
        self.results = []
        self.available = ["NL", "DE", "BE", "FR"]
        self.calls = []
        self.open = False
        self.verify_results = []
        self.on_allow = None
        self.connect_duration = 0
        self.clock = None

    def block(self):
        self.calls.append(("block",))
        self.open = False

    def connect(self, country, city, timeout):
        self.calls.append(("connect", country, city, timeout))
        if self.clock:
            self.clock.sleep(self.connect_duration)
        result = self.results.pop(0) if self.results else "8.8.8.8"
        if isinstance(result, Exception):
            raise result
        if isinstance(result, dict):
            return result
        return dict(exit_ip=result, country=country, ip_type="residential", interface="mvpn-test")

    def countries(self, timeout):
        self.calls.append(("countries", timeout))
        if isinstance(self.available, Exception):
            raise self.available
        return self.available

    def verify(self, session, timeout):
        self.calls.append(("verify", timeout))
        result = self.verify_results.pop(0) if self.verify_results else session["exit_ip"]
        if isinstance(result, Exception):
            raise result
        return result

    def allow(self, interface, lease_seconds):
        self.calls.append(("allow", interface, lease_seconds))
        if self.on_allow:
            self.on_allow()
        self.open = True

    def disconnect(self, timeout):
        self.calls.append(("disconnect", timeout))

    def auth(self, emit, timeout=310):
        self.calls.append(("auth", timeout))
        emit("browser approval needed")


class RotationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "state.json"
        self.clock = Clock()
        self.backend = Backend()
        self.backend.clock = self.clock
        self.controller = self.make()

    def make(self, **kwargs):
        return RotationController(self.backend, self.path, Settings(**kwargs),
                                  clock=self.clock, sleep=self.clock.sleep)

    def countries_tried(self):
        return [x[1:3] for x in self.backend.calls if x[0] == "connect"]

    def seed(self):
        self.assertTrue(self.controller.rotate()["ready"])
        self.backend.calls.clear()

    def test_first_connection_has_no_prior_ip_constraint(self):
        result = self.controller.rotate()
        self.assertTrue(result["ready"])
        self.assertEqual(result["observed_ip"], "8.8.8.8")
        self.assertEqual(self.countries_tried(), [("NL", "")])

    def test_same_country_repeated_ip_falls_back(self):
        self.seed()
        self.backend.results = ["8.8.8.8", "8.8.8.8", "1.1.1.1"]
        result = self.controller.rotate()
        self.assertTrue(result["ready"])
        self.assertEqual(result["current_country"], "DE")
        self.assertEqual(self.countries_tried(), [("NL", ""), ("NL", ""), ("DE", "")])

    def test_fallback_clears_city_and_skips_unavailable_duplicates(self):
        self.controller = self.make(city="amsterdam", fallback_countries=("NL", "DE", "DE", "BE"))
        self.seed()
        self.backend.available = ["NL", "BE", "FR", "FR", "AT"]
        self.backend.results = ["8.8.8.8"] * 3 + ["1.1.1.1"]
        self.assertTrue(self.controller.rotate()["ready"])
        self.assertEqual(self.countries_tried(), [("NL", "amsterdam"), ("NL", "amsterdam"), ("BE", ""), ("AT", "")])

    def test_fallback_order_is_preferred_then_alphabetical(self):
        self.seed()
        self.backend.available = ["FR", "BE", "DE", "AT", "NL"]
        self.controller.rotate()
        self.assertEqual([c for c, _ in self.countries_tried()], ["NL", "NL", "DE", "BE", "AT", "FR"])

    def test_all_same_ip_stays_blocked(self):
        self.seed()
        result = self.controller.rotate()
        self.assertFalse(result["ready"])
        self.assertEqual(result["phase"], "rotation_exhausted")
        self.assertFalse(self.backend.open)
        self.assertEqual(result["observed_ip"], "8.8.8.8")

    def test_allow_other_countries_false(self):
        self.controller = self.make(allow_other_countries=False, fallback_countries=("BE",))
        self.seed()
        self.controller.rotate()
        self.assertEqual([c for c, _ in self.countries_tried()], ["NL", "NL", "BE"])

    def test_global_deadline_even_when_backend_returns_success_late(self):
        self.controller = self.make(deadline_seconds=5)
        self.backend.connect_duration = 6
        result = self.controller.rotate()
        self.assertFalse(result["ready"])
        self.assertFalse(self.backend.open)
        self.assertEqual(len(self.countries_tried()), 1)

    def test_rate_limit_delay_is_honored(self):
        self.backend.results = [BackendError("rate_limited", retry_after=12), "1.1.1.1"]
        self.assertTrue(self.controller.rotate()["ready"])
        self.assertGreaterEqual(self.clock.now, 12)

    def test_rate_limit_beyond_deadline_stops(self):
        self.controller = self.make(deadline_seconds=5)
        self.backend.results = [BackendError("rate_limited", retry_after=90)]
        self.assertFalse(self.controller.rotate()["ready"])
        self.assertLessEqual(self.clock.now, 5)
        self.assertEqual(len(self.countries_tried()), 1)

    def test_auth_and_account_errors_are_terminal(self):
        for code in ("needs_auth", "account_error"):
            with self.subTest(code=code):
                self.backend.calls.clear()
                self.backend.results = [BackendError(code)]
                result = self.controller.rotate()
                self.assertEqual(result["phase"], code)
                self.assertEqual(len(self.countries_tried()), 1)
                self.clock.sleep(1000)
                self.controller.tick()
                self.assertEqual(len(self.countries_tried()), 1)

    def test_restart_preserves_baseline_but_not_readiness(self):
        self.seed()
        self.controller = self.make()
        self.assertFalse(self.controller.status()["ready"])
        self.assertFalse(self.backend.open)
        self.backend.results = ["8.8.8.8", "8.8.8.8", "1.1.1.1"]
        self.assertEqual(self.controller.rotate()["current_country"], "DE")

    def test_disconnect_persists_and_disables_recovery_after_restart(self):
        self.seed()
        self.controller.disconnect()
        self.controller = self.make()
        self.backend.calls.clear()
        self.clock.sleep(1000)
        self.controller.tick()
        self.assertEqual(self.countries_tried(), [])
        self.assertFalse(self.controller.status()["enabled"])

    def test_baseline_persisted_before_allow(self):
        self.backend.on_allow = lambda: self.assertEqual(json.loads(self.path.read_text())["verified_ip"], "8.8.8.8")
        self.assertTrue(self.controller.rotate()["ready"])

    def test_allow_failure_is_closed_and_not_reported_as_success(self):
        def fail():
            raise RuntimeError("private secret should not escape")
        self.backend.on_allow = fail
        result = self.controller.rotate()
        self.assertFalse(result["ready"])
        self.assertNotIn("private secret", json.dumps(result))
        self.assertFalse(self.backend.open)

    def test_probe_mismatch_and_wrong_provider_metadata_rejected(self):
        self.backend.verify_results = ["1.1.1.1"] * 6
        self.backend.results = [dict(exit_ip="8.8.8.8", country="US", ip_type="hosting", interface="mvpn-test")] * 6
        self.assertFalse(self.controller.rotate()["ready"])
        self.assertFalse(self.backend.open)

    def test_invalid_ipv4_rejected(self):
        self.backend.results = ["not an address"] * 6
        self.assertFalse(self.controller.rotate()["ready"])

    def test_three_health_failures_trigger_changed_ip_recovery(self):
        self.seed()
        self.backend.verify_results = [BackendError("probe_failed")] * 3
        self.backend.results = ["1.1.1.1"]
        for number in range(3):
            self.clock.sleep(30)
            result = self.controller.tick()
            if number < 2:
                self.assertFalse(result["ready"])
                self.assertFalse(self.backend.open)
        self.assertTrue(result["ready"])
        self.assertEqual(result["observed_ip"], "1.1.1.1")

    def test_recovered_health_can_renew_same_session_without_rotation(self):
        self.seed()
        self.backend.verify_results = [BackendError("probe_failed")]
        self.clock.sleep(30)
        self.assertFalse(self.controller.tick()["ready"])
        self.clock.sleep(30)
        self.assertTrue(self.controller.tick()["ready"])
        self.assertEqual(self.countries_tried(), [])

    def test_readiness_lease_expires_without_tick(self):
        self.seed()
        self.clock.sleep(76)
        self.assertFalse(self.controller.status()["ready"])

    def test_auth_streams_only_to_caller_and_leaves_blocked(self):
        output = []
        result = self.controller.auth(output.append)
        self.assertEqual(output, ["browser approval needed"])
        self.assertFalse(result["ready"])
        self.assertFalse(result["enabled"])
        self.assertNotIn("browser approval", self.path.read_text())

    def test_status_is_independent_snapshot(self):
        status = self.controller.status()
        status["attempts"].append({"bad": "value"})
        self.assertEqual(self.controller.status()["attempts"], [])

    def test_corrupt_state_does_not_discard_previous_baseline_silently(self):
        self.path.write_text("{broken")
        with self.assertRaises(BackendError):
            self.make()
        self.assertFalse(self.backend.open)

    def test_explicit_new_country_clears_old_city(self):
        self.controller = self.make(city="amsterdam")
        self.seed()
        self.backend.results = ["1.1.1.1"]
        self.controller.rotate(country="DE")
        self.assertEqual(self.countries_tried(), [("DE", "")])

    def test_disconnect_retains_stop_intent_when_firewall_block_fails(self):
        self.seed()
        original = self.backend.block
        self.backend.block = lambda: (_ for _ in ()).throw(RuntimeError("firewall failed"))
        result = self.controller.disconnect()
        self.assertFalse(result["enabled"])
        self.backend.block = original
        self.controller = self.make()
        self.assertFalse(self.controller.status()["enabled"])

    def test_firewall_failure_during_health_error_is_sanitized(self):
        self.seed()
        self.backend.verify_results = [BackendError("probe_failed")]
        self.backend.block = lambda: (_ for _ in ()).throw(RuntimeError("sensitive failure"))
        self.clock.sleep(30)
        result = self.controller.tick()
        self.assertFalse(result["ready"])
        self.assertEqual(result["phase"], "internal_error")

    def test_successful_country_persists_as_next_rotation_start(self):
        self.seed()
        self.backend.results = ["8.8.8.8", "8.8.8.8", "1.1.1.1"]
        self.controller.rotate()
        self.backend.calls.clear()
        self.backend.results = ["9.9.9.9"]
        self.controller.rotate()
        self.assertEqual(self.countries_tried(), [("DE", "")])

    def test_exhaustion_waits_for_cooldown(self):
        self.seed()
        self.controller.rotate()
        self.backend.calls.clear()
        self.clock.sleep(299)
        self.controller.tick()
        self.assertEqual(self.countries_tried(), [])
        self.backend.results = ["1.1.1.1"]
        self.clock.sleep(1)
        self.assertTrue(self.controller.tick()["ready"])

    def test_timer_rotation_is_opt_in(self):
        self.controller = self.make(rotation_interval=60)
        self.seed()
        self.backend.results = ["1.1.1.1"]
        self.clock.sleep(60)
        self.assertEqual(self.controller.tick()["observed_ip"], "1.1.1.1")

    def test_provider_discovery_auth_failure_is_terminal(self):
        self.seed()
        self.backend.available = BackendError("needs_auth")
        self.assertEqual(self.controller.rotate()["phase"], "needs_auth")

    def test_probe_mismatch_with_matching_provider_metadata_is_rejected(self):
        self.backend.verify_results = ["1.1.1.1"] * 6
        result = self.controller.rotate()
        self.assertFalse(result["ready"])
        self.assertTrue(all(a["result"] == "egress_mismatch" for a in result["attempts"]))


if __name__ == "__main__":
    unittest.main()
