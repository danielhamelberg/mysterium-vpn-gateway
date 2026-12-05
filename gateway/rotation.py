"""Serialized, fail-closed rotation policy independent of Linux/provider plumbing."""
from copy import deepcopy
from dataclasses import dataclass
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import tempfile
import threading
import time


class BackendError(Exception):
    """A public reason code, never a raw provider response or credential."""

    def __init__(self, code, retry_after=0):
        self.code = code if re.fullmatch(r"[a-z][a-z0-9_]{0,63}", str(code)) else "backend_error"
        self.retry_after = float(retry_after)
        if not math.isfinite(self.retry_after) or self.retry_after < 0:
            self.retry_after = 0
        super().__init__(self.code)


@dataclass(frozen=True)
class Settings:
    initial_country: str = "NL"
    city: str = ""
    fallback_countries: tuple = ("NL", "DE", "BE")
    allow_other_countries: bool = True
    health_interval: float = 30
    failures_before_recovery: int = 3
    rotation_interval: float = 0
    deadline_seconds: float = 600
    retry_cooldown: float = 300
    lease_seconds: float = 75

    def __post_init__(self):
        country_code(self.initial_country)
        for country in self.fallback_countries:
            country_code(country)
        for number in (self.health_interval, self.deadline_seconds, self.retry_cooldown, self.lease_seconds):
            if not math.isfinite(number) or number <= 0:
                raise ValueError("intervals must be positive and finite")
        if self.lease_seconds <= self.health_interval:
            raise ValueError("readiness lease must exceed health interval")
        if self.failures_before_recovery < 1 or not math.isfinite(self.rotation_interval) or self.rotation_interval < 0:
            raise ValueError("invalid recovery or rotation interval")


def country_code(value):
    value = str(value).strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", value):
        raise ValueError("country must be a two-letter code")
    return value


class RotationController:
    """Mutations must be serialized by the caller; status supports concurrent reads."""

    TERMINAL = {"needs_auth", "account_error", "internal_error"}

    def __init__(self, backend, state_path, settings=Settings(), clock=time.monotonic, sleep=time.sleep):
        self.backend, self.path, self.settings = backend, Path(state_path), settings
        self.clock, self.sleep = clock, sleep
        self.lock = threading.RLock()
        self.session = None
        self.next_health = self.next_retry = self.clock()
        self.lease_until = 0
        self.last_success = self.clock()
        self.failures = 0
        self.backend.block()
        saved = self._load()
        self.data = dict(phase="starting" if saved["enabled"] else "disconnected", ready=False,
                         observed_ip=saved["verified_ip"], current_country=saved["current_country"],
                         current_city=saved["current_city"], enabled=saved["enabled"],
                         last_rotation=saved["last_rotation"], requested_country=saved["current_country"],
                         attempts=[], reason=None, location_evidence="provider_reported")

    def _load(self):
        if not self.path.exists():
            return dict(verified_ip=None, current_country=country_code(self.settings.initial_country),
                        current_city=self.settings.city, enabled=True, last_rotation=None)
        try:
            saved = json.loads(self.path.read_text(encoding="utf-8"))
            if saved["verified_ip"] is not None:
                ipaddress.IPv4Address(saved["verified_ip"])
            country_code(saved["current_country"])
            if not isinstance(saved["enabled"], bool) or not isinstance(saved["current_city"], str):
                raise ValueError("invalid state")
            saved["last_rotation"]
            return saved
        except (ValueError, KeyError, TypeError, OSError) as error:
            raise BackendError("state_invalid") from error

    def _set(self, **values):
        with self.lock:
            self.data.update(values)

    def _save(self):
        saved = dict(verified_ip=self.data["observed_ip"], current_country=self.data["current_country"],
                     current_city=self.data["current_city"], enabled=self.data["enabled"],
                     last_rotation=self.data["last_rotation"])
        self.path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(self.path.parent, 0o700)
        fd, temporary = tempfile.mkstemp(prefix=".rotation-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                os.chmod(temporary, 0o600)
                json.dump(saved, stream, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def status(self):
        with self.lock:
            snapshot = deepcopy(self.data)
            snapshot["ready"] = bool(snapshot["ready"] and self.clock() < self.lease_until)
            return snapshot

    def _block(self):
        self.lease_until = 0
        self._set(ready=False)
        self.backend.block()

    def _fail(self, code):
        self.session = None
        try:
            self._block()
        except Exception:
            code = "internal_error"
        self._set(phase=code, reason=code, ready=False)
        self.next_retry = self.clock() + self.settings.retry_cooldown
        return self.status()

    def _remaining(self, deadline, maximum=60):
        remaining = deadline - self.clock()
        if remaining <= 0:
            raise BackendError("deadline_exceeded")
        return min(maximum, remaining)

    def _pause(self, deadline, seconds):
        self.sleep(min(seconds, self._remaining(deadline, seconds)))
        self._remaining(deadline)

    def _targets(self, country, city, deadline):
        yield country, city
        yield country, city
        available = {country_code(c) for c in self.backend.countries(self._remaining(deadline))}
        self._remaining(deadline)
        preferred = [country_code(c) for c in self.settings.fallback_countries]
        if self.settings.allow_other_countries:
            preferred += sorted(available)
        seen = {country}
        for candidate in preferred:
            if candidate not in seen and candidate in available:
                seen.add(candidate)
                yield candidate, ""

    @staticmethod
    def _check_session(session, country):
        if session.get("country", "").upper() != country or session.get("ip_type") != "residential":
            raise BackendError("assignment_mismatch")
        try:
            ipaddress.IPv4Address(session["exit_ip"])
        except (ValueError, KeyError, TypeError) as error:
            raise BackendError("invalid_exit_ip") from error
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,15}", session.get("interface", "")):
            raise BackendError("invalid_interface")

    def rotate(self, country=None, city=None):
        country = country_code(country or self.data["current_country"])
        if city is None:
            city = self.data["current_city"] if country == self.data["current_country"] else ""
        if not isinstance(city, str) or len(city) > 120 or any(ord(c) < 32 for c in city):
            raise ValueError("invalid city")
        deadline, baseline = self.clock() + self.settings.deadline_seconds, self.data["observed_ip"]
        try:
            self._block()
            self.session = None
            self._set(phase="rotating", enabled=True, attempts=[], requested_country=country, reason=None)
            self._save()
            for target, target_city in self._targets(country, city, deadline):
                attempt = dict(country=target, city=target_city, result="connecting")
                self._set(attempts=self.data["attempts"] + [attempt])
                try:
                    session = self.backend.connect(target, target_city, self._remaining(deadline))
                    self._remaining(deadline)
                    self._check_session(session, target)
                    observed = self.backend.verify(session, self._remaining(deadline, 20))
                    self._remaining(deadline)
                    if observed != session["exit_ip"]:
                        raise BackendError("egress_mismatch")
                    if observed == baseline:
                        raise BackendError("unchanged_ip")
                except BackendError as error:
                    self._set(attempts=self.data["attempts"][:-1] + [dict(attempt, result=error.code)], reason=error.code)
                    self._block()
                    if error.code in self.TERMINAL:
                        return self._fail(error.code)
                    if error.code == "deadline_exceeded":
                        break
                    self._pause(deadline, max(2, error.retry_after))
                    continue
                self._set(observed_ip=observed, current_country=target, current_city=target_city,
                          last_rotation=time.time(), attempts=self.data["attempts"][:-1] + [dict(attempt, result="verified")])
                self._save()  # A crash cannot reopen traffic using an unrecorded comparison baseline.
                self._remaining(deadline)
                self.backend.allow(session["interface"], self.settings.lease_seconds)
                self._remaining(deadline)
                self.session = session
                self.lease_until = self.clock() + self.settings.lease_seconds
                self.next_health = self.clock() + self.settings.health_interval
                self.last_success = self.clock()
                self.failures = 0
                self._set(phase="ready", ready=True, reason=None)
                return self.status()
            return self._fail("rotation_exhausted")
        except BackendError as error:
            return self._fail(error.code if error.code in self.TERMINAL else "rotation_exhausted")
        except Exception:
            return self._fail("internal_error")

    def disconnect(self):
        try:
            self._set(enabled=False, phase="disconnected", reason=None)
            self._save()
            self._block()
            self.session = None
            self.backend.disconnect(timeout=20)
            return self.status()
        except Exception:
            return self._fail("internal_error")

    def auth(self, emit):
        try:
            self._block()
            self._set(enabled=False, phase="authenticating", reason=None)
            self._save()
            self.session = None
            self.backend.auth(emit, timeout=310)
            self._set(phase="disconnected")
            return self.status()
        except BackendError as error:
            return self._fail(error.code)
        except Exception:
            return self._fail("internal_error")

    def countries(self):
        return {"countries": sorted({country_code(c) for c in self.backend.countries(timeout=60)})}

    def tick(self):
        if not self.data["enabled"] or self.data["phase"] in self.TERMINAL:
            return self.status()
        if self.session is None:
            return self.rotate() if self.clock() >= self.next_retry else self.status()
        if self.settings.rotation_interval and self.clock() - self.last_success >= self.settings.rotation_interval:
            return self.rotate()
        if self.clock() < self.next_health:
            return self.status()
        self.next_health = self.clock() + self.settings.health_interval
        try:
            observed = self.backend.verify(self.session, timeout=min(20, self.settings.health_interval))
            if observed != self.data["observed_ip"]:
                raise BackendError("egress_mismatch")
            self.backend.allow(self.session["interface"], self.settings.lease_seconds)
            self.lease_until = self.clock() + self.settings.lease_seconds
            self.failures = 0
            self._set(phase="ready", ready=True, reason=None)
        except BackendError as error:
            try:
                self._block()
            except Exception:
                return self._fail("internal_error")
            self.failures += 1
            self._set(phase="degraded", reason=error.code)
            if error.code in self.TERMINAL:
                return self._fail(error.code)
            if self.failures >= self.settings.failures_before_recovery:
                return self.rotate()
        except Exception:
            return self._fail("internal_error")
        return self.status()
