# SPDX-License-Identifier: AGPL-3.0-only
"""Hermetic DNS deadline, sharing and admission regressions; no network calls."""
from __future__ import annotations

from concurrent.futures import Future
from pathlib import Path
import socket
import sys
import threading
import time
import unittest
from unittest import mock

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from engine import net_guard


def addresses(port, address="93.184.216.34"):
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port))]


class DnsDeadlineSuite(unittest.TestCase):
    def setUp(self):
        self.releases = []
        self.waiters = []
        self.wait_for_idle()

    def tearDown(self):
        for release in self.releases:
            release.set()
        for waiter in self.waiters:
            waiter.join(timeout=3)
            self.assertFalse(waiter.is_alive(), "Fixture waiter must finish.")
        self.wait_for_idle()

    def gate(self):
        gate = threading.Event()
        self.releases.append(gate)
        return gate

    def wait_for_idle(self):
        until = time.monotonic() + 3
        while time.monotonic() < until:
            with net_guard._DNS_LOCK:
                pending = len(net_guard._PENDING_DNS)
                threads = net_guard._DNS_THREADS
            if not pending and not threads:
                return
            time.sleep(0.005)
        self.fail("DNS work did not release its admission slots.")

    def start_waiter(self, callback, result):
        def run():
            try:
                result["value"] = callback()
            except Exception as exc:
                result["error"] = exc
        waiter = threading.Thread(target=run, daemon=True)
        self.waiters.append(waiter)
        waiter.start()
        return waiter

    def test_request_deadline_bounds_dns_wait_and_prevents_connection(self):
        release = self.gate()
        started = threading.Event()

        def resolver(_host, port, **_kwargs):
            started.set()
            if not release.wait(3):
                raise RuntimeError("Fixture resolver was not released.")
            return addresses(port)

        with mock.patch.object(net_guard, "_PinnedHTTPSConnection") as connection:
            before = time.monotonic()
            with self.assertRaises(net_guard.UpstreamError) as error:
                net_guard.safe_http_request(
                    "https://deadline.example/review", timeout_sec=0.5,
                    dns_resolver=resolver,
                )
            elapsed = time.monotonic() - before
            self.assertTrue(started.is_set())
            self.assertTrue(error.exception.retryable)
            self.assertIn("deadline", str(error.exception).lower())
            self.assertLess(elapsed, 1.5, "Waiting must end before the blocked resolver is released.")
            connection.assert_not_called()
            with net_guard._DNS_LOCK:
                self.assertEqual(len(net_guard._PENDING_DNS), 0,
                                 "a timed-out key must be removed so later callers can retry")
                self.assertEqual(net_guard._DNS_THREADS, 1)
            release.set()
        self.wait_for_idle()

    def test_timed_out_host_can_be_retried_without_waiting_for_the_stuck_thread(self):
        release = self.gate()
        calls = []

        def resolver(host, port, **_kwargs):
            calls.append(host)
            if len(calls) == 1 and not release.wait(3):
                raise RuntimeError("Fixture resolver was not released.")
            return addresses(port)

        with self.assertRaises(net_guard.UpstreamError):
            net_guard.resolve_pinned_target(
                "https://retry.example/review", dns_resolver=resolver,
                deadline=time.monotonic() + 0.05,
            )
        retried = net_guard.resolve_pinned_target(
            "https://retry.example/review", dns_resolver=resolver,
            deadline=time.monotonic() + 1,
        )
        self.assertEqual(retried.hostname, "retry.example")
        self.assertEqual(len(calls), 2, "a timed-out lookup must not poison the host key")
        release.set()
        self.wait_for_idle()

    def test_shared_lookup_preserves_independent_waiter_deadlines_and_does_not_cache(self):
        release = self.gate()
        started = threading.Event()
        calls = []

        def resolver(host, port, **_kwargs):
            calls.append((host, port))
            started.set()
            if not release.wait(3):
                raise RuntimeError("Fixture resolver was not released.")
            return addresses(port)

        longer = {}
        waiter = self.start_waiter(
            lambda: net_guard.resolve_pinned_target(
                "https://shared.example/a", dns_resolver=resolver,
                deadline=time.monotonic() + 2,
            ), longer,
        )
        self.assertTrue(started.wait(1))
        with self.assertRaises(net_guard.UpstreamError):
            net_guard.resolve_pinned_target(
                "https://shared.example/b", dns_resolver=resolver,
                deadline=time.monotonic() + 0.05,
            )
        self.assertTrue(waiter.is_alive(), "Short waiter must not cancel the longer waiter.")
        self.assertEqual(calls, [("shared.example", 443)])
        release.set()
        waiter.join(2)
        self.assertNotIn("error", longer)
        self.assertEqual(longer["value"].pinned_addrs, ((socket.AF_INET, "93.184.216.34"),))
        self.wait_for_idle()
        refreshed = net_guard.resolve_pinned_target(
            "https://shared.example/new", dns_resolver=resolver,
            deadline=time.monotonic() + 1,
        )
        self.assertEqual(refreshed.hostname, "shared.example")
        self.assertEqual(len(calls), 2, "A completed lookup must not become a stale DNS cache.")

    def test_timed_out_native_work_keeps_capacity_until_completion(self):
        release = self.gate()
        calls = []

        def resolver(host, port, **_kwargs):
            calls.append(host)
            if not release.wait(3):
                raise RuntimeError("Fixture resolver was not released.")
            return addresses(port)

        for index in range(net_guard.MAX_PENDING_DNS):
            with self.assertRaises(net_guard.UpstreamError):
                net_guard.resolve_pinned_target(
                    f"https://pending-{index}.example/review", dns_resolver=resolver,
                    deadline=time.monotonic() + 0.02,
                )
        self.assertEqual(len(calls), net_guard.MAX_PENDING_DNS)
        before = time.monotonic()
        with self.assertRaisesRegex(net_guard.UpstreamError, "busy"):
            net_guard.resolve_pinned_target(
                "https://capacity.example/review", dns_resolver=resolver,
                deadline=time.monotonic() + 2,
            )
        self.assertLess(time.monotonic() - before, 0.5)
        self.assertEqual(len(calls), net_guard.MAX_PENDING_DNS)
        release.set()
        self.wait_for_idle()
        accepted = net_guard.resolve_pinned_target(
            "https://capacity.example/review", dns_resolver=resolver,
            deadline=time.monotonic() + 1,
        )
        self.assertEqual(accepted.hostname, "capacity.example")
        self.assertEqual(len(calls), net_guard.MAX_PENDING_DNS + 1)

    def test_shared_dns_results_are_checked_against_each_waiters_policy(self):
        release = self.gate()
        two_waiters = threading.Event()
        count_lock = threading.Lock()
        waits = [0]
        calls = []

        class ObservedFuture(Future):
            def result(self, timeout=None):
                with count_lock:
                    waits[0] += 1
                    if waits[0] == 2:
                        two_waiters.set()
                return super().result(timeout)

        def resolver(host, port, **_kwargs):
            calls.append(host)
            if not release.wait(3):
                raise RuntimeError("Fixture resolver was not released.")
            return addresses(port, "10.0.0.8")

        allowed, denied = {}, {}
        with mock.patch.object(net_guard, "Future", ObservedFuture):
            for permit_private, result in [(True, allowed), (False, denied)]:
                self.start_waiter(
                    lambda permit=permit_private: net_guard.resolve_pinned_target(
                        "https://policy.example/review", dns_resolver=resolver,
                        allow_private_network=permit, deadline=time.monotonic() + 2,
                    ), result,
                )
            self.assertTrue(two_waiters.wait(1))
            self.assertEqual(len(calls), 1)
            release.set()
            for waiter in self.waiters:
                waiter.join(2)
        self.assertNotIn("error", allowed)
        self.assertEqual(allowed["value"].pinned_addrs, ((socket.AF_INET, "10.0.0.8"),))
        self.assertIsInstance(denied.get("error"), net_guard.SecurityPolicyError)

    def test_resolver_failure_and_disallowed_results_never_start_a_connection(self):
        def resolver_error(*_args, **_kwargs):
            raise socket.gaierror(socket.EAI_NONAME, "fixture unresolved")

        cases = [
            (resolver_error, net_guard.UpstreamError),
            (lambda _host, _port, **_kwargs: [], net_guard.SecurityPolicyError),
            (lambda _host, port, **_kwargs: addresses(port, "10.0.0.8"), net_guard.SecurityPolicyError),
            (lambda _host, port, **_kwargs: addresses(port, "127.0.0.1"), net_guard.SecurityPolicyError),
        ]
        for resolver, expected in cases:
            with self.subTest(expected=expected.__name__), \
                 mock.patch.object(net_guard, "_PinnedHTTPSConnection") as connection:
                with self.assertRaises(expected):
                    net_guard.safe_http_request("https://result.example/review", dns_resolver=resolver)
                connection.assert_not_called()
            self.wait_for_idle()

    def test_nonfinite_timeout_is_rejected_before_any_work(self):
        for timeout in [float("nan"), float("inf"), float("-inf"), "nan", "Infinity"]:
            with self.subTest(timeout=timeout), \
                 mock.patch.object(net_guard.socket, "getaddrinfo") as resolver, \
                 mock.patch.object(net_guard, "_PinnedHTTPSConnection") as connection:
                with self.assertRaises(net_guard.UpstreamError) as error:
                    net_guard.safe_http_request("https://invalid-timeout.example/", timeout_sec=timeout)
                self.assertFalse(error.exception.retryable)
                resolver.assert_not_called()
                connection.assert_not_called()

    def test_thread_start_failure_releases_admission(self):
        with mock.patch.object(net_guard.threading.Thread, "start", side_effect=RuntimeError("fixture unavailable")):
            with self.assertRaisesRegex(RuntimeError, "fixture unavailable"):
                net_guard.resolve_pinned_target(
                    "https://start-failure.example/", dns_resolver=lambda _host, port, **_kwargs: addresses(port),
                    deadline=time.monotonic() + 1,
                )
        self.wait_for_idle()
        target = net_guard.resolve_pinned_target(
            "https://start-failure.example/", dns_resolver=lambda _host, port, **_kwargs: addresses(port),
            deadline=time.monotonic() + 1,
        )
        self.assertEqual(target.hostname, "start-failure.example")

    def test_upstream_http_error_does_not_reflect_raw_body(self):
        class FakeResp:
            status = 502
            def getheaders(self):
                return []
            def read(self, _n=-1):
                return b"Bearer leaked-upstream-secret-xyz"
            def close(self):
                pass

        fake_conn = mock.MagicMock()
        fake_conn.sock = None
        fake_conn.getresponse.return_value = FakeResp()
        with mock.patch.object(net_guard, "_PinnedHTTPSConnection", return_value=fake_conn), \
             mock.patch.object(net_guard, "create_outbound_tls_context", return_value=mock.MagicMock()):
            with self.assertRaises(net_guard.UpstreamError) as ctx:
                net_guard.safe_http_request(
                    "https://error-reflect.example/review",
                    dns_resolver=lambda _h, port, **_kw: addresses(port),
                )
        self.assertEqual(str(ctx.exception), "Upstream moderation HTTP 502.")
        self.assertNotIn("leaked-upstream-secret-xyz", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
