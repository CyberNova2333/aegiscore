# SPDX-License-Identifier: AGPL-3.0-only
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from engine import net_guard
from engine.backends import cloud_aliyun


class AliyunTlsExceptionSuite(unittest.TestCase):
    def test_default_egress_uses_hybrid_group(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('AEGIS_ALIYUN_TLS_MODE', None)
            self.assertEqual(
                net_guard._outbound_tls_group('https://green-cip.cn-shanghai.aliyuncs.com/', None),
                net_guard.HYBRID_TLS_GROUP,
            )

    def test_x25519_is_limited_to_explicit_green_cip_hosts(self):
        with mock.patch.dict(os.environ, {'AEGIS_ALIYUN_TLS_MODE': 'x25519'}):
            for url in (
                'https://green-cip.cn-shanghai.aliyuncs.com/',
                'https://green-cip-vpc.cn-shanghai.aliyuncs.com/',
            ):
                self.assertEqual(
                    net_guard._outbound_tls_group(url, net_guard.ALIYUN_GREEN_TLS_POLICY),
                    net_guard.ALIYUN_COMPAT_TLS_GROUP,
                )
            for url in (
                'https://api.deepseek.com/v1',
                'https://green-cip.cn-shanghai.aliyuncs.com.evil.invalid/',
                'https://green-cip.cn-shanghai.aliyuncs.com@evil.invalid/',
            ):
                with self.assertRaises(net_guard.SecurityPolicyError):
                    net_guard._outbound_tls_group(url, net_guard.ALIYUN_GREEN_TLS_POLICY)

    def test_policy_requires_the_explicit_environment_switch(self):
        with mock.patch.dict(os.environ, {'AEGIS_ALIYUN_TLS_MODE': 'required'}):
            with self.assertRaises(net_guard.SecurityPolicyError):
                net_guard._outbound_tls_group(
                    'https://green-cip.cn-shanghai.aliyuncs.com/',
                    net_guard.ALIYUN_GREEN_TLS_POLICY,
                )

    def test_invalid_provider_tls_mode_fails_closed(self):
        with mock.patch.dict(os.environ, {'AEGIS_ALIYUN_TLS_MODE': 'downgrade'}):
            with self.assertRaises(net_guard.UpstreamError) as caught:
                cloud_aliyun._aliyun_tls_policy()
            self.assertFalse(caught.exception.retryable)

    def test_provider_policy_maps_only_to_the_documented_scope(self):
        with mock.patch.dict(os.environ, {'AEGIS_ALIYUN_TLS_MODE': 'required'}):
            self.assertIsNone(cloud_aliyun._aliyun_tls_policy())
        with mock.patch.dict(os.environ, {'AEGIS_ALIYUN_TLS_MODE': 'x25519'}):
            self.assertEqual(cloud_aliyun._aliyun_tls_policy(), net_guard.ALIYUN_GREEN_TLS_POLICY)


if __name__ == '__main__':
    unittest.main()
