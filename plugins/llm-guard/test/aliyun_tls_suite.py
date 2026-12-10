# SPDX-License-Identifier: AGPL-3.0-only
import os
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from engine import net_guard
from engine.backends import cloud_aliyun
from engine.backends import cloud_aliyun_oss


class AliyunTlsExceptionSuite(unittest.TestCase):
    def test_default_egress_uses_hybrid_group(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('AEGIS_ALIYUN_TLS_MODE', None)
            self.assertEqual(
                net_guard._outbound_tls_group('https://green-cip.cn-shanghai.aliyuncs.com/', None),
                net_guard.HYBRID_TLS_GROUP,
            )

    def test_x25519_is_limited_to_exact_public_green_cip_hosts(self):
        with mock.patch.dict(os.environ, {'AEGIS_ALIYUN_TLS_MODE': 'x25519'}):
            for url in (
                'https://green-cip.cn-shanghai.aliyuncs.com/',
                'https://green-cip.ap-southeast-1.aliyuncs.com/',
                'https://green-cip.cn-shanghai.aliyuncs.com./',
                'https://green-cip-vpc.cn-shanghai.aliyuncs.com/',
            ):
                self.assertEqual(
                    net_guard._outbound_tls_group(url, net_guard.ALIYUN_GREEN_TLS_POLICY),
                    net_guard.ALIYUN_COMPAT_TLS_GROUP,
                )
            for url in (
                'https://api.deepseek.com/v1',
                'https://green-cip.oss-cn-shanghai.aliyuncs.com/',
                'https://green-cip.cn-shanghai.aliyuncs.com.evil.invalid/',
                'https://green-cip.cn-shanghai.aliyuncs.com@evil.invalid/',
            ):
                with self.assertRaises(net_guard.SecurityPolicyError):
                    net_guard._outbound_tls_group(url, net_guard.ALIYUN_GREEN_TLS_POLICY)


    def test_oss_policy_is_scoped_to_exact_bucket_hosts(self):
        with mock.patch.dict(os.environ, {'AEGIS_ALIYUN_TLS_MODE': 'x25519'}):
            for url in (
                'https://aegis-image.oss-cn-shanghai.aliyuncs.com/',
                'https://aegis-image.oss-cn-beijing.aliyuncs.com/',
            ):
                self.assertEqual(
                    net_guard._outbound_tls_group(url, net_guard.ALIYUN_OSS_TLS_POLICY),
                    net_guard.ALIYUN_COMPAT_TLS_GROUP,
                )
            for url in (
                'https://aegis-image.oss-cn-shanghai.aliyuncs.com.evil.invalid/',
                'https://aegis-image.oss-cn-shanghai.aliyuncs.com@evil.invalid/',
                'https://green-cip.cn-shanghai.aliyuncs.com/',
                'https://oss-cn-shanghai.aliyuncs.com/',
            ):
                with self.assertRaises(net_guard.SecurityPolicyError):
                    net_guard._outbound_tls_group(url, net_guard.ALIYUN_OSS_TLS_POLICY)
        with mock.patch.dict(os.environ, {'AEGIS_ALIYUN_TLS_MODE': 'required'}):
            self.assertIsNone(cloud_aliyun_oss._aliyun_oss_tls_policy())
        with mock.patch.dict(os.environ, {'AEGIS_ALIYUN_TLS_MODE': 'x25519'}):
            self.assertEqual(cloud_aliyun_oss._aliyun_oss_tls_policy(), net_guard.ALIYUN_OSS_TLS_POLICY)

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

    def test_oss_upload_target_binds_bucket_and_host(self):
        target = cloud_aliyun_oss._validated_oss_target('aegis-image', 'oss-cn-shanghai.aliyuncs.com', 'x.png')
        self.assertTrue(target.startswith('https://aegis-image.oss-cn-shanghai.aliyuncs.com/'))
        for bucket, host in (
            ('aegis-image', 'oss-cn-shanghai.aliyuncs.com.evil.invalid'),
            ('bad.bucket', 'oss-cn-shanghai.aliyuncs.com'),
            ('aegis-image', 'oss-cn-shanghai.aliyuncs.com:443'),
            ('aegis-image', 'user@oss-cn-shanghai.aliyuncs.com'),
        ):
            with self.assertRaises(net_guard.SecurityPolicyError):
                cloud_aliyun_oss._validated_oss_target(bucket, host, 'x.png')

    def test_vpc_private_network_still_rejects_loopback_resolution(self):
        resolver = lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 443)),
        ]
        with self.assertRaises(net_guard.SecurityPolicyError):
            net_guard.resolve_pinned_target(
                'https://green-cip-vpc.cn-shanghai.aliyuncs.com/',
                allow_private_network=True,
                reject_loopback=True,
                dns_resolver=resolver,
            )

    def test_safe_http_request_enforces_reject_loopback_for_vpc(self):
        resolver = lambda *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 443)),
        ]
        with self.assertRaises(net_guard.SecurityPolicyError):
            net_guard.safe_http_request(
                'https://green-cip-vpc.cn-shanghai.aliyuncs.com/',
                allow_private_network=True,
                reject_loopback=True,
                dns_resolver=resolver,
            )

    def test_vpc_review_requires_https(self):
        with self.assertRaises(cloud_aliyun.UpstreamError):
            cloud_aliyun._call_aliyun_action(
                'http://green-cip-vpc.cn-shanghai.aliyuncs.com/',
                action='test', payload={}, ak_id='ak', ak_secret='secret',
                http_requester=None,
            )

    def test_custom_http_requester_cannot_bypass_the_policy_gate(self):
        with self.assertRaises(net_guard.SecurityPolicyError):
            net_guard.safe_http_request(
                'https://green-cip.cn-shanghai.aliyuncs.com/',
                http_requester=lambda *args, **kwargs: (200, {}, b'{}'),
                tls_policy=net_guard.ALIYUN_GREEN_TLS_POLICY,
            )

    def test_direct_compat_context_requires_scoped_opt_in(self):
        with self.assertRaises(net_guard.SecurityPolicyError):
            net_guard.create_outbound_tls_context(net_guard.ALIYUN_COMPAT_TLS_GROUP)

    def test_context_selection_uses_the_requested_group(self):
        with mock.patch('ssl.create_default_context') as create:
            context = mock.Mock()
            create.return_value = context
            net_guard.create_outbound_tls_context(net_guard.ALIYUN_COMPAT_TLS_GROUP, allow_aliyun_compat=True)
            context.set_groups.assert_called_once_with(net_guard.ALIYUN_COMPAT_TLS_GROUP)


if __name__ == '__main__':
    unittest.main()
