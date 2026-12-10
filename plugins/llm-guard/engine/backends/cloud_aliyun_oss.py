# SPDX-License-Identifier: AGPL-3.0-only
"""One-use, strictly scoped OSS V4 uploads for content-security image review."""

from __future__ import annotations

import base64
import datetime
import os
import hashlib
import hmac
import re
import secrets
import time
import urllib.parse
from typing import Any, Dict, Optional

from ..media_sanitizer import SanitizedPacket
from ..net_guard import (
    ALIYUN_OSS_HOST_RE,
    ALIYUN_OSS_TLS_POLICY,
    HttpRequester, SecurityPolicyError, UpstreamError, safe_http_request,
)

_BUCKET = re.compile(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", re.ASCII)
_PREFIX = re.compile(r"[A-Za-z0-9/_.-]{1,512}", re.ASCII)
_OSS_ENDPOINT_REGIONS = {
    f"oss-{name}.aliyuncs.com": name
    for name in ("cn-shanghai", "cn-beijing", "cn-hangzhou", "cn-shenzhen", "cn-chengdu")
}
_TOKEN_FIELDS = {
    "AccessKeyId": 256,
    "AccessKeySecret": 512,
    "SecurityToken": 16384,
    "FileNamePrefix": 512,
    "OssInternetEndPoint": 512,
    "BucketName": 63,
}


def _aliyun_oss_tls_policy() -> Optional[str]:
    # Scoped to the exact OSS upload host; the policy still enforces the
    # AEGIS_ALIYUN_TLS_MODE switch and the OSS host allowlist.
    mode = os.environ.get("AEGIS_ALIYUN_TLS_MODE", "required")
    if mode == "required":
        return None
    if mode == "x25519":
        return ALIYUN_OSS_TLS_POLICY
    raise UpstreamError(
        "AEGIS_ALIYUN_TLS_MODE must be required or x25519.",
        status_code=500,
        retryable=False,
    )


def _token_fields(response: Dict[str, Any], *, region: str) -> Dict[str, Any]:
    if not isinstance(response, dict) or type(response.get("Code")) not in (int, str) or str(response["Code"]) != "200":
        raise UpstreamError("Aliyun image upload authorization failed.", retryable=False)
    data = response.get("Data")
    if not isinstance(data, dict):
        raise UpstreamError("Aliyun image upload authorization is missing data.", retryable=False)
    result: Dict[str, Any] = {}
    for key, limit in _TOKEN_FIELDS.items():
        value = data.get(key)
        if not isinstance(value, str) or not 0 < len(value) <= limit or any(ord(c) <= 32 or ord(c) >= 127 for c in value):
            raise UpstreamError("Aliyun image upload authorization contains an invalid field.", retryable=False)
        result[key] = value
    expiration = data.get("Expiration")
    if type(expiration) is not int or expiration <= time.time():
        raise UpstreamError("Aliyun image upload authorization is expired or invalid.", retryable=False)
    result["Expiration"] = expiration
    if _BUCKET.fullmatch(result["BucketName"]) is None:
        raise SecurityPolicyError("Aliyun image upload bucket is invalid.")
    prefix = result["FileNamePrefix"]
    if _PREFIX.fullmatch(prefix) is None or prefix.startswith("/") or any(part in (".", "..") for part in prefix.split("/")):
        raise SecurityPolicyError("Aliyun image upload object prefix is invalid.")

    endpoint = result["OssInternetEndPoint"]
    if "://" not in endpoint:
        endpoint = "https://" + endpoint
    try:
        parsed = urllib.parse.urlsplit(endpoint)
        oss_region = _OSS_ENDPOINT_REGIONS.get(parsed.hostname)
        if (
            region not in _OSS_ENDPOINT_REGIONS.values()
            or parsed.scheme != "https" or oss_region is None or parsed.netloc != parsed.hostname
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.username or parsed.password
        ):
            raise ValueError("invalid endpoint")
    except ValueError as exc:
        raise SecurityPolicyError("Aliyun image upload endpoint is not an approved public OSS service.") from exc
    result["Host"] = parsed.hostname
    result["Region"] = oss_region
    return result


def _sign_oss_v4(
    *,
    method: str,
    bucket: str,
    object_name: str,
    region: str,
    access_key_id: str,
    access_key_secret: str,
    security_token: str,
    headers: Dict[str, str],
    timestamp: Optional[str] = None,
    query: str = "",
    request_path: Optional[str] = None,
) -> Dict[str, str]:
    """OSS V4 signing; covered by the upstream SDK's fixed STS test vector."""
    date_time = timestamp or datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if re.fullmatch(r"\d{8}T\d{6}Z", date_time, re.ASCII) is None:
        raise UpstreamError("Invalid OSS signing time.", retryable=False)
    signed = {k.lower(): v for k, v in headers.items()}
    signed.update({
        "x-oss-content-sha256": "UNSIGNED-PAYLOAD",
        "x-oss-date": date_time,
        "x-oss-security-token": security_token,
    })
    for key, value in signed.items():
        if (
            not isinstance(key, str) or not isinstance(value, str)
            or re.search(r"[\r\n\x00]", key + value) or not key.isascii() or not value.isascii()
        ):
            raise UpstreamError("Invalid OSS signing header.", retryable=False)
    canonical_headers = "".join(
        f"{key}:{signed[key].strip()}\n"
        for key in sorted(signed)
        if key in ("content-type", "content-md5") or key.startswith("x-oss-")
    )
    # Virtual-hosted requests sign only /object; path-style callers may pass
    # an explicit request_path. Keeping the default preserves the official
    # path-style SDK test vector.
    canonical_uri = urllib.parse.quote(request_path or f"/{bucket}/{object_name}", safe="/")
    query_items = []
    for key, value in urllib.parse.parse_qsl(query, keep_blank_values=True):
        encoded_key = urllib.parse.quote(key, safe="")
        encoded_value = urllib.parse.quote(value, safe="")
        query_items.append((encoded_key, encoded_value))
    canonical_query = "&".join(key + ("=" + value if value else "") for key, value in sorted(query_items))
    canonical = f"{method.upper()}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n\nUNSIGNED-PAYLOAD"
    date = date_time[:8]
    scope = f"{date}/{region}/oss/aliyun_v4_request"
    string_to_sign = f"OSS4-HMAC-SHA256\n{date_time}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    signing_key = ("aliyun_v4" + access_key_secret).encode()
    for value in (date, region, "oss", "aliyun_v4_request"):
        signing_key = hmac.new(signing_key, value.encode(), hashlib.sha256).digest()
    signature = hmac.new(signing_key, string_to_sign.encode(), hashlib.sha256).hexdigest()
    signed["authorization"] = f"OSS4-HMAC-SHA256 Credential={access_key_id}/{scope},Signature={signature}"
    return signed


def _validated_oss_target(bucket: str, host: str, object_name: str) -> str:
    target = f"https://{bucket}.{host}/{urllib.parse.quote(object_name, safe='/')}"
    target_host = f"{bucket}.{host}"
    parsed_target = urllib.parse.urlsplit(target)
    if (
        parsed_target.scheme != "https"
        or parsed_target.hostname != target_host
        or ALIYUN_OSS_HOST_RE.fullmatch(target_host) is None
    ):
        raise SecurityPolicyError("Aliyun image upload target is not the validated OSS bucket host.")
    return target


def upload_aliyun_image(
    response: Dict[str, Any],
    *,
    image: SanitizedPacket,
    region: str,
    http_requester: Optional[HttpRequester],
    deadline: float,
) -> Dict[str, str]:
    """Upload verified bytes with ephemeral STS; never expose its fields in proof."""
    token = _token_fields(response, region=region)
    extensions = {"image/png": "png", "image/jpeg": "jpg", "image/gif": "gif", "image/webp": "webp"}
    if image.mime_type not in extensions or not isinstance(image.raw_bytes, bytes) or not image.raw_bytes or image.image_pixels <= 0:
        raise UpstreamError("Aliyun image upload requires verified raster bytes.", retryable=False)
    data_id = secrets.token_hex(16)
    object_name = token["FileNamePrefix"] + data_id + "." + extensions[image.mime_type]
    bucket = token["BucketName"]
    target = _validated_oss_target(bucket, token['Host'], object_name)
    md5 = hashlib.md5(image.raw_bytes, usedforsecurity=False)
    headers = _sign_oss_v4(
        method="PUT", bucket=bucket, object_name=object_name, region=token["Region"],
        access_key_id=token["AccessKeyId"], access_key_secret=token["AccessKeySecret"],
        security_token=token["SecurityToken"],
        headers={"content-type": image.mime_type, "content-md5": base64.b64encode(md5.digest()).decode("ascii")},
        request_path=f"/{object_name}",
    )
    remaining = min(deadline - time.monotonic(), token["Expiration"] - time.time())
    if remaining <= 0.5:
        raise UpstreamError("Aliyun image upload authorization or deadline expired.", retryable=False)
    try:
        status, response_headers, _body = safe_http_request(
            target, method="PUT", headers=headers, body=image.raw_bytes,
            timeout_sec=remaining, max_bytes=65536,
            allow_loopback_http=False, allow_private_network=False,
            http_requester=http_requester, tls_policy=_aliyun_oss_tls_policy(),
        )
    except SecurityPolicyError:
        raise SecurityPolicyError("Aliyun image upload violated the outbound network policy.") from None
    except (UpstreamError, TimeoutError, OSError):
        # A server's error body can echo STS credentials; retain no token fields.
        raise UpstreamError("Aliyun image upload failed.", retryable=False) from None
    if status != 200:
        raise UpstreamError("Aliyun image upload did not complete.", status_code=status, retryable=False)
    etag = next((value for key, value in response_headers.items() if key.lower() == "etag"), None)
    if not isinstance(etag, str) or etag.strip('"').lower() != md5.hexdigest():
        raise UpstreamError("Aliyun image upload integrity check failed.", retryable=False)
    if token["Expiration"] <= time.time() or deadline <= time.monotonic():
        raise UpstreamError("Aliyun image upload authorization or deadline expired.", retryable=False)
    # The temporary upload bucket is already authorized by Green. ossRegionId is
    # only needed for separately authorized customer-owned buckets.
    return {"ossBucketName": bucket, "ossObjectName": object_name, "dataId": data_id}
