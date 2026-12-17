# SPDX-License-Identifier: AGPL-3.0-only
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest
from unittest import mock

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PLUGIN_ROOT))
from engine import detector, regex_sandbox, server


class HandoffRegexSuite(unittest.TestCase):
    def test_search_restart_rejection_has_js_python_parity(self):
        unsafe = [r"(?:a|b)+x", r"(?:(?:a|b)?c)+x", r"(?:a|b)+a?a?x", r"a+a?a?x",
                  r"(\d|²)+$", r"(?:((?:a|b)+))x", r"(?s).+X", r".+X", r".*foo", r"[a-z]+X", r"\w+X"]
        safe = [r"^(?:a|b)+x", r"\A(?:(?:a|b)?c)+x", r"(?:foo|bar)+", r"(?:密码|密钥)+", r"(?s)^.+X", r"\w+\s+\w+"]
        patterns = unsafe + safe
        for pattern in unsafe:
            self.assertIsNotNone(detector.check_regex_safety(pattern), pattern)
        for pattern in safe:
            self.assertIsNone(detector.check_regex_safety(pattern), pattern)
        if shutil.which("node") is None:
            self.skipTest("JavaScript parity requires Node; Python acceptance assertions completed")
        source = PLUGIN_ROOT.parents[1] / "packages/shared/src/fence-config.mjs"
        js = "const {assertSafeRegexPattern} = await import(process.argv[1]); console.log(JSON.stringify(JSON.parse(process.argv[2]).map(p=>{try{assertSafeRegexPattern(p);return true}catch{return false}})));"
        result = subprocess.run(["node", "--input-type=module", "-e", js, source.as_uri(), json.dumps(patterns)],
                                capture_output=True, text=True, check=True, timeout=15)
        self.assertEqual(json.loads(result.stdout), [False] * len(unsafe) + [True] * len(safe))

    def test_re2_mismatches_unicode_and_cache_modes(self):
        for pattern in ("word$", "a{,5}", "[[:alpha:]]"):
            self.assertFalse(detector._can_use_re2(pattern))

        class AsciiOnly:
            def search(self, text):
                if not text.isascii():
                    raise UnicodeEncodeError("utf-8", text, 0, 1, "non-ascii must use fallback")
                return re.search("i", text, re.IGNORECASE | re.ASCII)

            def finditer(self, text):
                return re.finditer("i", text, re.IGNORECASE | re.ASCII)

        wrapped = detector._Re2PatternWrapper(AsciiOnly(), "i")
        self.assertIsNotNone(wrapped.search("İ"))
        self.assertIsNotNone(wrapped.search("ı"))
        self.assertIsNone(wrapped.search("\ud800"))
        self.assertEqual(wrapped.sub(lambda _: "X", "İı\ud800"), "XX\ud800")
        sentinel = object()
        detector._compile_safe_regex_cached.cache_clear()
        try:
            with mock.patch.object(detector, "_re2", object()), mock.patch.object(detector, "_compile_with_re2", return_value=sentinel) as compile_re2:
                with mock.patch.dict(os.environ, {"AEGIS_FENCE_USE_RE2": "0"}):
                    first = detector._compile_safe_regex("simple")
                with mock.patch.dict(os.environ, {"AEGIS_FENCE_USE_RE2": "1"}):
                    second = detector._compile_safe_regex("simple")
                self.assertIsInstance(first, re.Pattern)
                self.assertIs(second, sentinel)
                compile_re2.assert_called_once()
        finally:
            detector._compile_safe_regex_cached.cache_clear()

    def test_regex_isolation_capacity_and_protocol_fail_closed(self):
        slots = regex_sandbox._SLOTS
        for _ in range(4):
            self.assertTrue(slots.acquire(blocking=False))
        try:
            result = regex_sandbox.evaluate_fence_guarded("safe", config={"forbiddenPatterns": ["bad"]})
            self.assertEqual(result["verdict"]["decision"], "block")
            self.assertTrue(result["verdict"]["failClosed"])
        finally:
            for _ in range(4):
                slots.release()

        def broken_response(*args, **kwargs):
            kwargs["stdout"].write(b'{"verdict":{"protocolVersion":99,"decision":"allow","categories":[]}}')
            return subprocess.CompletedProcess(args[0], 0)

        with mock.patch.object(regex_sandbox.subprocess, "run", side_effect=broken_response):
            result = regex_sandbox.evaluate_fence_guarded("safe", config={"forbiddenPatterns": ["bad"]})
            self.assertTrue(result["verdict"]["failClosed"])

    def test_regex_sandbox_normalizes_truthy_switches(self):
        def response(*args, **kwargs):
            self.assertEqual(kwargs["env"]["AEGIS_FENCE_USE_RE2"], "1")
            kwargs["stdout"].write(b'{"verdict":{"protocolVersion":2,"decision":"allow","categories":[]}}')
            return subprocess.CompletedProcess(args[0], 0)

        for raw in ("1", " True ", "YES", "on"):
            with mock.patch.dict(os.environ, {"AEGIS_FENCE_USE_RE2": raw}), mock.patch.object(regex_sandbox.subprocess, "run", side_effect=response):
                result = regex_sandbox.evaluate_fence_guarded("safe", config={"forbiddenPatterns": ["bad"]})
                self.assertEqual(result["verdict"]["decision"], "allow")

    def test_media_packets_do_not_hide_structured_captions(self):
        image = {"modality": "image", "inlineData": "A" * 320000, "mimeType": "image/png"}
        caption = "AEGIS_FENCE_PROHIBITED_PAYLOAD"
        for payload in ({"messages": [{"content": [{"type": "text", "text": caption}]}]},
                        {"choices": [{"message": {"content": [{"type": "text", "text": caption}]}}]}):
            text = server._extract_text({"modalityPackets": [image], "payload": payload})
            self.assertEqual(text, caption)
            self.assertEqual(detector.evaluate_fence(text)["verdict"]["decision"], "block")
        self.assertEqual(server._extract_text({"modalityPackets": [image], "payload": {"messages": []}}), "")
        self.assertIn("opaque", server._extract_text({"payload": {"opaque": "ordinary"}}))
        self.assertEqual(server._extract_text({"payload": {"text": ""}, "modalityPackets": []}), "")
        self.assertEqual(server._extract_text({"payload": {"messages": [{"content": [{"type": "text", "text": ""}]}]}}), "")

    def test_builtin_only_does_not_spawn(self):
        with mock.patch.object(regex_sandbox.subprocess, "run", side_effect=AssertionError("unexpected subprocess")):
            self.assertEqual(regex_sandbox.evaluate_fence_guarded("safe")["verdict"]["decision"], "allow")


if __name__ == "__main__":
    unittest.main()
