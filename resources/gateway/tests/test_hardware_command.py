import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from adverserial_gateway.hardware import verifier_from_command


class HardwareCommandTests(unittest.TestCase):
    def test_javascript_adapter_uses_pinned_node_without_a_shell(self):
        node = shutil.which('node')
        self.assertIsNotNone(node, 'Node is required for the bundled hardware verifier')
        with tempfile.TemporaryDirectory(prefix='ack verifier & spaces ') as home:
            script = Path(home) / 'adapter.mjs'
            script.write_text("let data=''; for await (const part of process.stdin) data+=part; "
                              "const request=JSON.parse(data); console.log(JSON.stringify({"
                              "verified:request.nonce==='test-nonce',verifier:'test-only@1'}));")
            with patch.dict(os.environ, {'ADVERSERIAL_NODE_EXECUTABLE': node}):
                result = verifier_from_command(str(script))({}, 'test-nonce', 'test-model', None)
                self.assertTrue(result.verified)
            with patch.dict(os.environ, {'ADVERSERIAL_NODE_EXECUTABLE': 'node'}):
                with self.assertRaisesRegex(RuntimeError, 'absolute Node executable'):
                    verifier_from_command(str(script))({}, 'test-nonce', 'test-model', None)

    def test_javascript_adapter_preserves_sanitized_stderr_and_timeout_reason(self):
        node = shutil.which('node')
        self.assertIsNotNone(node)
        with tempfile.TemporaryDirectory() as home:
            failing = Path(home) / 'fail.mjs'
            failing.write_text(
                "process.stderr.write('adverserial-hardware-verify: warning: warn mode\\n');\n"
                "process.stderr.write('Failed to fetch https://pccs.phala.network/tdx: 503 Bearer secret123\\n');\n"
                "process.exit(1);\n"
            )
            with patch.dict(os.environ, {'ADVERSERIAL_NODE_EXECUTABLE': node}):
                with self.assertRaises(RuntimeError) as ctx:
                    verifier_from_command(str(failing))({}, 'test-nonce', 'test-model', None)
            msg = str(ctx.exception)
            self.assertIn('TDX collateral endpoint', msg)
            self.assertIn('503', msg)
            self.assertNotIn('phala', msg.lower())
            self.assertNotIn('secret123', msg)
            self.assertNotIn('warning:', msg)

            timeout_script = Path(home) / 'slow.mjs'
            timeout_script.write_text("setTimeout(() => {}, 10_000);\n")
            with patch.dict(os.environ, {'ADVERSERIAL_NODE_EXECUTABLE': node}), \
                 patch('adverserial_gateway.hardware._VERIFIER_TIMEOUT_SECONDS', 0.2):
                with self.assertRaisesRegex(RuntimeError, 'timed out fetching attestation collateral'):
                    verifier_from_command(str(timeout_script))({}, 'test-nonce', 'test-model', None)
