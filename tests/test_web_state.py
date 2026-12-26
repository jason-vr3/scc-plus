"""Offline checks for the production app.js with minimal DOM and API fakes."""

import shutil
import subprocess
import unittest
from pathlib import Path


class TestWebState(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
    def test_interactions(self):
        proc = subprocess.run(
            [shutil.which("node"), str(Path(__file__).with_name("web_state.js"))],
            capture_output=True, encoding="utf-8", timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("WEB_STATE_OK", proc.stdout)
