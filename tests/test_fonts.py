"""Check typography in both the authored and profile-served settings panel."""
import json
from pathlib import Path
import re
import unittest


class VaultTypography(unittest.TestCase):
    def test_export_matches_settings_typography(self):
        root = Path(__file__).resolve().parents[1]
        manifest = json.loads((root / 'package.json').read_text())
        source = (root / 'client.js').read_text()
        css = re.search(r'const css = `([^`]+)`', source)[1]
        self.assertIn(css, (root / manifest['exports']['./client']).read_text())
        self.assertRegex(css, r'\.dsh-vault\{[^}]*font:var\(--dsw-font-s-14\)')
        self.assertRegex(css, r'\.dsh-vault small\{[^}]*font:var\(--dsw-font-xxs-12\)')
        self.assertRegex(css, r'\.dsh-vault button,\.dsh-vault input\{[^}]*font:inherit')
