import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

vault = runpy.run_path(str(Path(__file__).resolve().parents[1]/'bin/workspace-vault'))


class ImportTest(unittest.TestCase):
    @unittest.skipUnless(os.access('/dev/fuse', os.R_OK | os.W_OK), 'requires FUSE')
    def test_private_conversion_roundtrip(self):
        import secrets
        from test_vault import interact
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); src = root/'source'; src.mkdir(); base = root/'vault'
            (src/'.example').write_bytes(b'original')
            password = secrets.token_urlsafe(20)
            env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}")
            (root/'dsh').write_text('#!/bin/sh\n' 'test "$(cat .example)" = original\n')
            (root/'dsh').chmod(0o700)
            for args in [('convert', src, base), ('private', base/'cipher', base/'work')]:
                rc, output = interact(args, password, env)
                self.assertEqual(rc, 0, output.decode(errors='replace'))
                self.assertEqual(list((base/'work').iterdir()), [])
                self.assertEqual((src/'.example').read_bytes(), b'original')

    def test_import(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp)/'source', Path(tmp)/'dest'
            src.mkdir(); dst.mkdir(0o700)
            (src/'.hidden').mkdir(); (src/'.hidden/file').write_bytes(b'payload')
            (src/'link').symlink_to('unavailable')
            old = Path.cwd()
            try:
                os.chdir(dst)
                vault['import_tree'](src)
                self.assertEqual(Path('.hidden/file').read_bytes(), b'payload')
                self.assertEqual(os.readlink('link'), 'unavailable')
                self.assertEqual(dst.stat().st_mode & 0o777, 0o700)
                with self.assertRaises(vault['Refused']):
                    vault['import_tree'](src)
            finally:
                os.chdir(old)

    def test_existing_and_overlapping_targets_rejected(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(vault['main'].__globals__, terminal=lambda: None):
            src = Path(tmp)/'source'; src.mkdir()
            existing = Path(tmp)/'existing'; existing.mkdir()
            for target in [existing, src/'nested', src]:
                with self.assertRaises(vault['Refused']):
                    vault['main'](['convert', str(src), str(target)])
