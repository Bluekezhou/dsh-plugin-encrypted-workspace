"""Fixed web import: use only isolated fake homes and disposable credentials."""
import io
import json
import os
from pathlib import Path
import runpy
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

WEB = Path(__file__).resolve().parents[1]/'bin/workspace-vault-web'


class WebConvert(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.work = self.home/'dsh-vault/work'
        self.dest = self.home/'dsh-vault-private'
        self.env = dict(os.environ, HOME=str(self.home))
        self.work.parent.mkdir(mode=0o700); self.work.mkdir(mode=0o700)
        self.password = secrets.token_urlsafe(24).encode()
        (self.work/'.hidden').write_bytes(b'original')
        self.v = self.module()

    def module(self):
        with patch.dict(os.environ, HOME=str(self.home)):
            return runpy.run_path(str(WEB))

    def call(self, action, *args):
        p = subprocess.run([WEB, action, *args], input=self.password, env=self.env,
                           capture_output=True, timeout=40)
        self.assertNotIn(self.password, p.stderr+p.stdout)
        return p

    def test_status_is_read_only_and_fixed(self):
        self.assertTrue(json.loads(self.call('status').stdout)['canConvert'])
        self.assertFalse(self.dest.exists())
        self.assertNotEqual(self.call('convert', str(self.home/'other')).returncode, 0)
        self.dest.symlink_to(self.home/'missing')
        self.assertFalse(json.loads(self.call('status').stdout)['canConvert'])
        self.assertNotEqual(self.call('convert').returncode, 0)
        self.assertTrue(self.dest.is_symlink())
        self.assertEqual((self.work/'.hidden').read_bytes(), b'original')

    def test_unsafe_and_empty_sources(self):
        self.work.chmod(0o755)
        self.assertFalse(self.v['status']()['canConvert'])
        self.work.chmod(0o700)
        self.assertFalse(self.v['eligible']([(0, '/', self.work/'submount', b'tmpfs', 'test')]))
        (self.work/'.hidden').unlink()
        self.assertFalse(self.v['status']()['canConvert'])
        self.work.rmdir(); self.work.symlink_to(self.home)
        self.assertFalse(self.v['status']()['canConvert'])

    def test_cannot_use_worker_in_host_namespace(self):
        p = self.call('_convert', os.readlink('/proc/self/ns/mnt'))
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse(self.dest.exists())

    def test_failure_never_writes_original_or_reuses_destination(self):
        # Inspect the real argument list and pipe contents at the subprocess boundary.
        def failed_init(argv, *, stdin, **kw):
            self.assertTrue(stat.S_ISFIFO(os.fstat(stdin.fileno()).st_mode))
            self.assertEqual(stdin.read(), self.password+b'\n')
            self.assertFalse(any(self.password in os.fsencode(x) for x in argv))
            raise subprocess.CalledProcessError(1, argv)
        v = self.v
        with patch.dict(v['vault'], verify_private=lambda ns: None, binary=lambda n:'/bin/'+n), \
                patch.object(sys, 'stdin') as sin, patch.object(subprocess, 'run', side_effect=failed_init):
            sin.buffer = io.BytesIO(self.password)
            with self.assertRaises(subprocess.CalledProcessError):
                v['convert']('test')
            self.assertTrue(self.dest.is_dir())
            with self.assertRaises(v['vault']['Refused']):
                v['convert']('test')
        self.assertEqual((self.work/'.hidden').read_bytes(), b'original')

    @unittest.skipUnless(os.access('/dev/fuse', os.R_OK|os.W_OK) and shutil.which('gocryptfs'), 'requires FUSE and gocryptfs')
    def test_real_fixed_web_import(self):
        bindir = self.home/'.local/bin'; bindir.mkdir(parents=True)
        (bindir/'gocryptfs').symlink_to(shutil.which('gocryptfs'))
        p = self.call('convert')
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertFalse(json.loads(p.stdout)['canConvert'])
        self.assertTrue((self.dest/'cipher/gocryptfs.conf').is_file())
        self.assertEqual(list((self.dest/'work').iterdir()), [])
        self.assertEqual((self.work/'.hidden').read_bytes(), b'original')
        from test_vault import interact
        cipher, target = self.dest/'cipher', self.dest/'work'
        rc, output = interact(['mount', cipher, target], self.password.decode(), self.env)
        self.assertEqual(rc, 0, output)
        try:
            self.assertEqual((target/'.hidden').read_bytes(), b'original')
        finally:
            subprocess.run([WEB.with_name('workspace-vault'), 'unmount', cipher, target], check=True, env=self.env)
