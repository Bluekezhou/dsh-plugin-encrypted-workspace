"""Test the non-interactive fixed-volume adapter on disposable credentials only."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import unittest

CLI = Path(__file__).resolve().parents[1]/'bin/workspace-vault-web'
GATE = CLI.with_name('gocryptfs-gate')


class WebVault(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.secret = secrets.token_urlsafe(32).encode()
        self.env = dict(os.environ, HOME=str(self.home))
        exe = shutil.which('gocryptfs')
        if exe:
            bindir = self.home/'.local/bin'; bindir.mkdir(parents=True)
            (bindir/'gocryptfs').symlink_to(exe)

    def invoke(self, action, data=b'', fail=False):
        p = subprocess.run([CLI, action], input=data, capture_output=True, env=self.env, timeout=30)
        self.assertNotIn(self.secret, p.stderr+p.stdout)
        if fail:
            self.assertNotEqual(p.returncode, 0); return
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)

    def test_status_does_not_create(self):
        self.assertEqual(self.invoke('status')['state'], 'absent')
        self.assertFalse((self.home/'dsh-vault').exists())

    def test_symlink_refused(self):
        (self.home/'dsh-vault').symlink_to(self.home)
        self.assertEqual(self.invoke('status')['state'], 'blocked')
        self.invoke('init', self.secret, fail=True)

    @unittest.skipUnless(shutil.which('gocryptfs'), 'requires gocryptfs')
    def test_anonymous_password_and_no_overwrite(self):
        self.invoke('init', self.secret+b'\nextra', fail=True)
        self.assertEqual(self.invoke('init', self.secret)['state'], 'locked')
        config = self.home/'dsh-vault/cipher/gocryptfs.conf'
        previous = config.read_bytes()
        self.invoke('init', self.secret, fail=True)
        self.assertEqual(config.read_bytes(), previous)
        self.invoke('unmount', fail=True)

    def gate(self, request):
        import socket, hashlib
        work = self.home/'dsh-vault/work'
        sock = Path(f'/run/user/{os.geteuid()}/workspace-vault')/(hashlib.sha256(os.fsencode(str(work))).hexdigest()[:24]+'.sock')
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(str(sock)); s.sendall(json.dumps(request).encode()+b'\n')
            return json.loads(s.makefile().readline())

    @unittest.skipUnless(os.access('/dev/fuse', os.R_OK | os.W_OK) and shutil.which('gocryptfs') and GATE.exists(), 'requires FUSE and gocryptfs-gate')
    def test_authorize_after_restart(self):
        self.invoke('init', self.secret)
        work = self.home/'dsh-vault/work'
        try:
            v = self.invoke('mount', self.secret)
            self.assertEqual((v['state'], v['gated'], v['authorized']), ('mounted', True, True))
            # Simulate a restarted host: our grant disappears.
            self.assertTrue(self.gate({'op': 'revoke', 'pid': os.getpid()})['ok'])
            with self.assertRaises(PermissionError):
                os.listdir(work)
            v = self.invoke('status')
            self.assertEqual((v['gated'], v['authorized']), (True, False))
            p = subprocess.run([CLI, 'authorize'], input=self.secret+b'X', capture_output=True, env=self.env, timeout=30)
            self.assertIn(b'WRONG_PASSWORD', p.stderr)
            self.assertTrue(self.invoke('authorize', self.secret)['authorized'])
            os.listdir(work)
            self.invoke('authorize', self.secret, fail=True)  # already authorized
        finally:
            if os.path.ismount(work): self.invoke('unmount')

    @unittest.skipUnless(os.access('/dev/fuse', os.R_OK | os.W_OK) and shutil.which('gocryptfs') and GATE.exists(), 'requires FUSE and gocryptfs-gate')
    def test_mount_and_relock(self):
        self.invoke('init', self.secret)
        self.invoke('mount', self.secret+b'X', fail=True)
        work = self.home/'dsh-vault/work'
        try:
            self.assertEqual(self.invoke('mount', self.secret)['state'], 'mounted')
            (work/'test').write_text('round trip')
            self.assertEqual(self.invoke('unmount')['state'], 'locked')
            self.assertFalse((work/'test').exists())
            self.invoke('mount', self.secret)
            self.assertEqual((work/'test').read_text(), 'round trip')
        finally:
            if os.path.ismount(work): self.invoke('unmount')
