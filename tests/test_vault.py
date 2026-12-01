"""Linux integration probe: python3 -m unittest discover -s tests -v"""
import errno
import os
from pathlib import Path
import pty
import secrets
import select
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

CLI = Path(__file__).resolve().parents[1] / 'bin/workspace-vault'
GATE = CLI.with_name('gocryptfs-gate')


def orphan_read(path):
    """Read path from a process that is no longer our descendant (double fork)."""
    r, w = os.pipe()
    pid = os.fork()
    if not pid:
        os.close(r)
        if os.fork():
            os._exit(0)
        os.setsid()
        time.sleep(.3)  # parent has exited: reparented, never seen by the gate
        try:
            open(path).read(); code = b'0'
        except PermissionError:
            code = b'EACCES'
        except OSError:
            code = b'OTHER'
        os.write(w, code); os._exit(0)
    os.close(w)
    os.waitpid(pid, 0)
    with os.fdopen(r, 'rb') as f:
        return f.read()


def interact(argv, password, env, check=None):
    # Only throwaway random test secrets, typed into a fresh controlling TTY.
    pid, fd = pty.fork()
    if not pid:
        os.execve(str(CLI), [str(CLI), *map(str, argv)], env)
    output = b''
    pending = b''
    exited = False
    try:
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            if check:
                check()
            if select.select([fd], [], [], .1)[0]:
                try:
                    chunk = os.read(fd, 4096)
                except OSError as err:
                    if err.errno != errno.EIO:
                        raise
                    chunk = b''
                output += chunk
                pending += chunk.lower()
                if b'password:' in pending or b'repeat:' in pending:
                    os.write(fd, password.encode() + b'\n')
                    pending = b''
            done, status = os.waitpid(pid, os.WNOHANG)
            if done:
                exited = True
                return os.waitstatus_to_exitcode(status), output.replace(password.encode(), b'[redacted]')
        raise TimeoutError('vault command did not finish')
    finally:
        if not exited:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.close(fd)


class VaultTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which('gocryptfs'), 'requires gocryptfs')
    def test_real_init_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            cipher = Path(tmp) / 'cipher'
            password = secrets.token_urlsafe(24)
            rc, _ = interact(['init', cipher], password, os.environ.copy())
            self.assertEqual(rc, 0)
            config = (cipher/'gocryptfs.conf').read_bytes()
            self.assertNotEqual(interact(['init', cipher], password, os.environ.copy())[0], 0)
            self.assertEqual((cipher/'gocryptfs.conf').read_bytes(), config)

    def test_invalid_command(self):
        self.assertNotEqual(subprocess.run([CLI, 'not-a-command'], capture_output=True).returncode, 0)

    def test_reject_unrelated_unmount(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cipher, work = root/'cipher', root/'work'
            cipher.mkdir(0o700); work.mkdir(0o700)
            (work/'keep').write_text('untouched')
            rc = subprocess.run([CLI, 'unmount', cipher, work], capture_output=True).returncode
            self.assertNotEqual(rc, 0)
            self.assertEqual((work/'keep').read_text(), 'untouched')

    @unittest.skipUnless(os.access('/dev/fuse', os.R_OK | os.W_OK) and GATE.exists(), 'requires /dev/fuse and gate/build.sh')
    def test_gate_probe(self):
        p = subprocess.run([CLI.parents[1]/'gate/probe.sh', GATE], capture_output=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stdout.decode())

    @unittest.skipUnless(os.access('/dev/fuse', os.R_OK | os.W_OK) and shutil.which('gocryptfs') and GATE.exists(), 'requires usable /dev/fuse, gocryptfs and gocryptfs-gate')
    def test_mount_visibility_and_roundtrip(self):
        root = Path(tempfile.mkdtemp(prefix='vault-probe-')).resolve()
        cipher, work = root/'cipher', root/'work'
        cipher.mkdir(0o700); work.mkdir(0o700)
        secret = secrets.token_urlsafe(24)
        env = dict(os.environ, PATH=f"{root}:{os.environ['PATH']}", PROBE=str(root))
        # This stand-in verifies the launched process and its shell child without starting a server.
        (root/'dsh').write_text('#!/bin/sh\nset -eu\ntest "$(cat example)" = healthy\nprintf private > example\ntouch "$PROBE/ready"\nwhile test ! -f "$PROBE/checked"; do sleep .05; done\n')
        (root/'dsh').chmod(0o700)
        def run(*args, check=None):
            rc, log = interact(args, secret, env, check)
            self.assertEqual(rc, 0, log.decode(errors='replace'))
        def outside():
            if (root/'ready').exists():
                self.assertFalse(os.path.ismount(work))
                self.assertFalse((work/'example').exists())
                (root/'checked').touch()
        try:
            run('init', cipher)
            run('mount', cipher, work)
            self.assertTrue(os.path.ismount(work))
            (work/'example').write_text('healthy')
            # The calling process (our test) is registered; an unrelated process is not.
            self.assertEqual(orphan_read(work/'example'), b'EACCES')
            grants = subprocess.run([CLI, 'grants', work], capture_output=True, text=True, check=True)
            self.assertIn(str(os.getpid()), grants.stdout)
            run('unmount', cipher, work)
            self.assertFalse((work/'example').exists())
            self.assertNotEqual(interact(['private', cipher, work], secret+'wrong', env)[0], 0)
            run('private', cipher, work, check=outside)
            self.assertTrue((root/'checked').exists())
            run('mount', cipher, work)
            self.assertEqual((work/'example').read_text(), 'private')
        finally:
            if os.path.ismount(work):
                run('unmount', cipher, work)
            if root.parent == Path(tempfile.gettempdir()).resolve() and root.name.startswith('vault-probe-') and not os.path.ismount(work):
                shutil.rmtree(root)
