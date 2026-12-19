"""Exercise the adapter with local Python children only."""
import os
from pathlib import Path
import signal
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'feasibility/rattle'))
from adapter import invoke


def run(code, *args, data=b'', timeout=3):
    return invoke([sys.executable, '-B', '-c', 'import os, sys, time, signal\n' + code, *args],
                  data, timeout)


class Adapter(unittest.TestCase):
    @patch.dict(os.environ, ADAPTER_TOKEN='secret')
    def test_private_duplex(self):
        data = bytes(range(256)) * 1024
        result = run('''
assert 'ADAPTER_TOKEN' not in os.environ
assert os.stat('.').st_mode & 0o077 == 0
assert sys.argv[1:] == ['$(echo bad) *']
sys.stdout.buffer.write(b'\\xff' * 32768)
sys.stdout.flush()
assert sys.stdin.buffer.read() == bytes(range(256)) * 1024
print(os.getcwd(), end='')
''', '$(echo bad) *', data=data)
        self.assertEqual(result[:32768], b'\xff' * 32768)
        cwd = Path(os.fsdecode(result[32768:]))
        self.assertTrue(cwd.is_absolute() and not cwd.exists())

    def test_absolute_only(self):
        with self.assertRaises(ValueError):
            invoke(['true'], b'', 1)

    def test_redaction(self):
        for argv in (['/missing/secret'], [sys.executable, '-c',
                     'import sys; print("secret"); sys.exit("secret")']):
            with self.assertRaises(ValueError) as failure:
                invoke(argv, b'secret', 2)
            self.assertNotIn('secret', str(failure.exception))
            self.assertIsNone(failure.exception.__context__)

    def test_combined_cap(self):
        code = "sys.stderr.buffer.write(b'e' * 32768); sys.stdout.buffer.write(b'x' * %d)"
        self.assertEqual(run(code % 32768), b'x' * 32768)
        with self.assertRaises(ValueError):
            run(code % 32769)

    def test_inherited_pipe_timeout(self):
        start = time.monotonic()
        with self.assertRaises(ValueError):
            run('if not os.fork(): time.sleep(3)', timeout=1)
        self.assertTrue(0.9 <= time.monotonic() - start < 2)

    def test_cancellation(self):
        previous = signal.getsignal(signal.SIGTERM)
        with TemporaryDirectory() as tmp:
            marker = Path(tmp) / 'survived'
            start = time.monotonic()
            with self.assertRaises(ValueError):
                run('''
if os.fork():
    os.kill(os.getppid(), signal.SIGTERM)
    time.sleep(2)
else:
    time.sleep(0.4)
    open(sys.argv[1], 'w').close()
''', str(marker))
            self.assertLess(time.monotonic() - start, 1)
            self.assertEqual(signal.getsignal(signal.SIGTERM), previous)
            time.sleep(0.6)
            self.assertFalse(marker.exists())


if __name__ == '__main__':
    unittest.main()
