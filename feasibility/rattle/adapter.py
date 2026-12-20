"""Bounded POSIX transport for an explicitly trusted executable, not a sandbox."""
import os
from select import PIPE_BUF
from selectors import DefaultSelector, EVENT_READ, EVENT_WRITE
import signal
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic

LIMIT = 64 * 1024


class ExecTimeout(ValueError):
    pass


class Oversize(ValueError):
    pass


def _exchange(proc, payload, deadline, cancelled):
    pending = memoryview(payload)
    output = bytearray()
    budget = LIMIT
    with DefaultSelector() as pipes:
        for stream in (proc.stdout, proc.stderr):
            pipes.register(stream, EVENT_READ)
        if pending:
            pipes.register(proc.stdin, EVENT_WRITE)
        else:
            proc.stdin.close()
        while True:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise ExecTimeout
            if cancelled():
                raise ValueError
            # Never wait unboundedly for EOF from descendants or for exit after EOF.
            interval = min(remaining, 0.05)
            if not pipes.get_map():
                try:
                    status = proc.wait(interval)
                except subprocess.TimeoutExpired:
                    continue
                if status:
                    raise ValueError
                return bytes(output)
            for key, _ in pipes.select(interval):
                if key.fileobj is proc.stdin:
                    try:
                        pending = pending[os.write(key.fd, pending[:PIPE_BUF]):]
                    except BrokenPipeError:
                        pending = b''
                    if pending:
                        continue
                else:
                    chunk = os.read(key.fd, min(8192, budget + 1))
                    if chunk:
                        budget -= len(chunk)
                        if budget < 0:
                            raise Oversize
                        if key.fileobj is proc.stdout:
                            output.extend(chunk)
                        continue
                pipes.unregister(key.fd)
                key.fileobj.close()


def invoke(argv: list[str], payload: bytes, timeout: float) -> bytes:
    """Run on the CLI main thread. Defer cancellation through spawn and cleanup."""
    cancelled = False
    previous = {}

    def cancel(signum, frame):
        nonlocal cancelled
        cancelled = True

    try:
        if not argv or not os.path.isabs(argv[0]) or timeout <= 0:
            raise ValueError
        deadline = monotonic() + timeout
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            previous[sig] = signal.signal(sig, cancel)
        with TemporaryDirectory() as cwd, subprocess.Popen(
                argv, cwd=cwd, env={}, start_new_session=True, bufsize=0,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                result = _exchange(proc, payload, deadline, lambda: cancelled)
            finally:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        if not cancelled:
            return result
    except (ExecTimeout, Oversize):
        raise
    except (OSError, ValueError, TypeError, OverflowError, subprocess.SubprocessError):
        pass
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    raise ValueError('adapter invocation failed')
