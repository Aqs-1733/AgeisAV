"""Linux-only lifetime guard. Never imports parsers or consumes uploaded bytes."""
import os
import select
import signal
import subprocess
import sys


def main():
    if sys.platform != 'linux' or os.geteuid() == 0:
        raise RuntimeError('Non-root Linux supervisor required')
    expected = int(os.environ['AEGISAV_SCAN_PARENT'])
    # pidfd is tied to the original process lifetime, not a reusable numeric PID.
    owner = os.pidfd_open(expected)
    if os.getppid() != expected:
        os.killpg(os.getpgrp(),signal.SIGKILL)
    env = dict(os.environ,AEGISAV_SCAN_SUPERVISED='1')
    worker = subprocess.Popen(sys.argv[1:],stdin=sys.stdin.buffer,stdout=sys.stdout.buffer,
                              stderr=subprocess.DEVNULL,env=env)
    try:
        # Wake on either process exit, including a worker that already exited.
        child = os.pidfd_open(worker.pid)
        try:
            ready, _, _ = select.select([owner, child], [], [])
            if owner in ready:
                os.killpg(os.getpgrp(),signal.SIGKILL)
            worker.wait()
        finally:
            os.close(child)
    except OSError:
        # Fail closed if the supervisor cannot monitor the child.
        os.killpg(os.getpgrp(),signal.SIGKILL)
        raise
    finally:
        os.close(owner)
    sys.exit(worker.returncode if worker.returncode >= 0 else 1)


if __name__ == '__main__':
    main()
