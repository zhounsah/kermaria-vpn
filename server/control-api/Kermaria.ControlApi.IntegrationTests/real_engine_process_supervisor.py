"""LAB_ONLY Linux supervisor: child lifetime bound to pidfd and parent death."""
import ctypes
import os
import signal
import subprocess
import sys


def spawn_bound(argv, **kwargs):
    # A child cannot have its PID reused until it is reaped. Do not poll/wait
    # between Popen and pidfd_open; the resulting descriptor pins that identity.
    parent = os.getpid()
    libc = ctypes.CDLL(None, use_errno=True)
    def on_child():
        if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(127)
    child = subprocess.Popen(argv, preexec_fn=on_child, **kwargs)
    try:
        return child, os.pidfd_open(child.pid, 0)
    except BaseException:
        # Parent exit invokes PR_SET_PDEATHSIG; never signal an unpinned PID.
        raise


def stop_bound(child, pidfd, grace=3.0):
    try:
        signal.pidfd_send_signal(pidfd, signal.SIGINT)
    except ProcessLookupError:
        pass
    try:
        child.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        try:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait(timeout=3)


def self_test():
    # A reaped process leaves a stale pidfd; signaling it must not affect an
    # unrelated live process. This does not force or claim actual PID reuse.
    dead, stale = spawn_bound([sys.executable, "-c", "pass"], stdin=subprocess.DEVNULL)
    live = live_fd = None
    try:
        dead.wait(timeout=5)
        live, live_fd = spawn_bound([sys.executable, "-c", "import time; time.sleep(30)"], stdin=subprocess.DEVNULL)
        try:
            signal.pidfd_send_signal(stale, signal.SIGKILL)
            raise RuntimeError("stale pidfd unexpectedly accepted a signal")
        except ProcessLookupError:
            pass
        if live.poll() is not None:
            raise RuntimeError("unrelated process exited")
    finally:
        os.close(stale)
        if live is not None:
            stop_bound(live, live_fd)
            os.close(live_fd)
    # Exercise bounded escalation on a child which ignores SIGINT.
    code = "import signal,time; signal.signal(signal.SIGINT, signal.SIG_IGN); print('ready',flush=True); time.sleep(30)"
    child, fd = spawn_bound([sys.executable, "-c", code], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True)
    try:
        if child.stdout.readline().strip() != "ready":
            raise RuntimeError("escalation fixture not ready")
        stop_bound(child, fd, grace=0.2)
        if child.returncode != -signal.SIGKILL:
            raise RuntimeError("pidfd escalation did not terminate fixture")
    finally:
        os.close(fd)
    print("LAB_ONLY pidfd : identité expirée et escalade bornée vérifiées")


def main():
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    # Test support before starting any process that would need cleanup.
    if not hasattr(signal, "pidfd_send_signal"):
        raise RuntimeError("pidfd_send_signal unavailable")
    check = os.pidfd_open(os.getpid(), 0)
    os.close(check)
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return
    if len(sys.argv) < 2:
        raise RuntimeError("missing child command")
    child, fd = spawn_bound(sys.argv[1:], stdin=subprocess.PIPE)
    try:
        # EOF or a request both initiate cleanup; no PID arrives from outside.
        sys.stdin.readline()
    finally:
        try:
            stop_bound(child, fd)
        finally:
            os.close(fd)
    print('{"event":"fixture_cleanup","result":"complete"}', file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
