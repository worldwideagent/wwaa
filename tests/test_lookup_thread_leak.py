"""A slow resolver must leave the application able to report a connection failure."""
import socket
import threading

import pytest

from wwaa.errors import Unreachable
from wwaa.net import Internet


def test_hanging_dns_does_not_leak_unbounded_lookup_threads(monkeypatch):
    """The same limit applies across clients, including after the callers timed out."""
    release = threading.Event()

    def wait_for_release(*args, **kwargs):
        # Keep the first lookups pending until the last caller has checked the limit.
        release.wait()
        return []

    first, other = Internet(), Internet()
    monkeypatch.setattr(socket, "getaddrinfo", wait_for_release)
    try:
        for _ in range(32):
            with pytest.raises(Unreachable):
                first.send("https://hang.example", "manifest", {}, timeout=0.005)
        for _ in range(8):
            with pytest.raises(Unreachable, match="Too many name lookups"):
                other.send("https://hang.example", "manifest", {}, timeout=0.05)
    finally:
        waiting = [t for t in threading.enumerate() if t.name == "wwaa-look-up"]
        release.set()
        for thread in waiting:
            thread.join(2.0)
    assert len(waiting) == 32
    assert not any(t.is_alive() for t in waiting)


def test_thread_exhaustion_during_lookup_raises_unreachable(monkeypatch):
    """If the OS refuses to start a lookup thread, send() must raise Unreachable, not RuntimeError."""
    real_start = threading.Thread.start

    def fail_lookup_thread(self):
        if self.name == "wwaa-look-up":
            raise RuntimeError("can't start new thread")
        return real_start(self)

    monkeypatch.setattr(threading.Thread, "start", fail_lookup_thread)
    with pytest.raises(Unreachable):
        Internet().send("https://desk.example", "manifest", {}, timeout=0.1)
