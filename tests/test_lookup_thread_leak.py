"""Reproduction tests for unbounded thread leak and RuntimeError in _look_up()."""
import socket
import threading

import pytest

from wwaa.errors import Unreachable
from wwaa.net import Internet


def test_hanging_dns_does_not_leak_unbounded_lookup_threads(monkeypatch):
    """At most 32 lookups run at once in the program; further calls fail with Unreachable saying so."""
    release = threading.Event()
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: release.wait(5.0))

    try:
        for _ in range(32):
            with pytest.raises(Unreachable):
                Internet().send("https://hang.example", "manifest", {}, timeout=0.005)
        for _ in range(8):
            with pytest.raises(Unreachable, match="Too many name lookups"):
                Internet().send("https://hang.example", "manifest", {}, timeout=0.05)
        leaked = sum(t.name == "wwaa-look-up" for t in threading.enumerate())
        assert leaked <= 32, f"Leaked {leaked} blocked wwaa-look-up threads"
    finally:
        release.set()
        for thread in list(threading.enumerate()):
            if thread.name == "wwaa-look-up":
                thread.join(2.0)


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
