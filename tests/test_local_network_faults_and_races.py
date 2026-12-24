"""Reproduction tests for LocalNetwork fault consumption bugs and lock-free thread races."""
import threading

import pytest

from wwaa.errors import NoReply, Unreachable
from wwaa.net.local import LocalNetwork
from wwaa.testing import FakeClock

EVIDENCE = {"identity_records": [], "delegations": [], "revocations": []}
RECORD = {"type": "wwap.example", "version": 1, "signatures": []}
SUBMIT = {"record": RECORD, "with": [], "objects": [], "evidence": EVIDENCE}
STATED = {"records": [RECORD], "objects": [], "evidence": EVIDENCE}


class _Desk:
    def __init__(self):
        self.asked = []

    def handle(self, operation, body):
        self.asked.append((operation, body))
        return STATED


def test_two_drop_request_faults_drop_two_consecutive_requests():
    """Registering two single-shot drop_request faults must drop two messages, not consume both on the first."""
    desk = _Desk()
    with LocalNetwork(clock=FakeClock()) as net:
        net.attach("desk", desk)
        net.drop_request(to="desk")
        net.drop_request(to="desk")

        with pytest.raises(NoReply):
            net.transport("me").send(net.locator("desk"), "submit", SUBMIT)
        # Currently fails: the 2nd drop_request was consumed and overwritten by the 1st message.
        with pytest.raises(NoReply):
            net.transport("me").send(net.locator("desk"), "submit", SUBMIT)
        assert desk.asked == []


def test_unreached_drop_reply_is_not_consumed_while_party_is_down():
    """A drop_reply fault must not be consumed when the request fails earlier with Unreachable."""
    desk = _Desk()
    with LocalNetwork(clock=FakeClock()) as net:
        net.attach("desk", desk)
        net.drop_reply(to="desk")
        net.stop("desk")

        with pytest.raises(Unreachable):
            net.transport("me").send(net.locator("desk"), "submit", SUBMIT)

        # Bring desk back online; the drop_reply fault should still apply to the next delivered message.
        net.attach("desk", desk)
        with pytest.raises(NoReply):
            net.transport("me").send(net.locator("desk"), "submit", SUBMIT)


def test_advance_holds_lock_while_checking_late_queue():
    """advance() must synchronize access to _late so concurrent delivery cannot cause IndexError."""
    desk = _Desk()
    with LocalNetwork(clock=FakeClock()) as net:
        net.attach("desk", desk)
        net.delay(60, to="desk")
        with pytest.raises(NoReply):
            net.transport("me").send(net.locator("desk"), "submit", SUBMIT, timeout=10)

        class _RacingLate(list):
            """Deterministically invokes _next_late from a second thread between truthiness and indexing."""

            def __init__(self, items):
                super().__init__(items)
                self._raced = False

            def __bool__(self):
                non_empty = bool(super().__len__())
                if non_empty and not self._raced:
                    self._raced = True
                    # If advance() properly holds net._turn, this non-blocking check from another thread
                    # cannot acquire net._turn; when unlocked (current bug), it pops the sole item -> IndexError.
                    def steal():
                        if net._turn.acquire(blocking=False):
                            try:
                                if len(self):
                                    self.pop(0)
                            finally:
                                net._turn.release()

                    t = threading.Thread(target=steal)
                    t.start()
                    t.join(2.0)
                return non_empty

        net._late = _RacingLate(net._late)
        # Currently raises IndexError: list index out of range inside advance() line 356.
        net.advance(seconds=120)
