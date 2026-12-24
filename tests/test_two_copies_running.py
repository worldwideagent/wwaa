"""Two copies of one store that run at the same time and share one restart note (WIR-053).

Tests the compare-and-replace note rule, fallback notes without `replace`, I/O counts,
crashes at all three points, two racing OS processes across 30 rounds, lost answers,
unwritable note places, copying while a transaction is open, and three copies.
"""
import json
import os
import shutil
import pytest

from test_store import (
    BUYING,
    SELLING,
    Dying,
    DyingNote,
    FileNote,
    NoteNotWritten,
    Restart,
    Store,
    clock,
    dying_store,
    in_child,
    needs_fork,
    put,
)
from wwaa.store import LOCK


def _copy_store(src, dst):
    """Clone a store folder as a VM snapshot or backup restore does (without the live lock)."""
    shutil.copytree(src, dst)
    (dst / LOCK).unlink(missing_ok=True)


def _state_note(store):
    row = store.row("SELECT store_id, number, digest FROM state")
    return {"store": row["store_id"], "number": row["number"], "digest": row["digest"]}


# Core two-copy behavior

def test_a_second_copy_that_runs_beside_the_first_is_stopped(tmp_path, clock):
    note = FileNote(tmp_path / "elsewhere" / "note.json", flush_disk=False)
    with Store.create(tmp_path / "a", clock=clock, note=note, flush_disk=False) as made:
        put(made, "before")
    _copy_store(tmp_path / "a", tmp_path / "b")
    with (Store.open(tmp_path / "a", clock=clock, note=note, flush_disk=False) as first,
          Store.open(tmp_path / "b", clock=clock, note=note, flush_disk=False) as second):
        assert not first.restart.pending(SELLING) and not second.restart.pending(SELLING)
        put(first, "ten units for Ana")
        sent = []
        with pytest.raises(NoteNotWritten, match="Another copy"):
            with second.transaction():
                number = second.outbox.add("pay-ben", "ben", "accept", {"amount": "10"})
        # Second copy stopped and now behaves as after a loss of kind "different".
        assert second.restart.why == "different"
        assert second.restart.pending(BUYING) and second.restart.pending(SELLING)
        assert second.restart.last_change is None
        assert second.losses == 1
        # Trying to send from the second copy still fails and sends nothing.
        with pytest.raises(NoteNotWritten, match="Another copy"):
            second.outbox.send(number, sent.append)
        assert sent == []
        # First copy goes on without disturbance and its note was never overwritten.
        assert json.loads(note.read()) == _state_note(first)
        put(first, "more for Ana")
        assert first.restart == Restart() and first.losses == 0
        assert json.loads(note.read()) == _state_note(first)
        assert first.problems() == [] and second.problems() == []
    # Reopening the second copy still detects a loss and does not disturb the note.
    with Store.open(tmp_path / "b", clock=clock, note=note, flush_disk=False) as second_again:
        assert second_again.restart.pending(BUYING) and second_again.restart.pending(SELLING)
        assert json.loads(note.read())["store"] == second_again.row("SELECT store_id FROM state")["store_id"]
    with Store.open(tmp_path / "a", clock=clock, note=note, flush_disk=False) as first_again:
        assert first_again.restart == Restart()
        put(first_again, "still fine")


def test_identical_changes_on_two_copies_still_stop_the_second(tmp_path, clock):
    """Even when both copies execute the exact same SQL statement, the second copy stops."""
    note = FileNote(tmp_path / "elsewhere" / "note.json", flush_disk=False)
    with Store.create(tmp_path / "a", clock=clock, note=note, flush_disk=False) as made:
        put(made, "before")
    _copy_store(tmp_path / "a", tmp_path / "b")
    with (Store.open(tmp_path / "a", clock=clock, note=note, flush_disk=False) as first,
          Store.open(tmp_path / "b", clock=clock, note=note, flush_disk=False) as second):
        put(first, "same", 1)
        with pytest.raises(NoteNotWritten, match="Another copy"):
            put(second, "same", 1)
        assert second.restart.why == "different"
        assert first.restart == Restart()
        put(first, "after")


class ReadWriteOnlyNote:
    """A custom RestartNote that implements only read and write, with I/O counters."""

    def __init__(self):
        self.text = None
        self.reads = 0
        self.writes = 0

    def read(self):
        self.reads += 1
        return self.text

    def write(self, text):
        self.writes += 1
        self.text = text


def test_read_write_only_note_stops_second_copy_and_uses_at_most_one_extra_read(tmp_path, clock):
    note = ReadWriteOnlyNote()
    with Store.create(tmp_path / "a", clock=clock, note=note, flush_disk=False) as made:
        note.reads = note.writes = 0
        put(made, "one")
        assert note.writes == 1 and note.reads == 1
    _copy_store(tmp_path / "a", tmp_path / "b")
    with (Store.open(tmp_path / "a", clock=clock, note=note, flush_disk=False) as first,
          Store.open(tmp_path / "b", clock=clock, note=note, flush_disk=False) as second):
        note.reads = note.writes = 0
        put(first, "first")
        assert note.writes == 1 and note.reads == 1
        with pytest.raises(NoteNotWritten, match="Another copy"):
            put(second, "second")
        assert second.restart.why == "different"
        assert second.restart.pending(BUYING) and second.restart.pending(SELLING)
        put(first, "third")
        assert first.restart == Restart()


def test_file_note_replace_uses_no_extra_write_and_one_extra_read(tmp_path, clock):
    reads, writes = [], []

    class CountingFileNote(FileNote):
        def read(self):
            reads.append(1)
            return super().read()

        def write(self, text):
            writes.append(1)
            return super().write(text)

    note = CountingFileNote(tmp_path / "elsewhere" / "note.json", flush_disk=False)
    with Store.create(tmp_path / "a", clock=clock, note=note, flush_disk=False) as store:
        reads.clear()
        writes.clear()
        put(store, "one")
        assert len(writes) == 1 and len(reads) == 1
        put(store, "two")
        assert len(writes) == 2 and len(reads) == 2


# Attack 1: Crash at each of the three points (after the change, after the note, before the reply)

@needs_fork
@pytest.mark.parametrize("point", ["after_change", "after_note", "before_reply"])
def test_crash_at_each_of_the_three_points(tmp_path, clock, point):
    note_path = tmp_path / "elsewhere" / "note.json"
    store_dir = tmp_path / "a"
    sent_flag = tmp_path / "sent.json"

    with Store.create(store_dir, clock=clock, note=FileNote(note_path, flush_disk=False), flush_disk=False) as made:
        put(made, "before")
    note_before = note_path.read_text()

    def run():
        # Step 1: before COMMIT of tx1 (add outbox)
        # Step 2: after COMMIT of tx1, BEFORE note is written  ("after_change")
        # Step 3: AFTER note is written, before tx1 returns    ("after_note")
        # Step 4: before COMMIT of tx2 (claim)
        # Step 5: before note of tx2
        # Step 6: after note of tx2
        # Step 7: inside deliver, right BEFORE reply leaves    ("before_reply")
        kill_at = {"after_change": 2, "after_note": 3, "before_reply": 7}[point]
        dying = Dying(kill_at)
        note = DyingNote(note_path, dying)
        with dying_store(dying).open(store_dir, clock=clock, note=note, flush_disk=False) as s:
            with s.transaction():
                number = s.outbox.add("pay-ana", "ana", "accept", {"amount": "10"})

            def deliver(message):
                dying.step()
                sent_flag.write_text(json.dumps(message.body))

            s.outbox.send(number, deliver)

    assert not in_child(run), f"child should have been killed at {point}"
    assert not sent_flag.exists(), "reply must not have left before crash"

    if point == "after_change":
        assert note_path.read_text() == note_before, "note still holds the earlier change"
    else:
        assert note_path.read_text() != note_before, "note already moved on"

    # Restarting is harmless in all three points: no false loss, waiting message can go out.
    sent = []
    with Store.open(store_dir, clock=clock, note=FileNote(note_path, flush_disk=False), flush_disk=False) as again:
        assert again.restart == Restart() and again.losses == 0
        assert json.loads(note_path.read_text()) == _state_note(again)
        waiting = again.outbox.waiting()
        assert len(waiting) == 1 and waiting[0].name == "pay-ana"
        if point == "before_reply":
            assert waiting[0].attempts == 1
        else:
            assert waiting[0].attempts == 0
        again.outbox.send(waiting[0].id, sent.append)
        assert len(sent) == 1
        put(again, "after-recovery")
        assert again.restart == Restart()


@needs_fork
def test_crash_after_change_while_another_copy_goes_on_is_caught_on_restart(tmp_path, clock):
    """If a copy crashes between COMMIT and note, and another copy moves on, the crashed copy stops on restart."""
    note_path = tmp_path / "elsewhere" / "note.json"
    dir_a, dir_b = tmp_path / "a", tmp_path / "b"
    with Store.create(dir_a, clock=clock, note=FileNote(note_path, flush_disk=False), flush_disk=False) as made:
        put(made, "before")
    _copy_store(dir_a, dir_b)

    def run():
        dying = Dying(2)  # step 1 = COMMIT, step 2 = before note write
        with dying_store(dying).open(dir_a, clock=clock, note=DyingNote(note_path, dying), flush_disk=False) as s:
            put(s, "from-a-before-crash")

    assert not in_child(run)
    # Copy B still sees the pre-crash note and moves on cleanly.
    with Store.open(dir_b, clock=clock, note=FileNote(note_path, flush_disk=False), flush_disk=False) as copy_b:
        assert copy_b.restart == Restart()
        put(copy_b, "from-b")
        note_b = note_path.read_text()
    # When A restarts, its DB has its own change #3 while the note has B's change #3 -> "different".
    with Store.open(dir_a, clock=clock, note=FileNote(note_path, flush_disk=False), flush_disk=False) as copy_a:
        assert copy_a.restart.why == "different"
        assert copy_a.restart.pending(BUYING) and copy_a.restart.pending(SELLING)
        assert note_path.read_text() == note_b


# Attack 2: Two processes that write at the same instant (30 rounds)

@needs_fork
def test_two_processes_writing_at_the_same_instant_30_rounds(tmp_path, clock):
    for round_no in range(30):
        base = tmp_path / f"round-{round_no}"
        note_path = base / "note.json"
        dir_a, dir_b = base / "a", base / "b"
        with Store.create(dir_a, clock=clock, note=FileNote(note_path, flush_disk=False), flush_disk=False) as made:
            put(made, "start", round_no)
        _copy_store(dir_a, dir_b)

        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        res_r, res_w = os.pipe()

        def worker(who, folder):
            os.close(ready_r)
            os.close(go_w)
            os.close(res_r)
            try:
                note = FileNote(note_path, flush_disk=False)
                with Store.open(folder, clock=clock, note=note, flush_disk=False) as s:
                    os.write(ready_w, b"1")
                    os.close(ready_w)
                    os.read(go_r, 1)
                    os.close(go_r)
                    try:
                        put(s, f"from-{who}", round_no)
                        outcome = {"who": who, "ok": True, "why": s.restart.why, "note": _state_note(s)}
                    except NoteNotWritten:
                        outcome = {
                            "who": who,
                            "ok": False,
                            "why": s.restart.why,
                            "buying": s.restart.pending(BUYING),
                            "selling": s.restart.pending(SELLING),
                        }
                os.write(res_w, (json.dumps(outcome) + "\n").encode("utf-8"))
            finally:
                os.close(res_w)

        pids = []
        for who, folder in (("a", dir_a), ("b", dir_b)):
            pid = os.fork()
            if pid == 0:
                try:
                    worker(who, folder)
                    os._exit(0)
                except BaseException:
                    os._exit(1)
            pids.append(pid)

        os.close(ready_w)
        os.close(go_r)
        os.close(res_w)

        # Wait until both child processes have opened their store and are poised to write.
        seen = b""
        while len(seen) < 2:
            chunk = os.read(ready_r, 2 - len(seen))
            assert chunk, "a child exited before being ready"
            seen += chunk
        os.close(ready_r)

        # Release both processes at the same instant.
        os.write(go_w, b"GG")
        os.close(go_w)

        raw = b""
        while True:
            chunk = os.read(res_r, 4096)
            if not chunk:
                break
            raw += chunk
        os.close(res_r)

        for pid in pids:
            _, status = os.waitpid(pid, 0)
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0

        results = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line]
        assert len(results) == 2, f"round {round_no}: {results}"
        winners = [r for r in results if r["ok"]]
        losers = [r for r in results if not r["ok"]]
        assert len(winners) == 1 and len(losers) == 1, f"round {round_no}: {results}"
        assert losers[0]["why"] == "different" and losers[0]["buying"] and losers[0]["selling"]
        assert json.loads(note_path.read_text()) == winners[0]["note"]

        # Winner goes on cleanly without disturbance.
        winner_dir = dir_a if winners[0]["who"] == "a" else dir_b
        with Store.open(winner_dir, clock=clock, note=FileNote(note_path, flush_disk=False), flush_disk=False) as win:
            assert win.restart == Restart()
            put(win, "after-race", round_no)
            assert win.restart == Restart()
        shutil.rmtree(base)


# Attack 3: The lost answer of the place

class LostAnswerNote:
    """Writes the note, then drops the answer once (with or without `replace`)."""

    def __init__(self, *, with_replace: bool):
        self.text = None
        self.drop_next_answer = False
        if with_replace:
            self.replace = self._replace

    def read(self):
        return self.text

    def write(self, text):
        self.text = text
        if self.drop_next_answer:
            self.drop_next_answer = False
            raise OSError("answer lost after write")

    def _replace(self, expected, text):
        if self.text != expected:
            return False
        self.text = text
        if self.drop_next_answer:
            self.drop_next_answer = False
            raise OSError("answer lost after replace")
        return True


@pytest.mark.parametrize("with_replace", [True, False])
def test_lost_answer_of_the_place_is_not_treated_as_another_copy(tmp_path, clock, with_replace):
    note = LostAnswerNote(with_replace=with_replace)
    sent = []
    with Store.create(tmp_path / "a", clock=clock, note=note, flush_disk=False) as store:
        note.drop_next_answer = True
        with pytest.raises(NoteNotWritten, match="not written"):
            with store.transaction():
                number = store.outbox.add("msg", "peer", "accept", {"n": "1"})
        # The place actually wrote the note, but the store did not receive the answer yet.
        assert json.loads(note.text) == _state_note(store)
        assert store.restart == Restart() and store.losses == 0
        # On retry (claiming to send), the store sees its own wanted note and continues cleanly.
        store.outbox.send(number, sent.append)
        assert len(sent) == 1
        assert store.restart == Restart() and store.losses == 0
        put(store, "after-lost-answer")
        assert json.loads(note.text) == _state_note(store)


def test_lost_answer_followed_by_another_copy_still_stops(tmp_path, clock):
    """If another copy overwrites the note before retry, retry still detects it."""
    note = LostAnswerNote(with_replace=True)
    with Store.create(tmp_path / "a", clock=clock, note=note, flush_disk=False) as store:
        note.drop_next_answer = True
        with pytest.raises(NoteNotWritten):
            put(store, "first")
        # Another copy moves the note on before our retry.
        note.text = json.dumps({"store": "other", "number": 99, "digest": "other-digest"})
        with pytest.raises(NoteNotWritten, match="Another copy"):
            put(store, "second")
        assert store.restart.why == "different"
        assert store.restart.pending(BUYING) and store.restart.pending(SELLING)


# Attack 4: A place that cannot be written

def test_unwritable_note_place_refuses_to_send_without_false_loss(tmp_path, clock):
    note_dir = tmp_path / "elsewhere"
    note_path = note_dir / "note.json"
    note = FileNote(note_path, flush_disk=False)
    sent = []
    with Store.create(tmp_path / "a", clock=clock, note=note, flush_disk=False) as store:
        put(store, "before")
        before_text = note_path.read_text()
        os.chmod(note_dir, 0o500)
        try:
            with pytest.raises(NoteNotWritten, match="not written"):
                with store.transaction():
                    number = store.outbox.add("msg", "peer", "accept", {"n": "1"})
            assert store.restart == Restart() and store.losses == 0
            assert note_path.read_text() == before_text
            with pytest.raises(NoteNotWritten, match="not written"):
                store.outbox.send(number, sent.append)
            assert sent == [] and store.outbox.get(number).attempts == 0
        finally:
            os.chmod(note_dir, 0o700)
        # Once writable again, the pending note is written and sending succeeds.
        store.outbox.send(number, sent.append)
        assert len(sent) == 1
        assert store.restart == Restart() and store.losses == 0
        assert json.loads(note_path.read_text()) == _state_note(store)


# Attack 5: A store that is copied while a transaction is open

@pytest.mark.parametrize("winner", ["first_before_open", "first_commits_first", "second_commits_first"])
def test_store_copied_while_a_transaction_is_open(tmp_path, clock, winner):
    note = FileNote(tmp_path / "elsewhere" / "note.json", flush_disk=False)
    with Store.create(tmp_path / "a", clock=clock, note=note, flush_disk=False) as made:
        put(made, "before")

    if winner == "first_before_open":
        with Store.open(tmp_path / "a", clock=clock, note=note, flush_disk=False) as first:
            with first.transaction() as tx:
                tx.execute("INSERT INTO settings VALUES ('from_first', '1')")
                _copy_store(tmp_path / "a", tmp_path / "b")
            # first committed and moved the note on; second opens afterward and sees "older".
            with Store.open(tmp_path / "b", clock=clock, note=note, flush_disk=False) as second:
                assert second.restart.why == "older"
                assert second.restart.pending(BUYING) and second.restart.pending(SELLING)
                assert second.setting("from_first") is None
            put(first, "first-goes-on")
            assert first.restart == Restart()
        return

    with Store.open(tmp_path / "a", clock=clock, note=note, flush_disk=False) as first:
        second = None
        try:
            if winner == "first_commits_first":
                with first.transaction() as tx:
                    tx.execute("INSERT INTO settings VALUES ('from_first', '1')")
                    _copy_store(tmp_path / "a", tmp_path / "b")
                    second = Store.open(tmp_path / "b", clock=clock, note=note, flush_disk=False)
                    assert second.restart == Restart() and second.setting("from_first") is None
                # first's open transaction just committed and replaced the note.
                assert first.restart == Restart()
                with pytest.raises(NoteNotWritten, match="Another copy"):
                    put(second, "from_second")
                assert second.restart.why == "different"
                assert second.restart.pending(BUYING) and second.restart.pending(SELLING)
                put(first, "first-goes-on")
                assert first.restart == Restart()
            else:
                with pytest.raises(NoteNotWritten, match="Another copy"):
                    with first.transaction() as tx:
                        tx.execute("INSERT INTO settings VALUES ('from_first', '1')")
                        _copy_store(tmp_path / "a", tmp_path / "b")
                        second = Store.open(tmp_path / "b", clock=clock, note=note, flush_disk=False)
                        assert second.restart == Restart()
                        # second commits before first's already-open transaction finishes.
                        put(second, "from_second")
                        assert second.restart == Restart()
                # first's open transaction failed on exit and first is now stopped.
                assert first.restart.why == "different"
                assert first.restart.pending(BUYING) and first.restart.pending(SELLING)
                # second goes on without disturbance.
                put(second, "second-goes-on")
                assert second.restart == Restart()
        finally:
            if second is not None:
                second.close()


# Attack 6: Three copies

def test_three_copies_only_one_goes_on(tmp_path, clock):
    note = FileNote(tmp_path / "elsewhere" / "note.json", flush_disk=False)
    with Store.create(tmp_path / "a", clock=clock, note=note, flush_disk=False) as made:
        put(made, "before")
    _copy_store(tmp_path / "a", tmp_path / "b")
    _copy_store(tmp_path / "a", tmp_path / "c")

    with (Store.open(tmp_path / "a", clock=clock, note=note, flush_disk=False) as copy_a,
          Store.open(tmp_path / "b", clock=clock, note=note, flush_disk=False) as copy_b,
          Store.open(tmp_path / "c", clock=clock, note=note, flush_disk=False) as copy_c):
        put(copy_a, "decision-1")
        assert copy_a.restart == Restart()

        for loser, label in ((copy_b, "b"), (copy_c, "c")):
            sent = []
            with pytest.raises(NoteNotWritten, match="Another copy"):
                with loser.transaction():
                    msg_id = loser.outbox.add(f"m-{label}", "peer", "accept", {"who": label})
            assert loser.restart.why == "different"
            assert loser.restart.pending(BUYING) and loser.restart.pending(SELLING)
            assert loser.losses == 1
            with pytest.raises(NoteNotWritten, match="Another copy"):
                loser.outbox.send(msg_id, sent.append)
            assert sent == []

        # First copy was never disturbed and keeps advancing.
        assert json.loads(note.read()) == _state_note(copy_a)
        put(copy_a, "decision-2")
        assert copy_a.restart == Restart()

        # Further writes from b and c still fail and never touch a's note.
        for loser, label in ((copy_b, "b2"), (copy_c, "c2")):
            with pytest.raises(NoteNotWritten, match="Another copy"):
                put(loser, label)
            assert loser.restart.why == "different" and loser.losses == 1
        assert json.loads(note.read()) == _state_note(copy_a)

    # Reopening b and c still shows missing records and never overwrites a's note.
    for folder in (tmp_path / "b", tmp_path / "c"):
        with Store.open(folder, clock=clock, note=note, flush_disk=False) as reopened_loser:
            assert reopened_loser.restart.pending(BUYING) and reopened_loser.restart.pending(SELLING)
    with Store.open(tmp_path / "a", clock=clock, note=note, flush_disk=False) as reopened_a:
        assert reopened_a.restart == Restart()
        put(reopened_a, "decision-3")
        assert reopened_a.restart == Restart()
