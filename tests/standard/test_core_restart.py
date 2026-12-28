"""Independent checks of the keeper's last confirmed result, WIR-053."""
from copy import deepcopy

import pytest

from wwaa.standard.errors import Refused
from wwaa.standard.restart import History, Note


class Place:
    note = None
    interrupt = None

    def read(self):
        return self.note

    def replace(self, expected, new):
        if self.note != expected:
            return False
        if self.interrupt == "before":
            raise OSError("unavailable")
        self.note = new
        if self.interrupt == "after":
            raise OSError("response lost")
        return True


def busy(run, *args):
    with pytest.raises(Refused) as error:
        run(*args)
    assert error.value.code == "BUSY"


@pytest.mark.parametrize("interrupt", ["before", "after"])
def test_uncertain_answer_prevents_publication_until_recovery(interrupt):
    place = Place()
    book = History("reserved", "keeper", place)
    first = place.read()
    busy(History, "other", "other", place)
    book.propose("charged", b"charge")
    busy(book.propose, "released", b"release")
    place.interrupt = interrupt
    with pytest.raises(OSError):
        book.publish(place)
    assert book.stopped and book.local == "charged" and book.confirmed == "reserved"
    assert (place.read() == first) == (interrupt == "before")
    place.interrupt = None
    busy(book.publish, place)
    busy(book.propose, "released", b"release")
    book.start(place)
    latest = place.read()
    assert not book.stopped and book.confirmed == "charged" and latest.number == 1
    place.note = first
    book.start(place)
    assert place.read() == latest and book.confirmed == "charged"


@pytest.mark.parametrize("restart", [True, False])
def test_identical_requests_do_not_confirm_a_competing_copy(restart):
    place = Place()
    winner = History(10, "keeper", place)
    loser = deepcopy(winner)
    for book in (winner, loser):
        book.propose(6, b"reserve four")
    winner.publish(place)
    note = place.read()
    busy(loser.start if restart else loser.publish, place)
    assert loser.stopped and loser.local == loser.confirmed == 10
    assert winner.confirmed == 6 and place.read() == note


@pytest.mark.parametrize("note", [None, Note(2, "other"), Note(10, "newer")])
def test_a_stopped_copy_can_only_show_confirmed_records(note):
    place = Place()
    book = History("reserved", "keeper", place)
    book.propose("charged", b"charge")
    book.publish(place)
    book.propose("refunded", b"refund")
    place.note = note
    busy(book.start, place)
    busy(book.propose, "new refund", b"second refund")
    assert book.stopped and book.local == book.confirmed == "charged"
    assert place.read() == note
