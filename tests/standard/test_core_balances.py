"""WIR-059, in the smallest unit of one asset."""
from datetime import timedelta

import pytest
from hypothesis import given, strategies as st

from core_support import NOW, refused
from wwaa.standard.balances import OutsideBalance

END = NOW + timedelta(days=1)


def test_release_at_the_deadline_and_a_late_copy_of_an_earlier_return():
    balance = OutsideBalance(10)
    balance.pay_in("deposit", 100, END, wait=True)
    balance.advance(END - timedelta(microseconds=1))
    refused("FUNDS_NOT_AVAILABLE", balance.spend, 11)
    assert balance.open_amounts(NOW) == {"deposit": 100}
    balance.advance(END)
    assert balance.free == 110 and balance.open_amounts(END) == {}
    balance.spend(110)
    balance.take_back("one", "r1", "deposit", 30, END - timedelta(seconds=1))
    balance.take_back("two", "r2", "deposit", 50, END)
    balance.advance(END + timedelta(days=1))
    balance.take_back("one", "r1", "deposit", 30, END - timedelta(seconds=1))
    assert balance.open_amounts(END) == {"r1": 30}
    assert (balance.free, balance.waits, balance.owes, balance.lost) == (0, 0, 30, 50)


def test_no_second_deposit_or_return_and_no_replacement_after_a_conflict():
    balance = OutsideBalance()
    balance.pay_in("d", 80, None, wait=True)
    balance.take_back("bank/1", "r", "d", 50, NOW)
    balance.let_use("d")
    refused("BINDING_MISMATCH", balance.pay_in, "d", 79, None, wait=True)
    refused("BINDING_MISMATCH", balance.pay_in, "d", 80, END, wait=True)
    balance.pay_in("d", 80, None, wait=True)
    for paper, original, amount in (("other", "d", 50), ("r", "other", 50), ("r", "d", 51)):
        refused("OPERATION_KEY_CONFLICT", balance.take_back, "bank/1", paper, original, amount, NOW)
    balance.take_back("bank/1", "r", "d", 50, NOW)
    assert balance.free == 30 and balance.waits == balance.owes == balance.lost == 0
    assert balance.open_amounts(END) == {"d": 0}


def test_a_return_does_not_draw_on_another_deposit_that_waits():
    balance = OutsideBalance()
    balance.pay_in("a", 50, None, wait=False)
    balance.pay_in("b", 100, None, wait=True)
    balance.spend(40)
    balance.take_back("one", "r1", "a", 25, NOW)
    balance.take_back("two", "r2", "a", 30, NOW)
    balance.collect()
    assert balance.open_amounts(NOW) == {"b": 100, "r1": 15, "r2": 25}
    balance.let_use("b")
    balance.collect()
    assert (balance.free, balance.waits, balance.owes, balance.lost) == (60, 0, 0, 5)
    assert balance.open_amounts(NOW) == {"b": 0}


@pytest.mark.parametrize("bad", [0, -1, True, 2.5, "1"])
def test_amounts_are_positive_whole_units(bad):
    balance = OutsideBalance(1)
    with pytest.raises(ValueError):
        balance.pay_in("invalid", bad, END, wait=False)
    with pytest.raises(ValueError):
        balance.spend(bad)
    with pytest.raises(ValueError):
        balance.take_back("one", "r", "invalid", bad, NOW)
    assert balance.free == 1 and balance.open_amounts(NOW) == {}


@given(st.integers(1, 10**30), st.integers(0, 10**30), st.booleans(),
       st.lists(st.integers(1, 10**30), min_size=1, max_size=12))
def test_all_units_are_accounted_for(paid, spend, wait, returns):
    balance = OutsideBalance()
    balance.pay_in("d", paid, END, wait=wait)
    spent = min(spend, balance.free)
    if spent:
        balance.spend(spent)
    for i, amount in enumerate(returns):
        balance.take_back(str(i), f"r{i}", "d", amount, NOW)
        assert min(balance.free, balance.waits, balance.owes, balance.lost) >= 0
        assert balance.lost == max(0, sum(returns[:i + 1]) - paid)
        assert balance.free + balance.waits - balance.owes - balance.lost == paid - spent - sum(returns[:i + 1])
    balance.advance(END)
    balance.pay_in("more", spent + 1, None, wait=False)
    balance.collect()
    assert balance.waits == balance.owes == 0
    assert balance.free - balance.lost == paid + 1 - sum(returns)
