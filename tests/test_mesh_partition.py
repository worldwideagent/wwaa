"""Reproduce a withdrawal across eight address groups with the virtual network."""
import pytest
from mesh_network import Network, Settings, _quick, digest, listing  # noqa: F401


@pytest.mark.parametrize("old", [3, 7])
@pytest.mark.parametrize("offline", [False, True], ids=["republish", "holders-only"])
def test_one_newer_withdrawal_wins_over_older_copies(old, offline):
    """The transport and time are simulated. Each message is serialized and parsed."""
    with Network(seed=106, exact=True) as net:
        owner = net.node("publisher")
        holders = [net.node(f"holder-{i}") for i in range(8)]
        left, right = holders[:old], holders[old:]
        topic = "/demo/sample"
        directories = holders[::2] if offline else holders
        for host in [owner, *holders]:
            host.settings = Settings(at=(host.place,), directory=host is owner or host in directories)
            net.start(host)
        net.run(1)
        for host in holders:
            assert net.do(host.core.join(net.card(owner))).reached
            assert net.do(owner.core.join(net.card(host))).reached

        def wait_for(record, nodes):
            # Bound the wait in virtual time. Only eventual propagation is under test.
            for _ in range(240):
                if all(n.holds(record) for n in nodes):
                    return
                net.run(10)
            assert all(n.holds(record) for n in nodes)

        def read(label, nodes, item):
            reader = net.node(label, reader=True)
            # Only the fresh reader can reach each of the chosen holders.
            net.split(*[[reader, holder] for holder in nodes])
            net.start(reader)
            net.run(1)
            for holder in nodes:
                assert net.do(reader.core.join(net.card(holder))).reached
            result = net.do(reader.core.find(topic, wanted=1))
            assert result.report.answers == len(nodes)
            # During the first day only the directories claim full coverage.
            assert result.report.groups == result.report.covering == sum(h in directories for h in nodes)
            assert not result.contradictions
            if item["withdrawn"]:
                assert not result.records
                found, = result.withdrawals
            else:
                assert not result.withdrawals
                found, = result.records
            assert digest(found) == digest(item)
            reader.stop()

        def reopen_holders():
            owner.stop()
            net.split(*[[h] for h in holders])
            for holder in holders:
                net.again(holder)
            net.run(1)

        offer = net.do(owner.core.offer(**listing(topic)))
        wait_for(offer, holders)
        reopen_holders()
        assert all(h.holds(offer) for h in holders)
        read("before", holders, offer)

        net.split(left, [owner, *right])
        net.start(owner)
        net.run(1)
        withdrawn = net.do(owner.core.withdraw(offer["listing_id"]))
        assert withdrawn["withdrawn"] and int(withdrawn["revision"]) > int(offer["revision"])
        wait_for(withdrawn, right)
        reopen_holders()
        assert all(h.holds(withdrawn) and not h.holds(offer) for h in right)
        read("stale", left, offer)
        read("newer", right, withdrawn)
        read("mixed", holders, withdrawn)
        read("reverse", holders[::-1], withdrawn)

        # Reading a mixed view did not repair the isolated stores.
        assert all(h.holds(offer) and not h.holds(withdrawn) for h in left)
        if offline:
            # No reader or publisher can relay the withdrawal. In the 7:1
            # split only an ordinary holder has the new revision.
            net.split(holders)
        else:
            net.heal()
            net.start(owner)
            net.run(1)
            net.do(owner.core.network_returned())
        wait_for(withdrawn, holders)
        assert owner.up != offline
        reopen_holders()
        assert all(h.holds(withdrawn) and not h.holds(offer) for h in holders)
        read("recovered", holders, withdrawn)
