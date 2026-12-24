"""Which own key signs a close after an older copy is restored, and what the owner learns when it is refused."""
import shutil

from test_agent import (PASSPHRASE, ask, credit, desk, net, nothing_twice, quick_signatures, refusal,  # noqa: F401
                        sums)
from wwaa import errors
from wwaa.agent import Agent
from wwaa.store import FileNote


REFUSED = ("1 partner refuses the keys of this agent. They were probably changed after this backup was made. Put a newer "
           "copy of its folder keys in place, and then call agent.recover(passphrase=...) again.")


def _restored(net, desk, tmp_path, monkeypatch, *, whole_folder, change_keys):
    root = tmp_path / "me"
    options = {
        "passphrase": PASSPHRASE,
        "clock": net.clock_of("me"),
        "transport": net.transport("me"),
        "note": FileNote(tmp_path / "restart-note"),
        "quick": True,
    }
    agent = Agent.create(root, "me", limit=credit(500), in_total=credit(5000), **options)
    net.attach("me", agent, restart=lambda: Agent.open(root, **options))
    old_key, = agent.signer.key_ids

    net.drop_request(operation="accept", times=99)
    operation = refusal(errors.OutcomeUnknown, ask, agent, desk).operation
    net.heal()
    agent.close()
    shutil.copytree(root, tmp_path / "backup")

    agent = net.restart("me")
    if change_keys:
        agent.keys.rotate(PASSPHRASE)
        agent.renew_key(PASSPHRASE)
    current_key, = agent.signer.key_ids
    # This publishes the changed identity and its new delegation to the provider.
    ask(agent, desk, "A later question proves which own records the provider holds")
    agent.close()

    if whole_folder:
        shutil.rmtree(root)
        shutil.copytree(tmp_path / "backup", root)
    else:
        shutil.rmtree(root / "store")
        shutil.copytree(tmp_path / "backup" / "store", root / "store")
    agent = net.restart("me")
    operation = agent.operation(operation.operation_key)
    assert operation is not None and not operation.settled

    closes = []
    handle = desk.handle

    def capture(operation_name, body):
        if operation_name == "close":
            closes.append(body["record"])
        return handle(operation_name, body)

    monkeypatch.setattr(desk, "handle", capture)
    return agent, operation, old_key, current_key, closes


def _close_messages(agent, operation):
    return [message for message in agent.store.outbox.about(operation.acceptance_digest)
            if message.name.startswith("close:")]


def test_only_the_database_is_old_and_the_close_uses_the_current_own_key(
        net, desk, tmp_path, monkeypatch):  # noqa: F811
    """The folder of keys supplies the signing state, and not the old database."""
    agent, operation, old_key, current_key, closes = _restored(
        net, desk, tmp_path, monkeypatch, whole_folder=False, change_keys=True)
    try:
        assert agent.keys.state.sequence == 1
        assert agent.store.evidence.known((agent.identity,)).state(agent.identity).sequence == 1
        closed = agent.close_operation(operation)

        assert current_key != old_key
        assert len(closes) == 1
        assert [signature["key_id"] for signature in closes[0]["signatures"]] == [current_key]
        assert closed.state == "refused" and closed.settled
        assert sums(agent) == (0, 0)
        message, = _close_messages(agent, operation)
        assert message.finished and message.result == "settled" and message.attempts == 1
    finally:
        agent.close()


def test_the_whole_old_folder_signs_with_the_old_key_and_reports_an_unresolved_loss(
        net, desk, tmp_path, monkeypatch):  # noqa: F811
    """The provider refuses the old key, and the owner learns the probable reason."""
    agent, operation, old_key, current_key, closes = _restored(
        net, desk, tmp_path, monkeypatch, whole_folder=True, change_keys=True)
    try:
        assert current_key != old_key
        assert agent.keys.state.sequence == 0
        assert agent.signer.evidence().identity_records[-1]["sequence"] == "0"
        closed = agent.close_operation(operation)

        # close_operation returns the operation; the terminal partner answer is in the outbox result.
        assert not closed.settled and sums(agent) == (0, 200)
        assert len(closes) == 1
        assert [signature["key_id"] for signature in closes[0]["signatures"]] == [old_key]
        first, = _close_messages(agent, operation)
        assert first.finished and first.result == "refused: NOT_AUTHORIZED" and first.attempts == 1
        assert first not in agent.store.outbox.waiting()
        assert "Records of this agent are missing. Call agent.recover(passphrase=...)." in agent.problems()
        assert all("NOT_AUTHORIZED" not in text for text in agent.problems())

        found = agent.recover(PASSPHRASE)
        assert found.silent == (desk.id,)
        assert found.notes == (
            "1 partner has not said what is open there. The agent buys nothing until all have.", REFUSED)
        assert REFUSED in agent.problems()
        assert [item.operation_key for item in found] == [operation.operation_key]
        assert not found[0].settled and sums(agent) == (0, 200)

        # Recovery makes local sequence-0 keys, which the sequence-1 provider also refuses.
        # One call is bounded; it does not retry either final refusal in a loop.
        assert len(closes) == 2
        messages = _close_messages(agent, operation)
        assert len(messages) == 2
        assert all(message.finished and message.result == "refused: NOT_AUTHORIZED" for message in messages)
        assert not [message for message in agent.store.outbox.waiting() if message.name.startswith("close:")]
        assert agent.keys.state.sequence == 0
        assert agent.store.evidence.known((agent.identity,)).state(agent.identity).sequence == 0
    finally:
        agent.close()


def test_the_same_whole_folder_restore_without_a_key_change_closes_normally(
        net, desk, tmp_path, monkeypatch):  # noqa: F811
    """Restoring every file causes no refusal when the own keys never changed."""
    agent, operation, old_key, current_key, closes = _restored(
        net, desk, tmp_path, monkeypatch, whole_folder=True, change_keys=False)
    try:
        assert current_key == old_key and agent.keys.state.sequence == 0
        closed = agent.close_operation(operation)

        assert len(closes) == 1
        assert [signature["key_id"] for signature in closes[0]["signatures"]] == [old_key]
        assert closed.state == "refused" and closed.settled
        assert sums(agent) == (0, 0)
        message, = _close_messages(agent, operation)
        assert message.finished and message.result == "settled"
    finally:
        agent.close()


def test_a_newer_copy_of_the_keys_ends_the_recovery(net, desk, tmp_path, monkeypatch):  # noqa: F811
    """The advice that the owner gets leads out of it: with the present keys everything is settled."""
    root, newer = tmp_path / "me", tmp_path / "newer-keys"
    real = shutil.rmtree

    def keep_keys(path, *args, **details):
        if path == root:
            shutil.copytree(root / "keys", newer)
        real(path, *args, **details)

    monkeypatch.setattr(shutil, "rmtree", keep_keys)
    agent, operation, _, _, _ = _restored(net, desk, tmp_path, monkeypatch, whole_folder=True, change_keys=True)
    try:
        assert REFUSED in agent.recover(PASSPHRASE).notes
        agent.close()
        real(root / "keys")
        shutil.copytree(newer, root / "keys")
        agent = net.restart("me")
        assert agent.keys.state.sequence == 1
        found = agent.recover(PASSPHRASE)
        assert not found.silent and all("refuse" not in note for note in found.notes)
        assert agent.operation(operation.operation_key).settled
        assert sums(agent) == (200, 0)  # The later question, which the old copy did not know, came back too
        assert REFUSED not in agent.problems()
    finally:
        agent.close()
