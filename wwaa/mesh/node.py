"""The mesh for ordinary programs: one object, and methods that return when the work is done."""
import asyncio
import ipaddress
import os
import threading
from collections.abc import Awaitable, Callable, Coroutine, Mapping, Sequence
from datetime import datetime
from pathlib import Path
from random import SystemRandom
from time import monotonic
from typing import TYPE_CHECKING, Any, TypeVar

from ..signing import KeysError, Signer
from ..standard.errors import Refused
from ..standard.identity import Evidence
from ..standard.mesh import joining, rules
from ..standard.records import Record
from .asking import Carrier
from .core import Core, Joined, MeshError, Settings
from .https import Https, MeshServer, certificate
from .looking import Findings
from .mailbox import check_space
from .memory import STATE, StoreMemory
from .packs import PackReport
from .words import ABOUT_READING, ABOUT_TAKING_PART, Status

if TYPE_CHECKING:
    from ..agent import Agent

__all__ = ["MeshNode"]

_T = TypeVar("_T")
_PART = "taking part"
_LONGEST = 60.0
"""Seconds. A question can stay open for 50 of them (MSH-018)."""


class _AgentSigner:
    """Always uses the present signer of an agent under its lock."""

    def __init__(self, agent: "Agent"):
        self._agent = agent

    @property
    def identity(self) -> str:
        return self._agent.identity

    @property
    def current(self) -> Signer:
        with self._agent._signer_lock:
            return self._agent.signer

    def evidence(self) -> Evidence:
        with self._agent._signer_lock:
            return self._agent.signer.evidence()

    def sign(self, record: Mapping[str, Any], purpose: str | None, beside: Sequence[Record] = ()) -> Record:
        with self._agent._signer_lock:
            return self._agent.signer.sign(record, purpose, beside)

    def sign_with_evidence(self, record: Mapping[str, Any], purpose: str | None) -> tuple[Evidence, Record | Exception]:
        with self._agent._signer_lock:
            signer = self._agent.signer
            evidence = signer.evidence()
            try:
                return evidence, signer.sign(record, purpose)
            except (KeysError, Refused) as error:
                return evidence, error


class MeshNode:
    """The place of an agent in the mesh: a network of equal nodes that nobody owns.

        node = MeshNode(agent)
        node.join(card)
        print(node.find("/ops/cryo"))

    So it only asks. It has no address, keeps nothing for others and shows nobody the name of the
    agent. `ABOUT_READING` says what others see. `take_part` makes it a full node.

    A card comes from somebody whom you know: a text, a file or a printed code. One card is enough
    to begin. With only one you see what the nodes behind it choose to show, and you are cut off
    when they stop, so get a second one from somebody else. `status` tells you where you are.

    Close the node before the agent. What it knows stays in the store of the agent.
    """

    ABOUT_READING = ABOUT_READING
    ABOUT_TAKING_PART = ABOUT_TAKING_PART

    def __init__(self, agent: "Agent", *, mesh: str = rules.PUBLIC_MESH, settings: Settings | None = None,
                 carrier: Carrier | None = None, with_machine: bool = False):
        """A participant resumes when opened. Otherwise nothing is sent before `join`, `find` or `take_part`.

        When the computer or its network has just started, pass `with_machine=True`.
        A participant or a reader with remembered contacts then waits up to one minute
        before the first outgoing attempt, including a search you start yourself.
        An ordinary application restart needs no wait.

        `mesh` is the name of a private mesh, whose nodes know each other from an own card.
        `carrier` replaces HTTPS. Over `asking.Through` a node can use any `Transport`.
        """
        self.agent, self.mesh = agent, mesh
        self._signer = _AgentSigner(agent)
        self._memory = StoreMemory(agent.store, mesh)
        part = dict(self._memory.read(STATE)).get(_PART)
        self._server: MeshServer | None = None
        self._carrier = carrier or Https()
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, name="wwaa-mesh-node", daemon=True)
        self._thread.start()
        self._closed = False
        agent._signer_changed.append(self._keys_changed)
        try:
            if part is None:
                self._core = self._make(settings or Settings(mesh=mesh))
                if with_machine:
                    self._wait(self._core.network_returned())
            else:
                self._open(part, with_machine=with_machine)
                self._wait(self._core.start())
        except BaseException:
            self.close()
            raise

    def _make(self, settings: Settings) -> Core:
        async def make() -> Core:
            return Core(self._signer, memory=self._memory, clock=self.agent.clock, carrier=self._carrier,
                        settings=settings, beside=asyncio.to_thread, copies_made=self.agent.store.losses)

        return self._wait(make())

    def _keys_changed(self) -> None:
        if not self._closed:
            try:
                self._loop.call_soon_threadsafe(self._schedule_keys_changed)
            except RuntimeError:
                pass

    def _schedule_keys_changed(self) -> None:
        core = getattr(self, "_core", None)
        if not self._closed and core is not None:
            core.schedule_keys_changed()

    # Between the threads

    def _wait(self, work: Coroutine[Any, Any, _T]) -> _T:
        if self._closed:
            work.close()
            raise MeshError("This node is closed.", "Make a new MeshNode for the agent.")
        if threading.current_thread() is self._thread:
            work.close()
            raise MeshError("A node cannot wait for itself.", "Call it from another thread.")
        future = asyncio.run_coroutine_threadsafe(work, self._loop)
        try:
            return future.result()
        except KeysError as error:
            raise MeshError(f"The agent cannot sign this for the mesh. {error.what_happened}", error.what_to_do) \
                from error
        except BaseException:
            future.cancel()
            raise

    def _do(self, act: Callable[[Core], Awaitable[_T]], *, on: bool = True) -> _T:
        async def work() -> _T:
            if on:
                await self._core.start()
            return await act(self._core)

        return self._wait(work())

    def _look(self, look: Callable[[Core], _T]) -> _T:
        async def work() -> _T:
            return look(self._core)

        return self._wait(work())

    # Ways in

    def join(self, card: bytes | str | os.PathLike[str]) -> Joined:
        """Accept a card or a pack from a person: its bytes, its text, or the path of a file.

        Its nodes are tried at once. `Joined.note` says in plain words what happened and what is
        still missing. A second card from somebody else makes you independent of the first.
        """
        raw = Path(card).read_bytes() if isinstance(card, os.PathLike) else card
        return self._do(lambda core: core.join(raw), on=False)

    def add(self, node: str, address: str) -> Joined:
        """Enter a node by hand: its name, and its address such as `https://192.0.2.7:8443`."""
        return self._do(lambda core: core.add(node, address), on=False)

    def card(self) -> bytes:
        """A card with this node and some that it knows long, to hand to somebody whom you want to invite."""
        return self._look(lambda core: core.card())

    # Finding

    def find(self, topic: str, *, wanted: int = 16, only: Mapping[str, Any] | None = None) -> Findings:
        """Offers under a topic such as `/ops/cryo`, the newest ones that several nodes show.

        `only` narrows them down, for example `{"kinds": ["answer"], "languages": ["is"]}`.
        `Findings.report` says how many nodes answered. An empty result never proves that there
        is no such offer. Check `Findings.withdrawals` for signed withdrawals and
        `Findings.incomplete` for a lookup limit or a listed record the reader could not get.
        An offer is signed, but nobody has checked that it is true.
        """
        return self._do(lambda core: core.find(topic, wanted=wanted, only=only))

    def find_node(self, identity: str) -> Record | None:
        """The newest node record of an identity: where it can be reached."""
        return self._do(lambda core: core.find_node(identity))

    def look_up(self, kind: str, value: str, types: Sequence[str] = ()) -> Findings:
        """The records under one key: `id` with an identity, `object` with a digest, or `topic`."""
        return self._do(lambda core: core.look_up(kind, value, types))

    # Private local decisions and reports

    def decide(self, about: Record, *, refuse: bool, reason: str | None = None, until: datetime | None = None,
               text: str | None = None) -> None:
        """Choose whether to keep an object, listing or issuer and decide its pending reports."""
        def apply(core: Core) -> None:
            core.keeping.inbox.decide(about, refuse, core.base.now(), reason=reason, until=until, text=text)
            core.keeping.save()

        self._look(apply)

    def end_decision(self, about: Record) -> None:
        """End one choice. Wider decisions and followed lists apply again."""
        def end(core: Core) -> None:
            core.keeping.holder.choices.end(about, core.base.now())
            core.keeping.save()

        self._look(end)

    def pending_reports(self, about: Record | None = None) -> list[Record]:
        """For this operator alone. Do not forward or publish these reports."""
        return self._look(lambda core: core.keeping.inbox.pending(about))

    def report(self, node: str, report: Record, *, warned: bool, identify: bool = False) -> Record:
        """Contact one node. First tell the user that the node sees their network address.

        Keep the original report to ask again. Only set identify for an issuer's
        objection, with a new report_id after a not-held answer.
        """
        if not warned:
            raise ValueError("Tell the user first that the node sees their network address")
        return self._do(lambda core: core.report(node, report, identify=identify))

    def follow_list(self, listing: Record, raw: bytes, *, agreed: bool = False,
                    classes: Sequence[str] | None = None) -> tuple[int, bool]:
        """Check an entire list locally. Return the count it would refuse and whether approval is needed.

        Before agreeing, show the operator the issuer, listing identifier, summary,
        entry count and impact. Only supply listings whose signing evidence is known.
        Omit classes on updates to keep the operator's choice. To start again
        without a limit, leave the list and choose it again.
        """
        def apply(core: Core) -> tuple[int, bool]:
            core.base.verify(listing)
            result = core.keeping.holder.choices.follow(listing, raw, core.base.now(), agreed=agreed, classes=classes)
            core.keeping.save()
            return result

        return self._look(apply)

    def leave_list(self, issuer: str, listing_id: str) -> None:
        """Stop following one list in one action."""
        def leave(core: Core) -> None:
            core.keeping.holder.choices.leave(issuer, listing_id, core.base.now())
            core.keeping.save()

        self._look(leave)

    # Parcels

    def send_parcel(self, to: str, frame: bytes, *, ends: datetime | None = None, seal: str | None = None,
                    via: str | None = None, readable: bool = False) -> str:
        """Queue an inline frame and return its name. Delivery is asynchronous.

        The default route is direct. Give `via` only for one agreed mailbox. Unsealed
        messages require `readable=True` on that route. The caller supplies the complete
        frame and its earliest expiry. A method name alone does not seal the bytes.
        """
        async def send(core: Core) -> str:
            name = core.parcels.send(to, frame, ends=ends, seal=seal, via=via, readable=readable)
            await core.parcels.hand_over()
            return name

        return self._do(send)

    def parcel_receipt(self, name: str, *, carrier: bool = False) -> Record | None:
        """The signed statement of the recipient or, with `carrier=True`, its mailbox. Neither proves an effect."""
        return self._look(lambda core: core.parcels.taken(name, carrier=carrier))

    def collect_parcel(self, mailbox: str, *, wait: int = 0) -> str | None:
        """Wait up to 50 seconds for one new parcel. A duplicate or empty queue returns None."""
        return self._do(lambda core: core.collect_parcel(mailbox, wait=wait))

    def arrived(self) -> dict[str, bytes]:
        """Frames awaiting local processing. Check each as untrusted network input."""
        return self._look(lambda core: core.parcels.arrived())

    def parcel_done(self, name: str) -> None:
        """Forget the processed frame and keep its name until expiry."""
        self._look(lambda core: core.parcels.done(name))

    # Offering

    def offer(self, listing_id: str, *, topics: Sequence[str], title: str, summary: str = "", **members: Any) -> Record:
        """Publish an offer or change the one with this `listing_id`. Anyone can read and keep it.

        Match the service in your manifest. The default kind is `answer`. Pass `kind="action"`
        for a service like a reservation or `kind="module"` for a reusable body of facts.
        """
        return self._do(lambda core: core.offer(listing_id, topics=topics, title=title, summary=summary, **members))

    def withdraw(self, listing_id: str) -> Record | None:
        """Take an offer back. Nodes that hold it learn of it within hours. Nobody can delete their copies."""
        return self._do(lambda core: core.withdraw(listing_id))

    def publish(self, record: Record) -> None:
        """Publish another public record that the agent has signed, such as a notice."""
        self._do(lambda core: core.publish(record))

    # Taking part, MSH-052

    def take_part(self, *hosts: str, port: int, agreed: str, keep_records: bool = False, directory: bool = False,
                  log_days: int = 0, place: str | None = None, listen: str = "0.0.0.0",
                  listen_port: int | None = None, mailboxes: Mapping[str, int] | None = None) -> Status:
        """Become a node that others can ask. It stays one after a restart, until you call `leave`.

        Show `MeshNode.ABOUT_TAKING_PART` to the person who decides, and give that text back as
        `agreed` when the answer is yes. `hosts` are the addresses at which others reach this
        computer, numbers rather than names, and `port` is any port that is open to them.

        With `keep_records` this node keeps a share of the public records. A `directory` keeps
        all offers. Separately, `mailboxes` gives the agreed byte limit for each recipient
        of inline parcels. This advertises the mailbox role. The recipient list stays local.
        The node can read unsealed messages. It does not accept files for mailboxes.
        `log_days` says how long you keep logs and `place` names the country whose law you answer to.
        """
        if agreed != ABOUT_TAKING_PART:
            raise MeshError("Nobody has agreed to take part yet.",
                            "Show MeshNode.ABOUT_TAKING_PART to the operator, and give it as `agreed` after a yes.")
        if not hosts:
            raise MeshError("A node needs an address at which others can reach it.", "Name at least one.")
        space = dict(mailboxes or {})
        check_space(self.agent.identity, space)
        part = {"hosts": list(hosts), "port": port, "keep_records": keep_records or directory, "directory": directory,
                "log_days": log_days, "place": place, "listen": listen, "listen_port": listen_port or port}
        if space:
            part["mailboxes"] = space
        # Replacing the reader or listener must not discard a pending first wait.
        self._wait(self._core.meeting.attempts.ready())
        self._stop_server()
        self._do(lambda core: core.stop(), on=False)
        self._open(part)
        self._memory.change({(STATE, _PART): part})
        self._wait(self._core.start())
        return self.status()

    def _open(self, part: Mapping[str, Any], *, with_machine: bool = False) -> None:
        # Count local TLS and store setup toward the single machine wait.
        due = joining.first_attempt_wait(SystemRandom().random()) + monotonic() if with_machine else None
        folder = Path(self.agent.store.folder)
        shown = certificate(folder / "mesh-tls.pem", part["hosts"])
        self._server = MeshServer(self._answer, part["listen"], part["listen_port"], tls=shown.context)
        port = part["port"] or self._server.port
        self._core = self._make(Settings(
            at=tuple({"binding": "https", "address": f"https://{_in_url(host)}:{port}", "pins": [shown.pin]}
                     for host in part["hosts"]),
            keeps_records=part["keep_records"], directory=part["directory"], log_days=part["log_days"],
            place=part["place"], mesh=self.mesh, mailboxes=tuple(part.get("mailboxes", {}).items())))
        if due is not None:
            self._look(lambda core: core.meeting.attempts.first_after(max(0.0, due - monotonic())))
        self._server.start()

    def _answer(self, operation: str, body: dict[str, Any], address: str) -> dict[str, Any]:
        try:
            return asyncio.run_coroutine_threadsafe(
                self._core.handle(operation, body, address), self._loop).result(_LONGEST)
        except (RuntimeError, TimeoutError):
            raise Refused("BUSY", "This node is about to stop") from None

    def leave(self) -> bytes | None:
        """Stop taking part. The others are told for up to a minute, then nothing of the node runs any more.

        Returns a pack with the goodbyes that nobody has taken yet, or None. Anybody can hand
        them over later. You can `join` again whenever you like.
        """
        # A restart during the goodbye must not reopen the listener (MSH-052, MSH-053).
        self._look(lambda _: self._memory.change({(STATE, _PART): None}))
        try:
            return self._do(lambda core: core.leave(), on=False)
        except BaseException:
            self._do(lambda core: core.stop(), on=False)
            raise
        finally:
            self._stop_server()
            self._core = self._make(Settings(mesh=self.mesh))

    # Without a network, MSH-049

    def read_pack(self, pack: bytes | os.PathLike[str]) -> PackReport:
        """Take over public records that somebody brought in a file. Each one is checked."""
        raw = Path(pack).read_bytes() if isinstance(pack, os.PathLike) else pack
        return self._look(lambda core: core.read_pack(raw))

    def write_pack(self, records: Sequence[Record] | None = None) -> bytes:
        """A file for somebody without a network. Without records, it is one with which they can join."""
        return self._do(lambda core: core.write_pack(records), on=False)

    # What the operator sees and decides

    def status(self) -> Status:
        """Whether the node is linked, how many others it knows, and what is missing. Print it."""
        return self._look(lambda core: core.status())

    def confirm_clock(self) -> None:
        """You have checked the clock of this computer, and it is right."""
        self._look(lambda core: core.confirm_clock())

    def confirm_only_copy(self) -> None:
        """You have made sure that no second copy of this agent runs."""
        self._look(lambda core: core.confirm_only_copy())

    def network_returned(self) -> None:
        """Tell the node that this computer is in another network now."""
        self._do(lambda core: core.network_returned(), on=False)

    # The end

    def _stop_server(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.stop(2)

    def close(self) -> None:
        """Stop, and keep everything for the next time. Nobody is told: use `leave` for that."""
        if self._closed:
            return
        if self._keys_changed in self.agent._signer_changed:
            self.agent._signer_changed.remove(self._keys_changed)
        self._stop_server()
        core = getattr(self, "_core", None)
        if core is not None:
            self._do(lambda core: core.stop(), on=False)
        self._closed = True
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(5)
        self._loop.close()
        close = getattr(self._carrier, "close", None)
        if close is not None:
            close()

    def __enter__(self) -> "MeshNode":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _in_url(host: str) -> str:
    try:
        return f"[{host}]" if ipaddress.ip_address(host).version == 6 else host
    except ValueError:
        return host

