"""Single-process handoff drill: a fenced cutover that keeps operation identities.

WorkerLease holds the fence, the operations and the holds in memory. They last as
long as the process. StoredLease keeps the same state in one local SQLite file.

The signed bundle works only at the authority that wrote it. migrate() compares it
with the live state, so another machine cannot import it. A copied file or a second
authority is not fenced. Use commerce.ClosureBroker for anything that spends money.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from threading import RLock

from .canonical import b64, canonical_bytes, digest, strict_loads, unb64
from .crypto import verify
from .spine_journal import connection

PROFILE = "WWAA-ACTIVE-STATE-v5.3"
_FINAL = ("captured", "released")
# "review" means that the provider signed two contradicting results. Nothing in the
# lease ends a review.
_NEXT = {
    "reserved": ("unknown", *_FINAL, "review"),
    "unknown": (*_FINAL, "review"),
    "captured": ("review",),
    "released": ("review",),
    "review": (),
}


def _settlements(previous, operations):
    """Bound each one-time release by the original operation, never its replacement."""
    settled = {}
    for key, before in previous.items():
        after = operations.get(key)
        # Use the signed representation for *all* non-status fields, including
        # extensions. Python equality alone conflates booleans and integers.
        if after is None or canonical_bytes(
            dict(after, status=before["status"])
        ) != canonical_bytes(before):
            raise ValueError("prior operation altered")
        status = after["status"]
        if status == before["status"]:
            continue
        if status not in _NEXT[before["status"]]:
            raise ValueError("prior operation altered")
        if status in _FINAL:
            settled[key] = before["amount"]
    return settled


def _check_holds(state, operations, holds):
    settled = _settlements(state["operations"], operations)
    for key, held in state["holds"].items():
        # A later operation cannot adopt a pre-existing independent obligation.
        if key in operations and key not in state["operations"]:
            raise ValueError("prior obligation altered")
        if holds.get(key) == held:
            continue
        reduction = held - holds.get(key, 0)
        if key not in settled or not 0 <= reduction <= settled[key]:
            raise ValueError(
                "prior obligation altered. A hold changes only in the checkpoint that "
                "first records its operation as captured or released, and by at most "
                f"the operation's amount: {key}"
            )


def _exposure(operations, holds, disputes=None):
    """Only a pending operation can overlap its own hold.

    A disputed operation counts in full. Its hold overlaps it only if the dispute
    began while the operation was pending.
    """
    used = sum(holds.values())
    for key, op in operations.items():
        status = op["status"]
        if status == "review":
            before = (disputes or {}).get(key, {}).get("from")
            status = "captured" if before in _FINAL else "unknown"
        if status == "captured":
            used += op["amount"]
        elif status in {"reserved", "unknown"}:
            used += max(0, op["amount"] - holds.get(key, 0))
    return used


def _disputed(operations):
    return sum(op["amount"] for op in operations.values() if op["status"] == "review")


def _portable(observation):
    """One (payload, signature) pair from Broker.observations(), as JSON."""
    payload, signature = observation
    if type(payload) is not bytes or type(signature) not in (bytes, str) or not signature:
        raise ValueError("a disputed result needs its signed payload and signature")
    return {
        "payload": b64(payload),
        "signature": b64(signature) if type(signature) is bytes else signature,
    }


def _carry_disputes(state, operations, disputes):
    """Keep the recorded disputes and add those that begin with this checkpoint."""
    carried, supplied = deepcopy(state.get("disputes", {})), dict(disputes or {})
    for key, op in operations.items():
        if op["status"] != "review":
            continue
        entries = [_portable(item) for item in supplied.pop(key, ())]
        if key in carried:
            recorded = {entry["payload"] for entry in carried[key]["observations"]}
            # The order and a renewed signature over the same result do not matter.
            if entries and {entry["payload"] for entry in entries} != recorded:
                raise ValueError(f"the recorded dispute was altered: {key}")
            continue
        if len({entry["payload"] for entry in entries}) < 2:
            raise ValueError(
                f"operation {key} is under review. Pass both signed results as "
                "disputes={operation_id: broker.observations(operation_id)}"
            )
        before = state["operations"].get(key)
        carried[key] = {
            "from": before["status"] if before else None,
            "observations": entries,
        }
    if supplied:
        raise ValueError(f"not under review: {', '.join(sorted(supplied))}")
    return carried


def _reopened(previous, operations):
    """Amounts that were free, and perhaps reused, before their dispute began."""
    return sum(
        op["amount"]
        for key, op in operations.items()
        if op["status"] == "review"
        and previous.get(key, {"status": "released"})["status"] == "released"
    )


class WorkerLease:
    """Single local writer authority for the offline exit drill, in memory only.

    A restart forgets the fence and every pending operation. Use StoredLease when
    the state must outlive the process.
    """

    def __init__(
        self,
        job_id: str,
        owner: str,
        terms: dict,
        *,
        budget: int,
        grants: list[str],
        recovery_ref: str,
    ):
        if (
            not all((job_id, owner, terms, grants, recovery_ref))
            or type(budget) is not int
            or budget < 0
        ):
            raise ValueError("missing contract authority")
        self._lock = RLock()
        self._state = {
            "profile": PROFILE,
            "job_id": job_id,
            "owner": owner,
            "terms": deepcopy(terms),
            "grants": list(grants),
            "recovery_ref": recovery_ref,
            "budget": budget,
            "fence": 0,
            "watermark": 0,
            "operations": {},
            "holds": {},
            "receipts": [],
        }

    @contextmanager
    def _authority(self):
        with self._lock:
            yield

    def snapshot(self) -> dict:
        """A copy of the current state, with its owner and fence."""
        with self._authority():
            return deepcopy(self._state)

    def _check(self, owner, fence):
        if (
            type(fence) is not int
            or owner != self._state["owner"]
            or fence != self._state["fence"]
        ):
            raise PermissionError("stale worker fence")

    def record(
        self,
        owner: str,
        fence: int,
        operations: dict,
        holds: dict,
        receipts: list[str],
        *,
        disputes: dict | None = None,
    ):
        """Checkpoint a trusted reconciler's snapshot, never an unverified reply.

        Reduce a same-ID hold alongside its operation's first final decision.
        Differently named holds stay independent, even for equal amounts.

        An operation under review stays fully encumbered and does not stop other
        work. In the checkpoint that first shows it, pass its two signed results:
        disputes={operation_id: broker.observations(operation_id)}.
        """
        with self._authority():
            self._check(owner, fence)
            state = self._state
            operations, holds = deepcopy(operations), deepcopy(holds)
            for key, op in operations.items():
                if (
                    not isinstance(key, str)
                    or not key
                    or not isinstance(op, dict)
                    or not op.get("provider")
                    or not op.get("intent_cid")
                    or not isinstance(op.get("status"), str)
                    or op["status"] not in _NEXT
                    or type(op.get("amount")) is not int
                    or op["amount"] < 0
                ):
                    raise ValueError("incomplete operation")
            if any(
                not isinstance(key, str)
                or not key
                or type(value) is not int
                or value < 0
                for key, value in holds.items()
            ):
                raise ValueError("invalid hold")
            _check_holds(state, operations, holds)
            contested = _carry_disputes(state, operations, disputes)
            prior = _exposure(state["operations"], state["holds"], state.get("disputes"))
            added = {
                key
                for key in operations.keys() - state["operations"].keys()
                if operations[key]["status"] != "review"
            }
            # An older writer may have pooled unrelated collateral. Allow
            # recovery of existing obligations without admitting new work.
            if prior > state["budget"] and (
                added or holds.keys() - state["holds"].keys()
            ):
                raise ValueError("budget shortfall requires reconciliation")
            # A provider that takes back a release makes money due that may be in use
            # again. The checkpoint must show that, so only this amount may exceed.
            limit = max(prior, state["budget"]) + _reopened(
                state["operations"], operations
            )
            if _exposure(operations, holds, contested) > limit:
                raise ValueError("aggregate budget exceeded")
            if contested:
                state["disputes"] = contested
            state.update(
                operations=operations,
                holds=holds,
                watermark=state["watermark"] + 1,
                receipts=state["receipts"] + list(receipts),
            )

    def export(self, owner: str, fence: int, target: str, signer):
        """Sign the state for a successor at this same authority."""
        with self._authority():
            self._check(owner, fence)
            if not target or target == owner:
                raise ValueError("missing successor")
            body = {"state": deepcopy(self._state), "target": target}
            return {
                "body": body,
                "signature": b64(signer.sign("128f", canonical_bytes(body))),
            }

    def migrate(
        self,
        bundle: dict,
        target: str,
        trusted_source_pk: bytes,
        *,
        supported_terms_cid: str,
    ):
        """Verify the immutable snapshot, then compare and advance the exclusive fence."""
        body = deepcopy(bundle["body"])
        if not verify(
            "128f",
            trusted_source_pk,
            canonical_bytes(body),
            unb64(bundle["signature"], 17088),
        ):
            raise PermissionError("invalid bundle signature")
        if (
            target != body["target"]
            or digest("WWAA-TERMS-v5.3", body["state"]["terms"]) != supported_terms_cid
        ):
            raise PermissionError("wrong successor or unrecognized terms")
        with self._authority():
            if canonical_bytes(body["state"]) != canonical_bytes(self._state):
                raise ValueError("stale or incomplete snapshot")
            # A provider that contradicts itself must not be able to stop the cutover.
            operations = self._state["operations"]
            undisputed = _exposure(
                operations, self._state["holds"], self._state.get("disputes")
            ) - _disputed(operations)
            if undisputed > self._state["budget"]:
                raise ValueError("budget shortfall requires reconciliation")
            self._state["owner"] = target
            self._state["fence"] += 1
            self._state["watermark"] += 1
            return deepcopy(self._state)


class StoredLease(WorkerLease):
    """A WorkerLease in one local SQLite file, so that a restart keeps the fence.

    Every call is one durable transaction, and several processes on one machine may
    open the same job. The file is the authority. Never restore an old copy of it,
    and never use two copies.
    """

    def __init__(self, path, job_id: str):
        self._lock = RLock()
        self._path, self._job_id = Path(path), job_id
        self._state = {}
        if not self._path.is_file():
            raise FileNotFoundError(f"no lease file at {self._path}. Use StoredLease.create")
        with self._authority():
            pass

    @classmethod
    def create(cls, path, job_id: str, owner: str, terms: dict, **options):
        """Start a job. The options are those of WorkerLease. Refuses a known job."""
        state = WorkerLease(job_id, owner, terms, **options).snapshot()
        # Create the file first, so that SQLite never makes it readable to others.
        os.close(os.open(path, os.O_RDWR | os.O_CREAT, 0o600))
        with connection(Path(path), write=True) as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS worker_lease(
                     job_id TEXT PRIMARY KEY, state BLOB NOT NULL)"""
            )
            known = db.execute(
                "SELECT 1 FROM worker_lease WHERE job_id=?", (job_id,)
            ).fetchone()
            if known:
                raise ValueError(f"job {job_id} already has a lease. Use StoredLease.open")
            db.execute(
                "INSERT INTO worker_lease VALUES(?,?)", (job_id, canonical_bytes(state))
            )
        return cls(path, job_id)

    @classmethod
    def open(cls, path, job_id: str):
        """Continue a job after a restart. Read its owner and fence from snapshot()."""
        return cls(path, job_id)

    @contextmanager
    def _authority(self):
        with self._lock, connection(self._path, write=True) as db:
            row = db.execute(
                "SELECT state FROM worker_lease WHERE job_id=?", (self._job_id,)
            ).fetchone()
            if row is None:
                raise ValueError(f"no lease for job {self._job_id} in this file")
            self._state = strict_loads(row[0])
            if self._state["profile"] != PROFILE:
                raise ValueError("another SDK version wrote this lease")
            yield
            stored = canonical_bytes(self._state)
            if stored != row[0]:
                db.execute(
                    "UPDATE worker_lease SET state=? WHERE job_id=?", (stored, self._job_id)
                )
