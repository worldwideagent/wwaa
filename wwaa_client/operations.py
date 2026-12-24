"""Records of requests that may move credits. Persist first, then send.

`funded/JOB.json` is the lookup handle and stays as it always was. This module
adds, all with mode 0600 below $WWAA_HOME:

- `funded-state/JOB.json`: the state, and a digest of the question
- `outbox/JOB.funded.json`: the signed request with its question. It is deleted once
  the outcome is known, or by the next funded command after the request expired
- `answers/JOB.json`: the text and receipt of a paid reply, as received. It is
  saved before it is checked, because the node sends the text only once
- `outbox/MESSAGE.salon.json`: an encrypted message until its delivery is known

A lost reply leaves a request PENDING. Only a signed receipt settles or refunds it.
"""

from __future__ import annotations

import re
import shlex
import time
from contextlib import contextmanager

from wwaa_core.canonical import digest

from .receipts import file_lock, read_json, write_json

# A node accepts a signed request for this long after its timestamp.
REQUEST_WINDOW = 30
# States in which a request may still have been charged, or may yet be.
OPEN = ("PENDING", "UNKNOWN")
# States that rest on a signed receipt and therefore never change.
FINAL = ("SETTLED", "REFUNDED")


class Unresolved(PermissionError):
    """An earlier request may already have been charged. Look it up first."""


class OutcomeUnknown(Exception):
    """A request was sent, or may have been, and its result is not known."""

    def __init__(self, reason, steps):
        super().__init__(reason)
        self.steps = list(steps)


class Incomplete(Exception):
    """A verified or provisional result that is not what the user asked for."""

    def __init__(self, reason, result, steps=()):
        super().__init__(reason)
        self.result, self.steps = result, list(steps)


@contextmanager
def exclusive(home, name):
    """Hold one lock across the check, the durable record and the send."""
    held = False
    try:
        with file_lock(home / f"{name}.lock", wait=False):
            held = True
            yield
    except BlockingIOError:
        if held:
            raise
        raise Unresolved(
            f"another {name} request from this account is still running; "
            "wait until it ends"
        ) from None


def _read(path):
    # Another process can delete a finished record between a check and the read.
    try:
        return read_json(path)
    except FileNotFoundError:
        return None


def _command(origin, *words):
    """A complete command, because a handle belongs to one node address."""
    return shlex.join(["wwaa-client", "--remote", origin, *words])


# --- Funded consultations ---------------------------------------------------


def _state_path(home, job_id):
    return home / "funded-state" / f"{job_id}.json"


def _state_lock(home):
    # A lookup may run while another process still waits for the purchase itself.
    return file_lock(home / "funded-state.lock")


def _envelope_path(home, job_id):
    return home / "outbox" / f"{job_id}.funded.json"


def open_funded(home, genesis_id, root_fp):
    """List earlier purchases of this account whose outcome is still open.

    A handle written by an earlier SDK has no state. It counts as open until
    consultation-status has looked it up.
    """
    found = []
    for path in sorted((home / "funded").glob("*.json")):
        if read_json(path).get("genesis_id") != genesis_id:
            continue
        state = _read(_state_path(home, path.stem))
        if state is None:
            found.append(path.stem)
        elif (
            state["state"] in OPEN
            and not state.get("set_aside")
            and state.get("root_fp") in (None, root_fp)
        ):
            found.append(path.stem)
    return found


def require_no_open_purchase(home, open_jobs):
    if open_jobs:
        job_id = open_jobs[0]
        origin = read_json(home / "funded" / f"{job_id}.json")["origin"]
        command = _command(origin, "consultation-status", job_id)
        raise Unresolved(
            "an earlier funded consultation has no known outcome and may have been "
            f"charged. Run {command} first. Add --new-purchase only to buy another "
            "answer on purpose"
        )


def set_aside(home, job_ids):
    """The user decided to buy again. Keep the open records, but stop blocking."""
    with _state_lock(home):
        for job_id in job_ids:
            state = _read(_state_path(home, job_id)) or {
                "job_id": job_id,
                "state": "UNKNOWN",
            }
            write_json(_state_path(home, job_id), {**state, "set_aside": True})


def begin_funded(home, record, root_fp, envelope):
    """Write the signed bytes, the state and the handle before anything is sent.

    The handle comes last. A full disk before it leaves no purchase that looks open.
    """
    job_id, request = record["job_id"], envelope["request"]
    expires = request.get("timestamp", 0) + REQUEST_WINDOW
    write_json(
        _envelope_path(home, job_id), {"expires": expires, "envelope": envelope}
    )
    write_json(
        _state_path(home, job_id),
        {
            "job_id": job_id,
            "state": "PENDING",
            "root_fp": root_fp,
            "query_digest": digest("WWAA-CLIENT-LOCAL-QUERY", request.get("payload")),
            "updated": int(time.time()),
        },
    )
    write_json(home / "funded" / f"{job_id}.json", record)


def funded_state(home, job_id):
    state = _read(_state_path(home, job_id))
    return state["state"] if state else None


def finish_funded(home, job_id, state, **details):
    """Move to a new state. A state that rests on a receipt is decided once."""
    with _state_lock(home):
        before = _read(_state_path(home, job_id)) or {"job_id": job_id}
        if before.get("state") in FINAL:
            if state in FINAL and (
                state != before["state"]
                or details.get("receipt_id") != before.get("receipt_id")
            ):
                raise ValueError(
                    f"the node signed two different outcomes for consultation {job_id}"
                )
            return
        write_json(
            _state_path(home, job_id),
            {**before, "state": state, "updated": int(time.time()), **details},
        )
    if state != "PENDING":
        _envelope_path(home, job_id).unlink(missing_ok=True)


def sendable_envelope(home, job_id):
    """Return the exact signed request while a node would still accept it."""
    drop_expired(home)
    saved = _read(_envelope_path(home, job_id))
    return saved["envelope"] if saved else None


def drop_expired(home):
    """Delete saved requests, which hold the question, once they are useless."""
    for path in (home / "outbox").glob("*.funded.json"):
        saved = _read(path)
        if saved and saved.get("expires", 0) < time.time():
            path.unlink(missing_ok=True)


_CLAIM = ("procedure_ids", "cited_pages", "answer")


def save_answer(home, job_id, reply):
    """Keep the text of a paid reply before anything can interrupt its check."""
    answer = {name: reply.get(name) for name in _CLAIM}
    write_json(
        home / "answers" / f"{job_id}.json",
        {"answer": answer, "receipt": reply["receipt"]},
    )


def saved_answer(home, job_id, receipt):
    """Return the saved text only if this verified receipt covers it."""
    saved = _read(home / "answers" / f"{job_id}.json")
    if not saved:
        return None
    answer = saved["answer"]
    claim = [answer[name] for name in _CLAIM]
    if digest("WWAA-SPEC-CLAIM-v5.3", claim) != receipt["payload"].get("claim_cid"):
        return None
    return answer


# --- Salon messages and stakes ----------------------------------------------


def _message_path(home, message_cid):
    if not re.fullmatch("[0-9a-f]{64}", message_cid):
        raise ValueError("invalid message handle")
    return home / "outbox" / f"{message_cid}.salon.json"


def begin_message(home, origin, genesis_id, prepared):
    """Keep the sealed bytes, so that a retry can never create a second message."""
    first = prepared["shards"][0]
    record = {
        "state": "PENDING",
        "origin": origin,
        "genesis_id": genesis_id,
        "author": first["author_pk_fingerprint"],
        "invariant_cid": first.get("bond_commitment", {}).get("invariant_cid"),
        "prepared": prepared,
    }
    write_json(_message_path(home, prepared["message_cid"]), record)


def read_message(home, message_cid):
    record = _read(_message_path(home, message_cid))
    if record is None:
        raise ValueError("no saved message with this handle")
    return record


def finish_message(home, message_cid, state):
    record = read_message(home, message_cid)
    if state != "PENDING":
        # The ciphertext has no further use once nothing can be resent.
        kept = {k: v for k, v in record["prepared"].items() if k != "shards"}
        record["prepared"] = {**kept, "shards": []}
    write_json(_message_path(home, message_cid), {**record, "state": state})


def require_no_open_stake(home, genesis_id, author, invariant_cid):
    for path in sorted((home / "outbox").glob("*.salon.json")):
        record = read_json(path)
        if (
            record["state"] == "PENDING"
            and record["invariant_cid"] == invariant_cid
            and record["genesis_id"] == genesis_id
            and record["author"] == author
        ):
            handle = record["prepared"]["message_cid"]
            command = _command(record["origin"], "salon-resume", handle)
            raise Unresolved(
                "an earlier stake on this invariant has no known outcome. "
                f"Run {command} first"
            )
