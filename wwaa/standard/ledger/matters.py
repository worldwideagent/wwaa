"""Follow the permanent names of outside payments and orders out."""
from dataclasses import dataclass

from ..encoding import canonical, raw_digest
from ..records import Record, asset_of, require
from .groups import bound
from .movements import Rows


def order_name(record: Record) -> str:
    """The same identifier applies to every version of a payment or transfer."""
    field = "transfer_id" if record["type"] == "wwap.transfer" else "payment_id"
    return raw_digest(canonical([record["type"], record["issuer"], record[field]]))


def changes(entry: Record) -> dict[tuple, int]:
    return {(p["account"], p["part"], *asset_of(p)): int(p["delta"]) for p in entry["postings"]}


@dataclass(frozen=True)
class Step:
    """Only what subsequent entries need. No signed commands or destination text."""
    position: str
    records: tuple[str, ...]
    posted: dict[tuple, int]
    result: str | None


class Matters:
    def __init__(self) -> None:
        self._entries: dict[str, list[tuple[str | None, Step]]] = {}

    def add(self, entry: Record) -> None:
        names = [n for n in entry["names"] if n["until"] is None and n["name"] != "pause"]
        if not names:
            return
        result = next((r.get("result") for r in entry["results"] if r["type"] == "wwap.payment-result"), None)
        step = Step(entry["position"], tuple(entry["records"]), changes(entry), result)
        for item in names:
            self._entries.setdefault(item["name"], []).append((item["last"], step))

    def chain(self, rows: Rows, name: str) -> list[Step]:
        """Check every earlier link and the position committed by the state."""
        current = rows.get(("name", name))
        prior, result = None, []
        for last, step in self._entries.get(name, ()):
            require(prior == last, "EVIDENCE_MISSING", "A previous step is missing")
            result.append(step)
            prior = step.position
        require(bool(result) and current is not None and current["position"] == prior,
                "EVIDENCE_MISSING", "The state needs a different last step")
        return result

    def order(self, rows: Rows, name: str, digest: str) -> str:
        line = self.chain(rows, name)
        bound(digest in line[0].records)
        if len(line) == 1:
            return "held"
        if len(line) == 2 and line[-1].result == "refused":
            return "refused"
        return "ended"
