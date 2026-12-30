"""What one address, one address group and everybody together may ask for (MSH-023).

The numbers are the choice of each node. Make one `Allowance` each for questions, bytes,
signature checks and signed answers, and one `AtOnce` for open waits and connections.
"""
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta

from . import rules
from .bundled import refusal, require

_OTHERS = ""


@dataclass
class _Bucket:
    left: float
    since: datetime


class Allowance:
    """So much in so many seconds, for each address and for each address group.

    What was used comes back evenly. When too many addresses came to count each alone, new
    ones share one count, so that strangers cannot make the table grow.
    """

    def __init__(self, most: float, seconds: float, remembered: int = rules.ADDRESSES_REMEMBERED):
        self._most, self._seconds, self._remembered = most, seconds, remembered
        self._buckets: dict[str, _Bucket] = {}
        self._tidied: datetime | None = None

    def __len__(self) -> int:
        return len(self._buckets)

    def _limit(self, name: str) -> float:
        return self._most * (rules.SHARE_OF_ONE_GROUP if name.startswith("group ") or name == _OTHERS else 1)

    def _bucket(self, name: str, at: datetime) -> _Bucket:
        limit = self._limit(name)
        if name not in self._buckets and name != _OTHERS and len(self._buckets) >= self._remembered:
            self._tidy(at)
            if len(self._buckets) >= self._remembered:
                return self._bucket(_OTHERS, at)
        bucket = self._buckets.setdefault(name, _Bucket(limit, at))
        passed = max(0.0, (at - bucket.since).total_seconds())
        bucket.left, bucket.since = min(limit, bucket.left + limit * passed / self._seconds), max(at, bucket.since)
        return bucket

    def _tidy(self, at: datetime) -> None:
        """Forget counts that are full again. Not at every call, because it looks at all of them."""
        whole = timedelta(seconds=self._seconds)
        if self._tidied is None or at - self._tidied >= whole / 16:
            self._tidied = at
            self._buckets = {name: bucket for name, bucket in self._buckets.items() if at - bucket.since < whole}

    def spend(self, address: str, group: str, at: datetime, cost: float = 1) -> None:
        """Count something that this address wants now, or refuse it with `BUSY`."""
        buckets = []
        # The group comes first. Beyond its limit, new addresses in it make no new count.
        for name in (f"group {group}", f"address {address}"):
            bucket = self._bucket(name, at)
            buckets.append(bucket)
            if bucket.left < cost:
                wait = (cost - bucket.left) * self._seconds / self._limit(name)
                raise refusal("BUSY", "This address asks for too much", retry_after_seconds=int(wait) + 1)
        for bucket in {id(bucket): bucket for bucket in buckets}.values():
            bucket.left -= cost


class AtOnce:
    """How many things may be open at one time: for all, for one address group and for one address."""

    def __init__(self, most: int, of_one_group: int, of_one_address: int):
        self._limits = most, of_one_group, of_one_address
        self._open: Counter[str] = Counter()

    def __len__(self) -> int:
        return self._open["all"]

    def begin(self, address: str, group: str) -> None:
        """Refuse with `BUSY`, or count one more. Call `end` with the same values, whatever happens."""
        names = "all", f"group {group}", f"address {address}"
        require(all(self._open[name] < limit for name, limit in zip(names, self._limits)), "BUSY",
                "Too much is open at once")
        self._open.update(names)

    def end(self, address: str, group: str) -> None:
        for name in ("all", f"group {group}", f"address {address}"):
            self._open[name] -= 1
            if self._open[name] <= 0:
                del self._open[name]
