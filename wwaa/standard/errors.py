"""The one error that every check of the standard raises (WIR-046)."""
from typing import Any, Mapping

from . import data

_MEMBERS = ("operation_key", "missing", "retry_after_seconds", "provider_time")
_LONGEST_TITLE = 1000


class Refused(Exception):
    """A check failed. `code` is a name from the error registry, `detail` is for people.

    A program decides by `code` and never by `detail`. The keyword members are the
    optional ones of WIR-046. Never put a secret or a whole record in `detail`,
    because a server can send it to the other party.
    """

    def __init__(self, code: str, detail: str = "", **members: Any):
        if code not in data.registry("errors"):
            raise ValueError(f"{code!r} is not in the error registry")
        if unknown := sorted(set(members) - set(_MEMBERS)):
            raise TypeError(f"Unknown members of an error: {', '.join(unknown)}")
        super().__init__(code, detail)
        self.code = code
        self.detail = detail
        self.members = {name: value for name, value in members.items() if value is not None}

    def __str__(self) -> str:
        return f"{self.code}: {self.detail}" if self.detail else self.code

    @property
    def status(self) -> int:
        """The HTTP status that goes with the code."""
        return data.registry("errors")[self.code]["http"]

    def problem(self) -> dict[str, Any]:
        """The error object that a binding carries."""
        return {"type": "about:blank", "title": (self.detail or self.code)[:_LONGEST_TITLE],
                "status": self.status, "code": self.code, **self.members}

    @classmethod
    def from_problem(cls, body: Mapping[str, Any]) -> "Refused":
        """Read an error object. It is not signed and proves nothing.

        Raises `ValueError` when it has no registered code. The caller then has no
        readable reply, which is the case of WIR-037 and not a refusal.
        """
        code = body.get("code")
        if not isinstance(code, str) or code not in data.registry("errors"):
            raise ValueError("The reply has no registered error code")
        title = body.get("title")
        return cls(code, title if isinstance(title, str) else "",
                   **{name: body[name] for name in _MEMBERS if name in body})


class Contradiction(Refused):
    """Two valid records of one issuer that cannot both be true.

    `records` holds them. Keep both as evidence and tell the user. The protocol never
    chooses one of them by arrival time, length or popularity.
    """

    def __init__(self, code: str, detail: str, records: tuple[dict[str, Any], dict[str, Any]]):
        super().__init__(code, detail)
        self.records = records
