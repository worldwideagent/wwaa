"""The keys of one identity on disk.

    folder/
      identity.json         the public records: identity, delegations, revocations
      identity-k….key       the identity keys that are in force
      working-k….key        keys for daily work, with purposes, limits and an end
      next/next-k….key      the keys that can take the place of the identity keys
      exported.json         which records the last export has

Every `.key` file holds one key, encrypted with a passphrase (scrypt and AES-256-GCM). It
opens on its own, so you can move it to another place.

Three habits protect an identity better than anything else:

- Move `next` to offline storage soon, or let `create` write it there. Whoever has the
  present keys and the next keys owns the identity. Whoever has only the present ones can
  be shut out again (WIR-018, WIR-019).
- Give a computer that you do not fully trust a copy from `copy_for_host`. It has working
  keys and no identity key.
- Keep an `export` away from this computer, and renew it when `problems` says so. Without
  the records in it, nobody can revoke a lost key (WIR-018).

When a computer is lost, the order is fixed (WIR-055):

1. Make a folder from the export with `KeyFolder.restore`.
2. `revoke` every working key that the computer had. When it had the identity keys as well,
   use `rotate` instead, with the next keys from their own place.
3. Send `evidence()` to every partner, and ask each one what is still open.
4. Only then make a new working key and buy again.

Nobody can restore a lost passphrase or a lost identity key.
"""
import os
import stat
import unicodedata
from collections.abc import Callable, Collection, Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .signing import (IdentitySigner, KeysError, SpendingCount, WorkingKeySigner, current_evidence, ends_at,
                      revoked_from, standing)
from .standard import data, encoding, records, suites
from .standard.data import schema
from .standard.encoding import b64, digest, format_time, new_identifier, parse_time, unb64
from .standard.errors import Contradiction, Refused
from .standard.identity import Evidence, IdentityState, Known, attach, gather, key_object
from .standard.records import Record
from .standard.suites import KeyPair
from .store import Clock
from .wallet import Money

if os.name == "nt":  # pragma: no cover
    import msvcrt
    fcntl = None
else:
    import fcntl

__all__ = ["KeyFile", "KeyFolder", "KeyLimit", "KeyMissing", "KeyPlan", "KeysError", "KeysInUse", "WorkingKey",
           "WrongPassphrase", "save_key"]

RECORDS, NEXT, LOCK, EXPORTED = "identity.json", "next", "keys.lock", "exported.json"
COST = 17
"""The work for one guess at a passphrase, as a power of two for scrypt: 128 MiB and part of a second."""

Passphrase = str | bytes | Callable[[], str | bytes]
"""A passphrase, or a function that asks for it."""
Place = str | os.PathLike[str]

_KEY_FORMAT, _FOLDER_FORMAT, _EXPORT_FORMAT = "wwaa-key/1", "wwaa-identity/1", "wwaa-export/1"
_COSTS = range(10, 21)
_SHORTEST = 8
_MAX_KEY_FILE = 262_144
_MAX_KEY_FILES = 1000
_KEPT_AFTER_END = timedelta(days=30)
_WARNED_BEFORE_END = timedelta(days=14)
_ROOM_FOR_KEPT = 64  # Delegations that a key change can keep, whatever the size of the signatures


class WrongPassphrase(KeysError):
    """The passphrase does not open this file."""


class KeyMissing(KeysError):
    """A key that is needed is not in the folders that were given."""


class KeysInUse(KeysError):
    """Another process is changing these keys."""


# Files

def _strangers_can_open(found: os.stat_result) -> bool:
    return os.name != "nt" and bool(found.st_mode & 0o077)


def _private_folder(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if _strangers_can_open(path.stat()):
        raise KeysError(f"Other users can open the folder {path}.", f"Run: chmod 700 '{path}'")


def _read_file(path: Path, limit: int, *, private: bool) -> bytes:
    if not stat.S_ISREG(path.lstat().st_mode):
        raise KeysError(f"{path} is a link or another special file.", "Put the file itself there.")
    with open(path, "rb") as file:
        found = os.fstat(file.fileno())
        if private and _strangers_can_open(found):
            raise KeysError(f"Other users can read {path}.", f"Run: chmod 600 '{path}'")
        content = file.read(limit + 1)
    if len(content) > limit:
        raise KeysError(f"{path} is larger than a file of this package can be.", "Check what it is.")
    return content


def _flush(handle: int) -> None:
    """Wait until the bytes are on the disk itself. On macOS, fsync stops at the cache of the drive."""
    if hasattr(fcntl, "F_FULLFSYNC"):
        try:
            fcntl.fcntl(handle, fcntl.F_FULLFSYNC)
            return
        except OSError:
            pass  # A network folder has no such call.
    os.fsync(handle)


def _flush_folder(path: Path) -> None:
    if os.name != "nt":
        handle = os.open(path, os.O_RDONLY)
        try:
            os.fsync(handle)
        finally:
            os.close(handle)


def _write_aside(path: Path, content: bytes) -> Path:
    """Write the new content of a file beside it, durable and readable by its owner only."""
    fresh = path.with_name(path.name + ".new")
    fresh.unlink(missing_ok=True)
    with os.fdopen(os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as file:
        file.write(content)
        file.flush()
        _flush(file.fileno())
    return fresh


def _put_in_place(fresh: Path, path: Path) -> None:
    os.replace(fresh, path)
    _flush_folder(path.parent)


def _write_file(path: Path, content: bytes) -> None:
    _put_in_place(_write_aside(path, content), path)


def _destroy(path: Path) -> None:
    """Overwrite and remove a key file. A disk or a backup can still hold an older copy of it."""
    if not path.exists():
        return
    with open(path, "r+b") as file:
        file.write(bytes(path.stat().st_size))
        file.flush()
        _flush(file.fileno())
    path.unlink()
    _flush_folder(path.parent)


# One encrypted key

def _phrase(passphrase: Passphrase, *, new: bool = False) -> bytes:
    """The bytes of a passphrase. Every keyboard gives the same ones for the same text."""
    given = passphrase() if callable(passphrase) else passphrase
    if isinstance(given, str):
        try:
            given = unicodedata.normalize("NFKC", given).encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("The passphrase has a character that is not valid text") from None
    if not isinstance(given, (bytes, bytearray)):
        raise TypeError("A passphrase is text or bytes")
    if not given:
        raise ValueError("The passphrase is empty")
    if new and len(given) < _SHORTEST:
        raise ValueError(f"A new passphrase needs at least {_SHORTEST} characters. Several words are better")
    return bytes(given)


def _cipher(phrase: bytes, kdf: Record) -> AESGCM:
    try:
        return AESGCM(Scrypt(salt=unb64(kdf["salt"], 16), length=32, n=2 ** kdf["cost"], r=8, p=1).derive(phrase))
    except MemoryError:
        raise KeysError("There is too little memory to open a key.",
                        f"This key needs {2 ** kdf['cost'] // 1024} MiB for a moment.") from None


def save_key(path: Place, pair: KeyPair, passphrase: Passphrase, *, key_set: Record | None = None,
             cost: int = COST) -> None:
    """Write one key to an encrypted file.

    `key_set` is the `wwap.key-set` record that the key belongs to, for identity keys. A
    `cost` below 15 is for tests and demos only.
    """
    if cost not in _COSTS:
        raise ValueError(f"The cost is a whole number from {_COSTS[0]} to {_COSTS[-1]}")
    nonce = os.urandom(12)
    header = {"format": _KEY_FORMAT, "key": key_object(pair), "key_set": key_set, "cipher": "aes-256-gcm",
              "nonce": b64(nonce), "kdf": {"name": "scrypt", "cost": cost, "salt": b64(os.urandom(16))}}
    secret = _cipher(_phrase(passphrase, new=True), header["kdf"]).encrypt(nonce, pair.secret,
                                                                          encoding.canonical(header))
    _write_file(Path(path), encoding.canonical({**header, "secret": b64(secret)}) + b"\n")


def _is_key_file(content: Record) -> bool:
    if set(content) != {"format", "key", "key_set", "cipher", "nonce", "kdf", "secret"}:
        return False
    kdf = content["kdf"]
    if ((content["format"], content["cipher"]) != (_KEY_FORMAT, "aes-256-gcm") or not isinstance(kdf, dict)
            or set(kdf) != {"name", "cost", "salt"} or kdf["name"] != "scrypt" or kdf["cost"] not in _COSTS):
        return False
    schema.definition(f"{schema.CORE}#/$defs/key")(content["key"], "The key")
    if content["key_set"] is not None:
        schema.definition(f"{schema.CORE}#/$defs/wwap.key-set")(content["key_set"], "The key set")
    return True


@dataclass(frozen=True)
class KeyFile:
    """An encrypted key file. Everything here is readable without the passphrase, except the key."""

    path: Path
    key: Record
    """The public part: `key_id`, `suite` and `public_key`."""
    key_set: Record | None = field(repr=False)
    content: Record = field(repr=False)

    @classmethod
    def read(cls, path: Place, *, private: bool = True) -> "KeyFile":
        """`private=False` accepts a file that others can read, as on a USB stick."""
        path = Path(path)
        raw = _read_file(path, _MAX_KEY_FILE, private=private)
        try:
            content = encoding.parse(raw)
            readable = _is_key_file(content)
        except Refused:
            readable = False
        if not readable:
            raise KeysError(f"{path} is not a key file that this version can read.", "Take it from a good copy.")
        return cls(path, content["key"], content["key_set"], content)

    @property
    def key_id(self) -> str:
        return self.key["key_id"]

    def unlock(self, passphrase: Passphrase) -> KeyPair:
        """Decrypt the key. It is in memory from then on."""
        phrase = _phrase(passphrase)
        header = {name: value for name, value in self.content.items() if name != "secret"}
        try:
            secret = _cipher(phrase, header["kdf"]).decrypt(unb64(header["nonce"], 12), unb64(self.content["secret"]),
                                                            encoding.canonical(header))
        except (InvalidTag, Refused):
            raise WrongPassphrase(f"The passphrase does not open {self.path}, or the file was changed.",
                                  "Try the passphrase again, or take the file from a good copy.") from None
        return KeyPair(self.key["suite"], unb64(self.key["public_key"]), secret)


def _key_files(folder: Path, *, private: bool = True) -> dict[str, KeyFile]:
    """The key files of one folder by the name of the key."""
    paths = sorted(folder.glob("*.key"))
    if len(paths) > _MAX_KEY_FILES:
        raise KeysError(f"There are more than {_MAX_KEY_FILES} key files in {folder}.", "Check the path.")
    return {file.key_id: file for file in (KeyFile.read(path, private=private) for path in paths)}


# What to make

@dataclass(frozen=True)
class KeyPlan:
    """The suites of a key set, one for each key, and how many of the keys have to sign.

    One key is a good start. Two suites with different mathematics and `threshold=2`, such as
    `("slh-dsa-shake-128s", "ml-dsa-65")`, protect the identity when one of them is broken
    (WIR-051). Partners that cannot check `ml-dsa-65` then refuse it, so do this when the
    manifests of your partners show both suites. A threshold below the number of keys lets
    the identity survive the loss of a key.
    """

    suites: Sequence[str] = ("slh-dsa-shake-128f",)
    threshold: int = 1

    def __post_init__(self) -> None:
        if isinstance(self.suites, str) or not 1 <= len(self.suites) <= 16:
            raise ValueError("A key set has 1 to 16 keys. Give the suite of each one")
        if strange := [name for name in self.suites if not suites.supports(name)]:
            raise ValueError(f"These suites are not implemented here: {', '.join(map(str, strange))}")
        if type(self.threshold) is not int or not 1 <= self.threshold <= len(self.suites):
            raise ValueError("The threshold is from 1 to the number of keys")


def _generate(plan: KeyPlan) -> tuple[list[KeyPair], Record]:
    """New keys, and the record that commits to them (WIR-018)."""
    pairs = [suites.generate(name) for name in plan.suites]
    return pairs, {"type": "wwap.key-set", "version": 1, "threshold": plan.threshold,
                   "keys": sorted(map(key_object, pairs), key=lambda key: key["key_id"])}


@dataclass(frozen=True)
class KeyLimit:
    """What a working key may spend. `record_keeper` None is for every record keeper without its own entry.

    A thief who gets the key can spend `in_total` of such an open entry once at every record
    keeper, so name the record keeper where you keep money (WIR-022).
    """

    per_operation: Money
    in_total: Money
    record_keeper: str | None = None


def _limit_entries(limits: Iterable[KeyLimit]) -> list[Record]:
    entries = []
    for limit in limits:
        if limit.per_operation > limit.in_total:
            raise ValueError(f"The limit for one operation, {limit.per_operation}, exceeds the total, {limit.in_total}")
        asset_id, exponent = limit.in_total.asset
        entries.append({"asset_id": asset_id, "exponent": exponent, "record_keeper": limit.record_keeper,
                        "max_per_operation": records.counter(limit.per_operation.amount),
                        "max_total": records.counter(limit.in_total.amount)})
    return sorted(entries, key=lambda entry: (entry["asset_id"], entry["record_keeper"] or ""))


_DAYS, _DAYS_TO_RECOVER = 90, 30


def _purposes(names: Iterable[str]) -> list[str]:
    known = sorted(name for name in data.registry("purposes") if " " not in name)
    found = sorted({names} if isinstance(names, str) else set(names))
    if strange := [name for name in found if name not in known and ":" not in name]:
        raise ValueError(f"These are not purposes: {', '.join(strange)}. Choose from {', '.join(known)}")
    return found


def _preference(key: Record) -> tuple[bool, bool, int, str]:
    """First the suites that can sign here and that everybody can check, and then the smaller signature."""
    entry = data.registry("suites")[key["suite"]]
    return not suites.can_sign(key["suite"]), entry["verify"] != "required", entry["signature"], key["key_id"]


def _enough(pairs: Sequence[KeyPair], threshold: int) -> list[KeyPair]:
    """As many keys as have to sign."""
    return sorted(pairs, key=lambda pair: _preference(key_object(pair)))[:threshold]


def _require_room(plan: KeyPlan, following: KeyPlan) -> None:
    """The next identity record has to fit with the signatures of both key sets (WIR-017)."""
    def largest(one: KeyPlan) -> list[str]:
        return sorted(one.suites, key=lambda name: suites.SUITES[name].signature_bytes)[-one.threshold:]

    name, blank = "k" + "0" * 32, encoding.raw_digest(b"")
    record = {
        "type": "wwap.identity", "version": 1, "sequence": "1" * 20, "identity": blank, "previous": blank,
        "threshold": 16, "nonce": "n" * 22, "issued_at": "2026-01-01T00:00:00Z",
        "next": {"keys_digest": blank, "threshold": 16}, "critical_extensions": ["keep-delegations/1"],
        "extensions": {"keep-delegations/1": [blank] * _ROOM_FOR_KEPT},
        "keys": [{"key_id": name, "suite": suite, "public_key": b64(bytes(suites.SUITES[suite].public_bytes))}
                 for suite in following.suites],
        "signatures": [{"key_id": name, "suite": suite, "value": b64(bytes(suites.SUITES[suite].signature_bytes))}
                       for suite in largest(plan) + largest(following)]}
    if len(record["signatures"]) > 16 or len(encoding.canonical(record)) > encoding.MAX_RECORD_BYTES:
        raise ValueError("The next change of keys would need more signatures than one record can hold. Use a lower "
                         "threshold, or suites with smaller signatures")


@dataclass(frozen=True)
class WorkingKey:
    """One delegation of the identity, and whether it counts now."""

    delegation: Record = field(repr=False)
    key_id: str
    purposes: tuple[str, ...]
    ends: datetime
    """The end of its period, or the earlier instant from which it is revoked."""
    refusal: Refused | None
    """Why it does not count now, or None."""
    here: bool
    """Whether the key file is in this folder."""

    @property
    def delegation_id(self) -> str:
        return self.delegation["delegation_id"]


def _named(keys: Iterable[WorkingKey], names: str | Collection[str]) -> list[WorkingKey]:
    """The working keys with these names, of a key or of a delegation. Refuses a name that is not among them."""
    names = {names} if isinstance(names, str) else set(names)
    found = [key for key in keys if names & {key.key_id, key.delegation_id}]
    if strange := names - {name for key in found for name in (key.key_id, key.delegation_id)}:
        raise KeyMissing(f"These working keys are not known or do not count now: {', '.join(sorted(strange))}.",
                         "See working_keys.")
    return found


def _read_records(path: Path, held: Known, *, private: bool) -> Known:
    """The verified records of a file, together with what is held already."""
    raw = _read_file(path, encoding.MAX_MESSAGE_BYTES, private=private)
    try:
        body = encoding.parse(raw, max_depth=encoding.MAX_MESSAGE_DEPTH)
        if body.pop("format", None) != _FOLDER_FORMAT:
            raise Refused("MALFORMED", "Another version of this package wrote it")
        known = gather(Evidence.from_body(body), held)
    except Refused as error:
        raise KeysError(f"The file {path} cannot be used. {error.detail}.", "Take it from a good copy.") from None
    if len(known.states) != 1:
        raise KeysError(f"The file {path} does not describe one identity.", "Take it from a good copy.")
    return known


def _all_records(known: Known, identity: str) -> Evidence:
    state = known.state(identity)
    ended = () if state.ended_by is None else (state.ended_by,)
    return Evidence((*state.records, *ended), known.delegations, known.revocations)


def _committed(folder: Path, state: IdentityState, *, private: bool) -> list[KeyFile]:
    """The files of the keys to which the newest identity record commits."""
    promised = state.current["next"]
    return [] if promised is None else [
        file for file in _key_files(folder, private=private).values()
        if file.key_set is not None and digest(file.key_set) == promised["keys_digest"]]


def _lay_out(target: Path, records_file: bytes, identity_keys: Collection[KeyFile],
             next_keys: Collection[KeyFile]) -> None:
    """Write a copy for the owner. The records come last, so that they never name a key that is missing."""
    target.mkdir(parents=True, exist_ok=True, mode=0o700)
    if next_keys:
        (target / NEXT).mkdir(exist_ok=True, mode=0o700)
    for role, folder, files in (("identity", target, identity_keys), ("next", target / NEXT, next_keys)):
        for file in files:
            _write_file(folder / f"{role}-{file.key_id}.key", encoding.canonical(file.content) + b"\n")
    _write_file(target / RECORDS, records_file)


def _places(folders: Place | Iterable[Place]) -> list[Path]:
    return [Path(folders)] if isinstance(folders, (str, os.PathLike)) else [Path(folder) for folder in folders]


@contextmanager
def _undone_on_failure() -> Iterator[list[Path]]:
    """Collect the key files that a change writes, and remove them when it fails before it counts."""
    made: list[Path] = []
    try:
        yield made
    except BaseException:
        for path in made:
            _destroy(path)
        raise


# The folder

class KeyFolder:
    """The keys of one identity. Make one with `create`, and use `open` later.

    Opening needs no passphrase. Each method that needs a secret key takes the passphrase,
    uses the key and lets go of it again. `also_from` names more folders in which identity
    keys can be. Changes are durable when a method returns, and the new records are then in
    `evidence()`: send them to your partners, and renew the `export`.
    """

    def __init__(self, folder: Path, clock: Clock, cost: int):
        self.folder = folder
        self.clock = clock
        self._cost = cost
        self._identity = ""
        self._known = Known()
        self._seen: tuple[int, ...] | None = None

    @classmethod
    def create(cls, folder: Place, passphrase: Passphrase, *, clock: Clock, plan: KeyPlan = KeyPlan(),
               next_plan: KeyPlan | None = None, next_folder: Place | None = None,
               next_passphrase: Passphrase | None = None, cost: int = COST) -> "KeyFolder":
        """Make a new identity, with its first keys and the keys that can replace them later.

        `next_folder` is where the next keys go, best a USB stick that you then put away. A
        separate `next_passphrase` helps when one thief gets both places. The new identity
        has no working key yet: see `add_working_key`.
        """
        phrase = _phrase(passphrase, new=True)
        next_phrase = phrase if next_passphrase is None else _phrase(next_passphrase, new=True)
        next_plan = next_plan or plan
        _require_room(plan, next_plan)
        self = cls(Path(folder).absolute(), clock, cost)
        _private_folder(self.folder)
        with self._alone(), _undone_on_failure() as made:
            if (self.folder / RECORDS).exists() or any(self.folder.glob("*.key")):
                raise KeysError(f"There are keys in {self.folder} already.",
                                f"Use KeyFolder.open. If {RECORDS} is missing, take it from a copy.")
            commitment = self._write_next(next_plan, Path(next_folder or self.folder / NEXT), next_phrase, made)
            pairs, key_set = _generate(plan)
            for pair in pairs:
                self._write_key("identity", pair, phrase, made, key_set)
            record = records.build("wwap.identity", sequence="0", identity=None, previous=None, keys=key_set["keys"],
                                   threshold=plan.threshold, next=commitment, nonce=new_identifier(),
                                   issued_at=self._now())
            self._identity = digest(record)
            self._store(Evidence([attach(record, *_enough(pairs, plan.threshold))]), made)
        return self

    @classmethod
    def open(cls, folder: Place, *, clock: Clock, cost: int = COST) -> "KeyFolder":
        """Read the public records of an identity, and check them again."""
        self = cls(Path(folder).absolute(), clock, cost)
        self.known()
        _private_folder(self.folder)
        return self

    @classmethod
    def restore(cls, folder: Place, export: Place, *, clock: Clock, cost: int = COST) -> "KeyFolder":
        """Make a new folder from an `export`, for example on a new computer. It needs no passphrase.

        When the other computer is lost, `revoke` its keys before anything else. The top of
        this module has the whole order. A working key that is newer than the export is not
        in it: only `rotate` ends such a key, or the newer records of a partner with `adopt`.
        """
        self, source = cls(Path(folder).absolute(), clock, cost), Path(export)
        if not (source / RECORDS).exists():
            raise KeyMissing(f"There is no {RECORDS} in {source}.", "Name the folder that export has written.")
        known = _read_records(source / RECORDS, Known(), private=False)
        (state,) = known.states.values()
        files = _key_files(source, private=False)
        found = [files[name] for name in state.key_ids if name in files]
        if not found:
            raise KeyMissing(f"{source} has no key that is in force.", "Name the folder that export has written.")
        _private_folder(self.folder)
        with self._alone():
            if (self.folder / RECORDS).exists() or any(self.folder.glob("*.key")):
                raise KeysError(f"There are keys in {self.folder} already.", "Choose an empty folder.")
            raw = _read_file(source / RECORDS, encoding.MAX_MESSAGE_BYTES, private=False)
            _lay_out(self.folder, raw, found, _committed(source / NEXT, state, private=False))
            self.known()
            self._note_export()
        return self

    def __repr__(self) -> str:
        return f"<KeyFolder {self.folder}>"

    # Reading

    @property
    def identity(self) -> str:
        """The name of the identity."""
        return self._identity

    def known(self) -> Known:
        """The verified public records. It sees a change that another process made."""
        path = self.folder / RECORDS
        try:
            found = path.stat()
        except FileNotFoundError:
            raise KeyMissing(f"There is no {RECORDS} in {self.folder}.",
                             "Check the path, or use KeyFolder.create.") from None
        seen = found.st_ino, found.st_mtime_ns, found.st_size
        if seen != self._seen:
            self._known, self._seen = self._load(path), seen
        return self._known

    def _load(self, path: Path) -> Known:
        # What was read before stays. A file that goes back to an older state changes nothing.
        known = _read_records(path, self._known, private=True)
        (self._identity,) = known.states
        return known

    @property
    def state(self) -> IdentityState:
        """The key history of the identity."""
        return self.known().state(self.identity)

    def evidence(self) -> Evidence:
        """Everything that a receiver needs to check signatures of this identity now (WIR-024)."""
        return current_evidence(self.known(), self.identity, self.clock.now())

    @property
    def working_keys(self) -> list[WorkingKey]:
        """Every delegation that is known here, the one that ends last first."""
        known, at, here = self.known(), self.clock.now(), _key_files(self.folder)
        found = [WorkingKey(item, item["key"]["key_id"], tuple(item["purposes"]), ends_at(item, known),
                            standing(item, known, at), item["key"]["key_id"] in here) for item in known.delegations]
        return sorted(found, key=lambda key: key.ends, reverse=True)

    def _usable(self) -> list[WorkingKey]:
        """The working keys that count now or later."""
        at = self.clock.now()
        return [key for key in self.working_keys
                if key.refusal is None or (key.refusal.code == "NOT_CURRENT" and at < key.ends)]

    # Signers

    def signer(self, passphrase: Passphrase, *, key_ids: Collection[str] | None = None,
               count: SpendingCount | None = None) -> WorkingKeySigner:
        """Unlock the working keys that count now, or those of `key_ids`, for daily work.

        The signer notices a revocation at once. A key that you add later needs a new signer.
        """
        chosen = [key for key in self.working_keys if key.here and key.refusal is None]
        if key_ids is not None:
            chosen = _named(chosen, key_ids)
        if not chosen:
            raise KeyMissing(f"There is no working key in {self.folder} that counts now.",
                             "Make one with add_working_key.")
        phrase, files = _phrase(passphrase), _key_files(self.folder)
        pairs = [files[name].unlock(phrase) for name in sorted({key.key_id for key in chosen})]
        return WorkingKeySigner(self, pairs, self.clock, count)

    def identity_signer(self, passphrase: Passphrase, *, also_from: Place | Iterable[Place] = ()) -> IdentitySigner:
        """Unlock the identity keys, for example to ask for what is open after a loss. Use it in a `with` block."""
        return IdentitySigner(self, self._unlock_identity(_phrase(passphrase), also_from), self.clock)

    def _identity_files(self, also_from: Place | Iterable[Place]) -> list[KeyFile]:
        """The files of the identity keys in force, the best ones first. Refuses when they are too few."""
        state, files = self.state, _key_files(self.folder)
        for place in _places(also_from):
            files = {**_key_files(place, private=False), **files}
        found = [files[key["key_id"]] for key in sorted(state.keys, key=_preference) if key["key_id"] in files]
        if len(found) < state.threshold:
            raise KeyMissing(f"This needs {state.threshold} of the identity keys, and {len(found)} were found.",
                             "Name the folder that has them in also_from.")
        return found

    def _unlock_identity(self, phrase: bytes, also_from: Place | Iterable[Place]) -> list[KeyPair]:
        self.state.require_usable()
        return [file.unlock(phrase) for file in self._identity_files(also_from)[:self.state.threshold]]

    # Working keys

    def add_working_key(self, passphrase: Passphrase, purposes: Iterable[str], *, limits: Iterable[KeyLimit] = (),
                        days: int | None = None, suite: str = "slh-dsa-shake-128f",
                        working_passphrase: Passphrase | None = None,
                        also_from: Place | Iterable[Place] = ()) -> WorkingKey:
        """Make a key for daily work and the delegation that gives it its rights (WIR-022).

        Buying needs `ask` and `spend`. Selling needs `offer` and `serve`, and
        `record-payment` when the seller keeps the payment records. `recover` lets a new
        device ask every partner what is still open (WIR-055), without the identity keys and
        without the right to spend. Without `limits` the key can promise no money.

        The key ends after `days`: 90 when you name no number, and 400 at most. With
        `recover` it is 30, and never more. To renew, make a new one before that. The totals
        of a new key begin at zero.

        With a `working_passphrase`, a computer that knows only that one cannot open the
        identity keys.
        """
        purposes, entries, phrase = _purposes(purposes), _limit_entries(limits), _phrase(passphrase)
        days = days if days is not None else _DAYS_TO_RECOVER if "recover" in purposes else _DAYS
        working = phrase if working_passphrase is None else _phrase(working_passphrase, new=True)
        with self._alone(), _undone_on_failure() as made:
            owners = self._unlock_identity(phrase, also_from)
            pair, now = suites.generate(suite), self._now()
            record = records.build(
                "wwap.delegation", delegation_id=new_identifier(), identity=self.identity,
                identity_sequence=records.counter(self.state.sequence), key=key_object(pair), purposes=purposes,
                limits=entries, not_before=now, expires_at=format_time(parse_time(now) + timedelta(days=days)))
            self._write_key("working", pair, working, made)
            self._store(Evidence(delegations=[attach(record, *owners)]), made)
        return next(key for key in self.working_keys if key.delegation_id == record["delegation_id"])

    def revoke(self, passphrase: Passphrase, keys: str | Collection[str] | None = None,
               reason: str = "The key is no longer used", *, effective_at: datetime | None = None,
               also_from: Place | Iterable[Place] = ()) -> list[Record]:
        """Take the rights of working keys away for good (WIR-023).

        `keys` are names of keys or of delegations. Without them it is every working key that
        counts now or later, which is the first step after the loss of a computer. Send
        `evidence()` to every partner at once: each of them stops the key when it receives
        the revocation. Everybody can read `reason`. Returns all revocations that cover these
        keys. A second call for the same keys makes no new one.

        `effective_at` is for a key that you replace without haste. A partner answers what is
        still open only after that instant (WIR-055), so leave it out when a key is lost. A
        later call without it ends the key at once.
        """
        phrase = _phrase(passphrase)
        with self._alone():
            chosen = self._usable() if keys is None else _named(self.working_keys, keys)
            start, known = self.clock.now() if effective_at is None else effective_at, self.known()
            left = [key.delegation_id for key in chosen
                    if (begun := revoked_from(key.delegation, known)) is None or begun > start]
            if left:
                owners = self._unlock_identity(phrase, also_from)
                record = records.build("wwap.revocation", identity=self.identity, delegation_ids=sorted(left),
                                       identity_sequence=records.counter(self.state.sequence),
                                       effective_at=format_time(start), reason=reason)
                self._store(Evidence(revocations=[attach(record, *owners)]))
            self._remove_useless(also_identity=False)
            return self._revocations({key.delegation_id for key in chosen})

    def _revocations(self, delegation_ids: Collection[str]) -> list[Record]:
        return [item for item in self.known().revocations if not set(item["delegation_ids"]).isdisjoint(delegation_ids)]

    # A change of the identity keys

    def rotate(self, passphrase: Passphrase, *, next_from: Place | None = None,
               next_passphrase: Passphrase | None = None, keep: str | Collection[str] = (),
               plan: KeyPlan | None = None, next_folder: Place | None = None,
               also_from: Place | Iterable[Place] = ()) -> Record:
        """Replace the identity keys by the next ones, and make new next keys (WIR-019).

        `next_from` is the folder with the next keys. They move into this folder, under
        `passphrase`. The new next keys take their place there or go to `next_folder`, under
        `next_passphrase`. `plan` describes them, and is by default like the keys that they
        will replace.

        This ends every working key except those in `keep`, by the name of the key or of the
        delegation. Keep one only when you are sure that nobody else has it.

        Publish `evidence()` afterwards: give it to every place from which your partners take
        your records. Then call `destroy_old_keys`, and renew the export. Never change keys in
        a folder that came back from a backup before you have used `adopt` with the newest
        records. Two different changes with one number destroy an identity (WIR-020).
        """
        phrase = _phrase(passphrase)
        next_phrase = phrase if next_passphrase is None else _phrase(next_passphrase, new=True)
        source = self.folder / NEXT if next_from is None else Path(next_from)
        with self._alone():
            state = self.state
            state.require_usable()
            files = self._promised(state, source)
            key_set = files[0].key_set
            now_used = KeyPlan([key["suite"] for key in key_set["keys"]], key_set["threshold"])
            _require_room(now_used, plan or now_used)
            kept = sorted(digest(key.delegation) for key in
                          _named([key for key in self.working_keys if key.refusal is None], keep))
            old, fresh = self._unlock_identity(phrase, also_from), [file.unlock(next_phrase) for file in files]
            with _undone_on_failure() as made:
                commitment = self._write_next(plan or now_used, Path(next_folder or source), next_phrase, made)
                for pair in fresh:
                    self._write_key("identity", pair, phrase, made, key_set)
                extra = {"extensions": {"keep-delegations/1": kept}, "critical_extensions": ["keep-delegations/1"]}
                record = records.build(
                    "wwap.identity", sequence=records.counter(state.sequence + 1), identity=self.identity,
                    previous=digest(state.current), keys=key_set["keys"], threshold=key_set["threshold"],
                    next=commitment, nonce=new_identifier(), issued_at=self._now(), **(extra if kept else {}))
                self._store(Evidence([attach(record, *old, *_enough(fresh, key_set["threshold"]))]), made)
            for file in files:
                if not file.path.samefile(self._path_of("identity", file.key_id)):
                    _destroy(file.path)
        return self.state.current

    def _promised(self, state: IdentityState, source: Path) -> list[KeyFile]:
        """The next keys. Refuses when they are too few."""
        promised = state.current["next"]
        if promised is None:
            raise KeysError("This identity has ended its key changes for good.", "Create a new identity.")
        files = _committed(source, state, private=False)
        if len(files) < promised["threshold"]:
            raise KeyMissing(f"{source} has {len(files)} of the {promised['threshold']} next keys that are needed.",
                             "Name the folder that has them in next_from. If this folder came back from a backup, a "
                             "newer change of keys can exist. Take its records in with adopt first.")
        return files

    def destroy_old_keys(self) -> list[str]:
        """Remove the keys that a change of keys, a revocation or their end has made useless.

        Call it when the new records are in every place from which your partners take them.
        Whoever holds the old and the newest keys can still harm the identity, so destroy the
        copies in your backups as well, and renew the export. Returns the names of the
        removed files.
        """
        with self._alone():
            return self._remove_useless(also_identity=True)

    def _remove_useless(self, *, also_identity: bool) -> list[str]:
        """Remove only keys that the records name. A key that nobody knows can be a newer one."""
        state = self.state
        current = set(state.key_ids)
        useless = {key.key_id for key in self.working_keys} - {key.key_id for key in self._usable()}
        if also_identity:
            useless |= self._replaced(state)
        here, waiting = _key_files(self.folder), _key_files(self.folder / NEXT)
        # After a crash in `rotate`, a key that is in force can be in both places. A key that waits stays.
        gone = [file for name, file in here.items() if name in useless] + \
               [file for name, file in waiting.items() if name in useless or (name in current and name in here)]
        for file in gone:
            _destroy(file.path)
        return [file.path.name for file in gone]

    @staticmethod
    def _replaced(state: IdentityState) -> set[str]:
        return {key["key_id"] for record in state.records for key in record["keys"]} - set(state.key_ids)

    # Copies

    def adopt(self, evidence: Evidence) -> bool:
        """Take in newer records of this identity, from a copy or from a partner that has them.

        Every record is checked. Returns whether something was new. Two different records
        with one number raise `Contradiction`: somebody else has used your identity keys.
        """
        own = Evidence(*([item for item in items if isinstance(item, dict) and item.get("identity") == self.identity]
                         for items in (evidence.identity_records, evidence.delegations, evidence.revocations)))
        with self._alone():
            before = self.known()
            self._store(own)
            return self.known() != before

    def copy_for_host(self, target: Place, *, key_ids: str | Collection[str] | None = None) -> "KeyFolder":
        """Copy the public records and the working keys to another folder, without any identity key.

        Take the copy to a computer that you do not fully trust. When it is lost, `revoke`
        its keys here. Do it again with the same target to bring new working keys there.
        """
        target, files = Path(target).absolute(), _key_files(self.folder)
        chosen = [key for key in self.working_keys if key.here and key.refusal is None]
        if key_ids is not None:
            chosen = _named(chosen, key_ids)
        if not chosen:
            raise KeyMissing(f"There is no working key in {self.folder} that counts now.",
                             "Make one with add_working_key.")
        _private_folder(target)
        copy = KeyFolder.open(target, clock=self.clock, cost=self._cost) if (target / RECORDS).exists() else None
        if copy is not None and copy.identity != self.identity:
            raise KeysError(f"The folder {target} belongs to another identity.", "Choose another folder.")
        for name in {key.key_id for key in chosen}:
            _write_file(target / files[name].path.name, _read_file(files[name].path, _MAX_KEY_FILE, private=True))
        if copy is None:
            _write_file(target / RECORDS, _read_file(self.folder / RECORDS, encoding.MAX_MESSAGE_BYTES, private=True))
            return KeyFolder.open(target, clock=self.clock, cost=self._cost)
        copy.adopt(_all_records(self.known(), self.identity))
        return copy

    def export(self, target: Place, *, also_from: Place | Iterable[Place] = ()) -> Path:
        """Copy to `target` what you need when this computer is lost (WIR-018, WIR-032).

        That is every identity record, every delegation and the encrypted identity keys, and
        no working key. Keep it on a USB stick or with somebody you trust, and use `restore`
        to open it. It needs no passphrase here and opens with the one of this folder.

        Do it again with the same target after each new working key and each change of keys.
        It removes identity keys there that you have destroyed here. When the target has
        newer records of this identity, this folder takes them in first.

        Next keys that are still in this folder are copied as well, because they would be
        lost with it. Better give them a place of their own, before the first export: whoever
        has the present and the next keys and the passphrase owns the identity.
        """
        target = Path(target).absolute()
        if target.resolve().is_relative_to(self.folder.resolve()):
            raise KeysError("An export in the same folder would be lost together with it.", "Choose another place.")
        with self._alone():
            if (target / RECORDS).exists():
                theirs = _read_records(target / RECORDS, Known(), private=False)
                if self.identity not in theirs.states:
                    raise KeysError(f"The folder {target} belongs to another identity.", "Choose another folder.")
                self._store(_all_records(theirs, self.identity))
            state, here = self.state, _key_files(self.folder)
            raw = _read_file(self.folder / RECORDS, encoding.MAX_MESSAGE_BYTES, private=True)
            waiting = _committed(self.folder / NEXT, state, private=True)
            _lay_out(target, raw, self._identity_files(also_from), waiting)
            gone = self._replaced(state) - here.keys()
            for place, names in ((target, gone), (target / NEXT, gone | set(state.key_ids))):
                files = _key_files(place, private=False)
                for name in names & files.keys():
                    _destroy(files[name].path)
            self._note_export()
        return target

    def _note_export(self) -> None:
        note = {"format": _EXPORT_FORMAT, "records": sorted(self._to_export())}
        _write_file(self.folder / EXPORTED, encoding.canonical(note) + b"\n")

    def _to_export(self) -> set[str]:
        """The records without which an owner cannot end the keys of a lost computer."""
        return {digest(self.state.current), *(digest(key.delegation) for key in self._usable())}

    def _is_exported(self) -> bool:
        try:
            note = encoding.parse(_read_file(self.folder / EXPORTED, encoding.MAX_MESSAGE_BYTES, private=True))
            return note["format"] == _EXPORT_FORMAT and self._to_export() <= set(note["records"])
        except (FileNotFoundError, KeysError, Refused, KeyError, TypeError):
            return False

    def change_passphrase(self, passphrase: Passphrase, new: Passphrase) -> list[str]:
        """Encrypt every key file here again that `passphrase` opens. Returns their names.

        Do it again after a crash: it goes on with the files that are left. Old copies, for
        example in a backup, still open with the old passphrase.
        """
        phrase, fresh, opened = _phrase(passphrase), _phrase(new, new=True), []
        with self._alone():
            for file in (*_key_files(self.folder).values(), *_key_files(self.folder / NEXT).values()):
                try:
                    opened.append((file, file.unlock(phrase)))
                except WrongPassphrase:
                    continue
            if not opened:
                raise WrongPassphrase(f"The passphrase opens no key in {self.folder}.", "Try it again.")
            for file, pair in opened:
                save_key(file.path, pair, fresh, key_set=file.key_set, cost=self._cost)
        return [file.path.name for file, _ in opened]

    def problems(self) -> list[str]:
        """What the owner should do about these keys, in plain sentences."""
        state, at, keys = self.state, self.clock.now(), self.working_keys
        here, waiting = _key_files(self.folder), _key_files(self.folder / NEXT)
        old, current = self._replaced(state), set(state.key_ids)
        found = []
        if state.ended_by is not None:
            found.append("The identity has newer keys of a suite that is not implemented here. Update the package.")
        if waiting.keys() - old - current:
            found.append(f"The next identity keys are on the same disk as the present ones. Move {self.folder / NEXT} "
                         "to offline storage.")
        if old & here.keys():
            found.append("Replaced identity keys are still here. Publish the new records, then use destroy_old_keys.")
        if current & here.keys() and not self._is_exported():
            found.append("No export has the newest records. If this computer is lost, you cannot end its keys. Use "
                         "export, and keep the copy somewhere else.")
        for key in keys:
            renewed = any(other.refusal is None and other.ends > key.ends and set(key.purposes) <= set(other.purposes)
                          for other in keys)
            if key.refusal is None and key.ends - at <= _WARNED_BEFORE_END and not renewed:
                found.append(f"The working key {key.key_id} ends at {format_time(key.ends)}. Make a new one.")
        for name in sorted(here.keys() - old - current - {key.key_id for key in keys}):
            found.append(f"{here[name].path.name} belongs to no record here. The records can be older than the key, so "
                         "do not delete it.")
        return found

    # Changing

    def _now(self) -> str:
        return format_time(self.clock.now())

    @contextmanager
    def _alone(self) -> Iterator[None]:
        """Let nobody else change the folder meanwhile. Two changes at once could fork the identity."""
        handle = os.open(self.folder / LOCK, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                if os.name == "nt":  # pragma: no cover
                    msvcrt.locking(handle, msvcrt.LK_NBLCK, 1)
                else:
                    fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise KeysInUse(f"Somebody else is changing the keys in {self.folder}.", "Try again.") from None
            yield
        finally:
            os.close(handle)

    def _path_of(self, role: str, name: str, folder: Path | None = None) -> Path:
        return (folder or self.folder) / f"{role}-{name}.key"

    def _write_key(self, role: str, pair: KeyPair, phrase: bytes, made: list[Path], key_set: Record | None = None,
                   folder: Path | None = None) -> None:
        path = self._path_of(role, key_object(pair)["key_id"], folder)
        if not path.exists():  # A crash can leave a file of the same key. It never hurts, and it can be the only one.
            made.append(path)
        save_key(path, pair, phrase, key_set=key_set, cost=self._cost)

    def _write_next(self, plan: KeyPlan, folder: Path, phrase: bytes, made: list[Path]) -> Record:
        """Make the keys for the change after this one, and return the commitment to them."""
        pairs, key_set = _generate(plan)
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        for pair in pairs:
            self._write_key("next", pair, phrase, made, key_set, folder)
        return {"keys_digest": digest(key_set), "threshold": plan.threshold}

    def _store(self, evidence: Evidence, made: list[Path] | None = None) -> None:
        """Check new records as every receiver does, and then make them count here.

        `made` are the key files that belong to them. They stay from the moment when the
        records can name them, whatever goes wrong after it.
        """
        path = self.folder / RECORDS
        known = gather(evidence, self.known() if path.exists() else Known())
        state = known.state(self.identity)
        if state.fork is not None:
            raise Contradiction("IDENTITY_FORKED", "Somebody else has changed the keys of this identity as well",
                                state.fork)
        old = self._long_ended(known)
        body = Evidence(_all_records(known, self.identity).identity_records,
                        [item for item in known.delegations if item["delegation_id"] not in old],
                        [item for item in known.revocations if not old.issuperset(item["delegation_ids"])]).body()
        raw = encoding.canonical({"format": _FOLDER_FORMAT, **body}) + b"\n"
        if len(raw) > encoding.MAX_MESSAGE_BYTES:
            raise KeysError("The records of this identity no longer fit into one message.",
                            "Remove the files of old working keys with destroy_old_keys.")
        fresh = _write_aside(path, raw)
        if made is not None:
            made.clear()
        _put_in_place(fresh, path)

    def _long_ended(self, known: Known) -> set[str]:
        """Delegations that no partner can need any more, and whose keys are not here."""
        over, here = self.clock.now() - _KEPT_AFTER_END, _key_files(self.folder)
        return {item["delegation_id"] for item in known.delegations
                if parse_time(item["expires_at"]) < over and item["key"]["key_id"] not in here}
