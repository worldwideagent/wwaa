"""Local liboqs private operations. Run separately from network clients and UI.

The signer accepts only processes of its own user. It cannot tell a model or a
tool from the owner's client when they run as the same user. Run model and tool
code as another user, or in a container without the socket, and keep the broker
and the signer together under one user. The signer does not check that a broker
approved an action. It checks the kind of the object, and the owner's limits.

- `offline` holds the root key. It signs three kinds of grant, shows each one on
  its own terminal and waits for the owner.
- `user` holds the operational keys. `policy.json` in the key directory names
  the kinds of object it may sign and the spending limits. A directory without
  that file still signs any bytes. That is deprecated.
- `service` holds a node key and signs four fixed purposes.

After a rotation the earlier generation stays readable, so that messages sealed
to it can still be opened. `wwaa-signer retire` erases one on purpose.
"""

import argparse
import contextlib
import fcntl
import getpass
import os
import re
import resource
import signal
import socket
import sqlite3
import stat
import sys
import termios
import time
from pathlib import Path
from secrets import compare_digest

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import crypto
from .canonical import b64, canonical_bytes, digest, shake, strict_loads, unb64
from .identity import NODE_ACTIONS, RIGHTS
from .signer_client import MAX_MESSAGE, check_peer, receive, send, socket_path
from .spec_network import COST, DELEGATION, REQUEST

MODES = {"service": ("128f",), "offline": ("128s",), "user": ("128f", "kem")}
SERVICE_PURPOSES = frozenset(NODE_ACTIONS)


class Refused(PermissionError):
    """A refusal whose text names no peer input, so the owner's terminal may show it."""


# --- Grants that the root key may sign -------------------------------------

DAY = 86400
GRANTS = {
    "COMPUTE_DELEGATION": frozenset(
        """purpose root_pk root_fp delegate_pk issued_at expires_at budget_micro_knc
        bond_micro_knc audience actions""".split()
    ),
    "REG0_CERTIFICATE": frozenset(
        """root_pk_128s_b64 receipt_cid delegation_seq delegate_pk_128f_b64
        kem_pk_640_b64 allowed_actions rights issued_at expires_at
        active_policy_epoch revoked""".split()
    ),
    "REG0_PROBE": frozenset(
        """root_pk_128s_b64 delegate_pk_128f_b64 allowed_actions rights issued_at
        expires_at active_policy_epoch""".split()
    ),
}
MAX_LIFETIME = {
    "COMPUTE_DELEGATION": 365 * DAY,
    "REG0_CERTIFICATE": 365 * DAY,
    "REG0_PROBE": DAY,
}
GRANT_CEILING = 1_000_000_000  # 1,000 KNC, for a budget and for a bond


def key_label(pk: bytes) -> str:
    """A short name for a public key, for people to compare on two screens."""
    return shake("WWAA-SIGNER-KEY-LABEL", pk).hex()[:16]


def _canonical_object(message):
    try:
        obj = strict_loads(message)
        if isinstance(obj, dict) and canonical_bytes(obj) == message:
            return obj
    except ValueError:
        pass
    raise Refused("the bytes are not one canonical JSON object")


def _require(condition, reason):
    if not condition:
        raise Refused(reason)


def check_grant(obj, root_pk, *, now, ceiling=GRANT_CEILING):
    """Return the kind of one unsigned grant, or refuse it."""
    kind = next((name for name, keys in GRANTS.items() if set(obj) == keys), None)
    _require(kind, "the root key signs only compute grants, member certificates and probes")
    compute = kind == "COMPUTE_DELEGATION"
    issued, expires = obj["issued_at"], obj["expires_at"]
    actions = obj["actions" if compute else "allowed_actions"]
    delegate = unb64(obj["delegate_pk" if compute else "delegate_pk_128f_b64"], 32)
    _require(
        unb64(obj["root_pk" if compute else "root_pk_128s_b64"], 32) == root_pk,
        "the grant names another root key",
    )
    _require(delegate != root_pk, "the grant delegates to the root key itself")
    _require(
        type(issued) is int and type(expires) is int and 0 < expires - issued <= MAX_LIFETIME[kind],
        f"a {kind} lasts at most {MAX_LIFETIME[kind] // DAY} days",
    )
    _require(issued <= now + 300 and now < expires, "the grant is not valid now")
    _require(
        isinstance(actions, list)
        and 0 < len(actions) <= 8
        and all(isinstance(a, str) and re.fullmatch("[A-Za-z_]{1,64}", a) for a in actions),
        "the grant has no readable list of actions",
    )
    if compute:
        amounts = obj["budget_micro_knc"], obj["bond_micro_knc"]
        audience = obj["audience"]
        where = audience.get("origin") if isinstance(audience, dict) else audience
        _require(isinstance(where, str) and len(where) <= 256, "the grant names no node")
        _require(obj["purpose"] == DELEGATION, "unknown compute grant profile")
        _require(
            all(type(n) is int and 0 <= n <= ceiling for n in amounts),
            f"the budget or bond is above the ceiling of {ceiling} micro-KNC. The owner "
            "can raise it with --max-grant-micro-knc",
        )
    else:
        _require(obj["rights"] == RIGHTS, "the grant changes the usage rights")
        _require(
            type(obj.get("delegation_seq", 0)) is int
            and type(obj.get("revoked", False)) is bool,
            "the certificate has no valid sequence or revocation field",
        )
    return kind


def describe_grant(kind, obj):
    """Plain lines for the owner's terminal. Peer text is escaped."""
    compute = kind == "COMPUTE_DELEGATION"
    lines = [
        f"Grant      {kind}",
        "Key        " + key_label(unb64(obj["delegate_pk" if compute else "delegate_pk_128f_b64"])),
        "Actions    " + ", ".join(obj["actions" if compute else "allowed_actions"]),
        "Expires    " + time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(obj["expires_at"])),
    ]
    if compute:
        audience = obj["audience"]
        where = audience.get("origin") if isinstance(audience, dict) else audience
        lines += [
            "Node       " + ascii(where),
            f"Budget     {obj['budget_micro_knc'] / 1e6:,.6f} KNC",
            f"Bond       {obj['bond_micro_knc'] / 1e6:,.6f} KNC for each assignment",
        ]
    if kind == "REG0_CERTIFICATE":
        kem = unb64(obj["kem_pk_640_b64"], crypto.PUBLIC_BYTES["kem"])
        lines += [
            f"Encryption {key_label(kem)}",
            f"Sequence   {obj['delegation_seq']}",
            "Effect     " + ("REVOKES the delegation" if obj["revoked"] else "delegates"),
        ]
    return lines


def signed_grant(kind, obj, signature: bytes):
    """The published shape of a grant with its signature."""
    if kind == "COMPUTE_DELEGATION":
        return {"claims": obj, "signature": b64(signature)}
    return {**obj, "signature_128s_b64": b64(signature)}


# --- Objects that an operational key may sign ------------------------------

_GOVERNED = """purpose root_pk_fingerprint delegate_pk_128f_b64 delegation_seq issued_at
    nonce"""
_ACTIONS = {
    "COMPUTE_REQUEST": "purpose delegation_cid action timestamp nonce payload",
    "REG0_CHALLENGE_REQUEST": "delegation_probe kem_pk_b64",
    "REG0_SUBMISSION": """active_challenge_id challenge_id delegate_pk_128f_b64
        exploit_trace transition_patch submission_cid kem_proof_b64""",
    "REG0_DELEGATION": "certificate",
    "SALON_MESSAGE": """audience author_pk_fingerprint ciphertext_cid created_epoch lane
        roster_seq shard_count message_cid envelope_cid shard_index
        delegate_pk_128f_b64 delegation_seq recipient_kem_capsules aead_nonce_b64
        aead_ciphertext_b64""",
    "BOND_CLAIM": _GOVERNED + " hold_id invariant_spec counterexample_trace",
    "BOND_CONCEDE": _GOVERNED
    + " hold_id winning_envelope_cid claimant_root_pk_fingerprint",
    "PROCEDURE_RATIFY": _GOVERNED
    + """ procedure_manifest procedure_cid author_procedure_sig_128f_b64
        peer_endorsements custodian_delegate_pk_128f_b64""",
    "WORKER_HANDOFF": "state target",
}
ACTIONS = {name: frozenset(fields.split()) for name, fields in _ACTIONS.items()}
_OPTIONAL = {"SALON_MESSAGE": {"bond_commitment", "delegation_cert"}}
_PURPOSES = {
    "COMPUTE_REQUEST": REQUEST,
    **{name: name for name in ("BOND_CLAIM", "BOND_CONCEDE", "PROCEDURE_RATIFY")},
}
_COMMERCE = {
    b"WWAP-COMMERCE-CLOSE/1.0/COMMAND\0": "COMMERCE_COMMAND",
    b"WWAP-COMMERCE-CLOSE/1.0\0": "COMMERCE_RECEIPT",
}
_PROCEDURE = frozenset(
    """draft_id author_root_pk_fingerprint author_delegate_pk_128f_b64 title section_ref
    cited_pages keywords upstream_procedure_ids normative_markdown""".split()
)
_COMPUTE_ACTIONS = ("lease", "commit", "reveal", "fund")
# Operations with their own request shape. The policy lists them like any object.
OPERATIONS = ("OPEN_CAPSULE", "ANSWER_CHALLENGE", "SIGN_PROCEDURE")
OPT_IN = ("WORKER_HANDOFF", "COMMERCE_COMMAND", "COMMERCE_RECEIPT", "RAW")


def classify(message: bytes) -> tuple[str, dict, int]:
    """Return the kind, the object and what it spends in micro-KNC."""
    for prefix, kind in _COMMERCE.items():
        if message.startswith(prefix):
            return kind, _canonical_object(message[len(prefix) :]), 0
    obj = _canonical_object(message)
    for kind, keys in ACTIONS.items():
        if keys <= set(obj) <= keys | _OPTIONAL.get(kind, set()) and (
            kind not in _PURPOSES or obj["purpose"] == _PURPOSES[kind]
        ):
            return kind, obj, _spend(kind, obj)
    raise Refused("the bytes are no object that this signer knows")


def _spend(kind, obj):
    if kind == "COMPUTE_REQUEST":
        # An unknown action may cost something that this signer cannot count.
        _require(obj["action"] in _COMPUTE_ACTIONS, "unknown compute action")
        return COST if obj["action"] == "fund" else 0
    if kind == "SALON_MESSAGE" and "bond_commitment" in obj:
        bond = obj["bond_commitment"]
        stake = bond.get("bond_stake_micro_knc") if isinstance(bond, dict) else None
        _require(type(stake) is int and stake > 0, "the bond has no valid stake")
        return stake
    return 0


# --- The owner's policy for the operational key ----------------------------

POLICY_FORMAT = "WWAA-SIGNER-POLICY/1"
DEFAULT_POLICY = {
    "format": POLICY_FORMAT,
    "allow": [name for name in (*ACTIONS, *OPERATIONS) if name not in OPT_IN],
    "max_spend_per_action_micro_knc": 100_000_000,
    "max_spend_total_micro_knc": 1_000_000_000,
}


def _load_policy(folder):
    try:
        policy = strict_loads(_read_private(folder / "policy.json", 65536))
    except FileNotFoundError:
        return None
    limits = ("max_spend_per_action_micro_knc", "max_spend_total_micro_knc")
    if (
        not isinstance(policy, dict)
        or set(policy) != set(DEFAULT_POLICY)
        or policy["format"] != POLICY_FORMAT
        or not isinstance(policy["allow"], list)
        or not all(isinstance(name, str) for name in policy["allow"])
        or not set(policy["allow"]) <= {*ACTIONS, *OPERATIONS, *OPT_IN}
        or not all(type(policy[name]) is int and policy[name] >= 0 for name in limits)
    ):
        raise ValueError(f"{folder / 'policy.json'} is not a valid {POLICY_FORMAT} file")
    return policy


def write_default_policy(key_dir):
    path = _private_dir(key_dir) / "policy.json"
    _write_new(path, canonical_bytes(DEFAULT_POLICY) + b"\n")
    _sync_dir(path.parent)
    return path


def _reserve_spend(folder, policy, message, amount):
    """Record the spend before the signature exists. Nothing gives it back.

    The same bytes count once, so a retry after a lost reply stays possible.
    Raise the total in policy.json when the owner wants to go on.
    """
    _require(
        amount <= policy["max_spend_per_action_micro_knc"],
        "the action is above max_spend_per_action_micro_knc in policy.json. To allow "
        "it, raise that limit and restart the signer",
    )
    path = folder / "spending.sqlite"
    with contextlib.suppress(FileExistsError):
        _write_new(path, b"")
    with contextlib.closing(sqlite3.connect(path, timeout=5, isolation_level=None)) as db:
        db.execute("PRAGMA synchronous=EXTRA")
        db.execute("PRAGMA fullfsync=ON")
        if db.execute("PRAGMA synchronous").fetchone() != (3,):
            raise RuntimeError("SQLite cannot store the spending record durably")
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "CREATE TABLE IF NOT EXISTS spend("
            "message TEXT PRIMARY KEY, amount INTEGER NOT NULL, at INTEGER NOT NULL)"
        )
        cid = shake("WWAA-SIGNER-SPEND", message).hex()
        if not db.execute("SELECT 1 FROM spend WHERE message=?", (cid,)).fetchone():
            used = db.execute("SELECT COALESCE(SUM(amount),0) FROM spend").fetchone()[0]
            _require(
                used + amount <= policy["max_spend_total_micro_knc"],
                "the total is above max_spend_total_micro_knc in policy.json. To go on, "
                "raise that limit and restart the signer",
            )
            db.execute("INSERT INTO spend VALUES(?,?,?)", (cid, amount, int(time.time())))
        db.execute("COMMIT")


# --- Private files ----------------------------------------------------------


def _private_dir(path, *, create=False):
    directory = Path(path).expanduser()
    if create:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    meta = directory.lstat()
    if (
        not stat.S_ISDIR(meta.st_mode)
        or meta.st_uid != os.geteuid()
        or stat.S_IMODE(meta.st_mode) != 0o700
    ):
        raise PermissionError("Expected a private 0700 directory owned by this user")
    return directory


def _write_new(path, value):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "wb") as out:
        out.write(value)
        out.flush()
        os.fsync(out.fileno())


def init_keys(key_dir, mode="user", *, passphrase=None) -> dict[str, bytes]:
    """Create once. User provisioning includes a root used only by offline mode.

    A passphrase encrypts the root key file. The operational keys stay readable
    by this user, because their signer starts without a person.
    """
    kinds = ("128s", *MODES["user"]) if mode == "user" else MODES[mode]
    folder = _private_dir(key_dir, create=True)
    if any(folder.iterdir()):
        raise FileExistsError("Refusing to initialize a nonempty signer directory")
    return _generate_pairs(folder, kinds, passphrase)


def _generate_pairs(folder, kinds, passphrase=None):
    public = {}
    for kind in kinds:
        pk, sk = crypto.generate_keypair(kind)
        if kind == "128s" and passphrase:
            sk = seal_root_key(sk, passphrase)
        _write_new(folder / f"{kind}.key", sk)
        _write_new(folder / f"{kind}.pub", pk)
        del sk
        public[kind] = pk
    return public


ROOT_FILE = "WWAA-ROOT-KEY-FILE/1"
_SCRYPT = {"n": 2**17, "r": 8, "p": 1}


def _root_cipher(passphrase, header):
    key = Scrypt(salt=unb64(header["salt"], 16), length=32, **_SCRYPT).derive(passphrase)
    return ChaCha20Poly1305(key)


def seal_root_key(secret: bytes, passphrase: bytes) -> bytes:
    header = {"format": ROOT_FILE, "kdf": {"name": "scrypt", **_SCRYPT}}
    header |= {"salt": b64(os.urandom(16)), "nonce": b64(os.urandom(12))}
    sealed = _root_cipher(passphrase, header).encrypt(
        unb64(header["nonce"], 12), secret, canonical_bytes(header)
    )
    return canonical_bytes({**header, "ciphertext": b64(sealed)})


def open_root_key(data: bytes, passphrase: bytes) -> bytes:
    header = strict_loads(data)
    if (
        not isinstance(header, dict)
        or set(header) != {"format", "kdf", "salt", "nonce", "ciphertext"}
        or header["format"] != ROOT_FILE
        or header["kdf"] != {"name": "scrypt", **_SCRYPT}
    ):
        raise ValueError(f"The root key file is not a valid {ROOT_FILE} file")
    sealed = unb64(header.pop("ciphertext"))
    try:
        return _root_cipher(passphrase, header).decrypt(
            unb64(header["nonce"], 12), sealed, canonical_bytes(header)
        )
    except InvalidTag:
        raise PermissionError("Wrong passphrase for the root key") from None


def _read_root(path, passphrase):
    """Read either file form. `passphrase` is bytes, or a function that asks for it."""
    data = _read_private(path, 4096)
    if len(data) == crypto.SECRET_BYTES["128s"]:
        return data
    phrase = passphrase() if callable(passphrase) else passphrase
    if not phrase:
        raise PermissionError("The root key is encrypted. Its passphrase is required")
    return open_root_key(data, phrase)


def protect_root(key_dir, passphrase: bytes):
    """Encrypt an existing unencrypted root key file in place."""
    folder = _private_dir(key_dir)
    path, fresh = folder / "128s.key", folder / "128s.key.new"
    # Two of these commands would write over each other's copy.
    with _exclusive(path, "Another command is encrypting the root key", flags=os.O_RDONLY):
        secret = _read_private(path, 4096)
        if len(secret) != crypto.SECRET_BYTES["128s"]:
            raise ValueError("The root key is already encrypted")
        fresh.unlink(missing_ok=True)
        _write_new(fresh, seal_root_key(secret, passphrase))
        # Replace the only copy after the new file has been read back and opened.
        if open_root_key(_read_private(fresh, 4096), passphrase) != secret:
            raise RuntimeError("The encrypted copy does not match. The key is unchanged")
        os.replace(fresh, path)
        _sync_dir(folder)


def _read_private(path, limit):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as key:
        meta = os.fstat(key.fileno())
        if (
            not stat.S_ISREG(meta.st_mode)
            or meta.st_uid != os.geteuid()
            or meta.st_nlink != 1
            or stat.S_IMODE(meta.st_mode) != 0o600
        ):
            raise PermissionError("Signer keys must be private 0600 files")
        data = key.read(limit + 1)
        if len(data) > limit:
            raise ValueError("Private file is too large")
        return data


def _read_key(path, size):
    data = _read_private(path, size)
    if len(data) != size:
        raise ValueError("Wrong key size")
    return data


ORIGINAL = bytes(16)


def _sync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def verify_rotation(cert, public, root, *, now):
    """Return the sequence of a root-signed grant for exactly these new keys.

    A member certificate binds both keys and has a sequence. A compute grant
    binds the signing key only and has none.
    """
    _require(root is not None, "this directory has no 128s.pub to verify the certificate")
    _require(isinstance(cert, dict), "the rotation certificate is not an object")
    if set(cert) == {"claims", "signature"}:
        body, signature = cert["claims"], cert["signature"]
        kinds, names = ("COMPUTE_DELEGATION",), {"delegate_pk": "128f"}
    else:
        body = {k: v for k, v in cert.items() if k != "signature_128s_b64"}
        signature = cert.get("signature_128s_b64")
        kinds = ("REG0_CERTIFICATE",)
        names = {"delegate_pk_128f_b64": "128f", "kem_pk_640_b64": "kem"}
    _require(
        isinstance(body, dict) and any(set(body) == GRANTS[kind] for kind in kinds),
        "the rotation certificate has unexpected fields",
    )
    root_name = "root_pk" if "root_pk" in body else "root_pk_128s_b64"
    _require(
        body[root_name] == b64(root)
        and all(body[name] == b64(public[kind]) for name, kind in names.items()),
        "the rotation certificate is for other keys",
    )
    _require(body.get("revoked", False) is False, "the rotation certificate is revoked")
    _require(
        type(body["issued_at"]) is int
        and type(body["expires_at"]) is int
        and body["issued_at"] <= now + 300
        and now < body["expires_at"],
        "the rotation certificate is not valid now",
    )
    _require(
        crypto.verify("128s", root, canonical_bytes(body), unb64(signature, 7856)),
        "the rotation certificate has no valid root signature",
    )
    return body.get("delegation_seq")


class KeyStore:
    """The keys of one role, and every rule for using them.

    `approve(lines, label)` shows one grant to the owner and returns True to sign
    it. Offline mode refuses every grant without it. `generation` loads one other
    generation of a user directory instead of the active one.
    """

    def __init__(
        self,
        key_dir,
        mode="user",
        *,
        passphrase=None,
        approve=None,
        ceiling=GRANT_CEILING,
        generation=None,
    ):
        folder = _private_dir(key_dir)
        kinds = MODES[mode]
        if mode == "service" and {p.name for p in folder.iterdir()} != {
            "128f.key",
            "128f.pub",
        }:
            raise PermissionError(
                "A service signer directory must contain only its delegated pair"
            )
        self.mode = mode
        self.folder = folder
        self.active = self.pending = ORIGINAL
        self.policy = _load_policy(folder) if mode == "user" else None
        self.approve, self.ceiling, self.issued = approve, ceiling, 0
        self._retired = {}
        # A generation opened beside the active one, for example a staged one.
        self._beside = generation is not None
        if mode == "user":
            try:
                state = _read_key(folder / "rotation.state", 32)
            except FileNotFoundError:
                pass
            else:
                self.active, self.pending = state[:16], state[16:]
            if generation is not None:
                self.active, self.pending = generation, ORIGINAL
            folder = self._generation(self.active)
        self.public = {}
        self._secret = {}
        for kind in kinds:
            self.public[kind] = _read_key(
                folder / f"{kind}.pub", crypto.PUBLIC_BYTES[kind]
            )
            path = folder / f"{kind}.key"
            self._secret[kind] = (
                _read_root(path, passphrase)
                if kind == "128s"
                else _read_key(path, crypto.SECRET_BYTES[kind])
            )
            if kind == "kem":
                ct, ss = crypto.encapsulate(self.public[kind])
                matched = compare_digest(ss, crypto.decapsulate(self._secret[kind], ct))
            else:
                # FIPS 205 raw secret keys end with PK.seed || PK.root.
                matched = compare_digest(self._secret[kind][32:], self.public[kind])
            if not matched:
                raise ValueError("Signer public and private keys do not match")
        # On a user machine the cold secret can be removed after delegation.
        if mode == "user":
            root = self._root_pin(self.folder)
            if folder != self.folder and self._root_pin(folder) != root:
                raise ValueError("Active generation differs from the pinned root")
            if root is not None:
                self.public["128s"] = root

    @staticmethod
    def _root_pin(folder):
        try:
            return _read_key(folder / "128s.pub", crypto.PUBLIC_BYTES["128s"])
        except FileNotFoundError:
            if (folder / "128s.key").exists():
                raise ValueError("Missing public root pin") from None
            return None

    def _generation(self, token):
        if token == ORIGINAL:
            return self.folder
        return _private_dir(self.folder / ("hot-" + token.hex()))

    def _record_rotation(self, active, pending, *, staged=None):
        temp = self.folder / (".rotation-" + os.urandom(16).hex())
        _write_new(temp, active + pending)
        os.replace(temp, self.folder / "rotation.state")
        self.active, self.pending = active, pending
        if staged is not None:
            self.public, self._secret = staged.public, staged._secret
        _sync_dir(self.folder)

    def _stage(self):
        if self.pending == ORIGINAL:
            candidate = os.urandom(16)
            if candidate == ORIGINAL:
                raise RuntimeError("Reserved generation identifier")
            target = self.folder / ("hot-" + candidate.hex())
            target.mkdir(mode=0o700)
            _generate_pairs(target, MODES["user"])
            if "128s" in self.public:
                _write_new(target / "128s.pub", self.public["128s"])
            _sync_dir(target)
            self._record_rotation(self.active, candidate)
        return b64(self.pending)

    def _open_generation(self, token):
        other = KeyStore(self.folder, "user", generation=token)
        if other.public.get("128s") != self.public.get("128s"):
            raise ValueError("Staged generation differs from the pinned root")
        other.policy = self.policy
        return other

    def _staged_request(self, request):
        candidate = unb64(request["candidate"], 16)
        if candidate == ORIGINAL:
            raise PermissionError("Reserved generation")
        op = request.get("op")
        commit = op == "COMMIT_ROTATION" and set(request) in (
            {"candidate", "op"},
            {"candidate", "op", "certificate"},
        )
        if commit and candidate == self.active:
            return True  # Acknowledgement lost after the atomic update.
        if candidate != self.pending:
            raise PermissionError("Stale key rotation")
        staged = self._open_generation(candidate)
        if commit:
            return self._commit(candidate, staged, request.get("certificate"))
        if op not in ("PUBLIC_KEYS", "SIGN_128F"):
            raise PermissionError("Unavailable for staged keys")
        return staged.dispatch(
            {key: value for key, value in request.items() if key != "candidate"}
        )

    def _note_certificate(self, message):
        """Keep the root-signed certificate that these keys present to the node.

        A later commit needs it. Seeing it here also covers a client that
        stopped after the node accepted the certificate.
        """
        if not message.startswith(b'{"certificate":'):
            return
        cert = _canonical_object(message)["certificate"]
        try:
            self._verify_certificate(cert)
        except (ValueError, TypeError, PermissionError):
            return
        try:
            self._store_certificate(cert)
        except (OSError, ValueError):
            # Without the record staged keys could be known to the node and yet never
            # become active. So do not sign the request that presents them.
            if self._beside:
                raise

    def _verify_certificate(self, cert):
        return verify_rotation(
            cert, self.public, self.public.get("128s"), now=int(time.time())
        )

    def _store_certificate(self, cert):
        """Verify a certificate and keep it, unless a newer one is on record."""
        sequence = self._verify_certificate(cert)
        if (sequence or 0) < (self._sequence() or 0):
            return
        folder = self._generation(self.active)
        temp = folder / (".certificate-" + os.urandom(16).hex())
        _write_new(temp, canonical_bytes(cert))
        os.replace(temp, folder / "certificate.json")
        _sync_dir(folder)

    def _certificate(self):
        path = self._generation(self.active) / "certificate.json"
        try:
            return strict_loads(_read_private(path, 65536))
        except FileNotFoundError:
            return None

    def _sequence(self):
        """The delegation sequence on record for these keys, or None."""
        return (self._certificate() or {}).get("delegation_seq")

    def _commit(self, candidate, staged, cert):
        if cert is not None:
            staged._store_certificate(cert)
        elif (known := staged._certificate()) is not None:
            staged._verify_certificate(known)
        elif self.policy is not None:
            raise Refused("the root key has not signed a certificate for the new keys")
        else:
            _say(
                "Warning: switched keys without a root-signed certificate. "
                "A directory with policy.json refuses this, and the next release will."
            )
        self._record_rotation(candidate, ORIGINAL, staged=staged)
        return True

    def _rollback(self, request, *, by_owner=False):
        """Return to an earlier generation under a newer root-signed certificate.

        Earlier certificates are public. Without a record of the active one, only
        the owner can tell which is newer.
        """
        target = unb64(request["generation"], 16)
        if target == self.active:
            return True
        # ORIGINAL as the pending token means that nothing is staged.
        _require(
            target == ORIGINAL or target != self.pending,
            "a staged generation needs a commit",
        )
        other = self._open_generation(target)
        sequence = other._verify_certificate(request["certificate"])
        _require(sequence is not None, "a rollback needs a member certificate")
        current = self._sequence()
        _require(
            by_owner or current is not None,
            "the certificate of the active keys is not on record. Stop the signer and "
            "run `wwaa-signer rollback`",
        )
        _require(
            current is None or sequence > current,
            "the certificate is older than the one of the active keys",
        )
        other._store_certificate(request["certificate"])
        self._record_rotation(target, self.pending, staged=other)
        return True

    def _kem_secrets(self):
        """Active first, then staged, then retired generations, newest first."""
        yield self.active, self._secret["kem"]
        rows = []
        for token in list_generations(self.folder):
            if token == self.active:
                continue
            path = self._generation(token) / "kem.key"
            try:
                rows.append((token == self.pending, path.lstat().st_mtime_ns, token, path))
            except FileNotFoundError:
                continue  # Erased on purpose, or never completed.
        for _, _, token, path in sorted(rows, reverse=True):
            if token not in self._retired:
                try:
                    self._retired[token] = _read_key(path, crypto.SECRET_BYTES["kem"])
                except ValueError:
                    continue  # Staging stopped before this key was complete.
            yield token, self._retired[token]

    def _open_capsule(self, request):
        """Decapsulate one salon capsule, and only if its wrapped seed verifies.

        FrodoKEM returns a wrong secret without an error, so the authentication
        tag is what tells which generation the sender used. Returns None if no
        generation opens the capsule.
        """
        capsule = request["capsule"]
        recipient = capsule["recipient_pk_fingerprint"]
        ct = unb64(capsule["kem_ciphertext_b64"], crypto.CIPHERTEXT_BYTES)
        nonce = unb64(capsule["wrap_nonce_b64"], 12)
        wrapped = unb64(capsule["wrapped_seed_b64"], 48)
        binding = canonical_bytes(
            {
                "message_cid": request["message_cid"],
                "recipient_pk_fingerprint": recipient,
            }
        )
        for token, secret in self._kem_secrets():
            shared = crypto.decapsulate(secret, ct)
            key = shake("WWAA-REG0-WRAP", shared + bytes.fromhex(recipient))
            try:
                ChaCha20Poly1305(key).decrypt(nonce, wrapped, binding)
            except InvalidTag:
                continue
            return {"generation": b64(token), "shared_secret": b64(shared)}
        return None

    def _answer_challenge(self, request):
        """Prove possession of the KEM key. The shared secret stays here."""
        ct = unb64(request["ciphertext"], crypto.CIPHERTEXT_BYTES)
        secret = crypto.decapsulate(self._secret["kem"], ct)
        nonce = shake("WWAA-REG0-CHALLENGE-v5.3", secret + request["challenge_id"].encode())
        cid = request["submission_cid"]
        _require(
            isinstance(cid, str) and re.fullmatch("[0-9a-f]{64}", cid),
            "the submission digest is not 64 hex digits",
        )
        return b64(shake("WWAA-REG0-PROOF", nonce + bytes.fromhex(cid)))

    def _sign_procedure(self, request):
        manifest, endorse = request["manifest"], request["endorse"]
        _require(
            isinstance(manifest, dict)
            and set(manifest) == _PROCEDURE
            and type(endorse) is bool,
            "the request is not a procedure manifest",
        )
        tag = b"WWAA-PROC-ENDORSE-v5.3\0" if endorse else b"WWAA-PROC-AUTHOR-v5.3\0"
        cid = bytes.fromhex(digest("WWAA-PROCEDURE-v5.3", manifest))
        return b64(crypto.sign("128f", self._secret["128f"], tag + cid))

    def _allow(self, kind):
        """Without a policy file every kind passes, as in earlier releases."""
        if self.policy is not None and kind not in self.policy["allow"]:
            raise Refused(
                f"policy.json does not allow {kind}. To allow it, add the name to "
                '"allow" and restart the signer'
            )

    def _check_operational(self, message):
        """Known spending counts against the limits even where raw bytes are allowed."""
        if self.policy is None:
            return
        try:
            kind, _, amount = classify(message)
        except Refused:
            if "RAW" in self.policy["allow"]:
                return
            raise
        if "RAW" not in self.policy["allow"]:
            self._allow(kind)
        if amount:
            _reserve_spend(self.folder, self.policy, message, amount)

    def _sign_grant(self, message):
        obj = _canonical_object(message)
        kind = check_grant(
            obj, self.public["128s"], now=int(time.time()), ceiling=self.ceiling
        )
        delegate = unb64(
            obj["delegate_pk" if kind == "COMPUTE_DELEGATION" else "delegate_pk_128f_b64"]
        )
        label = key_label(delegate)
        lines = describe_grant(kind, obj)
        if not self._holds({"128f": delegate}):
            origin = (
                f"WARNING: this key is NOT in {self.folder}. Continue only if you "
                "created it on another device and compared its label."
            )
        elif kind == "REG0_CERTIFICATE" and not self._holds(
            {"128f": delegate, "kem": unb64(obj["kem_pk_640_b64"])}
        ):
            origin = (
                f"WARNING: the encryption key is NOT in {self.folder}. Whoever holds it "
                "can read the messages sent to you. Refuse this grant."
            )
        else:
            origin = f"This is an operational key from {self.folder}."
        lines.append(origin)
        _require(
            self.approve is not None and self.approve(lines, label) is True,
            "the owner did not approve the grant",
        )
        signature = crypto.sign("128s", self._secret["128s"], message)
        self.issued += 1
        return b64(signature)

    def _holds(self, public):
        """True if one generation of this directory has all these public keys."""
        return any(
            all(_public_key(folder, kind) == key for kind, key in public.items())
            for folder in (self.folder, *self.folder.glob("hot-*"))
        )

    def dispatch(self, request):
        op, fields = request.get("op"), set(request)
        if self.mode == "user":
            if request == {"op": "STAGE_ROTATION"}:
                return self._stage()
            if op == "ROLLBACK_ROTATION" and fields == {"op", "generation", "certificate"}:
                return self._rollback(request)
            if "candidate" in request:
                return self._staged_request(request)
            if op == "OPEN_CAPSULE" and fields == {"op", "capsule", "message_cid"}:
                self._allow(op)
                return self._open_capsule(request)
            if op == "ANSWER_CHALLENGE" and fields == {
                "op",
                "ciphertext",
                "challenge_id",
                "submission_cid",
            }:
                self._allow(op)
                return self._answer_challenge(request)
            if op == "SIGN_PROCEDURE" and fields == {"op", "manifest", "endorse"}:
                self._allow(op)
                return self._sign_procedure(request)
            if op == "KEM_DECAPSULATE" and fields == {"op", "ciphertext"}:
                self._allow("RAW")
                ct = unb64(request["ciphertext"], crypto.CIPHERTEXT_BYTES)
                return b64(crypto.decapsulate(self._secret["kem"], ct))
        if op == "PUBLIC_KEYS" and fields == {"op"}:
            return {key: b64(value) for key, value in self.public.items()}
        if op in ("SIGN_128S", "SIGN_128F") and fields == {"op", "message"}:
            kind = op[-4:].lower()
            if kind not in self._secret:
                raise PermissionError("Signing key unavailable for this role")
            message = unb64(request["message"])
            if len(message) > MAX_MESSAGE:
                raise ValueError("Signing input too large")
            if self.mode == "offline":
                return self._sign_grant(message)
            if self.mode == "user":
                self._check_operational(message)
                self._note_certificate(message)
            if self.mode == "service":
                obj = strict_loads(message)
                if (
                    not isinstance(obj, dict)
                    or obj.get("purpose") not in SERVICE_PURPOSES
                    or canonical_bytes(obj) != message
                ):
                    raise PermissionError(
                        "Unapproved service purpose or noncanonical message"
                    )
            return b64(crypto.sign(kind, self._secret[kind], message))
        raise PermissionError("Unsupported signer request")


def _public_key(folder, kind):
    try:
        return _read_key(folder / f"{kind}.pub", crypto.PUBLIC_BYTES[kind])
    except (OSError, ValueError):
        return None


def list_generations(folder):
    """Every generation of a user key directory. ORIGINAL is the directory itself."""
    tokens = [ORIGINAL]
    for path in folder.glob("hot-*"):
        if re.fullmatch("hot-[0-9a-f]{32}", path.name):
            tokens.append(bytes.fromhex(path.name[4:]))
    return tokens


def retire_generation(key_dir, token):
    """Erase the secret operational keys of one superseded generation.

    Messages sealed to it can never be opened again. A file system or a disk may
    keep old blocks, so this is no guarantee against a forensic copy.
    """
    keys = KeyStore(key_dir, "user")
    if token in (keys.active, keys.pending) and not (
        token == ORIGINAL and keys.active != ORIGINAL
    ):
        raise PermissionError("Only a superseded generation can be erased")
    folder = keys._generation(token)
    for kind in MODES["user"]:
        path = folder / f"{kind}.key"
        try:
            size = path.lstat().st_size
            fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            continue
        with os.fdopen(fd, "wb") as key:
            key.write(bytes(size))
            key.flush()
            os.fsync(key.fileno())
        path.unlink()
    _sync_dir(folder)


def _say(text):
    print(text, file=sys.stderr, flush=True)


def handle(sock, keys):
    check_peer(sock)
    try:
        response = {"result": keys.dispatch(receive(sock))}
    except Exception as exc:  # One bad request must never stop the signer.
        # Never echo malformed inputs, cryptographic material, or internal errors.
        if isinstance(exc, Refused):
            _say(f"Refused: {exc}.")
        response = {"error": "REJECTED"}
    send(sock, response)


class SignerRunning(RuntimeError):
    """Another live signer owns the socket or the key directory."""


@contextlib.contextmanager
def _exclusive(target, reason, *, flags=0):
    fd = os.open(target, os.O_NOFOLLOW | os.O_CLOEXEC | flags, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SignerRunning(reason) from None
        yield
    finally:
        os.close(fd)


def _key_directory_lock(key_dir):
    # One generation writer. An offline root daemon may use the same directory.
    return _exclusive(
        _private_dir(key_dir),
        f"Another signer is using {key_dir}. Stop it first",
        flags=os.O_RDONLY | os.O_DIRECTORY,
    )


def serve(key_dir, path=None, mode="user", *, keep=True, **options):
    """Serve until a signal arrives. With keep=False stop after one root signature."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    crypto.ensure_available()
    lock = _key_directory_lock(key_dir) if mode == "user" else contextlib.nullcontext()
    with lock:
        _listen(KeyStore(key_dir, mode, **options), socket_path(path), keep=keep)


def _listen(keys, path, *, keep=True):
    _private_dir(path.parent, create=True)
    # The lock file stays. Removing it would let two starts hold different locks.
    lock = path.with_name(path.name + ".lock")
    running = f"A signer is already running at {path}"
    with (
        _exclusive(lock, running, flags=os.O_RDWR | os.O_CREAT),
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server,
    ):
        _remove_dead_socket(path, running)
        previous = os.umask(0o177)
        try:
            server.bind(os.fspath(path))
        finally:
            os.umask(previous)
        meta = path.lstat()
        try:
            path.chmod(0o600)
            server.listen(16)
            _announce(keys, path)
            while keep or not keys.issued:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(5)
                    issued = keys.issued
                    try:
                        handle(connection, keys)
                    except OSError:
                        if keys.issued != issued:
                            keys.issued = issued
                            _say(
                                "The program stopped waiting, so the signed grant was "
                                "dropped. Run its command again."
                            )
            _say("Signed one grant and stopped. Use --keep to sign more than one.")
        finally:
            if path.exists() and os.path.samestat(path.lstat(), meta):
                path.unlink()


def _remove_dead_socket(path, running):
    """Remove the socket that a killed signer left behind. Call this under the lock."""
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISSOCK(meta.st_mode) or meta.st_uid != os.geteuid():
        raise FileExistsError(f"{path} is not a signer socket of this user. Move it away")
    # A signer from an earlier release holds no lock, so ask the socket as well.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        probe.settimeout(5)
        try:
            probe.connect(os.fspath(path))
        except ConnectionRefusedError:
            path.unlink()
            return
    raise SignerRunning(running)


def _announce(keys, path):
    kind = "128s" if keys.mode == "offline" else "128f"
    name = "root key" if keys.mode == "offline" else "operational key"
    ready = f"Signer ready at {path}, mode {keys.mode}, {name} {key_label(keys.public[kind])}"
    if "kem" in keys.public:
        ready += f", encryption key {key_label(keys.public['kem'])}"
    _say(ready)
    if keys.mode == "user" and (keys.policy is None or "RAW" in keys.policy["allow"]):
        _say(
            "Warning: this signer signs any bytes for any process of your user. "
            "Run `wwaa-signer policy` to limit it. The next release needs a policy file."
        )


def _shutdown(_signum, _frame):
    raise SystemExit(0)


# --- Command line -------------------------------------------------------------


def ask_owner(lines, label):
    """Show one grant on the signer's own terminal and wait for the owner."""
    _say("\nA program asks the root key to sign this grant:")
    for line in lines:
        _say("  " + line)
    # Drop anything typed or pasted before the grant was on the screen.
    with contextlib.suppress(termios.error):
        termios.tcflush(sys.stdin, termios.TCIFLUSH)
    _say(f"To sign it, type the first 8 characters of the key ({label}). Enter refuses.")
    approved = sys.stdin.readline().strip().lower() == label[:8]
    _say("Approved. Signing." if approved else "Not signed.")
    return approved


def _approve_all(lines, _label):
    for line in lines:
        _say("  " + line)
    return True


def _ask_passphrase(prompt="Passphrase for the root key: "):
    if not sys.stdin.isatty():
        raise PermissionError(
            "This command asks for the passphrase of the root key. Run it in a terminal"
        )
    return getpass.getpass(prompt).encode()


def _new_passphrase():
    _say("Choose a passphrase for the root key. Without it the root identity is lost.")
    first = _ask_passphrase("New passphrase: ")
    if not first:
        raise ValueError("Empty passphrase. Use --no-passphrase to store the key unencrypted")
    if _ask_passphrase("Repeat it: ") != first:
        raise ValueError("The two passphrases differ. Nothing was written")
    return first


def _init(args):
    phrase = None
    if args.mode != "service" and not args.no_passphrase:
        folder = args.key_dir.expanduser()
        if folder.is_dir() and any(folder.iterdir()):
            raise FileExistsError
        if sys.stdin.isatty():
            phrase = _new_passphrase()
        else:
            _say(
                "Warning: the root key is stored unencrypted, because no terminal can "
                "ask for a passphrase. Run `wwaa-signer protect` in a terminal."
            )
    public = init_keys(args.key_dir, args.mode, passphrase=phrase)
    if args.mode == "user":
        write_default_policy(args.key_dir)
    print(canonical_bytes({key: b64(value) for key, value in public.items()}).decode())
    if "128f" in public:
        _say(f"Your operational key is {key_label(public['128f'])}.")


def _owner_options(args):
    """How the offline role reaches its owner."""
    path = args.key_dir.expanduser() / "128s.key"
    if path.is_file() and path.stat().st_size == crypto.SECRET_BYTES["128s"]:
        _say("The root key file is not encrypted. To encrypt it: wwaa-signer protect")
    if args.approve_without_asking:
        _say("Warning: this signer approves every valid grant without asking.")
    elif not sys.stdin.isatty():
        raise PermissionError(
            "The root signer asks before it signs. Run it in a terminal of its own"
        )
    return {
        "approve": _approve_all if args.approve_without_asking else ask_owner,
        "passphrase": _ask_passphrase,
        "ceiling": args.max_grant_micro_knc,
    }


def _serve(args):
    options = _owner_options(args) if args.mode == "offline" else {}
    keep = args.keep or args.mode != "offline"
    serve(args.key_dir, args.socket, args.mode, keep=keep, **options)


def _issue(args):
    """Sign one unsigned grant from a file. No socket is opened."""
    if args.request is None:
        raise ValueError("Name the unsigned grant with --request FILE")
    message = canonical_bytes(strict_loads(args.request.expanduser().read_bytes()))
    keys = KeyStore(args.key_dir, "offline", **_owner_options(args))
    signature = unb64(keys.dispatch({"op": "SIGN_128S", "message": b64(message)}))
    obj = strict_loads(message)
    kind = next(name for name, fields in GRANTS.items() if set(obj) == fields)
    signed = canonical_bytes(signed_grant(kind, obj, signature))
    if args.out:
        _write_new(args.out.expanduser(), signed)
        _say(f"Wrote {args.out}")
    else:
        print(signed.decode())


def _protect(args):
    protect_root(args.key_dir, _new_passphrase())
    _say("The root key is encrypted. Old backups may still hold the unencrypted file.")


def _policy(args):
    path = args.key_dir.expanduser() / "policy.json"
    if path.parent.is_dir() and not (path.parent / "kem.pub").exists():
        raise ValueError(f"{path.parent} holds no user keys, so it takes no policy")
    if not path.exists():
        write_default_policy(args.key_dir)
        _say("Wrote the default policy. Restart the signer to use it.")
    print(path)
    print(canonical_bytes(_load_policy(path.parent)).decode())


def _token(name):
    if name == "original":
        return ORIGINAL
    if not re.fullmatch("[0-9a-f]{32}", name or ""):
        raise ValueError("Name a generation as listed by `wwaa-signer retire`")
    return bytes.fromhex(name)


def _retire(args):
    with _key_directory_lock(args.key_dir):
        if args.generation:
            retire_generation(args.key_dir, _token(args.generation))
            _say("Erased. Messages sealed to that generation can no longer be opened.")
            return
        keys = KeyStore(args.key_dir, "user")
        for token in list_generations(keys.folder):
            folder = keys._generation(token)
            state = (
                "active"
                if token == keys.active
                else "staged"
                if token == keys.pending
                else "superseded"
                if (folder / "kem.key").exists()
                else "erased"
            )
            print(f"{'original' if token == ORIGINAL else token.hex()}  {state}")


def _rollback(args):
    if args.certificate is None:
        raise ValueError("Name the new root-signed certificate with --certificate FILE")
    cert = strict_loads(args.certificate.expanduser().read_bytes())
    request = {"generation": b64(_token(args.generation)), "certificate": cert}
    with _key_directory_lock(args.key_dir):
        keys = KeyStore(args.key_dir, "user")
        known = keys._sequence() is not None
        keys._rollback(request, by_owner=True)
    _say("The earlier generation is active again.")
    if not known:
        _say(
            "The replaced keys had no certificate on record. A node accepts this one, "
            f"sequence {keys._sequence()}, only if it has not seen a higher sequence."
        )


COMMANDS = {
    "init": (_init, "create the keys once"),
    "serve": (_serve, "answer requests on a local socket"),
    "issue": (_issue, "sign one grant from a file with the root key"),
    "protect": (_protect, "encrypt an existing root key file"),
    "policy": (_policy, "show the policy of the operational key, or create it"),
    "retire": (_retire, "list the key generations, or erase a superseded one"),
    "rollback": (_rollback, "return to an earlier generation"),
}


def _parser():
    parser = argparse.ArgumentParser(
        description="Keep the WWAA keys in a process of their own.",
        prog="wwaa-signer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="\n".join(f"  {name:<9} {text}" for name, (_, text) in COMMANDS.items()),
    )
    parser.add_argument("action", choices=COMMANDS)
    parser.add_argument("--mode", choices=MODES, default="user")
    parser.add_argument("--socket", type=Path, default=socket_path())
    parser.add_argument("--key-dir", type=Path, default=Path.home() / ".wwaa" / "keys")
    parser.add_argument(
        "--no-passphrase", action="store_true", help="init: store the root key unencrypted"
    )
    parser.add_argument(
        "--keep", action="store_true", help="offline: do not stop after one signature"
    )
    parser.add_argument(
        "--approve-without-asking",
        action="store_true",
        help="offline, issue: for disposable test keys only",
    )
    parser.add_argument(
        "--max-grant-micro-knc",
        type=int,
        default=GRANT_CEILING,
        help="offline, issue: highest budget and bond (default %(default)s)",
    )
    parser.add_argument("--request", type=Path, help="issue: the unsigned grant")
    parser.add_argument("--out", type=Path, help="issue: new file for the signed grant")
    parser.add_argument("--generation", help="retire, rollback: a listed generation")
    parser.add_argument("--certificate", type=Path, help="rollback: root-signed certificate")
    return parser


def _explain(exc, args):
    folder = args.key_dir.expanduser()
    if isinstance(exc, FileExistsError) and args.action == "init":
        return f"Keys already exist in {folder}. Run: wwaa-signer serve"
    if isinstance(exc, FileNotFoundError) and not folder.exists():
        return f"No keys yet in {folder}. Run: wwaa-signer init"
    if isinstance(exc, FileNotFoundError) and exc.filename:
        return f"Missing file {exc.filename}"
    if isinstance(exc, Refused):
        return f"Not signed: {exc}" if args.action == "issue" else f"Refused: {exc}"
    if isinstance(exc, EOFError):
        return "No answer. Nothing was changed"
    return str(exc) or type(exc).__name__


def main():
    args = _parser().parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    # Closing the terminal window sends SIGHUP. Remove the socket then as well.
    signal.signal(signal.SIGTERM, _shutdown)
    if signal.getsignal(signal.SIGHUP) is not signal.SIG_IGN:  # Keep the choice of nohup.
        signal.signal(signal.SIGHUP, _shutdown)
    try:
        COMMANDS[args.action][0](args)
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except (OSError, ValueError, RuntimeError, EOFError, sqlite3.Error) as exc:
        text = "".join(c if c.isprintable() else "?" for c in _explain(exc, args))
        raise SystemExit("wwaa-signer: " + text) from None


if __name__ == "__main__":
    main()
