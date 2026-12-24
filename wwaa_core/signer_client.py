"""One request per authenticated local Unix socket. No key file access."""

import ctypes
import os
import socket
import stat
import struct
from pathlib import Path

from .canonical import b64, canonical_bytes, strict_loads, unb64
from .crypto import CIPHERTEXT_BYTES, PUBLIC_BYTES, SHARED_BYTES, SIGNATURE_BYTES

MAX_MESSAGE = 1024 * 1024
MAX_FRAME = (MAX_MESSAGE * 4 + 2) // 3 + 256
SIZE = struct.Struct("!I")


def socket_path(path=None) -> Path:
    return Path(
        path
        or os.getenv("WWAA_SIGNER_SOCK")
        or os.getenv("WWAA_SIGNER_SOCKET")
        or "~/.wwaa/signer.sock"
    ).expanduser()


def check_peer(sock):
    """Authenticate both sides using the kernel, never client-supplied credentials."""
    if hasattr(socket, "SO_PEERCRED"):
        creds = struct.Struct("3i")
        _, uid, _ = creds.unpack(
            sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, creds.size)
        )
    else:  # Darwin and BSD
        libc = ctypes.CDLL(None, use_errno=True)
        if not hasattr(libc, "getpeereid"):
            raise PermissionError("No peer credential API on this platform")
        ident = ctypes.c_uint
        libc.getpeereid.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(ident),
            ctypes.POINTER(ident),
        ]
        uid_out, gid_out = ident(), ident()
        if (
            libc.getpeereid(sock.fileno(), ctypes.byref(uid_out), ctypes.byref(gid_out))
            != 0
        ):
            raise PermissionError("Unable to authenticate local peer")
        uid = uid_out.value
    if uid != os.geteuid():
        raise PermissionError("Local peer has a different UID")


def _read(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError("Incomplete signer message")
        data.extend(part)
    return bytes(data)


def receive(sock):
    (size,) = SIZE.unpack(_read(sock, SIZE.size))
    if not 0 < size <= MAX_FRAME:
        raise ValueError("Invalid signer frame length")
    raw = _read(sock, size)
    obj = strict_loads(raw)
    if not isinstance(obj, dict) or canonical_bytes(obj) != raw:
        raise ValueError("Invalid signer frame")
    return obj


def send(sock, obj):
    raw = canonical_bytes(obj)
    if len(raw) > MAX_FRAME:
        raise ValueError("Signer frame too large")
    sock.sendall(SIZE.pack(len(raw)) + raw)


class SignerClient:
    def __init__(self, path=None, *, timeout=120):
        self.path = socket_path(path)
        self.timeout = timeout
        self._candidate = None

    def stage_rotation(self):
        """Resume or create a persistent hot/KEM pair, without activating it."""
        if self._candidate is not None:
            raise ValueError("A staged signer cannot begin another rotation")
        candidate = SignerClient(self.path, timeout=self.timeout)
        token = self._call({"op": "STAGE_ROTATION"})
        unb64(token, 16)
        candidate._candidate = token
        return candidate

    def commit_rotation(self, certificate=None):
        """Call only after authenticating the new delegation on the server.

        The signer wants proof that the root key approved the new keys: a member
        certificate or a compute grant. It already has one when the new keys signed
        the request that carried it. Otherwise pass it here.
        """
        if self._candidate is None:
            raise ValueError("No staged signer")
        request = {"op": "COMMIT_ROTATION"}
        done = None
        if certificate is not None:
            try:
                done = self._call({**request, "certificate": certificate})
            except PermissionError:
                pass  # An older signer does not take one. Ask without it.
        if done is None:
            done = self._call(request)
        if done is not True:
            raise RuntimeError("Rotation not acknowledged")
        self._candidate = None

    def rollback_rotation(self, generation: bytes, certificate):
        """Return to earlier keys under a newer root-signed member certificate."""
        if type(generation) is not bytes or len(generation) != 16:
            raise ValueError("Invalid key generation")
        request = {
            "op": "ROLLBACK_ROTATION",
            "generation": b64(generation),
            "certificate": certificate,
        }
        if self._call(request) is not True:
            raise RuntimeError("Rollback not acknowledged")

    def _call(self, obj):
        if self._candidate is not None:
            obj = {**obj, "candidate": self._candidate}
        meta = self.path.lstat()
        if (
            not stat.S_ISSOCK(meta.st_mode)
            or meta.st_uid != os.geteuid()
            or stat.S_IMODE(meta.st_mode) != 0o600
        ):
            raise PermissionError("Expected a private 0600 signer socket")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(self.timeout)
            sock.connect(os.fspath(self.path))
            check_peer(sock)
            send(sock, obj)
            answer = receive(sock)
        if set(answer) != {"result"}:
            # The reason stays with the signer, because the caller may be a model.
            raise PermissionError(
                "Signer rejected the request. The terminal of the signer shows why"
            )
        return answer["result"]

    def public_keys(self) -> dict[str, bytes]:
        result = self._call({"op": "PUBLIC_KEYS"})
        if (
            not isinstance(result, dict)
            or not result
            or not result.keys() <= {"128s", "128f", "kem"}
        ):
            raise ValueError("Invalid signer key set")
        return {
            kind: unb64(value, PUBLIC_BYTES[kind]) for kind, value in result.items()
        }

    def sign(self, kind: str, msg: bytes) -> bytes:
        if (
            kind not in ("128s", "128f")
            or type(msg) is not bytes
            or len(msg) > MAX_MESSAGE
        ):
            raise ValueError("Invalid signing request")
        result = self._call({"op": "SIGN_" + kind.upper(), "message": b64(msg)})
        return unb64(result, SIGNATURE_BYTES[kind])

    def decapsulate(self, ct: bytes) -> bytes:
        if type(ct) is not bytes or len(ct) != CIPHERTEXT_BYTES:
            raise ValueError("Invalid FrodoKEM ciphertext length")
        result = self._call({"op": "KEM_DECAPSULATE", "ciphertext": b64(ct)})
        return unb64(result, SHARED_BYTES)

    # The three operations below do one job each. A signer with a policy file allows
    # them and refuses the general sign() and decapsulate() for the same purpose.

    def open_capsule(self, capsule, message_cid: str) -> bytes | None:
        """Open one message key. None means that no key of this signer fits."""
        result = self._call(
            {"op": "OPEN_CAPSULE", "capsule": capsule, "message_cid": message_cid}
        )
        return None if result is None else unb64(result["shared_secret"], SHARED_BYTES)

    def answer_challenge(
        self, ciphertext: bytes, challenge_id: str, submission_cid: str
    ) -> bytes:
        """Answer an audit challenge without showing the secret inside."""
        if type(ciphertext) is not bytes or len(ciphertext) != CIPHERTEXT_BYTES:
            raise ValueError("Invalid FrodoKEM ciphertext length")
        result = self._call(
            {
                "op": "ANSWER_CHALLENGE",
                "ciphertext": b64(ciphertext),
                "challenge_id": challenge_id,
                "submission_cid": submission_cid,
            }
        )
        return unb64(result, 32)

    def sign_procedure(self, manifest, *, endorse: bool = False) -> bytes:
        """Sign a procedure as its author, or endorse the one of somebody else."""
        result = self._call(
            {"op": "SIGN_PROCEDURE", "manifest": manifest, "endorse": bool(endorse)}
        )
        return unb64(result, SIGNATURE_BYTES["128f"])
