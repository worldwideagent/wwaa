"""Local liboqs private operations. Run separately from network clients and UI."""

import argparse
import fcntl
import os
import resource
import signal
import socket
import stat
from pathlib import Path
from secrets import compare_digest

from . import crypto
from .canonical import b64, canonical_bytes, strict_loads, unb64
from .identity import NODE_ACTIONS
from .signer_client import MAX_MESSAGE, check_peer, receive, send, socket_path

MODES = {"service": ("128f",), "offline": ("128s",), "user": ("128f", "kem")}
SERVICE_PURPOSES = frozenset(NODE_ACTIONS)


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


def init_keys(key_dir, mode="user") -> dict[str, bytes]:
    """Create once. User provisioning includes a root used only by offline mode."""
    kinds = ("128s", *MODES["user"]) if mode == "user" else MODES[mode]
    folder = _private_dir(key_dir, create=True)
    if any(folder.iterdir()):
        raise FileExistsError("Refusing to initialize a nonempty signer directory")
    return _generate_pairs(folder, kinds)


def _generate_pairs(folder, kinds):
    public = {}
    for kind in kinds:
        pk, sk = crypto.generate_keypair(kind)
        _write_new(folder / f"{kind}.key", sk)
        _write_new(folder / f"{kind}.pub", pk)
        del sk
        public[kind] = pk
    return public


def _read_key(path, size):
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
        data = key.read(size + 1)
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


class KeyStore:
    def __init__(self, key_dir, mode="user"):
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
        if mode == "user":
            try:
                state = _read_key(folder / "rotation.state", 32)
            except FileNotFoundError:
                pass
            else:
                self.active, self.pending = state[:16], state[16:]
            if self.active != ORIGINAL:
                folder = _private_dir(folder / ("hot-" + self.active.hex()))
        self.public = {}
        self._secret = {}
        for kind in kinds:
            self.public[kind] = _read_key(
                folder / f"{kind}.pub", crypto.PUBLIC_BYTES[kind]
            )
            self._secret[kind] = _read_key(
                folder / f"{kind}.key", crypto.SECRET_BYTES[kind]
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

    def _staged_request(self, request):
        candidate = unb64(request["candidate"], 16)
        if candidate == ORIGINAL:
            raise PermissionError("Reserved generation")
        commit = request.get("op") == "COMMIT_ROTATION" and set(request) == {
            "candidate",
            "op",
        }
        if commit and candidate == self.active:
            return True  # Acknowledgement lost after the atomic update.
        if candidate != self.pending:
            raise PermissionError("Stale key rotation")
        staged = KeyStore(self.folder / ("hot-" + candidate.hex()), "user")
        root = self.public.get("128s")
        if (
            staged.active != ORIGINAL
            or staged.pending != ORIGINAL
            or staged.public.get("128s") != root
            or self._root_pin(self.folder) != root
        ):
            raise ValueError("Staged generation differs from the pinned root")
        if commit:
            self._record_rotation(candidate, ORIGINAL, staged=staged)
            return True
        if request.get("op") not in ("PUBLIC_KEYS", "SIGN_128F"):
            raise PermissionError("Unavailable for staged keys")
        return staged.dispatch(
            {key: value for key, value in request.items() if key != "candidate"}
        )

    def dispatch(self, request):
        if self.mode == "user":
            if request == {"op": "STAGE_ROTATION"}:
                return self._stage()
            if "candidate" in request:
                return self._staged_request(request)
        op = request.get("op")
        if op == "PUBLIC_KEYS" and set(request) == {"op"}:
            return {key: b64(value) for key, value in self.public.items()}
        if (
            op == "KEM_DECAPSULATE"
            and self.mode == "user"
            and set(request) == {"op", "ciphertext"}
        ):
            ct = unb64(request["ciphertext"], crypto.CIPHERTEXT_BYTES)
            return b64(crypto.decapsulate(self._secret["kem"], ct))
        if op in ("SIGN_128S", "SIGN_128F") and set(request) == {"op", "message"}:
            kind = op[-4:].lower()
            if kind not in self._secret:
                raise PermissionError("Signing key unavailable for this role")
            message = unb64(request["message"])
            if len(message) > MAX_MESSAGE:
                raise ValueError("Signing input too large")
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


def handle(sock, keys):
    check_peer(sock)
    try:
        response = {"result": keys.dispatch(receive(sock))}
    except (
        ValueError,
        TypeError,
        PermissionError,
        KeyError,
        RecursionError,
        EOFError,
        RuntimeError,
    ):
        # Never echo malformed inputs, cryptographic material, or internal errors.
        response = {"error": "REJECTED"}
    send(sock, response)


def serve(key_dir, path=None, mode="user"):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    crypto.ensure_available()
    # One generation writer. An offline root daemon may use the same directory.
    fd = os.open(_private_dir(key_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if mode == "user":
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _listen(KeyStore(key_dir, mode), socket_path(path))
    finally:
        os.close(fd)


def _listen(keys, path):
    _private_dir(path.parent, create=True)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        previous = os.umask(0o177)
        try:
            server.bind(os.fspath(path))
        finally:
            os.umask(previous)
        meta = path.lstat()
        try:
            path.chmod(0o600)
            server.listen(16)
            while True:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(5)
                    try:
                        handle(connection, keys)
                    except OSError:
                        continue
        finally:
            if path.exists() and os.path.samestat(path.lstat(), meta):
                path.unlink()


def _shutdown(_signum, _frame):
    raise SystemExit(0)


def main():
    parser = argparse.ArgumentParser(description=__doc__, prog="wwaa-signer")
    parser.add_argument("action", choices=("init", "serve"))
    parser.add_argument("--mode", choices=MODES, default="user")
    parser.add_argument("--socket", type=Path, default=socket_path())
    parser.add_argument("--key-dir", type=Path, default=Path.home() / ".wwaa" / "keys")
    args = parser.parse_args()
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.signal(signal.SIGTERM, _shutdown)
    if args.action == "init":
        public = init_keys(args.key_dir, args.mode)
        print(
            canonical_bytes({key: b64(value) for key, value in public.items()}).decode()
        )
    else:
        serve(args.key_dir, args.socket, args.mode)


if __name__ == "__main__":
    main()
