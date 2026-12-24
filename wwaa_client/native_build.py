"""Build the pinned liboqs library in the user's own WWAA folder.

This is the only command here that downloads code. It runs on explicit request,
needs Git, CMake and a C compiler, and stops unless the exact pinned commit was
checked out.
"""

from __future__ import annotations

import shutil
import subprocess
import sys

from wwaa_core.crypto import VERSION

from .receipts import _prepare_directory

SOURCE = "https://github.com/open-quantum-safe/liboqs.git"
REVISION = "5a1a854b0dc9f2141bdc771c555ee60c37950183"
ALGORITHMS = (
    "SIG_slh_dsa_pure_shake_128s",
    "SIG_slh_dsa_pure_shake_128f",
    "KEM_frodokem_640_shake",
    "SIG_ml_dsa_65",
)


def _run(*command):
    # Build output goes to standard error, which leaves the JSON result readable.
    words = [str(part) for part in command]
    try:
        subprocess.run(words, check=True, stdout=sys.stderr)
    except subprocess.CalledProcessError as exc:
        raise ValueError(
            f"{words[0]} {words[1]} ended with status {exc.returncode}; its messages "
            "are above. Correct the cause, then try again"
        ) from None


def build(home):
    """Return the path of a library built from the pinned commit."""
    missing = [tool for tool in ("git", "cmake") if not shutil.which(tool)]
    if missing:
        raise ValueError(f"install {' and '.join(missing)} first, then try again")
    prefix = home / "native"
    source, work = prefix / "src", prefix / "build"
    _prepare_directory(prefix)
    if not source.exists():
        _run("git", "clone", "--depth=1", f"--branch={VERSION}", SOURCE, source)
    git = ["git", "-C", str(source)]
    try:
        head = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
        changed = subprocess.check_output([*git, "status", "--porcelain"], text=True)
    except subprocess.CalledProcessError:
        head = changed = None
    if head != REVISION or changed:
        raise ValueError(
            f"{source} is not the pinned liboqs commit. "
            "Remove that folder, then try again"
        )
    _run(
        "cmake",
        "-S",
        source,
        "-B",
        work,
        "-DCMAKE_BUILD_TYPE=Release",
        "-DOQS_BUILD_ONLY_LIB=ON",
        "-DOQS_USE_OPENSSL=OFF",
        "-DOQS_USE_CUPQC=OFF",
        "-DOQS_MINIMAL_BUILD=" + ";".join(ALGORITHMS),
        "-DCMAKE_INSTALL_LIBDIR=lib",
        "-DBUILD_SHARED_LIBS=ON",
        f"-DCMAKE_INSTALL_PREFIX={prefix}",
    )
    _run("cmake", "--build", work, "--parallel", "4")
    _run("cmake", "--install", work)
    suffix = "dylib" if sys.platform == "darwin" else "so"
    library = prefix / "lib" / f"liboqs.{suffix}"
    if not library.is_file():
        raise ValueError(f"the build finished without {library}")
    return library
