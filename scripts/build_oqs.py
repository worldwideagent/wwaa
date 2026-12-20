"""Build the pinned native shared library for the WWAA client and signer."""
import argparse
from pathlib import Path
import subprocess

WORK = Path(__file__).resolve().parents[1] / ".build/pqc"
REVISION = "5a1a854b0dc9f2141bdc771c555ee60c37950183"
ALGORITHMS = "SIG_slh_dsa_pure_shake_128s;SIG_slh_dsa_pure_shake_128f;KEM_frodokem_640_shake;SIG_ml_dsa_65"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=["native"], nargs="?", default="native")
    parser.parse_args()
    source, build = WORK / "liboqs", WORK / "native-build"
    WORK.mkdir(exist_ok=True, parents=True)
    if not source.exists():
        subprocess.run(["git", "clone", "--depth=1", "--branch=0.16.0",
                        "https://github.com/open-quantum-safe/liboqs.git", source], check=True)
    git = ["git", "-C", source]
    if (subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip() != REVISION
            or subprocess.check_output([*git, "status", "--porcelain"])):
        raise SystemExit("Expected a clean pinned liboqs checkout")
    subprocess.run(["cmake", "-S", source, "-B", build, "-DCMAKE_BUILD_TYPE=Release",
                    "-DOQS_BUILD_ONLY_LIB=ON", "-DOQS_USE_OPENSSL=OFF", "-DOQS_USE_CUPQC=OFF",
                    "-DOQS_MINIMAL_BUILD=" + ALGORITHMS, "-DCMAKE_INSTALL_LIBDIR=lib",
                    "-DBUILD_SHARED_LIBS=ON", f"-DCMAKE_INSTALL_PREFIX={WORK / 'native'}"], check=True)
    subprocess.run(["cmake", "--build", build, "--parallel", "4"], check=True)
    subprocess.run(["cmake", "--install", build], check=True)


if __name__ == "__main__":
    main()
