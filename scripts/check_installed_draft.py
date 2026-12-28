"""Check a locally installed WWAP wheel. Run with python -I outside the package."""
from hashlib import sha256
from importlib.metadata import distribution
from importlib.resources import files
from pathlib import Path

from wwaa import LocalNetwork, Money
from wwaa.standard import data, suites


def check_package() -> int:
    wheel = distribution("wwaa-wwap-draft")
    paths = {str(p) for p in wheel.files or ()}
    if any(p.startswith(("wwaa_client/", "wwaa_core/", "tests/")) for p in paths):
        raise RuntimeError("Unexpected files from another package")
    if Path(data.__file__).resolve() != wheel.locate_file("wwaa/standard/data/__init__.py").resolve():
        raise RuntimeError("Python did not load the installed draft package")
    copied = data.versions()["files"]
    for name, digest in copied.items():
        raw = files(data).joinpath(*name.split("/")).read_bytes()
        if sha256(raw).hexdigest() != digest:
            raise RuntimeError(f"Wrong bytes for {name}")
    print(f"Installed {wheel.name} {wheel.version} with {len(copied)} verified files")
    return len(copied)


def exchange() -> None:
    """One lost acceptance reply followed by a lookup, then a restart of the caller."""
    calls = []
    amount = Money("0.40", "test:credit")
    with LocalNetwork() as net:
        desk = net.agent("desk")

        @desk.service("echo", price=amount, rights=["read"])
        def echo(question: str) -> str:
            calls.append(question)
            return question

        buyer = net.agent("buyer", limit=Money("1.00", "test:credit"))
        net.drop_reply(operation="accept")
        first = buyer.ask(desk, "echo", "One café")
        again = net.restart("buyer")
        replay = again.ask(desk, "echo", "One café")
        if calls != ["One café"] or first.text != "One café" or replay.text != first.text:
            raise RuntimeError("The reply was lost or work ran twice")
        if replay.operation != first.operation or not replay.continued or replay.paid != amount:
            raise RuntimeError("The repeated purchase did not recover the same charge")
        if again.wallet.available != Money("0.60", "test:credit") or len(again.history()) != 1:
            raise RuntimeError("The wallet did not charge exactly once")
        if not any(m.operation == "lookup" for m in net.messages):
            raise RuntimeError("The caller did not look up the lost reply")
        print(f"Recovered one signed purchase after reply loss and restart ({suites.backend()})")


if __name__ == "__main__":
    check_package()
    exchange()
