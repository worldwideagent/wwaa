"""A newcomer learns early what is missing, before any key signs anything."""

import json
import socket
import subprocess
from pathlib import Path

import httpx
import pytest

from wwaa_client import cli, doctor, native_build, nodes
from wwaa_client.spec_help import reading_guide
from wwaa_core import crypto
from wwaa_core.canonical import canonical_bytes

ORIGIN = "https://node.invalid"


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("WWAA_HOME", str(tmp_path))
    monkeypatch.delenv(nodes.FOUNDER_ENV, raising=False)
    return tmp_path


@pytest.fixture
def manifest(monkeypatch):
    """Serve one manifest reply and count the requests."""
    real, seen = httpx.Client, []

    def serve(status=200, body=None, date="Tue, 22 Dec 2026 00:00:00 GMT", raw=None):
        def reply(request):
            seen.append(str(request.url))
            if isinstance(status, Exception):
                raise status
            content = canonical_bytes(body) if raw is None else raw
            headers = {"date": date} if date else {}
            return httpx.Response(status, headers=headers, content=content)

        def client(**options):
            assert options["trust_env"] is False and options["timeout"] <= 40
            return real(transport=httpx.MockTransport(reply))

        monkeypatch.setattr(httpx, "Client", client)
        return seen

    return serve


def closed(**offers):
    return {"compute_authority": {**offers, "unavailable_reason": "\x1b[2JPAUSED"}}


@pytest.mark.parametrize(
    "command, offer",
    [
        (["delegate"], "worker_submission"),
        (["delegate", "--budget-micro-knc", "10000000"], "funded_consultations"),
        (["worker"], "worker_submission"),
        (["spec-ask", "--funded", "x"], "funded_consultations"),
    ],
)
def test_a_closed_offer_stops_before_any_signature(
    manifest, monkeypatch, capsys, command, offer
):
    seen = manifest(body=closed(**{offer: False}))

    def touched(*_, **__):
        pytest.fail("a key or the node was used")

    for name in ("authorize", "run", "credentials"):
        monkeypatch.setattr(cli.worker, name, touched)
    monkeypatch.setattr(cli, "signed_request", touched)
    assert cli.main([command[0], "--remote", ORIGIN, *command[1:]]) == 1
    err = capsys.readouterr().err
    assert "does not accept" in err and "PAUSED" in err and "\x1b" not in err
    assert seen == [ORIGIN + "/wwap/manifest"]


@pytest.mark.parametrize(
    "reply",
    [
        {"status": httpx.ConnectError("x")},
        {"status": 404, "body": {}},
        {"body": {}},
        {"body": ["list"]},
        {"body": {"compute_authority": "closed"}},
        {"body": {"compute_authority": {"worker_submission": "false"}}},
        {"raw": b"not json"},
        {"raw": b" " * (doctor.MAX_MANIFEST + 1)},
    ],
    ids=["down", "404", "empty", "list", "text", "string", "invalid", "large"],
)
def test_an_unclear_manifest_only_warns(manifest, reply):
    manifest(**reply)
    assert "does not say" in doctor.require_offer(ORIGIN, "worker_submission")


def test_an_open_offer_is_silent(manifest):
    manifest(body={"compute_authority": {"worker_submission": True}})
    assert doctor.require_offer(ORIGIN, "worker_submission") is None


def test_wwap_origin_reads_the_manifest_over_https(manifest):
    seen = manifest(body=closed(worker_submission=False))
    with pytest.raises(PermissionError):
        doctor.require_offer("wwap://node.invalid:8443", "worker_submission")
    assert seen[0].startswith("https://node.invalid") and len(seen) == 1


def run_doctor(capsys, *args):
    code = cli.main(["doctor", "--remote", ORIGIN, *args])
    report = json.loads(capsys.readouterr().out)
    return code, report, {row["check"]: row for row in report["checks"]}


def test_doctor_names_every_missing_part(manifest, monkeypatch, capsys):
    def missing(*_):
        raise crypto.CryptoUnavailable("liboqs was not found")

    monkeypatch.setattr(crypto, "ensure_available", missing)
    # The served date is far from this clock.
    manifest(
        body=closed(worker_submission=False),
        date="Tue, 01 Jan 2030 00:00:00 GMT",
    )
    code, report, checks = run_doctor(capsys)
    assert code == 1 and report["ready"] is False
    assert checks["library"]["state"] == "FAIL"
    assert "build-native" in checks["library"]["next_step"]
    assert checks["signer"]["state"] == "FAIL"
    assert "wwaa-signer serve" in checks["signer"]["next_step"]
    assert checks["root_signer"]["state"] == "OK"
    assert checks["founder_pin"]["state"] == "WARN"
    assert "PAUSED" in checks["worker_submission"]["detail"]
    assert "\x1b" not in checks["worker_submission"]["detail"]
    assert checks["funded_consultations"]["detail"].endswith("not stated")
    assert checks["clock"]["state"] == "FAIL"


def test_doctor_reports_a_working_setup(monkeypatch, capsys, home):
    monkeypatch.chdir(home)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind("s")
        listener.listen()
        monkeypatch.setenv(nodes.FOUNDER_ENV, "1" * 64)
        code, report, checks = run_doctor(capsys, "--offline", "--socket", "s")
    assert code == 0 and report["ready"] is True
    assert "self-test passed" in checks["library"]["detail"]
    assert set(checks) == {"library", "signer", "root_signer", "founder_pin"}


def test_doctor_refuses_a_plain_file_as_a_socket(home, capsys):
    path = home / "file.sock"
    path.write_text("")
    _, _, checks = run_doctor(capsys, "--offline", "--socket", str(path))
    assert "is not a socket" in checks["signer"]["detail"]


@pytest.fixture
def tools(monkeypatch):
    """Record the build commands instead of running them."""
    ran, state = [], {"head": native_build.REVISION, "changed": ""}

    def run(command, **options):
        ran.append(command)
        if command[:2] == ["git", "clone"]:
            Path(command[-1]).mkdir()
        if command[:2] == ["cmake", "--install"]:
            library = Path(command[2]).parent / "lib"
            library.mkdir()
            for suffix in ("so", "dylib"):
                (library / f"liboqs.{suffix}").touch()

    def output(command, **_):
        if state.get("broken"):
            raise subprocess.CalledProcessError(128, command)
        return state["head"] + "\n" if "rev-parse" in command else state["changed"]

    monkeypatch.setattr(native_build.shutil, "which", lambda name: "/bin/" + name)
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(subprocess, "check_output", output)
    return ran, state


def test_native_build_installs_where_the_client_looks(
    home, tools, monkeypatch, capsys
):
    ran, _ = tools
    for name in ("WWAA_LIBOQS_PATH", "OQS_INSTALL_PATH"):
        monkeypatch.delenv(name, raising=False)
    # A build inside this checkout comes first, so look from another place.
    monkeypatch.setattr(crypto, "__file__", str(home / "installed/crypto.py"))
    assert cli.main(["build-native"]) == 0
    library = Path(json.loads(capsys.readouterr().out)["library"])
    assert library.parent == home / "native/lib"
    assert [command[:2] for command in ran][0] == ["git", "clone"]
    assert Path(crypto._library_name()).resolve() == library.resolve()


@pytest.mark.parametrize(
    "change", [{"head": "0" * 40}, {"changed": " M x.c"}, {"broken": True}]
)
def test_native_build_stops_on_other_source(home, tools, capsys, change):
    ran, state = tools
    state.update(change)
    assert cli.main(["build-native"]) == 1
    assert "not the pinned liboqs commit" in capsys.readouterr().err
    assert all(command[0] != "cmake" for command in ran)


def test_native_build_names_missing_tools(home, monkeypatch, capsys):
    monkeypatch.setattr(native_build.shutil, "which", lambda _: None)
    assert cli.main(["build-native"]) == 1
    assert "install git and cmake" in capsys.readouterr().err


def test_builder_pins_match_the_checkout_script():
    script = (Path(__file__).parents[1] / "scripts/build_oqs.py").read_text()
    assert native_build.REVISION in script
    assert all(name in script for name in native_build.ALGORITHMS)


@pytest.mark.parametrize(
    "question", ["CORE-101", "Explain DEC-227", "LIQ-LOCK-003", "folio 279a", "CLS-T17"]
)
def test_guide_says_that_a_name_may_belong_to_a_later_edition(question):
    guide = reading_guide(question)
    assert guide["cited_pages"] == []
    assert "v5.6 edition only" in guide["answer"]
    assert "/api/spec-search?q=" in guide["answer"]


def test_general_text_is_not_presented_as_an_answer():
    answer = reading_guide("How do I set up a signer?")["answer"]
    assert "not an answer to your question" in answer
    assert "wwaa-client doctor" in answer and "README.md" in answer


@pytest.mark.parametrize(
    "question", ["Does SPINE keep memory for 30s?", "What does a 7d VOUCH hold cost?"]
)
def test_durations_are_not_taken_for_folios(question):
    assert reading_guide(question)["cited_pages"]


def test_slow_manifest_has_one_deadline(monkeypatch):
    clock = iter(range(0, 10_000, 3))
    real = httpx.Client

    def drip():
        for _ in range(50):
            yield b" "
        yield b"{}"

    def client(**options):
        reply = httpx.MockTransport(lambda _: httpx.Response(200, content=drip()))
        return real(transport=reply)

    monkeypatch.setattr(httpx, "Client", client)
    monkeypatch.setattr(doctor.time, "monotonic", lambda: next(clock))
    assert doctor.read_manifest(ORIGIN) == (None, None)
    assert next(clock) < 60


def test_native_build_names_the_step_that_failed(home, tools, monkeypatch, capsys):
    def fail(command, **_):
        raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(subprocess, "run", fail)
    assert cli.main(["build-native"]) == 1
    err = capsys.readouterr().err
    assert "git clone" in err and "CalledProcessError" not in err
