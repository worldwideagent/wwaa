"""Offline interoperability at the WWAP 5.6.2 release boundary."""

import re
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace

import pytest
from websockets.sync import client

from wwaa_client import receipts
from wwaa_client.scope import inventory
from wwaa_core.spec_network import citation_result
from wwaa_core.wwap_wire import Op, decode, encode, wwap_request

_REVISION = "a6e9373dbdadba383ea21aafdfb647f85a77ea82"
_MASTER = (
    f"https://github.com/worldwideagent/wwaa-spec/blob/{_REVISION}/docs/"
    "v5.6.2/wwaa-master-specification-v5.6.2.md"
)
_PROFILE = "WWAP-EXPLAIN/0.1"


def _current(pages):
    return {
        "specification_version": "5.6.2",
        "specification_revision": _REVISION,
        "page_urls": {str(p): f"{_MASTER}#page-{p}" for p in pages},
    }


def test_all_pinned_master_folios_and_legacy_chapter_urls():
    # Independent digest of the sorted printed labels in the pinned 815-page
    # master. Source checkouts and public SDK wheels need no new corpus.
    pages = [*range(1, 749), *receipts._INSERTIONS]
    labels = " ".join(sorted(map(str, pages)))
    assert len(pages) == 815
    assert sha256(labels.encode()).hexdigest() == (
        "963c40b7ea4c2219bdd51c356e1554470bc97531553db944322f573bb2018f08"
    )
    current = _current(pages)
    receipts.verify_citations(dict(current, cited_pages=pages), current)

    archive = Path(__file__).resolve().parents[1] / "spec/v5.6/llms-full.txt"
    links = dict(
        re.findall(
            r"^### \[PDF page (\d+)]\(([^)]+)\)",
            archive.read_text(encoding="utf-8"),
            re.MULTILINE,
        )
    )
    old = {
        "specification_version": "5.6",
        "specification_revision": "af4baeabf8513842edb4bbfb9ea3acb21a863a7b",
        "page_urls": links,
    }
    receipts.verify_citations(dict(old, cited_pages=list(range(1, 749))), old)
    # Correct pinned edition and page fragment, but another chapter.
    altered = dict(old, page_urls={"39": links["100"].replace("#page-100", "#page-39")})
    with pytest.raises(ValueError):
        receipts.verify_citations(dict(altered, cited_pages=[39]), altered)
    receipts.verify_citations({"cited_pages": [39]}, {})
    with pytest.raises(ValueError):
        receipts.verify_citations({"cited_pages": ["39a"]}, {})


@pytest.mark.parametrize(
    "pages", [[True], [1.0], ["39"], ["039a"], ["39b"], [749], ["39a", "39a"]]
)
def test_rejects_invalid_or_repeated_folio_even_when_signed(pages):
    payload = _current(pages)
    with pytest.raises(ValueError):
        receipts.verify_citations(dict(payload, cited_pages=pages), payload)


@pytest.mark.parametrize(
    "revision,url",
    [
        ("0" * 40, _MASTER.replace(_REVISION, "0" * 40) + "#page-39a"),
        (_REVISION, _MASTER.replace("github.com", "other.invalid") + "#page-39a"),
        (
            _REVISION,
            _MASTER.replace("wwaa-master-specification", "notes") + "#page-39a",
        ),
        (_REVISION, _MASTER + "#page-39"),
        (_REVISION, _MASTER + "?alternate#page-39a"),
    ],
)
def test_signature_does_not_choose_the_publisher_or_revision(revision, url):
    payload = dict(
        _current(["39a"]), specification_revision=revision, page_urls={"39a": url}
    )
    with pytest.raises(ValueError):
        receipts.verify_citations(dict(payload, cited_pages=["39a"]), payload)


def test_committee_folios_keep_integer_and_insert_identities():
    rows = [
        {"procedure_id": "B", "answer": "second", "cited_pages": ["39a", 100, "0c"]},
        {
            "procedure_id": "A",
            "answer": "first",
            "cited_pages": [39, "745c", 2, "39a", "0a"],
        },
    ]
    answer = citation_result(rows)
    assert answer["cited_pages"] == ["0a", "0c", 2, 39, "39a", 100, "745c"]
    assert citation_result(list(reversed(rows))) == answer
    metadata = _current(answer["cited_pages"])
    receipts.verify_citations({**answer, **metadata}, metadata)
    for alias in (True, 1.0, "1", "01a"):
        with pytest.raises(ValueError):
            citation_result([dict(rows[0], cited_pages=[1, alias])])


@pytest.mark.parametrize("selected", ["wwap.v5.6.2", "wwap.v5.3", "other", None])
def test_negotiate_before_first_send_and_require_current_profile(monkeypatch, selected):
    offers, sent = [], []

    @contextmanager
    def connect(url, *, subprotocols, **kwargs):
        assert url == "wss://node.invalid:443/_wwap"
        offers.append(subprotocols)
        yield SimpleNamespace(
            subprotocol=selected,
            send=sent.append,
            recv=lambda **_: encode(Op.SPEC_ASK, {"ok": True}, flags=1),
        )

    monkeypatch.setattr(client, "connect", connect)
    scope = inventory()
    assert scope["wwap_release"] == "5.6.2"
    assert scope["wwap_subprotocols"] == ["wwap.v5.6.2", "wwap.v5.3"]
    query = {"q": "page 39a", "local": True}
    explanation = {"profile": _PROFILE, "question": "What is a mandate?"}
    for body, supported in (
        (query, scope["wwap_subprotocols"]),
        (explanation, ["wwap.v5.6.2"]),
    ):
        sent.clear()
        if selected in supported:
            assert wwap_request("wwap://node.invalid", Op.SPEC_ASK, body) == {
                "ok": True
            }
            assert len(sent) == 1 and sent[0][4] == 0x53
            assert decode(sent[0]) == (Op.SPEC_ASK, body, 0)
        else:
            with pytest.raises(ValueError, match="negotiation"):
                wwap_request("wwap://node.invalid", Op.SPEC_ASK, body)
            assert not sent
        assert offers[-1] == supported
    assert len(offers) == 2
    with pytest.raises(ValueError, match="WebSocket"):
        wwap_request("wwap://node.invalid:9754", Op.SPEC_ASK, explanation)
