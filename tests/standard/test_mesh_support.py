"""Records and small helpers for the tests of WWAP Mesh. The signatures here only have the right form."""
from datetime import datetime, timedelta, timezone

import pytest

from wwaa.standard.encoding import digest, format_time, raw_digest
from wwaa.standard.errors import Refused
from wwaa.standard.mesh import forms, holding, rules
from wwaa.standard.mesh.names import Region, key_of
from wwaa.standard.mesh.slots import next_revision

NOW = datetime(2026, 12, 23, 12, tzinfo=timezone.utc)
SIGNATURE = {"suite": "urn:example:form-only/1", "key_id": "k" + "0" * 32, "value": "AAAA"}
TOPIC = "/ops/cryo"
PIN = raw_digest(b"a TLS key")


def who(name):
    """The name of an invented identity."""
    return raw_digest(f"identity {name}".encode())


def later(seconds=0, **parts):
    return NOW + timedelta(seconds=seconds, **parts)


def refused(code, run, *arguments, **options):
    with pytest.raises(Refused) as caught:
        run(*arguments, **options)
    assert caught.value.code == code, str(caught.value)
    return caught.value


def signed(record):
    return {**record, "signatures": [SIGNATURE]}


def slot_members(at, revision=None, withdrawn=False, days=90):
    return {"revision": str(revision or next_revision(at)), "withdrawn": withdrawn, "issued_at": format_time(at),
            "expires_at": format_time(at + timedelta(days=days))}


def listing(issuer="seller", number=0, at=NOW, revision=None, withdrawn=False, days=90, **members):
    return signed(forms.build("wwap.listing", **{
        "issuer": who(issuer), "listing_id": f"listing-{number}", "topics": [TOPIC], "kind": "assistance",
        "title": "Help with pumps", "summary": "", "nodes": [who("host")], "manifest": None, "price": None,
        "payment": [], "availability": "open", "languages": [], "places": [], "evidence": [], "facts": {},
        **slot_members(at, revision, withdrawn, days), **members}))


def node(name="host", at=NOW, revision=None, withdrawn=False, region="/0", address="https://198.51.100.7", **members):
    where = [] if withdrawn else [{"binding": "https", "address": address, "pins": [PIN]}]
    return signed(forms.build("wwap.node", **{
        "issuer": who(name), "mesh": "public", "at": where, "region": None if withdrawn else region, "listed": True,
        "roles": [], "profiles": ["wwap:mesh-node/1"], "log_days": 0, "place": None,
        **slot_members(at, revision, withdrawn), **members}))


def witness(number=0, issuer="observer", subjects=("a record",), at=NOW):
    return signed(forms.build("wwap.witness", issuer=who(issuer), witness_id=f"w{number}",
                              subjects=sorted(map(who, subjects)), recorded_at=format_time(at)))


def question(region=None, at=NOW, issuer=None, audience=None, extensions=None, **members):
    made = {"mesh": "public", "region": None if region is None else str(region), "types": [], "after": None,
            "limit": 256, "bytes": rules.MAX_PUT_BYTES, "wait": 0, "sign": False, "nonce": "nonce-1",
            "issued_at": format_time(at), "issuer": issuer, "audience": audience, **members}
    if issuer is not None and audience is None:
        made["audience"] = who("host")
    if extensions:
        made |= {"extensions": extensions, "critical_extensions": sorted(extensions)}
    record = forms.build("wwap.find", **made)
    return signed(record) if issuer else record


def under(kind, value):
    """The region of one key."""
    return Region.of(key_of(kind, value))


def holder(**options):
    return holding.Holder(**{"secret": b"a secret of 16 b", "order": "o1", **options})


def good(record):
    """A check that finds every signature good and made by an identity key."""
    return ()


def names_of(page):
    return [item["name"] for item in page.items]


def shown(place, region, at=NOW, **members):
    """The names of everything that a holder returns for a region."""
    return names_of(place.find(question(region, at, **members), at))


__all__ = ["NOW", "PIN", "SIGNATURE", "TOPIC", "digest", "good", "holder", "later", "listing", "names_of", "node",
           "question", "refused", "shown", "signed", "slot_members", "under", "who", "witness"]
