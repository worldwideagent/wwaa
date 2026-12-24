"""Replay one synthetic examination and a fee correction. No network or ledger.

The examiner supplies the outcome and funding facts independently of discovery.
In particular, the settlement operator correctly reports pending status before
the fee finalizes. This fixture exercises projection, not the actual checks.
"""

import argparse
from dataclasses import asdict
import json

from .canonical import canonical_bytes, strict_loads
from .service_evidence import Track, Use, assess
from .service_starter import demo_callbacks, template
from .services import Directory, publish, withdraw


def run():
    """Show the same observer and comparison cohort before and after finality."""
    sign, verify = demo_callbacks()
    directory = Directory(verify)
    service = template("service", "temporal-standing.examine", paid=True)
    peer = dict(service, issuer="demo:peer", endpoint="https://peer.example/api")
    adapter = template("adapter", "record.translate", paid=True)
    settlement = template("settlement", "payment.settle")
    origins = ["https://offers.example", "https://clearing.example"]

    def advert(body):
        return strict_loads(publish(body, lambda msg: sign(body["issuer"], msg)))

    # Canned transport. Only the prepared manifest URLs exist.
    offers = [advert(ad) for ad in (peer, service, adapter)]
    manifests = {
        origins[0] + "/wwap/manifest": canonical_bytes({"service_catalog": offers}),
        origins[1] + "/wwap/manifest": canonical_bytes({"service_catalog": [advert(settlement)]}),
    }
    directory.refresh(origins, manifests.__getitem__)
    view = dict(scope="demo:refund-check", observer="demo:client")
    rows = []
    stages = {}

    def observe(stage, now):
        query = dict(**view, audience="demo", now=now, rows=rows, trials=True,
                     settlement_capability=settlement["capability"], required=["refund"])
        ranked = directory.find(service["capability"], **query)
        bridges = directory.find(adapter["capability"], role="adapter", **query)
        rails = directory.find(settlement["capability"], role="settlement", **query)
        tracks = assess(rows, **view, now=now)
        stages[stage] = {
            "rank": [m.provider.issuer for m in ranked],
            "candidates": [
                {"issuer": m.provider.issuer, "role": m.provider.role, "state": m.state,
                 "settler": m.settler.issuer if m.settler else None}
                for m in (*ranked, *bridges, *rails)
            ],
            "evidence": {name: asdict(tracks.get(subject, Track()))
                         for name, subject in contributors.items()},
            "total_fee_support_micro": sum(t.knc_micro for t in tracks.values()),
        }

    initial = dict(**view, audience="demo", now=1, trials=True)
    competitors = directory.find(service["capability"], **initial)
    by_issuer = {m.provider.issuer: m.provider for m in competitors}
    contributors = {
        "service": by_issuer[service["issuer"]],
        "adapter": directory.find(adapter["capability"], role="adapter", **initial)[0].provider,
        "settlement": competitors[0].settler,
    }
    observe("trial", 1)

    # The synthetic customer principal never enters any participant's fee.
    # Three distinct contributions to one operation, one charge, no referral.
    facts = dict(**view, authority="demo:examiner", series="KNC-GENESIS", unit="one",
                 observed=2, mature=2, expires=100, outcome="useful", independent=True)
    pending = Use(**facts, subject=contributors["service"], root="check",
                  funding="independent_knc", group="demo:buyer", net_micro=100)
    rows.extend([
        pending,
        Use(**facts, subject=contributors["adapter"], root="check"),
        Use(**facts, subject=contributors["settlement"], root="check"),
        Use(**facts, subject=by_issuer[peer["issuer"]], root="earlier-check"),
    ])
    observe("useful_unsettled", 2)
    paid = pending.correct(observed=3, final=True)
    rows.extend([paid, paid])  # A redelivery cannot increase support.
    observe("settled", 3)
    rows.append(paid.correct(observed=4, net_micro=0))  # Fee refunded, useful work stands.
    observe("fee_refunded", 4)

    notice = withdraw(service, 2, lambda msg: sign(service["issuer"], msg))
    directory.ingest(notice)
    directory.refresh(origins, manifests.__getitem__)  # A stale mirror still has v1.
    observe("withdrawn", 5)
    return {
        "mode": "synthetic_offline", "origins": origins,
        "principal_micro": 100_000_000, "fee_micro": pending.net_micro,
        "examiner_service": service["issuer"], "stages": stages,
    }


if __name__ == "__main__":
    argparse.ArgumentParser(description="Offline walk through a synthetic service. Takes no options.").parse_args()
    print(json.dumps(run(), indent=2))
