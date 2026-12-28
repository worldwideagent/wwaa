"""Checks before paying from a book (WIR-029, WIR-031, LDG-031 and LDG-064).

A caller needs a verified head, the writer's manifest, the owner's approval
and the usual signature and delegation checks. These checks cannot establish
any of those facts. They only compare the records. A transfer into the
caller's account does not accept a quote or pay a provider.
"""
from collections.abc import Collection, Iterable, Mapping
from datetime import datetime
from typing import Any

from .. import data, exchange, records
from ..data import schema
from ..encoding import digest
from ..records import Record, require

_BOOK = schema.definition("urn:wwap:schema:ledger:1#/$defs/book~11")


def check_book(quote: Record, term: Record, *, understood: Collection[str] = ()) -> None:
    """Bind a quote to the book, current term and independent writer the caller accepts."""
    records.check(quote, "wwap.quote", ("book/1", *understood))
    require("book/1" in quote.get("critical_extensions", ()), "MALFORMED", "A book payment must be critical")
    payment = quote["extensions"]["book/1"]
    _BOOK(payment, "book/1")
    require(quote["rail"] in data.registry("rails"), "UNSUPPORTED_CRITICAL", "Unknown rail")
    writer = quote["record_keeper"]
    require(quote["rail"] == "clearing" and writer in term["writers"]
            and writer not in (quote["issuer"], quote["caller"]),
            "BINDING_MISMATCH", "The record keeper must be a separate writer of this book")
    current = digest(term)
    require(payment["book"] == (term["book"] or current) and payment["term_record"] == current
            and payment["fee"] == "0", "BINDING_MISMATCH", "Wrong book, term or fee in the quote")


def check_purchase(request: Record, quote: Record, acceptance: Record, term: Record, at: datetime,
                   assets: Iterable[Mapping[str, Any]], *, understood: Collection[str] = ()) -> None:
    """Check a proposed acceptance, including after a transfer. Never run this to reverse an earlier sale."""
    records.check(request, "wwap.request", understood)
    check_book(quote, term, understood=understood)
    exchange.check_quote(request, quote, at, assets)
    records.check(acceptance, "wwap.acceptance", ("book/1", *understood))
    require("book/1" not in acceptance.get("extensions", {}), "MALFORMED",
            "The acceptance binds the book through the quote digest")
    exchange.check_acceptance(quote, acceptance, at)


def order_fee(order: Record, book: str, writers: Collection[str]) -> int:
    """Check the book binding on an already verified order and return its maximum entry fee (LDG-031).

    The signed record names the book. A later term does not invalidate that order.
    """
    terms = order.get("extensions", {}).get("book/1")
    require(terms is not None and "book/1" in order.get("critical_extensions", ()),
            "BINDING_MISMATCH", "An order for a book must name it in a critical extension")
    _BOOK(terms, "book/1")
    require(terms["book"] == book and order.get("record_keeper", order["issuer"]) in writers,
            "BINDING_MISMATCH", "The order does not apply to this book")
    return int(terms["fee"])
