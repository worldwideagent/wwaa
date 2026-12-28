"""WWAP Market. Verify signers before evaluating a call or its offers."""

from . import budgets, calls, evidence, ranking
from .calls import (
    PROFILES,
    check_amount,
    check_call,
    check_files,
    has_hold,
    obliges,
    parties,
)
from .listing import OfferList
from .offers import check_entry, check_offer
from .purchases import check_acceptance
from .ranking import check_result

__all__ = [
    "PROFILES",
    "OfferList",
    "check_acceptance",
    "check_amount",
    "check_call",
    "check_entry",
    "check_files",
    "check_offer",
    "check_result",
    "has_hold",
    "obliges",
    "parties",
]

FORM_RULES = {
    "wwap.call": calls._call,
    "wwap.offer-list": ranking._list,
    "wwap.call-result": ranking._result,
    "wwap.evidence-policy": evidence._policy,
    "wwap.budget": budgets._budget,
    "wwap.budget-account": budgets._account,
}
