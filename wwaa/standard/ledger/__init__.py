"""Rules of WWAP Ledger. Callers supply authenticated records and the certified current term."""

from .forms import FORM_RULES, check

__all__ = ["FORM_RULES", "check"]
