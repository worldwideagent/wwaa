"""WWAP Mesh: its records with their checks, and its decisions (mesh.md).

Nothing here reads a clock, a file or a network, and nothing draws a random number. The
caller passes the time, the draw and what others answered. `wwaa.mesh` is the node and the
client that use this package.

| Module | What is in it |
| --- | --- |
| `rules` | Every number of the protocol, with the identifier of its rule |
| `names` | Names of objects, topics, keys and regions |
| `tree` | Roots, paths, files in pieces and feeds |
| `addresses` | Locators, address groups, hosts that are never used |
| `forms` | The form of every record, and of the bodies of `find`, `get` and `put` |
| `signing` | Copies with foreign signatures, and evidence of many identities |
| `finding` | Positions, `filter/1` and the check of an answer |
| `slots`, `holding` | Replacement, marks, places, and what a holder keeps and returns |
| `joining`, `contacts` | Candidates, attempts, contacts and the state of a node |
| `lookup` | Whom to name and to ask |
| `publishing` | The copies of own records |
| `upkeep` | The timer, the clock, holding back and healing |
| `limits` | What one address and one address group may ask for |
| `books` | Records and heads of a book at a holder |
| `mailbox`, `carrying` | Parcels, packs and bundles |
"""
from .forms import FORM_RULES, TYPES, build, check
from .names import WHOLE_SPACE, Region, key_of, keys_of, read_object
from .signing import check_signed, clean, gather_each

__all__ = ["FORM_RULES", "TYPES", "WHOLE_SPACE", "Region", "build", "check", "check_signed", "clean", "gather_each",
           "key_of", "keys_of", "read_object"]
