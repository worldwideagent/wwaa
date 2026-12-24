"""Locators, address groups and hosts that are never used (mesh.md 2 and 11, MSH-009, MSH-028, MSH-057)."""
import re
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from typing import Any, TypeVar

from . import rules
from .bundled import require

_Item = TypeVar("_Item")
_Address = IPv4Address | IPv6Address
_FORBIDDEN = tuple(ip_network(text) for text in rules.FORBIDDEN_NETWORKS)
_PRIVATE = tuple(ip_network(text) for text in rules.PRIVATE_NETWORKS)
_IPV4_INSIDE = tuple(ip_network(text) for text in rules.IPV4_IN_IPV6)

_HOST = r"(?P<host>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?::(?P<port>[0-9]{1,5}))?"
_PATH = r"(?P<path>/[!-~]*)?"
_IDENTITY = r"shake256-512:[0-9a-f]{128}"
# The form of the address of each binding of section 11. Any other binding has any printable text.
_FORMS = {
    "https": re.compile(f"https://{_HOST}{_PATH}"),
    "https-quic": re.compile(f"https://{_HOST}{_PATH}"),
    "frame-websocket": re.compile(f"wss://{_HOST}"),
    "frame-stream": re.compile(f"tls://{_HOST}"),
    "mailbox": re.compile(_IDENTITY),
    "bpv7": re.compile(f"dtn://{_IDENTITY.replace(':', '[.]')}/msg"),
}
_PORTS = {"https": 443, "https-quic": 443, "frame-websocket": 443, "frame-stream": 9754}


# Locators

@dataclass(frozen=True)
class HostPort:
    """Where a connection goes. `host` is a name or an address literal without brackets."""
    host: str
    port: int
    path: str = ""

    @property
    def literal(self) -> _Address | None:
        """The address, or None for a name that has to be resolved."""
        try:
            return ip_address(self.host)
        except ValueError:
            return None


def check_locator(binding: str, address: str) -> None:
    """Refuse an address that does not have the form of its binding (MSH-009, MSH-057)."""
    form = _FORMS.get(binding)
    match = form.fullmatch(address) if form else None
    path = match and match.groupdict().get("path")
    require(form is None or (match is not None and not (path and (path.endswith("/") or "?" in path or "#" in path))),
            "MALFORMED", f"An address does not have the form of the binding {binding[:80]}")


def host_port(binding: str, address: str) -> HostPort | None:
    """Read a checked locator. None when the binding does not open a connection to a host."""
    if binding not in _PORTS:
        return None
    match = _FORMS[binding].fullmatch(address)
    if match is None:
        raise ValueError("Check a locator before it is read")
    parts = match.groupdict()
    return HostPort(parts["host"].strip("[]").lower(), int(parts["port"] or _PORTS[binding]), parts.get("path") or "")


def usable(at: Iterable[Mapping[str, Any]], bindings: Collection[str], *,
           from_mailbox: bool = False) -> list[Mapping[str, Any]]:
    """The locators that a client can try, one after another (MSH-046, MSH-057).

    `bindings` are those that it implements. With `from_mailbox` the record is that of a
    mailbox, and nobody goes on from one mailbox to a second.
    """
    return [locator for locator in at if locator["binding"] in bindings
            and not (from_mailbox and locator["binding"] == "mailbox")]


# Hosts and groups

def host_of(address: str) -> str:
    """One text for each address, whatever form it has."""
    value = ip_address(address)
    if isinstance(value, IPv6Address) and any(value in network for network in _IPV4_INSIDE):
        value = IPv4Address(int(value) & 0xFFFF_FFFF)
    return str(value)


def one_host(address: str) -> str:
    """One text for everything that counts as one host of a connection: an IPv4 address, or the first 64 bits of IPv6.

    Whoever has one IPv6 address has all others with these bits (MSH-028).
    """
    value = ip_address(host_of(address))
    return str(value) if isinstance(value, IPv4Address) else str(IPv6Address(int(value) >> 64 << 64)) + "/64"


def same_host(one: str | None, other: str) -> bool:
    """Whether a further question to `other` belongs to the attempt that brought an answer from `one` (MSH-028)."""
    return one is not None and one_host(one) == one_host(other)


def allowed(address: str, mesh: str = rules.PUBLIC_MESH, *, came_from: str | None = None,
            opened: bool = False) -> bool:
    """Whether a remote record may lead to this address. Ask after a name was resolved (MSH-028)."""
    host = ip_address(host_of(address))
    if mesh != rules.PUBLIC_MESH:
        return True
    private = tuple(network for network in _FORBIDDEN if network not in _PRIVATE)
    if any(host in network for network in private if network.version == host.version):
        return False
    if not any(host in network for network in _PRIVATE if network.version == host.version):
        return True
    if came_from is None:
        return False
    source = ip_address(host_of(came_from))
    there = [network for network in _PRIVATE if network.version == source.version and source in network]
    return host == source or opened and any(host in network for network in there)


def address_group(binding: str, address: str | None) -> str:
    """The address group of section 2: a network, or the binding when there is no address."""
    if address is None:
        return binding
    host = ip_address(host_of(address))
    bits = rules.GROUP_BITS_IPV4 if host.version == 4 else rules.GROUP_BITS_IPV6
    return str(ip_network((host, bits), strict=False))


def group_of_named(at: Iterable[Mapping[str, Any]], bindings: Collection[str],
                   resolved: Mapping[str, str] | None = None) -> str | None:
    """The group of a node that was only named: that of the first address the client can use (MSH-033).

    `bindings` are those that the client implements, and `resolved` has the addresses of
    names that it already looked up. A name that it did not look up counts for its binding,
    so that many names cannot count as many networks. None when no address is usable.
    """
    for locator in at:
        if locator["binding"] in bindings:
            place = host_port(locator["binding"], locator["address"])
            if place is None:
                return locator["binding"]
            known = str(place.literal) if place.literal else (resolved or {}).get(place.host)
            return address_group(locator["binding"], known)
    return None


def limit_applies(groups: Iterable[str]) -> bool:
    """Whether a node applies the group limit. `groups` are those of all its contacts (section 2)."""
    return len(set(groups)) >= rules.GROUPS_WITHOUT_LIMIT


def under_group_limit(items: Iterable[_Item], group: Callable[[_Item], str], limited: bool,
                      taken: Counter[str] | None = None) -> list[_Item]:
    """The items in their order, without the third one of any address group (section 2).

    `taken` counts what was chosen before, and is changed.
    """
    taken = Counter() if taken is None else taken
    chosen = []
    for item in items:
        name = group(item)
        if not limited or taken[name] < rules.GROUP_LIMIT:
            taken[name] += 1
            chosen.append(item)
    return chosen
