"""Bounded authority and conjunctive rights checks over pinned source revisions."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

# Actions that use someone else's content. Each one needs a right of the same
# name, whether or not the proposal mentions it. An action that is not listed
# and names no source is checked against the mandate only.
CONTENT_USES = frozenset(
    {
        "AI_TRAINING",
        "BUILD_ON",
        "DISTILL",
        "EVALUATE",
        "FINE_TUNE",
        "PUBLISH",
        "PUBLISH_EVALUATION",
        "PUBLISH_SYNTHESIS",
        "QUOTE",
        "REDISTRIBUTE",
        "REMOTE_PROCESS",
        "REPUBLISH",
        "SUBLICENSE",
        "TRAIN",
    }
)

# A grant may carry these limits. check_rights does not evaluate them yet, so
# a grant that has one never gives a yes.
UNEVALUATED_LIMITS = frozenset(
    {"audience", "purpose", "not_before", "expires_at", "remaining_depth"}
)
UNEVALUATED_DUTIES = frozenset({"critical", "obligations", "duties"})


def content_use(action: str) -> str | None:
    """The right this action needs, or None if it is not a listed content use."""
    name = action.upper().replace("-", "_").replace(" ", "_")
    return name if name in CONTENT_USES else None


@dataclass(frozen=True)
class Mandate:
    principal: str
    delegate: str
    actions: frozenset[str]
    recipients: frozenset[str]
    data_scope: frozenset[str]
    budget: int
    expires_at: int
    rights: frozenset[str] = frozenset()
    budget_id: str = "root"
    policy_epoch: int = 0
    not_before: int = 0
    max_per_op: int | None = None

    @property
    def operation_limit(self) -> int:
        return (
            self.budget
            if self.max_per_op is None
            else min(self.budget, self.max_per_op)
        )

    def __post_init__(self):
        if any(
            type(value) is not str or not value
            for value in (self.principal, self.delegate, self.budget_id)
        ):
            raise ValueError("missing authority")
        for n in (self.budget, self.expires_at, self.policy_epoch, self.not_before):
            if type(n) is not int or n < 0:
                raise ValueError("nonnegative integer required")
        if self.max_per_op is not None and (
            type(self.max_per_op) is not int or self.max_per_op < 0
        ):
            raise ValueError("invalid per-operation limit")
        if self.not_before >= self.expires_at:
            raise ValueError("empty mandate interval")
        for key in ("actions", "recipients", "data_scope", "rights"):
            values = getattr(self, key)
            if not isinstance(values, (set, frozenset, tuple, list)) or any(
                type(v) is not str or not v for v in values
            ):
                raise ValueError("invalid mandate scope")
            object.__setattr__(self, key, frozenset(values))

    def is_subset_of(self, root: Mandate) -> bool:
        return (
            self.principal == root.principal
            and self.budget_id == root.budget_id
            and self.policy_epoch == root.policy_epoch
            and self.actions <= root.actions
            and self.recipients <= root.recipients
            and self.data_scope <= root.data_scope
            and self.rights <= root.rights
            and self.budget <= root.budget
            and self.operation_limit <= root.operation_limit
            and self.expires_at <= root.expires_at
            and self.not_before >= root.not_before
        )


def _has_unevaluated_terms(grant) -> bool:
    return any(key in grant for key in UNEVALUATED_LIMITS) or any(
        grant.get(key) for key in UNEVALUATED_DUTIES
    )


def check_rights(
    root: str,
    graph: Mapping[str, dict],
    required,
    *,
    max_nodes: int = 128,
    max_edges: int = 512,
) -> str:
    """Check the root and every dependency. Incomplete graphs never authorize.

    Within the limits the order of the dependencies does not matter: a known
    refusal wins over a missing or malformed part (TS-02). An empty request
    or a term this function cannot check is indeterminate. The caller needs
    to evaluate the purpose, audience, dates, depth and duties (RGT-007).
    """
    visited, stack = set(), set()
    pending, remaining = [(root, False)], max_edges
    required = frozenset(required)
    incomplete = not required
    while pending:
        node, exiting = pending.pop()
        if exiting:
            stack.remove(node)
            visited.add(node)
            continue
        if node in visited:
            continue
        if node in stack:
            incomplete = True
            continue
        if len(visited) + len(stack) >= max_nodes:
            return "INDETERMINATE"
        grant = graph.get(node)
        if not isinstance(grant, dict):
            incomplete = True
            continue
        if grant.get("revoked") is True:
            return "DENY"
        if grant.get("revoked", False) is not False or _has_unevaluated_terms(grant):
            incomplete = True
        allowed = grant.get("rights")
        if not isinstance(allowed, (set, frozenset, list, tuple)) or any(
            type(right) is not str for right in allowed
        ):
            if required & {"AI_TRAINING", "REDISTRIBUTE"}:
                return "DENY"
            incomplete = True
        elif not required <= set(allowed):
            return "DENY"
        if grant.get("complete") is not True or grant.get("fresh") is not True:
            incomplete = True
        edges = grant.get("dependencies")
        if not isinstance(edges, (list, tuple)) or len(edges) > remaining:
            # Do not follow it. What is already known can still refuse.
            incomplete = True
            continue
        remaining -= len(edges)
        named = [dep for dep in edges if type(dep) is str and dep]
        if len(named) < len(edges):
            incomplete = True
        stack.add(node)
        pending.append((node, True))
        pending.extend((dep, False) for dep in named)
    return "INDETERMINATE" if incomplete else "ALLOW"
