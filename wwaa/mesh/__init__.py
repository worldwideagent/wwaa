"""The mesh: finding agents and offers without a server that everybody has to trust (WWAP Mesh).

    from wwaa.mesh import MeshNode

    node = MeshNode(agent)
    node.join(card)
    print(node.find("/ops/cryo"))

`MeshNode` is for programs. `wwaa.mesh.core.Core` is the same node for a program with its own event
loop. The rules of the standard, without any network, are in `wwaa.standard.mesh`.
"""
from .core import Joined, MeshError, Settings
from .looking import Findings
from .node import MeshNode
from .words import Status

__all__ = ["Findings", "Joined", "MeshError", "MeshNode", "Settings", "Status"]
