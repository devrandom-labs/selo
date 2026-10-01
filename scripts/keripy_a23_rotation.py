#!/usr/bin/env python3
"""Generate one deterministic signed rotation from Selo's pinned inception."""

import os
import sys
from pathlib import Path

checkout = Path(os.environ["KERIPY_CHECKOUT"]).resolve()
sys.path.insert(0, str(checkout / "src"))

from keri.core import Codens, Counter, Diger, Signer, eventing  # noqa: E402
from keri.core.serdering import SerderKERI  # noqa: E402
from keri.kering import Kinds, Vrsn_1_0  # noqa: E402

CORPUS = Path("crates/selo-kel/tests/corpus")
icp_wire = (CORPUS / "issuer-icp.cesr").read_bytes()
assert icp_wire.startswith(b'{"v":"KERI10JSON')
icp_size = int(icp_wire[16:22], 16)
icp = SerderKERI(raw=icp_wire[:icp_size])
next_key = Signer(raw=bytes([0x36]) * 32, transferable=True)
assert len(icp.ked["n"]) == 1
assert Diger(qb64=icp.ked["n"][0]).verify(ser=next_key.verfer.qb64b)

rotation = eventing.rotate(
    pre=icp.pre,
    keys=[next_key.verfer.qb64],
    dig=icp.said,
    sn=1,
    isith="1",
    ndigs=[],
    nsith="0",
    toad="0",
    wits=[],
    cuts=[],
    adds=[],
    data=[],
    version=Vrsn_1_0,
    kind=Kinds.json,
)
signature = next_key.sign(ser=rotation.raw, index=0)
assert next_key.verfer.verify(signature.raw, rotation.raw)
wire = (
    rotation.raw
    + Counter(Codens.ControllerIdxSigs, count=1, version=Vrsn_1_0).qb64b
    + signature.qb64b
)
path = CORPUS / "issuer-rot.cesr"
path.write_bytes(wire)
print(f"{path}: {len(wire)} bytes; AID {rotation.pre}; SAID {rotation.said}")
