#!/usr/bin/env python3
"""Generate signed, deterministic KEL coordinates for A22 escrow indexing.

Run with KERIPY_CHECKOUT pointing at the pinned keripy revision used by CESR.
"""

import os
import sys
from pathlib import Path

checkout = Path(os.environ["KERIPY_CHECKOUT"]).resolve()
sys.path.insert(0, str(checkout / "src"))

from keri.core import Codens, Counter, Signer, eventing  # noqa: E402
from keri.core.serdering import SerderKERI  # noqa: E402
from keri.kering import Kinds, Vrsn_1_0  # noqa: E402

CORPUS = Path("crates/selo-kel/tests/corpus")


def body(name):
    wire = (CORPUS / name).read_bytes()
    assert wire.startswith(b'{"v":"KERI10JSON')
    size = int(wire[16:22], 16)
    assert 0 < size < len(wire)
    return wire[:size]


def sign(serder, signer):
    signature = signer.sign(ser=serder.raw, index=0)
    assert signer.verfer.verify(signature.raw, serder.raw)
    return (
        serder.raw
        + Counter(Codens.ControllerIdxSigs, count=1, version=Vrsn_1_0).qb64b
        + signature.qb64b
    )


issuer_key = Signer(raw=bytes([0x34]) * 32, transferable=True)
issuer_icp = SerderKERI(raw=body("issuer-icp.cesr"))
issuer_ixn = SerderKERI(raw=body("issuer-ixn.cesr"))
assert issuer_icp.ked["k"] == [issuer_key.verfer.qb64]
issuer_second = eventing.interact(
    pre=issuer_icp.pre,
    dig=issuer_ixn.said,
    sn=2,
    data=[],
    version=Vrsn_1_0,
    kind=Kinds.json,
)

holder_key = Signer(raw=bytes([0x35]) * 32, transferable=True)
holder_icp = eventing.incept(
    keys=[holder_key.verfer.qb64],
    ndigs=[],
    version=Vrsn_1_0,
    kind=Kinds.json,
)
holder_ixn = eventing.interact(
    pre=holder_icp.pre,
    dig=holder_icp.said,
    sn=1,
    data=[],
    version=Vrsn_1_0,
    kind=Kinds.json,
)

for name, serder, signer in (
    ("issuer-ixn-2.cesr", issuer_second, issuer_key),
    ("holder-icp.cesr", holder_icp, holder_key),
    ("holder-ixn.cesr", holder_ixn, holder_key),
):
    wire = sign(serder, signer)
    (CORPUS / name).write_bytes(wire)
    print(f"{name}: {len(wire)} bytes; AID {serder.pre}; sn {serder.ked['s']}")
