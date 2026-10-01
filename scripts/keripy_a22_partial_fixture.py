#!/usr/bin/env python3
"""Pin two partial shares of one threshold-2 KERI inception body.

Run with KERIPY_CHECKOUT at CESR's scripts/KERIPY_PIN revision.
"""

import os
import sys
from pathlib import Path

checkout = Path(os.environ["KERIPY_CHECKOUT"]).resolve()
sys.path.insert(0, str(checkout / "src"))

from keri.core import Codens, Counter, Signer, eventing  # noqa: E402
from keri.core.serdering import SerderKERI  # noqa: E402
from keri.kering import Kinds, Vrsn_1_0  # noqa: E402

corpus = Path("crates/selo-kel/tests/corpus")
signers = [Signer(raw=bytes([seed]) * 32, transferable=True) for seed in (0x41, 0x42)]
event = eventing.incept(
    keys=[signer.verfer.qb64 for signer in signers],
    isith="2",
    ndigs=[],
    version=Vrsn_1_0,
    kind=Kinds.json,
)
assert SerderKERI(raw=event.raw).said == event.said
signatures = [signer.sign(ser=event.raw, index=index) for index, signer in enumerate(signers)]
assert all(
    signer.verfer.verify(signature.raw, event.raw)
    for signer, signature in zip(signers, signatures, strict=True)
)

for name, shares in (
    ("multisig-icp-share-0.cesr", signatures[:1]),
    ("multisig-icp-share-1.cesr", signatures[1:]),
    ("multisig-icp-full.cesr", signatures),
):
    wire = (
        event.raw
        + Counter(Codens.ControllerIdxSigs, count=len(shares), version=Vrsn_1_0).qb64b
        + b"".join(signature.qb64b for signature in shares)
    )
    (corpus / name).write_bytes(wire)
    print(f"{name}: {len(wire)} bytes; AID {event.pre}; SAID {event.said}")
