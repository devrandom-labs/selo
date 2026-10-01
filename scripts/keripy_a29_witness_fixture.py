#!/usr/bin/env python3
"""Pin controller and delayed witness receipt frames for one KERI inception."""

import os
import sys
from pathlib import Path

checkout = Path(os.environ["KERIPY_CHECKOUT"]).resolve()
sys.path.insert(0, str(checkout / "src"))

from keri.core import Codens, Counter, Signer, eventing  # noqa: E402
from keri.core.serdering import SerderKERI  # noqa: E402
from keri.kering import Kinds, Vrsn_1_0  # noqa: E402

corpus = Path("crates/selo-kel/tests/corpus")
controller = Signer(raw=bytes([0x51]) * 32, transferable=True)
witness = Signer(raw=bytes([0x52]) * 32, transferable=False)
impostor = Signer(raw=bytes([0x53]) * 32, transferable=False)
event = eventing.incept(
    keys=[controller.verfer.qb64],
    ndigs=[],
    wits=[witness.verfer.qb64],
    toad=1,
    version=Vrsn_1_0,
    kind=Kinds.json,
)
assert SerderKERI(raw=event.raw).said == event.said
assert event.ked["b"] == [witness.verfer.qb64] and event.ked["bt"] == "1"
controller_sig = controller.sign(ser=event.raw, index=0)
witness_sig = witness.sign(ser=event.raw, index=0)
forged_sig = impostor.sign(ser=event.raw, index=0)
assert controller.verfer.verify(controller_sig.raw, event.raw)
assert witness.verfer.verify(witness_sig.raw, event.raw)

controller_group = (
    Counter(Codens.ControllerIdxSigs, count=1, version=Vrsn_1_0).qb64b
    + controller_sig.qb64b
)
witness_group = (
    Counter(Codens.WitnessIdxSigs, count=1, version=Vrsn_1_0).qb64b
    + witness_sig.qb64b
)
forged_group = (
    Counter(Codens.WitnessIdxSigs, count=1, version=Vrsn_1_0).qb64b
    + forged_sig.qb64b
)
for name, attachments in (
    ("witness-icp-controller.cesr", controller_group),
    ("witness-icp-receipt.cesr", witness_group),
    ("witness-icp-full.cesr", controller_group + witness_group),
    ("witness-icp-forged-receipt.cesr", forged_group),
):
    wire = event.raw + attachments
    (corpus / name).write_bytes(wire)
    print(f"{name}: {len(wire)} bytes; AID {event.pre}; SAID {event.said}")
