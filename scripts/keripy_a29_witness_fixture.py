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

quorum_witnesses = [
    Signer(raw=bytes([seed]) * 32, transferable=False) for seed in (0x52, 0x54, 0x56)
]
quorum = eventing.incept(
    keys=[controller.verfer.qb64],
    ndigs=[],
    wits=[signer.verfer.qb64 for signer in quorum_witnesses],
    toad=2,
    version=Vrsn_1_0,
    kind=Kinds.json,
)
assert SerderKERI(raw=quorum.raw).said == quorum.said
quorum_controller = controller.sign(ser=quorum.raw, index=0)
quorum_controller_group = (
    Counter(Codens.ControllerIdxSigs, count=1, version=Vrsn_1_0).qb64b
    + quorum_controller.qb64b
)
quorum_receipts = [
    signer.sign(ser=quorum.raw, index=index)
    for index, signer in enumerate(quorum_witnesses)
]
for index, signer in enumerate(quorum_witnesses):
    assert signer.verfer.verify(quorum_receipts[index].raw, quorum.raw)
quorum_receipt_groups = [
    Counter(Codens.WitnessIdxSigs, count=1, version=Vrsn_1_0).qb64b
    + quorum_receipts[index].qb64b
    for index in (0, 2)
]
quorum_full_group = (
    Counter(Codens.WitnessIdxSigs, count=2, version=Vrsn_1_0).qb64b
    + quorum_receipts[0].qb64b
    + quorum_receipts[2].qb64b
)
for name, attachments in (
    ("witness-quorum-controller.cesr", quorum_controller_group),
    ("witness-quorum-receipt-0.cesr", quorum_receipt_groups[0]),
    ("witness-quorum-receipt-2.cesr", quorum_receipt_groups[1]),
    ("witness-quorum-full.cesr", quorum_controller_group + quorum_full_group),
):
    wire = quorum.raw + attachments
    (corpus / name).write_bytes(wire)
    print(f"{name}: {len(wire)} bytes; AID {quorum.pre}; SAID {quorum.said}")
