#!/usr/bin/env python3
"""Pin controller and delayed witness receipt frames for one KERI inception."""

import os
import sys
from pathlib import Path

checkout = Path(os.environ["KERIPY_CHECKOUT"]).resolve()
sys.path.insert(0, str(checkout / "src"))

from keri.core import Codens, Counter, Diger, Signer, eventing  # noqa: E402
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

# The rotation receipt indices address the resolved post-cut/add witness set.
rotator = Signer(raw=bytes([0x62]) * 32, transferable=True)
old_witness = Signer(raw=bytes([0x63]) * 32, transferable=False)
new_witness = Signer(raw=bytes([0x64]) * 32, transferable=False)
rotation_icp = eventing.incept(
    keys=[controller.verfer.qb64],
    ndigs=[Diger(ser=rotator.verfer.qb64b).qb64],
    wits=[old_witness.verfer.qb64],
    toad=1,
    version=Vrsn_1_0,
    kind=Kinds.json,
)
rotation = eventing.rotate(
    pre=rotation_icp.pre,
    keys=[rotator.verfer.qb64],
    dig=rotation_icp.said,
    sn=1,
    ndigs=[],
    wits=[old_witness.verfer.qb64],
    cuts=[old_witness.verfer.qb64],
    adds=[new_witness.verfer.qb64],
    toad=1,
    version=Vrsn_1_0,
    kind=Kinds.json,
)
assert SerderKERI(raw=rotation.raw).said == rotation.said
assert rotation.ked["br"] == [old_witness.verfer.qb64]
assert rotation.ked["ba"] == [new_witness.verfer.qb64]


def controller_attachment(signer, body):
    signature = signer.sign(ser=body, index=0)
    assert signer.verfer.verify(signature.raw, body)
    return Counter(Codens.ControllerIdxSigs, count=1, version=Vrsn_1_0).qb64b + signature.qb64b


def witness_attachment(signer, body):
    signature = signer.sign(ser=body, index=0)
    assert signer.verfer.verify(signature.raw, body)
    return Counter(Codens.WitnessIdxSigs, count=1, version=Vrsn_1_0).qb64b + signature.qb64b


for name, body, attachments in (
    (
        "witness-change-icp.cesr",
        rotation_icp.raw,
        controller_attachment(controller, rotation_icp.raw)
        + witness_attachment(old_witness, rotation_icp.raw),
    ),
    (
        "witness-change-rot-controller.cesr",
        rotation.raw,
        controller_attachment(rotator, rotation.raw),
    ),
    (
        "witness-change-rot-old-receipt.cesr",
        rotation.raw,
        witness_attachment(old_witness, rotation.raw),
    ),
    (
        "witness-change-rot-new-receipt.cesr",
        rotation.raw,
        witness_attachment(new_witness, rotation.raw),
    ),
    (
        "witness-change-rot-full.cesr",
        rotation.raw,
        controller_attachment(rotator, rotation.raw)
        + witness_attachment(new_witness, rotation.raw),
    ),
):
    wire = body + attachments
    (corpus / name).write_bytes(wire)
    parsed = SerderKERI(raw=body)
    print(f"{name}: {len(wire)} bytes; AID {parsed.pre}; SAID {parsed.said}")
