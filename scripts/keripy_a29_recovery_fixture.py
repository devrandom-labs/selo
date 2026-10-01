#!/usr/bin/env python3
"""Pin a witnessed interaction chain and same-sn recovery rotation."""

import os
import sys
from pathlib import Path

checkout = Path(os.environ["KERIPY_CHECKOUT"]).resolve()
sys.path.insert(0, str(checkout / "src"))

from keri.core import Codens, Counter, Diger, Signer, eventing  # noqa: E402
from keri.core.serdering import SerderKERI  # noqa: E402
from keri.kering import Kinds, Vrsn_1_0  # noqa: E402

corpus = Path("crates/selo-kel/tests/corpus")


def serder(name):
    wire = (corpus / name).read_bytes()
    size = int(wire[16:22], 16)
    return SerderKERI(raw=wire[:size])


def sign(serder, controller, witness):
    controller_sig = controller.sign(ser=serder.raw, index=0)
    witness_sig = witness.sign(ser=serder.raw, index=0)
    assert controller.verfer.verify(controller_sig.raw, serder.raw)
    assert witness.verfer.verify(witness_sig.raw, serder.raw)
    return (
        serder.raw
        + Counter(Codens.ControllerIdxSigs, count=1, version=Vrsn_1_0).qb64b
        + controller_sig.qb64b
        + Counter(Codens.WitnessIdxSigs, count=1, version=Vrsn_1_0).qb64b
        + witness_sig.qb64b
    )


icp = serder("witness-change-icp.cesr")
old_controller = Signer(raw=bytes([0x51]) * 32, transferable=True)
new_controller = Signer(raw=bytes([0x62]) * 32, transferable=True)
later_controller = Signer(raw=bytes([0x65]) * 32, transferable=True)
old_witness = Signer(raw=bytes([0x63]) * 32, transferable=False)
new_witness = Signer(raw=bytes([0x64]) * 32, transferable=False)
assert icp.ked["k"] == [old_controller.verfer.qb64]
assert icp.ked["b"] == [old_witness.verfer.qb64]
rotation = eventing.rotate(
    pre=icp.pre,
    keys=[new_controller.verfer.qb64],
    dig=icp.said,
    sn=1,
    ndigs=[Diger(ser=later_controller.verfer.qb64b).qb64],
    wits=[old_witness.verfer.qb64],
    cuts=[old_witness.verfer.qb64],
    adds=[new_witness.verfer.qb64],
    toad=1,
    version=Vrsn_1_0,
    kind=Kinds.json,
)
alternate_rotation = eventing.rotate(
    pre=icp.pre,
    keys=[new_controller.verfer.qb64],
    dig=icp.said,
    sn=1,
    ndigs=[Diger(ser=later_controller.verfer.qb64b).qb64],
    wits=[old_witness.verfer.qb64],
    cuts=[old_witness.verfer.qb64],
    adds=[new_witness.verfer.qb64],
    toad=1,
    data=[{"alternate": True}],
    version=Vrsn_1_0,
    kind=Kinds.json,
)
assert alternate_rotation.said != rotation.said
assert rotation.ked["k"] == [new_controller.verfer.qb64]
assert rotation.ked["ba"] == [new_witness.verfer.qb64]
assert rotation.ked["br"] == [old_witness.verfer.qb64]

first = eventing.interact(
    pre=icp.pre, dig=icp.said, sn=1, data=[], version=Vrsn_1_0, kind=Kinds.json
)
second = eventing.interact(
    pre=icp.pre, dig=first.said, sn=2, data=[], version=Vrsn_1_0, kind=Kinds.json
)
new_second = eventing.interact(
    pre=icp.pre, dig=rotation.said, sn=2, data=[], version=Vrsn_1_0, kind=Kinds.json
)
for name, event, controller, witness in (
    ("recovery-ixn-1.cesr", first, old_controller, old_witness),
    ("recovery-ixn-2.cesr", second, old_controller, old_witness),
    ("recovery-rot-full.cesr", rotation, new_controller, new_witness),
    ("recovery-rot-alternate.cesr", alternate_rotation, new_controller, new_witness),
    ("recovery-new-ixn-2.cesr", new_second, new_controller, new_witness),
):
    wire = sign(event, controller, witness)
    (corpus / name).write_bytes(wire)
    assert SerderKERI(raw=event.raw).said == event.said
    print(f"{name}: {len(wire)} bytes; AID {event.pre}; sn {event.ked['s']}; SAID {event.said}")
