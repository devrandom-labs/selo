#!/usr/bin/env python3
"""Pin a witnessed threshold-2 rekey with sparse prior-next positions."""

import os
import sys
from pathlib import Path

checkout = Path(os.environ["KERIPY_CHECKOUT"]).resolve()
sys.path.insert(0, str(checkout / "src"))

from keri.core import Codens, Counter, Diger, Signer, eventing  # noqa: E402
from keri.core.serdering import SerderKERI  # noqa: E402
from keri.kering import Kinds, Vrsn_1_0  # noqa: E402

corpus = Path("crates/selo-kel/tests/corpus")


def signer(seed, transferable=True):
    return Signer(raw=bytes([seed]) * 32, transferable=transferable)


def controller_group(signatures):
    return (
        Counter(Codens.ControllerIdxSigs, count=len(signatures), version=Vrsn_1_0).qb64b
        + b"".join(signature.qb64b for signature in signatures)
    )


def witness_group(signature):
    return Counter(Codens.WitnessIdxSigs, count=1, version=Vrsn_1_0).qb64b + signature.qb64b


def save(name, event, attachments):
    assert SerderKERI(raw=event.raw).said == event.said
    wire = event.raw + attachments
    (corpus / name).write_bytes(wire)
    print(f"{name}: {len(wire)} bytes; AID {event.pre}; sn {event.ked['s']}; SAID {event.said}")


initial = [signer(0x71), signer(0x72)]
committed = [signer(seed) for seed in (0x73, 0x74, 0x75, 0x76)]
following = signer(0x77)
old_witness = signer(0x78, transferable=False)
new_witness = signer(0x79, transferable=False)

icp = eventing.incept(
    keys=[key.verfer.qb64 for key in initial],
    isith="2",
    ndigs=[Diger(ser=key.verfer.qb64b).qb64 for key in committed],
    nsith="2",
    wits=[old_witness.verfer.qb64],
    toad=1,
    version=Vrsn_1_0,
    kind=Kinds.json,
)
icp_signatures = [key.sign(ser=icp.raw, index=index) for index, key in enumerate(initial)]
icp_receipt = old_witness.sign(ser=icp.raw, index=0)
save("group-rekey-icp-full.cesr", icp, controller_group(icp_signatures) + witness_group(icp_receipt))

# Current indices 0/1 reveal noncontiguous prior-next positions 3/1.
rotation_signers = [committed[3], committed[1]]
rot = eventing.rotate(
    pre=icp.pre,
    keys=[key.verfer.qb64 for key in rotation_signers],
    dig=icp.said,
    sn=1,
    isith="2",
    ndigs=[Diger(ser=following.verfer.qb64b).qb64],
    nsith="1",
    wits=[old_witness.verfer.qb64],
    cuts=[old_witness.verfer.qb64],
    adds=[new_witness.verfer.qb64],
    toad=1,
    version=Vrsn_1_0,
    kind=Kinds.json,
)
rot_signatures = [
    signer.sign(ser=rot.raw, index=index, ondex=prior)
    for index, (signer, prior) in enumerate(zip(rotation_signers, (3, 1), strict=True))
]
old_receipt = old_witness.sign(ser=rot.raw, index=0)
new_receipt = new_witness.sign(ser=rot.raw, index=0)
save("group-rekey-rot-share-0.cesr", rot, controller_group(rot_signatures[:1]))
save("group-rekey-rot-share-1.cesr", rot, controller_group(rot_signatures[1:]))
save("group-rekey-rot-old-receipt.cesr", rot, witness_group(old_receipt))
save("group-rekey-rot-new-receipt.cesr", rot, witness_group(new_receipt))
save("group-rekey-rot-full.cesr", rot, controller_group(rot_signatures) + witness_group(new_receipt))
wrong_opening = rotation_signers[0].sign(ser=rot.raw, index=0, ondex=0)
save(
    "group-rekey-rot-wrong-ondex.cesr",
    rot,
    controller_group([wrong_opening, rot_signatures[1]]) + witness_group(new_receipt),
)

ixn = eventing.interact(
    pre=icp.pre, dig=rot.said, sn=2, data=[], version=Vrsn_1_0, kind=Kinds.json
)
ixn_signatures = [
    signer.sign(ser=ixn.raw, index=index) for index, signer in enumerate(rotation_signers)
]
ixn_receipt = new_witness.sign(ser=ixn.raw, index=0)
save("group-rekey-ixn-full.cesr", ixn, controller_group(ixn_signatures) + witness_group(ixn_receipt))
old_ixn_signatures = [signer.sign(ser=ixn.raw, index=index) for index, signer in enumerate(initial)]
old_ixn_receipt = old_witness.sign(ser=ixn.raw, index=0)
save(
    "group-rekey-ixn-old-authority.cesr",
    ixn,
    controller_group(old_ixn_signatures) + witness_group(old_ixn_receipt),
)
