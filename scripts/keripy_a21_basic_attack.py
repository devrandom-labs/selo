#!/usr/bin/env python3
"""Generate one SAID-valid, signed basic-prefix key-mismatch attack.

Use the pinned keripy checkout via KERIPY_CHECKOUT. The victim prefix is the
first deterministic signer; the controller key/signature belong to the second.
The fixture tests the exact Selo published-CESR boundary, not key secrecy.
"""

import json
import os
import sys
from pathlib import Path

checkout = Path(os.environ["KERIPY_CHECKOUT"]).resolve()
sys.path.insert(0, str(checkout / "src"))

from keri.core.coring import Kinds, Saider  # noqa: E402
from keri.core.counting import Vrsn_1_0  # noqa: E402
from keri.core.eventing import incept  # noqa: E402
from keri.core.serdering import SerderKERI  # noqa: E402
from keri.core.signing import Salter  # noqa: E402
from keri.kering import ValidationError  # noqa: E402

signers = Salter(raw=b"g\x15\x89\x1a@\xa4\xa47\x07\xb9Q\xb8\x18\xcdJW").signers(
    count=2, transferable=True, temp=True
)
base = incept(
    keys=[signers[0].verfer.qb64],
    ndigs=[],
    kind=Kinds.json,
    version=Vrsn_1_0,
)
assert base.pre == signers[0].verfer.qb64
body = dict(base.sad)
body["k"] = [signers[1].verfer.qb64]
_, body = Saider.saidify(sad=body)
raw = json.dumps(body, separators=(",", ":")).encode()
assert len(raw) == int(body["v"][10:16], 16)
assert Saider(qb64=body["d"]).verify(sad=body)
try:
    SerderKERI(raw=raw, verify=False)._verify()
except ValidationError as error:
    assert "Mismatch prefix" in str(error), str(error)
else:
    raise AssertionError("pinned keripy accepted a wrong controller key")

signature = signers[1].sign(ser=raw, index=0)
wire = raw + b"-AAB" + signature.qb64b
path = Path("crates/selo-kel/tests/corpus/invalid-basic-key.cesr")
path.write_bytes(wire)
print(f"wrote {path}: {len(wire)} signed bytes, keripy rejected key mismatch")
