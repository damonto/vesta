"""GlobalPlatform Table B-2 named curves used by the Linux LOAD fixtures."""
from typing import NamedTuple


class DapCurve(NamedTuple):
    reference: int
    bits: int


CURVES = {
    "p256": DapCurve(0, 256),
    "p384": DapCurve(1, 384),
    "p521": DapCurve(2, 521),
    "bp256r1": DapCurve(3, 256),
    "bp256t1": DapCurve(4, 256),
    "bp384r1": DapCurve(5, 384),
    "bp384t1": DapCurve(6, 384),
    "bp512r1": DapCurve(7, 512),
    "bp512t1": DapCurve(8, 512),
}
