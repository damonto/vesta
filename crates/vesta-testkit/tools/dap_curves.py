"""GlobalPlatform Table B-2 named curves used by the Linux LOAD fixtures."""
from typing import NamedTuple


class DapCurve(NamedTuple):
    reference: int
    openssl_name: str
    bits: int


CURVES = {
    "p256": DapCurve(0, "P-256", 256),
    "p384": DapCurve(1, "P-384", 384),
    "p521": DapCurve(2, "P-521", 521),
    "bp256r1": DapCurve(3, "brainpoolP256r1", 256),
    "bp256t1": DapCurve(4, "brainpoolP256t1", 256),
    "bp384r1": DapCurve(5, "brainpoolP384r1", 384),
    "bp384t1": DapCurve(6, "brainpoolP384t1", 384),
    "bp512r1": DapCurve(7, "brainpoolP512r1", 512),
    "bp512t1": DapCurve(8, "brainpoolP512t1", 512),
}
