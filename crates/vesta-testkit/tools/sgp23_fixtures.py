"""SGP.23-1 Profile and icon fixtures shared by the lab and its test clients."""
from pathlib import Path
import struct
import zlib


def prepare_notification_orders(upp):
    fixtures = Path(__file__).resolve().parents[1] / 'fixtures/rsp'
    for order in ('ALL', 'LIFECYCLE', 'NO-INSTALL', 'OTHER', 'RPM', 'RPM-OTHER', 'SECOND'):
        number = 2 if order == 'SECOND' else 1
        package = (fixtures / f'sgp23-operational{number}.der').read_bytes()
        (upp / f'VESTA-NOTIF-{order}.der').write_bytes(package)


def sample_png(number):
    """Generate a 64 by 64 RGB icon when the Annex H files are unavailable."""
    def chunk(kind, data):
        return struct.pack('>I', len(data)) + kind + data + struct.pack('>I', zlib.crc32(kind + data))
    rgb = bytes(255 if n == number else 0 for n in (1, 2, 3))
    size = 64
    scanline = b'\0' + rgb * size
    return (bytes.fromhex('89504e470d0a1a0a') + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(scanline * size)) + chunk(b'IEND', b''))


def profile_icon(directory, number):
    return (directory / f'profile_O{number}.png').read_bytes() if directory else sample_png(number)
