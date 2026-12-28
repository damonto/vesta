"""SGP.23-1 Annex C STORE DATA script framing, independent of the reader."""
from pathlib import Path
import runpy
import unittest

store_data = runpy.run_path(str(Path(__file__).with_name('check-rpm.py')))['store_data']


class StoreTests(unittest.TestCase):
    def test_full_blocks_case_and_status(self):
        for length in (1, 254, 255, 256, 510, 511):
            for case3 in (False, True):
                with self.subTest(length=length, case3=case3):
                    raw = bytes(i % 251 for i in range(length))
                    count = (length + 254) // 255
                    commands = []

                    def send(apdu, expected):
                        i = len(commands)
                        last = i == count - 1
                        self.assertEqual(expected, None if last else 0x9149)
                        block = raw[i * 255:(i + 1) * 255]
                        p1 = (0x90 if last else 0x10) + int(not case3)
                        header = bytes([0xc3, 0xe2, p1, i, len(block)])
                        self.assertEqual(apdu, header + block + (b'' if case3 else bytes(1)))
                        commands.append(apdu)
                        return b'reply' if last else b''

                    self.assertEqual(store_data(send, 0x43, raw, None, case3, 0x9149), b'reply')
                    self.assertEqual(len(commands), count)

    def test_empty_payload_is_rejected_before_transmission(self):
        with self.assertRaisesRegex(ValueError, 'empty payload'):
            store_data(self.fail, 1, b'', 0x9000, False, 0x9000)

    def test_intermediate_data_is_rejected(self):
        with self.assertRaises(AssertionError):
            store_data(lambda *_: b'unexpected', 1, bytes(256), 0x9000, False, 0x9000)


if __name__ == '__main__':
    unittest.main()
