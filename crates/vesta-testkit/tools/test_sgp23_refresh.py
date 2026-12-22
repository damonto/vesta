"""SGP.23 terminal-side REFRESH handling across valid command encodings."""
import unittest

from sgp23 import fetch_refresh, proactive_response


class RefreshTests(unittest.TestCase):
    def test_echoes_original_command_details_and_uses_advertised_length(self):
        for details in ('8103fe0104', '0103020109', '7f800103fa0104'):
            with self.subTest(details=details):
                encoded = bytes.fromhex(details)
                fields = encoded + bytes.fromhex('820281828500')
                command = bytes([0xd0, len(fields)]) + fields
                payload, le = proactive_response(bytes([0x91, len(command)]))
                self.assertEqual(payload, b'')

                def send(apdu):
                    self.assertEqual(apdu, bytes([0x80, 0x12, 0, 0, len(command)]))
                    return command

                self.assertEqual(fetch_refresh(send, le, encoded[-1]), encoded)

    def test_rejects_truncated_alpha_identifier(self):
        command = bytes.fromhex('d00b8103010104820281828501')
        with self.assertRaises(AssertionError):
            fetch_refresh(lambda _: command, len(command), 4)

    def test_zero_le_fetches_256_bytes(self):
        details = bytes.fromhex('8103010104')
        command = bytes.fromhex('d081fd') + details + bytes.fromhex('820281828581f1') + b'A' * 241
        payload, le = proactive_response(bytes.fromhex('bf31038001009100'))
        self.assertEqual(payload, bytes.fromhex('bf3103800100'))

        def send(apdu):
            self.assertEqual(apdu, bytes.fromhex('8012000000'))
            return command

        self.assertEqual(fetch_refresh(send, le, 4), details)


if __name__ == '__main__':
    unittest.main()
