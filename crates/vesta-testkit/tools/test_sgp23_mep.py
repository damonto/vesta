"""SGP.23-1 Annex G permits either MEP-A2 allocation of the two Profile ports."""
import unittest
from unittest.mock import Mock

from pySim.esim.rsp import asn1_v3
from sgp23_mep import enable_on_ports


class MepAllocationTests(unittest.TestCase):
    def allocate(self, ports):
        iccids = [bytes.fromhex(value) for value in ('989209012143658709f5', '989209013254769810f9')]
        pending = iter(zip(iccids, ports, strict=True))

        def exchange(store, request_name, request, response_name):
            iccid, port = next(pending)
            self.assertEqual(request, {'profileIdentifier': ('iccid', iccid), 'refreshFlag': False})
            self.assertEqual(request_name, 'EnableProfileRequest')
            self.assertEqual(response_name, 'EnableProfileResponse')
            response = {'enableResult': 0}
            if port is not None:
                response['targetEsimPort'] = port
            return asn1_v3.decode(response_name, asn1_v3.encode(response_name, response))

        send = Mock()
        assigned = enable_on_ports(send, None, 'a2', iccids, {'exchange': exchange}, {})
        send.assert_not_called()
        return assigned

    def test_accepts_both_port_orders(self):
        for ports in ([1, 2], [2, 1]):
            with self.subTest(ports=ports):
                self.assertEqual(self.allocate(ports), ports)

    def test_rejects_missing_reserved_or_reused_ports(self):
        for ports in ([None, 1], [0, 1], [3, 1], [1, 1], [2, 2]):
            with self.subTest(ports=ports), self.assertRaises(AssertionError):
                self.allocate(ports)


if __name__ == '__main__':
    unittest.main()
