"""SGP.23-1 MEP-A2 port allocation and unordered Profile and notification lists."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from pySim.esim.rsp import asn1_v3
from sgp23_mep import busy_memory_reset, check_port_list, enable_on_ports, perform
from sgp23_mep_full import snapshot


class MepSnapshotTests(unittest.TestCase):
    def test_snapshot_ignores_list_order_but_detects_state_and_notification_changes(self):
        ids = [bytes.fromhex(value) for value in ('989209012143658709f5', '989209013254769810f9')]

        def observe(order, state=1, address='example.com'):
            profiles = [dict(iccid=ids[i], profileState=state if i else 0) for i in order]
            notices = [dict(seqNumber=i, profileManagementOperation=(b'\x80', 1),
                            notificationAddress=address, iccid=ids[i]) for i in order]
            replies = {
                asn1_v3.encode('ProfileInfoListRequest', {}): asn1_v3.encode(
                    'ProfileInfoListResponse', ('profileInfoListOk', profiles)),
                asn1_v3.encode('ListNotificationRequest', {}): asn1_v3.encode(
                    'ListNotificationResponse', ('notificationMetadataList', notices)),
            }
            return snapshot(replies.__getitem__, ids)

        initial = observe([0, 1])
        self.assertEqual(initial, observe([1, 0]))
        self.assertNotEqual(initial, observe([1, 0], state=0))
        self.assertNotEqual(initial, observe([1, 0], address='other.example.com'))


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


class MepReadbackTests(unittest.TestCase):
    ids = tuple(bytes([i]) * 10 for i in range(1, 4))

    def test_too_many_profiles_fail_before_enabling_any(self):
        exchange = Mock()
        with self.assertRaises(AssertionError):
            enable_on_ports(Mock(), None, 'a2', self.ids, {'exchange': exchange}, {})
        exchange.assert_not_called()

    def test_configuration_failure_disconnects_the_reader(self):
        connection = Mock()
        args = SimpleNamespace(client='mep-list', mep='a2')
        rpm = {'connect_card': lambda: (connection, Mock())}
        with patch('sgp23_mep.configure', side_effect=RuntimeError('bad ATR')), \
                self.assertRaisesRegex(RuntimeError, 'bad ATR'):
            perform(args, {}, rpm, Mock(), self.ids)
        connection.disconnect.assert_called_once_with()

    def test_a2_enable_rejects_an_occupied_port_before_reset(self):
        import sgp23_sequences as suite

        send = Mock()
        reply = {'enableResult': 0, 'targetEsimPort': 2}
        with patch.dict(suite.notifications, exchange=Mock(return_value=reply)), \
                patch.dict(suite.switch, initialize_ports=Mock()), patch.dict(suite.rpm, select_isdr=Mock()):
            with self.assertRaises(AssertionError):
                suite.change_profile(send, None, 'a2', 'enable', self.ids[1], occupied=(2,))
            send.power_on.assert_not_called()
            _, port = suite.change_profile(send, None, 'a2', 'enable', self.ids[1], occupied=(1,))
            self.assertEqual(port, 2)
            send.power_on.assert_called_once_with()

    def test_only_other_enabled_mep_b_port_may_report_disabled(self):
        for mode, ports, command in [('b', [0, 1], 0), ('b', [0, 1], 1),
                                     ('a1', [1, 2], 0), ('a2', [2, 1], 0)]:
            entries = [dict(iccid=self.ids[i], profileState=1, enabledOnEsimPort=p)
                       for i, p in enumerate(ports)]
            entries.append(dict(iccid=self.ids[2], profileState=0))

            def check(records):
                return check_port_list(('profileInfoListOk', records[::-1]), self.ids, ports, mode, command)

            with self.subTest(mode=mode, command=command):
                self.assertEqual(check(entries), entries)
                with self.assertRaises(AssertionError):
                    check(entries[:2])
                for i, entry in enumerate(entries):
                    for change in [dict(profileState=int(i == 2)), dict(profileState=2),
                                   dict(enabledOnEsimPort=ports[(i + 1) % 2])]:
                        altered = entries.copy()
                        altered[i] = dict(entry, **change)
                        if mode == 'b' and i == 1 - command and change == dict(profileState=0):
                            self.assertEqual(check(altered), altered)
                        else:
                            with self.assertRaises(AssertionError):
                                check(altered)

    def test_reset_reopens_original_a2_assignments_and_rejects_swapped_iccids(self):
        from sgp23_mep_reset import run_sequence

        replies = {'SetDefaultDpAddressRequest': {'setDefaultDpAddressResult': 0},
                   'ListNotificationRequest': ('notificationMetadataList', [])}
        peer = {'exchange': lambda _, name, *args: replies[name]}
        info = {'ICCIDS': self.ids, 'ADDRESS': 'example.com'}

        with TemporaryDirectory() as directory, patch('sgp23_mep_reset.configure'), \
                patch('sgp23_mep_reset.enable_on_ports', return_value=[2, 1]):
            def phase(name, readback):
                args = SimpleNamespace(mep='a2', sequence=4, phase=name, state_dir=Path(directory))
                selected = []

                def send(apdu):
                    if apdu.startswith(bytes.fromhex('807c')):
                        selected.append(apdu[3])
                    if apdu == bytes.fromhex('00b000000a'):
                        return readback[selected[-1]]
                    return b''

                run_sequence(args, info, peer, {'select_isdr': Mock()}, None, None,
                             connect_card=lambda: (Mock(), send), install=Mock())

            phase('configure', {})
            phase('busy-reopen', {2: self.ids[0], 1: self.ids[1]})
            with self.assertRaises(AssertionError):
                phase('busy-reopen', {1: self.ids[0], 2: self.ids[1]})

    def test_busy_reset_checks_enabled_state_before_queueing_sms(self):
        for mode, ports in [('a1', [1, 2]), ('a2', [2, 1]), ('b', [0, 1])]:
            for index in (0, 1):
                if mode == 'b' and ports[index] != 1:
                    continue
                entries = [dict(iccid=iccid, profileState=int(i != index)) for i, iccid in enumerate(self.ids[:2])]
                listing = asn1_v3.encode('ProfileInfoListResponse', ('profileInfoListOk', entries))
                send = Mock()
                with self.subTest(mode=mode, index=index), self.assertRaises(AssertionError):
                    busy_memory_reset(None, send, Mock(return_value=listing), mode, ports, self.ids[:2])
                send.assert_not_called()

    def test_busy_reset_uses_sms_order_and_length_for_mode(self):
        entries = [dict(iccid=iccid, profileState=1) for iccid in self.ids[:2]]
        listing = asn1_v3.encode('ProfileInfoListResponse', ('profileInfoListOk', entries))
        busy = asn1_v3.encode('EuiccMemoryResetResponse', {'resetResult': 5})
        for mode, ports, expected in [('a1', [1, 2], 0x9121), ('a2', [2, 1], 0x9121), ('b', [0, 1], 0x9132)]:
            def store(raw, status=None):
                if status is None:
                    return listing
                self.assertEqual(status, (0x9000, expected))
                return busy

            selected = []
            calls = []
            sms = {'queue_mno_status': lambda _, i: (0x21 if i == 1 else 0x32,),
                   'confirm_sms_receipt': lambda _, length: calls.append((selected[-1], length))}
            with self.subTest(mode=mode), patch('sgp23_mep.runpy.run_path', return_value=sms):
                busy_memory_reset(None, lambda apdu: selected.append(apdu[3]) or b'', store, mode, ports, self.ids[:2])
                low, high = sorted(ports)
                self.assertEqual(selected, [low, high, int(mode == 'b'), high, low, int(mode == 'b')])
                self.assertEqual(calls, [(high, 0x32), (low, 0x21)])

    def test_rpm_refresh_follows_lsi_but_rejects_wrong_disable_target(self):
        import sgp23_sequences as suite
        from sgp23_rpm import refresh

        def run(mode, port, expected=None):
            request = bytes.fromhex('d00c8103017900820281829201') + bytes([port])
            send = Mock(side_effect=[request, b'', b'', bytes.fromhex('d009810301010482028182')])
            with patch.dict(suite.switch, initialize_ports=Mock()), patch.dict(suite.rpm, select_isdr=Mock()):
                _, target = refresh(send, mode, 14, expected_port=expected)
            return target, send

        target, send = run('b', 1, 1)
        self.assertEqual(target, 1)
        self.assertEqual(send.call_args_list[2].args, (bytes.fromhex('807c0001'),))
        for invalid in (0, 2):
            with self.subTest(port=invalid), self.assertRaises(AssertionError):
                run('b', invalid, 1)

        for mode in ('a1', 'a2'):
            for port in (1, 2):
                for expected in (None, port):
                    target, send = run(mode, port, expected)
                    self.assertEqual(target, port)
                    self.assertEqual(send.call_args_list[2].args, (bytes([0x80, 0x7c, 0, port]),))
                with self.assertRaises(AssertionError):
                    run(mode, port, 3 - port)
            for invalid in (0, 3):
                with self.assertRaises(AssertionError):
                    run(mode, invalid)


if __name__ == '__main__':
    unittest.main()
