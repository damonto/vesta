"""Exercise the signed response boundary with a local stub for the lab certificate."""
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidSignature

from pySim.esim.rsp import asn1_v3

from sgp22_rpm import check_pending_list, list_result, pending_list_result
from sgp23_rpm_package import SignedRequest, rpm, verify_response


class PendingListTests(unittest.TestCase):
    def test_only_empty_6985_can_bypass_signed_verification(self):
        with patch('sgp23_rpm.verify_result') as verify:
            self.assertEqual(check_pending_list(None, None, bytes.fromhex('6985'), 11, b'id', '5a'), '6985')
            for invalid in ('006985', '6a80', '9000', '910c'):
                with self.subTest(invalid=invalid), self.assertRaises(AssertionError):
                    check_pending_list(None, None, bytes.fromhex(invalid), 11, b'id', '5a')
            verify.assert_not_called()

    def test_accepted_query_checks_the_requested_tags_and_pending_length(self):
        for tags in ('5a', '9f70', None):
            with self.subTest(tags=tags), patch('sgp23_rpm.verify_result') as verify:
                check_pending_list('lab', 'req', b'reply' + bytes.fromhex('910b'), 11, b'id', tags)
                expected = list_result([dict(iccid=b'id')]) if tags == '5a' else pending_list_result()
                verify.assert_called_once_with('lab', 'req', b'reply', [expected])


class SignedPackageTests(unittest.TestCase):
    def setUp(self):
        self.request = SignedRequest(b'', bytes(range(16)), bytes(64), 'signature')
        self.metadata = dict(seqNumber=1, notificationAddress='example.com', profileManagementOperation=(b'\x01', 8))
        self.manager = '2.999.10'
        data = dict(transactionId=self.request.transaction, notificationMetadata=self.metadata,
                    smdpOid=self.manager, finalResult=('loadRpmPackageErrorCodeSigned', 2))
        response = dict(loadRpmPackageResultDataSigned=data, euiccSignRPR=bytes(64))
        self.raw = bytes(asn1_v3.encode('LoadRpmPackageResult', ('loadRpmPackageResultSigned', response)))
        certificate = Mock()
        self.verify = certificate.public_key.return_value.verify
        self.enterContext(patch.dict(rpm, certificate=Mock(return_value=certificate),
                                     manager_oid=Mock(return_value=self.manager)))

    def test_complete_envelope_reaches_signature_verification(self):
        self.assertEqual(verify_response(Path(), self.request, self.raw, []), self.metadata)
        self.verify.assert_called_once()

    def test_invalid_signature_propagates(self):
        self.verify.side_effect = InvalidSignature
        with self.assertRaises(InvalidSignature):
            verify_response(Path(), self.request, self.raw, [])

    def test_extra_object_after_signed_envelope_is_rejected(self):
        with self.assertRaises(AssertionError):
            verify_response(Path(), self.request, self.raw + bytes.fromhex('0500'), [])
        self.verify.assert_not_called()


if __name__ == '__main__':
    unittest.main()
