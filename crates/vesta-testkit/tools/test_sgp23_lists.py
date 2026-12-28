"""Reader-independent regression checks for SGP.23-1 §2.2.3.3."""
import unittest

from sgp23_lists import assert_profiles, expected_rpm_results, profiles_by_iccid


class ProfileListTests(unittest.TestCase):
    def setUp(self):
        self.first = {'iccid': b'1', 'profileState': 1, 'profileOwner': {'gid1': b'X'}}
        self.second = {'iccid': b'2', 'profileState': 0}
        self.expected = [self.first, self.second]

    def test_unordered_entries_preserve_all_fields_and_inputs(self):
        actual = self.expected[::-1]
        response = ('profileInfoListOk', actual)
        assert_profiles(response, self.expected)
        self.assertEqual(profiles_by_iccid(response, [b'1', b'2']), self.expected)
        self.assertEqual(actual, [self.second, self.first])
        self.assertEqual(self.expected, [self.first, self.second])

    def test_filtered_entries_preserve_multiplicity_without_iccids(self):
        expected = [{}, {}, {'profileState': 1}]
        assert_profiles(('profileInfoListOk', expected[::-1]), expected)
        with self.assertRaises(AssertionError):
            assert_profiles(('profileInfoListOk', [{}, expected[2], expected[2]]), expected)

    def test_changed_fields_fail_even_if_iccids_match(self):
        for change in ({'profileState': 0}, {'profileOwner': {'gid1': b'Y'}}, {'extra': 1}):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                assert_profiles(('profileInfoListOk', [self.second, dict(self.first, **change)]), self.expected)

    def test_signed_rpm_only_reorders_expected_profiles_within_one_result(self):
        def listing(profiles):
            return dict(rpmCommandResultData=('listProfileInfoResult', ('profileInfoListOk', profiles)))

        other = dict(rpmCommandResultData=('deleteResult', dict(deleteResult=0)))
        expected = [other, listing(self.expected)]
        actual = [other, listing([dict(self.second, profileState=1), self.first])]
        aligned = expected_rpm_results(expected, ('rpmPackageExecutionResult', actual))
        self.assertEqual(aligned, [other, listing(self.expected[::-1])])
        self.assertNotEqual(aligned, actual)
        self.assertEqual(expected, [other, listing(self.expected)])
        for invalid in (actual[::-1], [other, listing([self.first, self.first])], actual[:1]):
            with self.assertRaises(AssertionError):
                expected_rpm_results(expected, ('rpmPackageExecutionResult', invalid))

    def test_invalid_choice_duplicates_and_missing_or_extra_entries_fail(self):
        for response in [('error', []), ('profileInfoListOk', [self.first, self.first]),
                         ('profileInfoListOk', [self.first]), ('profileInfoListOk', self.expected + [self.first]),
                         ('profileInfoListOk', [self.first, dict(self.second, iccid=b'3')])]:
            with self.subTest(response=response):
                with self.assertRaises(AssertionError):
                    assert_profiles(response, self.expected)
                with self.assertRaises(AssertionError):
                    profiles_by_iccid(response, [b'1', b'2'])


if __name__ == '__main__':
    unittest.main()
