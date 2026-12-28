"""SGP.23-1 §2.2.3.3 exempts profileInfoListOk from SEQUENCE OF ordering."""


def assert_profiles(response, expected):
    kind, entries = response
    assert kind == 'profileInfoListOk', response
    assert len(entries) == len(expected), (entries, expected)
    # Tag filtering can omit the ICCID or yield multiple identical entries.
    # Match each complete record once without relaxing nested field checks.
    remaining = list(expected)
    for entry in entries:
        assert entry in remaining, (entry, remaining)
        remaining.remove(entry)


def profiles_by_iccid(response, iccids):
    """Validate a full directory and return its entries in the requested ICCID order."""
    kind, entries = response
    assert kind == 'profileInfoListOk', response
    indexed = {entry['iccid']: entry for entry in entries}
    assert len(entries) == len(indexed) == len(iccids) and indexed.keys() == set(iccids), entries
    return [indexed[iccid] for iccid in iccids]


def expected_rpm_results(expected, observed):
    """Align only nested ProfileInfoListResponse entries for the signed DER comparison."""
    # The command results themselves remain ordered. These multi-entry
    # test vectors all request ICCID. Never re-encode a decoded OID as truth.
    aligned = list(expected)
    for i, item in enumerate(expected):
        kind, response = item['rpmCommandResultData']
        if kind != 'listProfileInfoResult' or response[0] != 'profileInfoListOk' or len(response[1]) < 2:
            continue
        choice, results = observed
        assert choice == 'rpmPackageExecutionResult' and len(results) == len(expected), observed
        op, actual = results[i]['rpmCommandResultData']
        assert op == kind and actual[0] == response[0], actual
        ordered = profiles_by_iccid(response, [entry['iccid'] for entry in actual[1]])
        aligned[i] = dict(item, rpmCommandResultData=(kind, (response[0], ordered)))
    return aligned
