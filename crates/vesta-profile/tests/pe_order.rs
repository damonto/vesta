//! TCA Profile interoperability §8.2.1.2–4.
use vesta_profile::{interpret_with_entropy, ApduTransport, Error, PeStatus};

#[test]
fn misplaced_profile_elements_abort_at_the_requesting_element() {
    for (case, error, id, offset) in [
        (2, Error::Conflict, 512, 20),
        (3, Error::Encoding, 121, 11),
        (4, Error::Conflict, 131, 10),
    ] {
        for version in [2, 3] {
            let path = format!(
                "{}/../vesta-testkit/fixtures/tca/8.2.1.{case}-v{version}.der",
                env!("CARGO_MANIFEST_DIR")
            );
            let package = std::fs::read(path).unwrap();
            let mut statuses = Vec::new();
            let result = interpret_with_entropy(
                &package,
                ApduTransport::T0,
                |_| panic!("unexpected entropy request"),
                |s| statuses.push(s),
            );
            let mut expected = PeStatus::for_error(&error, Some(id));
            expected.offset = Some(offset);
            assert_eq!(result.err().as_ref(), Some(&error));
            assert_eq!(statuses, [expected]);
        }
    }
}
