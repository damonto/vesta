use super::*;

#[test]
fn tagged_field_words_round_trip_each_persistent_reference_kind() {
    for value in [
        Value::Null,
        Value::This,
        Value::Resources,
        Value::Object(0),
        Value::Aid(1),
        Value::Pin(2),
        Value::Digest(0),
        Value::Checksum(1),
        Value::RandomData(2),
        Value::Array(MAX_ARRAYS - 1, ArrayKind::Byte),
        Value::Array(0, ArrayKind::Boolean),
        Value::Array(0, ArrayKind::Short),
        Value::Array(0, ArrayKind::Int),
        Value::Array(0, ArrayKind::Reference),
    ] {
        let (ty, index) = value
            .persistent_reference(&[
                OwnerPin::default(),
                OwnerPin::default(),
                OwnerPin::default(),
            ])
            .unwrap();
        let word = pack_object(ty, index).unwrap();
        assert_eq!(unpack_object(word), Some((ty, index)));
        assert!(Value::from_reference(ty, index) == Some(value));
    }
    for word in [
        2,
        1 << INDEX_BITS,
        (1 << INDEX_BITS) + 2,
        9 << INDEX_BITS,
        -1,
    ] {
        assert_eq!(unpack_object(word), None);
    }
}
