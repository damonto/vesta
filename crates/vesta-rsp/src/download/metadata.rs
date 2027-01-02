//! StoreMetadata field ordering and version-specific error mapping.
use super::{InstallResult, Reason};
use crate::der::{end, next};
use alloc::{borrow::ToOwned, string::String, vec::Vec};
use vesta_card::{profile_metadata_text, validate_vendor_services, ProfilePolicyRules, Sw};

pub struct Metadata {
    pub enterprise: Option<vesta_card::EnterpriseConfiguration>,
    pub device_change: Option<vesta_card::DeviceChangeConfiguration>,
    pub lpr: Option<vesta_card::LprConfiguration>,
    pub rpm_configuration: Option<vesta_card::RpmConfiguration>,
    pub vendor_services: Option<Vec<u8>>,
    pub bf76: Option<vesta_card::Bf76Metadata>,
    pub dp_proprietary_data: Option<Vec<u8>>,
    pub hri_server_address: Option<String>,
    pub service_description: Option<vesta_card::ServiceDescription>,
    pub owner: Option<Vec<u8>>,
    pub policy: ProfilePolicyRules,
    pub iccid: [u8; 10],
    pub provider: String,
    pub name: String,
    pub class: u8,
    pub icon_type: Option<u8>,
    pub icon: Option<Vec<u8>>,
    pub subscriptions: Option<Vec<(u8, String)>>,
}

// SGP.22 §5.5.3 distinguishes a complete unknown TLV from damaged input or
// a recognised field that appears out of order. Known tags fit in two octets.
fn unexpected_metadata(mut data: &[u8]) -> Reason {
    match crate::der::skip_der_object(&mut data) {
        Ok(Some(
            0x5a
            | 0x91..=0x95
            | 0xb6
            | 0xb7
            | 0x99
            | 0xbf22
            | 0xbf23
            | 0xba
            | 0x9b
            | 0xbe
            | 0xbc
            | 0xbd
            | 0x9f1f
            | 0xbf20
            | 0x9f21
            | 0xbf76,
        ))
        | Err(_) => Reason::Input,
        Ok(_) if vesta_card::RSP_V3 => Reason::UnknownMetadata,
        Ok(_) => Reason::Input,
    }
}

fn required_metadata<'a>(data: &mut &'a [u8], tag: u8) -> InstallResult<&'a [u8]> {
    if data.first() != Some(&tag) {
        return Err(unexpected_metadata(data));
    }
    Ok(next(data, u16::from(tag))?.value)
}

impl Metadata {
    pub fn parse(raw: &[u8]) -> InstallResult<Self> {
        let mut s = raw;
        let mut f = next(&mut s, 0xbf25)?.value;
        end(s)?;
        let iccid = required_metadata(&mut f, 0x5a)?
            .try_into()
            .map_err(|_| Sw::DATA)?;
        let provider = profile_metadata_text(required_metadata(&mut f, 0x91)?, 32)?;
        let name = profile_metadata_text(required_metadata(&mut f, 0x92)?, 64)?;
        let icon_type = if f.first() == Some(&0x93) {
            match next(&mut f, 0x93)?.value {
                [kind @ 0..=1] => Some(*kind),
                _ => return Err(Reason::Input),
            }
        } else {
            None
        };
        let icon = if f.first() == Some(&0x94) {
            let bytes = next(&mut f, 0x94)?.value;
            if icon_type.is_none() || bytes.len() > 1024 {
                return Err(Reason::Input);
            }
            Some(bytes.to_vec())
        } else {
            None
        };
        let class = if f.first() == Some(&0x95) {
            let field = next(&mut f, 0x95)?;
            match field.value {
                [n @ 0..=2] => *n,
                _ => return Err(Reason::Class),
            }
        } else {
            2
        };
        let subscriptions = if f.first() == Some(&0xb6) {
            Some(vesta_card::parse_subscriptions(next(&mut f, 0xb6)?.value)?)
        } else {
            None
        };
        let owner = if f.first() == Some(&0xb7) {
            let data = next(&mut f, 0xb7)?.value;
            vesta_card::OperatorId::parse(data)?;
            Some(data.to_vec())
        } else {
            None
        };
        let policy = if f.first() == Some(&0x99) {
            let rules = ProfilePolicyRules::from_der_value(next(&mut f, 0x99)?.value)
                .ok_or(Reason::Input)?;
            if rules.mask() & (ProfilePolicyRules::PPR1 | ProfilePolicyRules::PPR2) == 0 {
                return Err(Reason::Input);
            }
            rules
        } else {
            ProfilePolicyRules::default()
        };
        // SGP.22 v2.5 §5.5.3 includes both service-specific fields. Only
        // the first is retained; neither enables the later v3 metadata.
        let vendor_services = if f.starts_with(&[0xbf, 0x22]) {
            let value = next(&mut f, 0xbf22)?.value;
            validate_vendor_services(value)?;
            Some(value.to_vec())
        } else {
            None
        };
        if f.starts_with(&[0xbf, 0x23]) {
            validate_vendor_services(next(&mut f, 0xbf23)?.value)?;
        }
        if !vesta_card::RSP_V3 && !f.is_empty() && !f.starts_with(&[0xbf, 0x76]) {
            return Err(Reason::Input);
        }
        let rpm_configuration = if f.first() == Some(&0xba) {
            Some(vesta_card::RpmConfiguration::parse(
                next(&mut f, 0xba)?.value,
            )?)
        } else {
            None
        };
        let hri_server_address = if f.first() == Some(&0x9b) {
            Some(
                core::str::from_utf8(next(&mut f, 0x9b)?.value)
                    .map_err(|_| Reason::Input)?
                    .to_owned(),
            )
        } else {
            None
        };
        // SGP.22 §§2.4a.1.4 and 5.5.3: this message is for the LPA.
        // Validate its wire encoding and discard it before committing Metadata.
        if f.first() == Some(&0xbe) {
            let mut message = next(&mut f, 0xbe)?.value;
            if message.first() == Some(&0x80) {
                let language = core::str::from_utf8(next(&mut message, 0x80)?.value)
                    .map_err(|_| Reason::Input)?;
                oxilangtag::LanguageTag::parse(language).map_err(|_| Reason::Input)?;
            }
            core::str::from_utf8(next(&mut message, 0x81)?.value).map_err(|_| Reason::Input)?;
            end(message)?;
        }
        let lpr = if f.first() == Some(&0xbc) {
            Some(vesta_card::LprConfiguration::parse(
                next(&mut f, 0xbc)?.value,
            )?)
        } else {
            None
        };
        let enterprise = if f.first() == Some(&0xbd) {
            Some(vesta_card::EnterpriseConfiguration::parse(
                next(&mut f, 0xbd)?.value,
            )?)
        } else {
            None
        };
        let service_description = if f.starts_with(&[0x9f, 0x1f]) {
            Some(
                vesta_card::ServiceDescription::from_der_value(next(&mut f, 0x9f1f)?.value)
                    .ok_or(Reason::Input)?,
            )
        } else {
            None
        };
        let device_change = if f.starts_with(&[0xbf, 0x20]) {
            Some(vesta_card::DeviceChangeConfiguration::parse(
                next(&mut f, 0xbf20)?.value,
            )?)
        } else {
            None
        };
        if f.starts_with(&[0x9f, 0x21]) {
            // SGP.22 §5.5.3 leaves the estimate unbounded and discards it after receipt.
            crate::der::unsigned_magnitude(next(&mut f, 0x9f21)?.value)?;
        }
        let bf76 = if f.starts_with(&[0xbf, 0x76]) {
            Some(vesta_card::Bf76Metadata::parse(
                next(&mut f, 0xbf76)?.value,
            )?)
        } else {
            None
        };
        if !f.is_empty() {
            return Err(unexpected_metadata(f));
        }
        Ok(Self {
            iccid,
            vendor_services,
            bf76,
            rpm_configuration,
            device_change,
            lpr,
            enterprise,
            dp_proprietary_data: None,
            policy,
            provider: provider.into(),
            name: name.into(),
            class,
            owner,
            hri_server_address,
            service_description,
            subscriptions,
            icon_type,
            icon,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::wrap;
    use alloc::{format, vec};

    fn with_optional_fields(fields: &[u8]) -> InstallResult<Metadata> {
        let mut data = wrap(0x5a, &[0x12; 10]);
        data.extend(wrap(0x91, b"provider"));
        data.extend(wrap(0x92, b"profile"));
        data.extend(fields);
        Metadata::parse(&wrap(0xbf25, &data))
    }

    fn stored_bf76(value: &[u8]) -> InstallResult<vesta_card::Bf76Metadata> {
        let meta = with_optional_fields(&wrap(0xbf76, value))?;
        Ok(meta.bf76.expect("StoreMetadata dropped BF76"))
    }

    fn android_rule() -> Vec<u8> {
        let reference = wrap(0xe1, &wrap(0xc1, &[0x42; 20]));
        let permission = wrap(0xe3, &wrap(0xdb, &1u64.to_be_bytes()));
        wrap(0xe2, &[reference, permission].concat())
    }

    #[test]
    fn android_carrier_privileges_in_store_metadata() {
        let record = android_rule();
        assert_eq!(stored_bf76(&record).unwrap().as_bytes(), record);
        assert_eq!(stored_bf76(&[0xe2, 0]).err(), Some(Reason::Input));
        let duplicate = wrap(0xbf76, &record).repeat(2);
        assert_eq!(with_optional_fields(&duplicate).err(), Some(Reason::Input));
    }

    #[test]
    fn proprietary_bf76_is_distinct_from_android_rules() {
        let value = [0x80, 1, 2, 0x81, 1, 1, 0x82, 3, 0x12, 0x34, 0x56];
        assert_eq!(stored_bf76(&value).unwrap().as_bytes(), value);
        assert!(vesta_profile::ara::validate_carrier_records(&value).is_err());

        let rule = android_rule();
        for invalid in [
            value[..10].to_vec(),
            vec![0x80, 1, 2, 0x81, 1, 1, 0x82, 2, 0x12, 0x34],
            vec![0x81, 1, 1, 0x80, 1, 2, 0x82, 3, 0x12, 0x34, 0x56],
            [value.as_slice(), &rule].concat(),
            [rule.as_slice(), &value].concat(),
        ] {
            assert_eq!(stored_bf76(&invalid).err(), Some(Reason::Input));
        }
        let duplicate = wrap(0xbf76, &value).repeat(2);
        assert_eq!(with_optional_fields(&duplicate).err(), Some(Reason::Input));
    }

    #[test]
    fn carrier_metadata_preserves_package_octets() {
        for size in [0, 1, 127, 128] {
            let reference = [wrap(0xc1, &[0x52; 32]), wrap(0xca, &vec![0x42; size])].concat();
            let record = wrap(
                0xe2,
                &[wrap(0xe1, &reference), wrap(0xe3, &wrap(0xdb, &[0; 8]))].concat(),
            );
            let result = stored_bf76(&record);
            if size <= 127 {
                assert_eq!(result.unwrap().as_bytes(), record);
            } else {
                assert_eq!(result.err(), Some(Reason::Input));
            }
        }
    }

    #[test]
    fn carrier_metadata_preserves_permission_position_and_rejects_ambiguous_records() {
        let cert = wrap(0xc1, &[0x52; 20]);
        let package = wrap(0xca, b"org.example.test");
        let permission = wrap(0xe3, &wrap(0xdb, &1u64.to_be_bytes()));
        let reference = [cert, package].concat();
        let nested =
            |access: &[u8]| wrap(0xe2, &wrap(0xe1, &[reference.as_slice(), access].concat()));
        let embedded = nested(&permission);
        assert!(vesta_profile::ara::validate_records(&embedded).is_err());
        assert_eq!(stored_bf76(&embedded).unwrap().as_bytes(), embedded);
        let sibling = wrap(0xe2, &[wrap(0xe1, &reference), permission.clone()].concat());
        assert_eq!(
            stored_bf76(&[embedded.clone(), sibling].concat()).err(),
            Some(Reason::Input)
        );
        let both = wrap(
            0xe2,
            &[
                wrap(0xe1, &[reference.clone(), permission.clone()].concat()),
                permission.clone(),
            ]
            .concat(),
        );
        assert_eq!(stored_bf76(&both).err(), Some(Reason::Input));
        let valid = wrap(
            0xe2,
            &[wrap(0xe1, &wrap(0xc1, &[0x63; 32])), permission].concat(),
        );
        let mixed = [embedded, valid.clone()].concat();
        assert_eq!(stored_bf76(&mixed).unwrap().as_bytes(), mixed);
        assert_eq!(
            stored_bf76(&[valid.clone(), valid].concat()).err(),
            Some(Reason::Input)
        );
        assert_eq!(
            stored_bf76(&nested(&wrap(0xe3, &wrap(0xdb, &[1])))).err(),
            Some(Reason::Input)
        );
        assert_eq!(stored_bf76(&nested(&[])).err(), Some(Reason::Input));
    }

    #[test]
    fn store_metadata_text_uses_character_limits() {
        let parse = |provider: &[u8], name: &[u8]| {
            let fields = [
                wrap(0x5a, &[0x12; 10]),
                wrap(0x91, provider),
                wrap(0x92, name),
            ];
            Metadata::parse(&wrap(0xbf25, &fields.concat()))
        };
        let provider = "🌍".repeat(32);
        let name = "🌍".repeat(64);
        let metadata = parse(provider.as_bytes(), name.as_bytes()).unwrap();
        assert_eq!(metadata.provider, provider);
        assert_eq!(metadata.name, name);
        assert_eq!(
            parse(format!("{provider}a").as_bytes(), b"").err(),
            Some(Reason::Input)
        );
        assert_eq!(
            parse(b"", format!("{name}a").as_bytes()).err(),
            Some(Reason::Input)
        );
        assert_eq!(parse(&[0xf0], b"").err(), Some(Reason::Input));
        assert_eq!(parse(b"", &[0xf0]).err(), Some(Reason::Input));
    }

    #[test]
    fn unknown_metadata_requires_a_complete_object() {
        let mandatory = [wrap(0x5a, &[0x12; 10]), wrap(0x91, b""), wrap(0x92, b"")];
        for unknown in [&[0x85, 0][..], &[0x9f, 0x81, 1, 1, 0x42]] {
            for index in 0..=mandatory.len() {
                let mut fields = mandatory.to_vec();
                fields.insert(index, unknown.to_vec());
                assert_eq!(
                    Metadata::parse(&wrap(0xbf25, &fields.concat())).err(),
                    Some(if vesta_card::RSP_V3 {
                        Reason::UnknownMetadata
                    } else {
                        Reason::Input
                    })
                );
            }
        }
        for damaged in [
            &[0x9f, 0x80, 1, 0][..],
            &[0x9f, 0x81],
            &[0x9f, 0x81, 1, 1],
            &[0x9f, 1, 0],
        ] {
            assert_eq!(with_optional_fields(damaged).err(), Some(Reason::Input));
        }
        assert_eq!(
            with_optional_fields(&wrap(0x91, b"duplicate")).err(),
            Some(Reason::Input)
        );
    }

    #[test]
    fn estimated_profile_size_accepts_wide_canonical_integers() {
        for size in [&[0][..], &[0, 128], &[1, 0, 0, 0, 0], &[0, 255, 0, 0, 0, 0]] {
            assert_eq!(
                with_optional_fields(&wrap(0x9f21, size)).is_ok(),
                vesta_card::RSP_V3
            );
        }
        for invalid in [&[][..], &[0xff], &[0, 0x7f]] {
            assert_eq!(
                with_optional_fields(&wrap(0x9f21, invalid)).err(),
                Some(Reason::Input)
            );
        }
    }

    #[test]
    fn notification_configuration_accepts_v3_event_bits() {
        let subscriptions = |bits: &[u8]| {
            let entry = [wrap(0x80, bits), wrap(0x81, b"notify.example")].concat();
            with_optional_fields(&wrap(0xb6, &wrap(0x30, &entry)))
        };
        for (bits, mask) in [
            (&[0][..], 0),
            (&[4, 0xf0], 0xf0),
            (&[1, 0x0e], 0x0e),
            (&[0, 0x81], 0x81),
        ] {
            if !vesta_card::RSP_V3 && mask & 0x0f != 0 {
                assert!(matches!(subscriptions(bits), Err(Reason::Input)));
                continue;
            }
            assert_eq!(
                subscriptions(bits).unwrap().subscriptions.unwrap(),
                [(mask, "notify.example".into())]
            );
        }
        for bits in [&[0, 0][..], &[8, 0], &[2, 0x0e], &[0, 0x0e]] {
            assert!(matches!(subscriptions(bits), Err(Reason::Input)));
        }
    }

    #[test]
    fn vendor_service_open_types_preserve_order_and_check_object_boundaries() {
        let entry =
            |oid: &[u8], object: &[u8]| wrap(0x30, &[wrap(0x80, oid), wrap(0xa1, object)].concat());
        let oid = [0x88, 0x37, 16];
        let mut long = vec![0xdf, 0x81, 0x22, 0x81, 0x80];
        long.extend_from_slice(&[0x7e; 128]);
        let list = [entry(&oid, &[0xc1, 2, 3, 4]), entry(&[42, 3], &long)].concat();
        for valid in [&[][..], list.as_slice()] {
            let fields = [wrap(0xbf22, valid), wrap(0xbf23, valid)].concat();
            let meta = with_optional_fields(&fields).unwrap();
            assert_eq!(meta.vendor_services.as_deref(), Some(valid));
        }
        for invalid in [
            entry(&[], &[4, 0]),
            entry(&oid, &[]),
            entry(&oid, &[0xdf, 0x81]),
            entry(&oid, &[4, 0x81, 1, 0]),
            entry(&oid, &[4, 2, 0]),
            entry(&oid, &[4, 0, 4, 0]),
            wrap(0x30, &[wrap(0x80, &oid), wrap(4, &[])].concat()),
        ] {
            for tag in [0xbf22, 0xbf23] {
                assert!(matches!(
                    with_optional_fields(&wrap(tag, &invalid)),
                    Err(Reason::Input)
                ));
            }
        }
    }

    #[test]
    fn service_specific_metadata_stores_only_the_persistent_field() {
        let stored = wrap(
            0x30,
            &[wrap(0x80, &[42, 3]), wrap(0xa1, &[4, 1, 1])].concat(),
        );
        let transient = wrap(
            0x30,
            &[wrap(0x80, &[42, 4]), wrap(0xa1, &[4, 1, 2])].concat(),
        );
        let stored_field = wrap(0xbf22, &stored);
        let transient_field = wrap(0xbf23, &transient);
        assert_eq!(
            with_optional_fields(&transient_field)
                .unwrap()
                .vendor_services,
            None
        );
        let fields = [stored_field.clone(), transient_field.clone()].concat();
        let meta = with_optional_fields(&fields).unwrap();
        assert_eq!(meta.vendor_services, Some(stored));
        for invalid in [
            [stored_field.clone(), stored_field.clone()].concat(),
            [transient_field.clone(), stored_field].concat(),
            [transient_field.clone(), transient_field].concat(),
        ] {
            assert_eq!(with_optional_fields(&invalid).err(), Some(Reason::Input));
        }
        if !vesta_card::RSP_V3 {
            for v3_field in [wrap(0x9b, b"hri.example"), wrap(0x9f21, &[0])] {
                assert_eq!(
                    with_optional_fields(&[fields.clone(), v3_field].concat()).err(),
                    Some(Reason::Input)
                );
            }
        }
    }

    #[test]
    fn profile_classes_and_localised_provider_message() {
        assert_eq!(with_optional_fields(&[]).unwrap().class, 2);
        for class in 0..=2 {
            let mut fields = wrap(0x95, &[class]);
            if vesta_card::RSP_V3 {
                fields.extend(wrap(0xbe, &wrap(0x81, b"Hello")));
            }
            assert_eq!(with_optional_fields(&fields).unwrap().class, class);
        }
        assert!(matches!(
            with_optional_fields(&wrap(0x95, &[3])),
            Err(Reason::Class)
        ));
        let zh = [wrap(0x80, b"zh-Hant"), wrap(0x81, "你好".as_bytes())].concat();
        for language in [b"x-private".as_slice(), b"i-klingon", b"de-DE-u-co-phonebk"] {
            let fields = [wrap(0x80, language), wrap(0x81, b"hi")].concat();
            assert_eq!(
                with_optional_fields(&wrap(0xbe, &fields)).is_ok(),
                vesta_card::RSP_V3
            );
        }
        for language in [b"1".as_slice(), b"en-x", b"en-a", b"en-123456789"] {
            let fields = [wrap(0x80, language), wrap(0x81, b"hi")].concat();
            assert!(matches!(
                with_optional_fields(&wrap(0xbe, &fields)),
                Err(Reason::Input)
            ));
        }
        let message = wrap(0xbe, &zh);
        assert_eq!(with_optional_fields(&message).is_ok(), vesta_card::RSP_V3);
        assert!(with_optional_fields(&message.repeat(2)).is_err());
        for invalid in [
            vec![],
            wrap(0x80, b"fr"),
            wrap(0x81, &[0xff]),
            [wrap(0x80, b"en__GB"), wrap(0x81, b"hi")].concat(),
            [wrap(0x81, b"hi"), wrap(0x81, b"again")].concat(),
        ] {
            assert!(matches!(
                with_optional_fields(&wrap(0xbe, &invalid)),
                Err(Reason::Input)
            ));
        }
    }

    #[test]
    fn optional_profile_services_accept_only_canonical_values_in_order() {
        let absent = with_optional_fields(&[]).unwrap();
        assert_eq!(absent.service_description, None);
        assert_eq!(absent.hri_server_address, None);
        let address = "hri.example/mno-icon";
        for bits in [&[0][..], &[7, 0x80], &[6, 0x40], &[6, 0xc0]] {
            let mut fields = wrap(0x9b, address.as_bytes());
            fields.extend(wrap(0x9f1f, bits));
            if !vesta_card::RSP_V3 {
                assert!(matches!(with_optional_fields(&fields), Err(Reason::Input)));
                continue;
            }
            let meta = with_optional_fields(&fields).unwrap();
            assert_eq!(meta.hri_server_address.as_deref(), Some(address));
            assert_eq!(meta.service_description.unwrap().der_value(), bits);
        }
        for invalid in [
            vec![],
            vec![8, 0],
            vec![0, 0x80],
            vec![5, 0x20],
            vec![6, 0x41],
        ] {
            assert!(matches!(
                with_optional_fields(&wrap(0x9f1f, &invalid)),
                Err(Reason::Input)
            ));
        }
        assert!(matches!(
            with_optional_fields(&wrap(0x9b, &[0xff])),
            Err(Reason::Input)
        ));
        let service = wrap(0x9f1f, &[0]);
        for extra in [wrap(0x9b, b"late"), service.clone()] {
            assert!(with_optional_fields(&[service.clone(), extra].concat()).is_err());
        }
    }
}
