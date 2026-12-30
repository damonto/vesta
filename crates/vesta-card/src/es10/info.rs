//! Encode card capabilities, available resources and eUICC information.
use super::*;

pub(crate) fn extended_resources(count: &[u8], free_nvm: u32, free_ram: u32) -> Vec<u8> {
    let mut value = tlv(0x81, count);
    write_tlv(&mut value, 0x82, &free_nvm.to_be_bytes());
    write_tlv(&mut value, 0x83, &free_ram.to_be_bytes());
    value
}

/// SGP.22 §4.3 TRE properties. The default describes a discrete TRE.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TreInfo {
    product_reference: Option<String>,
    uses_remote_memory: bool,
}

impl TreInfo {
    /// An integrated TRE has a GlobalPlatform DLOA platform label. A discrete
    /// TRE has no integrated product reference and uses local memory.
    pub fn new(product_reference: Option<&str>, uses_remote_memory: bool) -> Result<Self> {
        match product_reference {
            Some(label) if !certification::valid_platform_label(label) => return Err(Sw::DATA),
            None if uses_remote_memory => return Err(Sw::DATA),
            _ => (),
        }
        Ok(Self {
            product_reference: product_reference.map(String::from),
            uses_remote_memory,
        })
    }

    pub fn product_reference(&self) -> Option<&str> {
        self.product_reference.as_deref()
    }

    pub fn uses_remote_memory(&self) -> bool {
        self.uses_remote_memory
    }

    fn encode(&self, data: &mut Vec<u8>) {
        // Named BIT STRINGs omit all trailing zero bits in DER.
        let bits = match (&self.product_reference, self.uses_remote_memory) {
            (None, _) => [7, 0x80],
            (Some(_), false) => [6, 0x40],
            (Some(_), true) => [5, 0x60],
        };
        write_tlv(data, 0x8d, &bits);
        if let Some(reference) = &self.product_reference {
            write_tlv(data, 0x8e, reference.as_bytes());
        }
    }
}

impl Card {
    /// TCA 3.3.1 UICCCapability in ASN.1 bit order, without DER padding metadata.
    pub fn uicc_capabilities(&self) -> [u8; 4] {
        self.uicc_capabilities
    }

    /// Clearing javacard(14) also omits ts102241Version from EUICCInfo2.
    pub fn set_uicc_capabilities(&mut self, bits: [u8; 4]) -> Result<()> {
        // Bit 9 is RFU. Bits 30 and 31 are eaka and iotminimal in TCA 3.3.1.
        if bits[1] & 0x40 != 0 {
            return Err(Sw::DATA);
        }
        self.uicc_capabilities = bits;
        Ok(())
    }

    /// Set the optional EUM-specific octets in EUICCInfo2 (SGP.22 §4.3).
    pub fn set_additional_euicc_info(&mut self, info: Option<&[u8]>) -> Result<()> {
        if info.is_some_and(|value| value.len() > 32) {
            return Err(Sw::DATA);
        }
        self.additional_euicc_info = info.map(Vec::from);
        Ok(())
    }

    /// Complete EUICCInfo2 object used in the signed AuthenticateServer response.
    pub fn info2(&self) -> Result<Vec<u8>> {
        Ok(tlv(0xbf22, &self.info(true)?))
    }

    pub(super) fn info(&self, full: bool) -> Result<Vec<u8>> {
        // SGP.22 §4.3 requires a signing CI in at least one list on a v3 card.
        if self.signing_ids.is_empty() && (!crate::RSP_V3 || self.signing_ids_v3.is_empty()) {
            return Err(Sw::CONDITIONS);
        }
        // SGP.22 v3.1 §4.3 marks certificationDataObject mandatory from v3.0.0.
        if crate::RSP_V3 && full && self.certification.is_none() {
            return Err(Sw::CONDITIONS);
        }
        // Bits 18 and 20–23 cover Info1, cancellation, metadata updates and v3 contexts.
        let device_change = if self.encrypted_device_change {
            0x18
        } else {
            0
        };
        // Both editions admit a compact IoT UPP without an MNO-SD. It needs
        // 35 bytes for its header (including the USIM PIX), 20 for PE-IoT
        // and 7 for PE-End. A generic filesystem needs FCPs for both MF and
        // EF.ICCID. PE-MF also needs EF.DIR and EF.ARR record geometry.
        const MIN_INSTALLABLE_UPP: u32 = 35 + 20 + 7;
        let has_profile_capacity = self.installation_receipt_available
            && self.free_nvm_bytes >= MIN_INSTALLABLE_UPP
            && self.profiles.len() < usize::from(ISDP_SLOT_COUNT);
        let capabilities = [
            if self.push_registration { 7 } else { 0 },
            0x1f | (u8::from(self.remote_profile_management) << 5)
                | (u8::from(has_profile_capacity) << 7),
            // Bits 11 and 12 advertise Device Change and its encrypted response.
            0xe7 | device_change,
            0xef | (u8::from(self.managed_firmware.is_some()) << 4), // osUpdateSupport(19)
            0x80, // Bit 24: push service registration.
        ];
        let capabilities = &capabilities[..4 + usize::from(self.push_registration)];
        let mut data = vec![];
        if full {
            write_tlv(&mut data, 0x81, &[2, 3, 1]);
        }
        write_tlv(&mut data, 0x82, &crate::RSP_SVN);
        if full {
            write_tlv(&mut data, 0x83, &self.managed_firmware.unwrap_or([0, 1, 0]));
            // SGP.22 requires zero installed applications in EUICCInfo2.
            let res = extended_resources(&[0], self.free_nvm_bytes, self.free_ram_bytes);
            write_tlv(&mut data, 0x84, &res);
            // DER named bit strings end at the last set bit (X.690 §11.2.2).
            // Both editions use the highest declared TCA version (3.3.1).
            let bits = self.uicc_capabilities;
            let mut value = [0; 5];
            let count = bits.iter().rposition(|&byte| byte != 0).map_or(0, |last| {
                value[0] = bits[last].trailing_zeros() as u8;
                last + 1
            });
            value[1..1 + count].copy_from_slice(&bits[..count]);
            write_tlv(&mut data, 0x85, &value[..1 + count]);
            // SGP.22 v2.5 §5.7.8 and v3.1 §4.3 define [6] as ts102241Version.
            if bits[1] & JAVACARD_CAPABILITY != 0 {
                write_tlv(&mut data, 0x86, &vesta_profile::TS_102_241_VERSION);
            }
            write_tlv(&mut data, 0x87, &[2, 3, 0]);
            if crate::RSP_V3 {
                write_tlv(&mut data, 0x88, capabilities);
            } else {
                // SGP.22 v2.5 §5.7.8: test Profiles, extensible DeviceInfo,
                // service-specific metadata; CRL and reserved RPM stay clear.
                write_tlv(
                    &mut data,
                    0x88,
                    &[2, 0x1c | (u8::from(has_profile_capacity) << 7)],
                );
            }
        }
        for (tag, ids) in [(0xa9, &self.verification_ids), (0xaa, &self.signing_ids)] {
            let mut list = Vec::new();
            for id in ids {
                write_tlv(&mut list, 0x04, id);
            }
            write_tlv(&mut data, tag, &list);
        }
        if full {
            let mut forbidden = self.rat.forbidden_mask();
            if self.profiles.has_operational() {
                forbidden |= ProfilePolicyRules::PPR1;
            }
            if forbidden != 0 {
                write_tlv(
                    &mut data,
                    0x99,
                    &[forbidden.trailing_zeros() as u8, forbidden],
                );
            }
            write_tlv(&mut data, 0x04, &self.pp_version.unwrap_or([0xff; 3]));
            write_tlv(&mut data, 0x0c, self.sas_accreditation_number.as_bytes());
            if let Some(certification) = &self.certification {
                certification.encode(&mut data);
            }
            if let Some(tre) = &self.tre {
                tre.encode(&mut data);
            }
            // §4.3: one highest minor/revision per additional major version.
            write_tlv(&mut data, 0xaf, &tlv(0x04, &[3, 3, 1]));
        }
        if !crate::RSP_V3 {
            return Ok(data);
        }
        if full {
            write_tlv(&mut data, 0x90, &[0]);
        }
        if !self.signing_ids_v3.is_empty() {
            let mut ids = Vec::new();
            for id in &self.signing_ids_v3 {
                write_tlv(&mut ids, 4, id);
            }
            write_tlv(&mut data, 0xb1, &ids);
        }
        if full {
            if let Some(info) = &self.additional_euicc_info {
                write_tlv(&mut data, 0x92, info);
            }
        } else {
            write_tlv(&mut data, 0x88, capabilities);
        }
        write_tlv(&mut data, 0x93, &[3, 1, 0]);
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(mut data: &[u8]) -> Vec<(u16, &[u8])> {
        let mut fields = Vec::new();
        while !data.is_empty() {
            fields.push(wire::take(&mut data).unwrap());
        }
        fields
    }

    #[test]
    fn certification_is_explicit_and_only_reported_in_info2() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.signing_ids.push([1; 20]);
        let label = "1.3.6.1.4.1.32473/Lab eUICC";
        for configured in [false, true] {
            if configured {
                card.set_certification_data(label, "").unwrap();
            }
            for full in [false, true] {
                if RSP_V3 && full && !configured {
                    assert_eq!(card.info(full), Err(Sw::CONDITIONS));
                    continue;
                }
                let encoded = card.info(full).unwrap();
                let entries = fields(&encoded);
                let certification = entries.iter().find(|(tag, _)| *tag == 0xac);
                if configured && full {
                    assert_eq!(
                        fields(certification.unwrap().1),
                        [(0x80, label.as_bytes()), (0x81, &[][..])]
                    );
                } else {
                    assert!(certification.is_none());
                }
            }
        }
        let original = card.info2().unwrap();
        assert_eq!(card.set_certification_data("invalid", ""), Err(Sw::DATA));
        assert_eq!(card.info2().unwrap(), original);
    }

    #[test]
    fn uicc_api_version_follows_java_card_support_only_in_info2() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.signing_ids.push([1; 20]);
        card.set_certification_data("1.3.6.1.4.1.32473/Lab eUICC", "")
            .unwrap();
        assert_ne!(card.uicc_capabilities()[1] & 0x02, 0);
        for (bits, supported) in [
            ([0; 4], false),
            ([0, 0x02, 0, 0], true),
            ([0, 0x04, 0, 0], false),
        ] {
            card.set_uicc_capabilities(bits).unwrap();
            for full in [false, true] {
                let encoded = card.info(full).unwrap();
                let entries = fields(&encoded);
                let mut versions = entries.iter().filter(|(tag, _)| *tag == 0x86);
                assert_eq!(
                    versions.next().map(|(_, value)| *value),
                    (full && supported).then_some([17, 0, 0].as_slice())
                );
                assert!(versions.next().is_none());
            }
        }
    }

    #[test]
    fn information_reports_edition_without_losing_tca_capabilities() {
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.signing_ids.push([1; 20]);
        card.set_certification_data("1.3.6.1.4.1.32473/Lab eUICC", "")
            .unwrap();
        card.verification_ids.push([2; 20]);
        card.set_uicc_capabilities([0x80, 0x80, 0x10, 3]).unwrap();
        card.tre = Some(TreInfo::new(Some("1.3.6.1.4.1.32473/TRE"), true).unwrap());
        let svn = if RSP_V3 { &[2, 1, 0] } else { &[2, 5, 0] };
        for full in [false, true] {
            let encoded = card.info(full).unwrap();
            let fields = fields(&encoded);
            let get = |tag| fields.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);
            assert_eq!(get(0x82), Some(svn.as_slice()));
            assert_eq!(get(0x93), RSP_V3.then_some([3, 1, 0].as_slice()));
            if full {
                assert_eq!(get(0x85), Some([0, 0x80, 0x80, 0x10, 3].as_slice()));
                assert_eq!(get(0xaf), Some([4, 3, 3, 3, 1].as_slice()));
                assert_eq!(get(0x8d), Some([5, 0x60].as_slice()));
                assert_eq!(get(0x8e), Some(b"1.3.6.1.4.1.32473/TRE".as_slice()));
                assert_eq!(get(0x90), RSP_V3.then_some([0].as_slice()));
                if !RSP_V3 {
                    let capabilities = get(0x88).unwrap();
                    assert_eq!(capabilities[0], 2);
                    assert_eq!(capabilities[1] & 0x7f, 0x1c);
                    assert_eq!(fields.last().unwrap().0, 0xaf);
                }
            } else if !RSP_V3 {
                assert_eq!(
                    fields.iter().map(|(tag, _)| *tag).collect::<Vec<_>>(),
                    [0x82, 0xa9, 0xaa]
                );
            }
        }
    }
}
