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
        // Bits 18 and 20–23 cover Info1, cancellation, metadata updates and v3 contexts.
        let device_change = if self.encrypted_device_change {
            0x18
        } else {
            0
        };
        // The compact IoT UPP needs 35 bytes for its header (including the
        // USIM PIX), 20 for PE-IoT and 7 for PE-End. A generic filesystem
        // needs FCPs for both MF and EF.ICCID. PE-MF also needs EF.DIR and
        // EF.ARR record geometry. Neither encoding is smaller.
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
            let mut bits = self.uicc_capabilities;
            if !RSP_V3 {
                // SGP.22 v2.1 Annex H reserves bits 8/9 and ends at multipleCsimSupport(18).
                bits[1] &= 0x3f;
                bits[2] &= 0xe0;
                bits[3] = 0;
            }
            let mut value = [0; 5];
            let count = bits.iter().rposition(|&byte| byte != 0).map_or(0, |last| {
                value[0] = bits[last].trailing_zeros() as u8;
                last + 1
            });
            value[1..1 + count].copy_from_slice(&bits[..count]);
            write_tlv(&mut data, 0x85, &value[..1 + count]);
            write_tlv(&mut data, 0x87, &[2, 3, 0]);
            if crate::RSP_V3 {
                write_tlv(&mut data, 0x88, capabilities);
            } else {
                // SGP.22 v2.1 §5.7.8: additionalProfile and testProfileSupport.
                write_tlv(
                    &mut data,
                    0x88,
                    &[4, 0x10 | (u8::from(has_profile_capacity) << 7)],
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
        }
        if !crate::RSP_V3 {
            return Ok(data);
        }
        if full {
            self.certification.encode(&mut data);
            if let Some(tre) = &self.tre {
                tre.encode(&mut data);
            }
            // §4.3: one highest minor/revision per additional major version.
            write_tlv(&mut data, 0xaf, &tlv(0x04, &[3, 3, 1]));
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
