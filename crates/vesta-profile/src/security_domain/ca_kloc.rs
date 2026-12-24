//! GP Amendment F §§5.1, 6.3 and 6.9. The issuer identifier names a
//! provisioned CA public key in one Security Domain.
use super::{
    required, take, DapPublicKey, Error, InstalledProfile, KeyObject, Result, SecurityDomain,
};
use alloc::{collections::BTreeMap, vec::Vec};

fn mapping(mut crt: &[u8]) -> Result<(bool, &[u8], &[u8; 2])> {
    let card_ca = if crt.first() == Some(&0x80) {
        match required(&mut crt, 0x80)? {
            [0] => false,
            [1] => true,
            _ => return Err(Error::Encoding),
        }
    } else {
        false
    };
    let identifier = required(&mut crt, 0x42)?;
    let reference = required(&mut crt, 0x83)?
        .try_into()
        .map_err(|_| Error::Encoding)?;
    if !crt.is_empty() || !(1..=16).contains(&identifier.len()) {
        return Err(Error::Encoding);
    }
    Ok((card_ca, identifier, reference))
}

pub(super) fn allowlist<'a>(rest: &mut &'a [u8]) -> Result<(Option<u16>, &'a [u8])> {
    let counter = if rest.first() == Some(&0x92) {
        let bytes = required(rest, 0x92)?
            .try_into()
            .map_err(|_| Error::Encoding)?;
        let value = u16::from_be_bytes(bytes);
        if !(1..=32767).contains(&value) {
            return Err(Error::Encoding);
        }
        Some(value)
    } else {
        None
    };
    Ok((counter, required(rest, 0x70)?))
}

impl<'p> SecurityDomain<'p> {
    /// Resolve the CA-KLOC verification point belonging to this domain.
    pub fn ca_kloc_public_key(&self, id: u8, version: u8) -> Result<DapPublicKey<'p>> {
        if !matches!(id, 0x10 | 0x20..=0x2f) {
            return Err(Error::Unsupported);
        }
        let mut keys = self.keys;
        while !keys.is_empty() {
            let key = KeyObject::read(&mut keys)?;
            if (key.id, key.version) == (id, version) && matches!(key.usage, [0x82] | [0x82, 0]) {
                if let Some(point @ DapPublicKey::Ec { .. }) = Self::public_key(key.components)? {
                    return Ok(point);
                }
                break;
            }
        }
        Err(Error::Unsupported)
    }

    fn scp11_key(&self, id: u8, version: u8) -> Result<Option<KeyObject<'p>>> {
        let mut keys = self.keys;
        while !keys.is_empty() {
            let key = KeyObject::read(&mut keys)?;
            if (key.id, key.version) == (id, version) {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }

    fn scp11_private_key(&self, id: u8, version: u8) -> Result<KeyObject<'p>> {
        if !matches!(id, 0x11 | 0x13 | 0x15) {
            return Err(Error::Unsupported);
        }
        self.scp11_key(id, version)?
            .filter(|key| key.usage == [0, 0x80])
            .ok_or(Error::Unsupported)
    }

    /// A certificate store occupies two adjacent TLVs. Keep the reference and
    /// its payload together during personalization, journal updates and recovery.
    pub(super) fn scp11_object<'a>(
        &self,
        crt: &'a [u8],
        rest: &mut &'a [u8],
    ) -> Result<(u16, &'a [u8; 2])> {
        let (kind, reference) = if crt.first() == Some(&0x83) {
            let mut query = crt;
            let reference: &[u8; 2] = required(&mut query, 0x83)?
                .try_into()
                .map_err(|_| Error::Encoding)?;
            if !query.is_empty() {
                return Err(Error::Encoding);
            }
            if matches!(rest.first(), Some(0x70 | 0x92)) {
                self.ca_kloc_public_key(reference[0], reference[1])?;
                let (_, mut entries) = allowlist(rest)?;
                while !entries.is_empty() {
                    if !(1..=16).contains(&required(&mut entries, 0x93)?.len()) {
                        return Err(Error::Encoding);
                    }
                }
                return Ok((0x70, reference));
            }
            let mut certs = required(rest, 0xbf21)?;
            if certs.is_empty() {
                return Err(Error::Encoding);
            }
            while !certs.is_empty() {
                let cert = required(&mut certs, 0x7f21)?;
                if cert.is_empty() {
                    return Err(Error::Encoding);
                }
            }
            (0xbf21, reference)
        } else {
            let (card_ca, _, reference) = mapping(crt)?;
            (if card_ca { 0xff34 } else { 0xff33 }, reference)
        };
        if kind == 0xff33 {
            self.ca_kloc_public_key(reference[0], reference[1])?;
        } else {
            self.scp11_private_key(reference[0], reference[1])?
                .agreement_components()?;
        }
        Ok((kind, reference))
    }
}

impl<'a> KeyObject<'a> {
    fn permits_scp11_caller(&self, application: bool) -> bool {
        matches!(
            (self.access, application),
            ([0], _) | ([1], false) | ([2], true)
        )
    }

    fn agreement_components(&self) -> Result<(u8, &'a [u8])> {
        let (mut scalar, mut parameter) = (None, None);
        let mut components = self.components;
        while !components.is_empty() {
            let part = super::KeyComponent::read(&mut components)?;
            match (part.kind, part.value) {
                (0xb1, bytes) if scalar.is_none() => scalar = Some(bytes),
                (0xf0, [v] | [0, v]) if parameter.is_none() => parameter = Some(*v),
                _ => return Err(Error::Unsupported),
            }
        }
        Ok((
            parameter.ok_or(Error::Unsupported)?,
            scalar.ok_or(Error::Unsupported)?,
        ))
    }
}

/// Amendment F §5.2 selects a session DEK only when its static slot is absent.
pub enum Scp11Dek<'a> {
    Derived,
    Static { bytes: &'a [u8], usage: u8 },
    Unavailable,
}

/// The selected SD and its committed personalization, borrowed independently of applet files.
pub struct Scp11Domain<'a> {
    pub sd: SecurityDomain<'a>,
    /// Calling application when accessed through the Java Card SecureChannel interface.
    pub application: Option<&'a crate::Applet>,
    /// EF.ICCID in wire byte order.
    pub iccid: [u8; 10],
    pub(crate) records: [&'a [u8]; 2],
}

impl InstalledProfile {
    pub fn scp11_domain(&self, aid: &[u8]) -> Option<Scp11Domain<'_>> {
        let sd = self.security_domains().find(|sd| sd.aid == aid)?;
        Some(Scp11Domain {
            sd,
            application: None,
            iccid: crate::swap_iccid_nibbles(self.iccid),
            records: [
                self.domain_process_data.get(aid).map_or(&[], Vec::as_slice),
                self.domain_objects.get(aid).map_or(&[], Vec::as_slice),
            ],
        })
    }
}

impl<'a> Scp11Domain<'a> {
    /// Resolve SK.SD.ECKA after applying the target's Key Access Conditions.
    pub fn agreement_key(&self, id: u8, version: u8) -> Result<(u8, &'a [u8])> {
        let key = self.sd.scp11_private_key(id, version)?;
        if !key.permits_scp11_caller(self.application.is_some()) {
            return Err(Error::Conflict);
        }
        key.agreement_components()
    }

    /// Resolve the DEK paired with SK.SD.ECKA at the same key version.
    pub fn data_encryption_key(&self, agreement_id: u8, version: u8) -> Result<Scp11Dek<'a>> {
        if !matches!(agreement_id, 0x11 | 0x13 | 0x15) {
            return Err(Error::Unsupported);
        }
        let Some(key) = self.sd.scp11_key(agreement_id + 1, version)? else {
            return Ok(Scp11Dek::Derived);
        };
        if !key.permits_scp11_caller(self.application.is_some()) {
            return Ok(Scp11Dek::Unavailable);
        }
        let usage = match key.usage {
            [usage @ (0x48 | 0x88 | 0xc8)] | [usage @ (0x48 | 0x88 | 0xc8), 0] => *usage,
            _ => return Ok(Scp11Dek::Unavailable),
        };
        let component = super::KeyComponent::single(key.components)?;
        if component.kind != 0x88 || !matches!(component.value.len(), 16 | 24 | 32) {
            return Err(Error::UnsupportedKey);
        }
        Ok(Scp11Dek::Static {
            bytes: component.value,
            usage,
        })
    }

    pub fn management_data(&self) -> Result<super::ManagementData<'a>> {
        let mut data = self.sd.management_data;
        for fields in self.records {
            data.read_objects(fields)?;
        }
        Ok(data)
    }

    /// Enumerate the effective CA mappings after applying committed SD updates.
    pub fn scp11_ca_identifiers(&self, card_ca: bool) -> Result<BTreeMap<[u8; 2], &[u8]>> {
        let mut identifiers = BTreeMap::new();
        for mut fields in self.records {
            while !fields.is_empty() {
                let (tag, crt) = take(&mut fields)?;
                if tag == 0xa6 && crt.first() != Some(&0x83) {
                    let (is_card_ca, name, reference) = mapping(crt)?;
                    if is_card_ca == card_ca {
                        identifiers.insert(*reference, name);
                    }
                }
            }
        }
        Ok(identifiers)
    }

    pub fn ca_kloc_key(&self, identifier: &[u8]) -> Result<Option<[u8; 2]>> {
        Ok(self
            .scp11_ca_identifiers(false)?
            .into_iter()
            .find_map(|(key, name)| (name == identifier).then_some(key)))
    }

    /// Last committed counter, including the initial SAIP personalization.
    pub(super) fn allowlist_counter(&self, reference: &[u8; 2]) -> Result<Option<u16>> {
        match self.scp11_payload(reference, 0x70)? {
            Some(mut raw) => Ok(allowlist(&mut raw)?.0),
            None => Ok(None),
        }
    }

    /// An empty allowlist permits every certificate signed directly by this CA.
    pub fn allows_scp11_serial(&self, reference: [u8; 2], serial: &[u8]) -> Result<bool> {
        let Some(mut raw) = self.scp11_payload(&reference, 0x70)? else {
            return Ok(true);
        };
        let (_, mut entries) = allowlist(&mut raw)?;
        if entries.is_empty() {
            return Ok(true);
        }
        while !entries.is_empty() {
            if required(&mut entries, 0x93)? == serial {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Return the certificate store of a single SD key, including the BF21 wrapper.
    pub fn scp11_certificate_store(&self, reference: &[u8; 2]) -> Result<Option<Vec<u8>>> {
        Ok(self.scp11_payload(reference, 0xbf21)?.map(Vec::from))
    }

    fn scp11_payload(&self, reference: &[u8; 2], wanted: u16) -> Result<Option<&'a [u8]>> {
        for mut fields in self.records.into_iter().rev() {
            while !fields.is_empty() {
                let (tag, mut crt) = take(&mut fields)?;
                if tag == 0xa6 && crt.first() == Some(&0x83) {
                    let key = required(&mut crt, 0x83)?;
                    let original = fields;
                    let kind = if matches!(fields.first(), Some(0x70 | 0x92)) {
                        allowlist(&mut fields)?;
                        0x70
                    } else {
                        required(&mut fields, 0xbf21)?;
                        0xbf21
                    };
                    if key == reference && kind == wanted {
                        return Ok(Some(&original[..original.len() - fields.len()]));
                    }
                }
            }
        }
        Ok(None)
    }
}
