//! ETSI TS 102 310 §5.2 and TCA §§8.2, 8.3.4.7.
use super::{required, take, BTreeMap, BTreeSet, Error, InstalledProfile, Result, Vec};

/// A method advertised by EF.DIR for a specific subscription and application.
pub struct EapClient<'a> {
    /// EF.ICCID in wire order.
    pub iccid: [u8; 10],
    pub aid: &'a [u8],
    pub fid: u16,
    /// Canonical type as returned by [split_eap_type].
    pub method: &'a [u8],
    /// For method 18, the selected USIM has UST service 38 and a provisioned AKA configuration.
    pub gsm_authentication: bool,
}

/// Split a type from its data or the remaining EF.DIR type list.
/// RFC 3748 §5.7 defines one-octet aliases for expanded IETF types.
/// Expanded Nak retains its eight octets because it has a different format.
/// Return None for an absent type or a truncated expanded header.
pub fn split_eap_type(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let size = if *bytes.first()? == 254 { 8 } else { 1 };
    let (encoded, rest) = bytes.split_at_checked(size)?;
    let kind = match encoded {
        [254, 0, 0, 0, 0, 0, 0, code] if *code != 3 => &encoded[7..],
        _ => encoded,
    };
    Some((kind, rest))
}

fn methods(mut service: &[u8]) -> Result<BTreeMap<u16, &[u8]>> {
    let mut types = required(&mut service, 0x80)?;
    let mut files = required(&mut service, 0x81)?;
    required(&mut service, 0x82)?; // application label
    if !service.is_empty() || types.is_empty() {
        return Err(Error::Encoding);
    }
    let mut clients = BTreeMap::new();
    let mut seen = BTreeSet::new();
    while !types.is_empty() {
        let (method, rest) = split_eap_type(types).ok_or(Error::Encoding)?;
        if matches!(method, [0..=3 | 254] | [254, 0, 0, 0, 0, 0, 0, 3]) {
            return Err(Error::Encoding);
        }
        types = rest;
        let (file, rest) = files.split_first_chunk::<2>().ok_or(Error::Encoding)?;
        files = rest;
        if !seen.insert(method) || clients.insert(u16::from_be_bytes(*file), method).is_some() {
            return Err(Error::Encoding);
        }
    }
    if !files.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(clients)
}

fn method_for(service: &[u8], fid: u16) -> Result<Option<&[u8]>> {
    Ok(methods(service)?.get(&fid).copied())
}

fn permanent_identity(imsi: &[u8], mnc: u8) -> Option<Vec<u8>> {
    let mut digits = super::imsi_digits(imsi, mnc)?;
    for digit in digits.iter_mut() {
        *digit += b'0';
    }
    let mut name =
        Vec::with_capacity(1 + digits.len() + b"@wlan.mnc000.mcc000.3gppnetwork.org".len());
    name.push(b'0');
    name.extend_from_slice(&digits);
    name.extend_from_slice(b"@wlan.mnc");
    if mnc == 2 {
        name.push(b'0');
    }
    name.extend_from_slice(&digits[3..3 + usize::from(mnc)]);
    name.extend_from_slice(b".mcc");
    name.extend_from_slice(&digits[..3]);
    name.extend_from_slice(b".3gppnetwork.org");
    Some(name)
}

impl InstalledProfile {
    /// Resolve a DF.EAP against the current EF.DIR, including OTA changes.
    /// An advertised but unusable DF returns [Error::Conflict]. Only an
    /// unadvertised DF permits fallback to native NAA authentication.
    pub fn eap_method(&self, aid: &[u8], fid: u16) -> Result<Option<&[u8]>> {
        let services = self.eap_services(Some(aid))?;
        let Some(service) = services.get(aid) else {
            return Ok(None);
        };
        let method = method_for(service, fid)?;
        if method.is_some() && self.eap_scope(aid, fid).is_none() {
            return Err(Error::Conflict);
        }
        Ok(method)
    }

    fn active_transparent(&self, path: &[u8], fid: u16) -> Option<&[u8]> {
        let ef = self.entry(path, fid)?;
        if !matches!(ef.life_cycle, 5 | 7) || ef.descriptor.first()? & 7 != 1 {
            return None;
        }
        Some(&self.files.get(ef.content_index)?.data)
    }

    // TS 102 310 §§5.2, 7.2. Use the same binding at admission and
    // after a file update, whether PE-EAP or GFM created the directory.
    fn eap_scope(&self, aid: &[u8], fid: u16) -> Option<[u8; 4]> {
        let adf = self.adf(aid)?;
        let &[a, b] = adf.path.as_slice() else {
            return None;
        };
        let [hi, lo] = fid.to_be_bytes();
        let scope = [a, b, hi, lo];
        (matches!(adf.life_cycle, 5 | 7)
            && matches!(self.directory(&scope)?.life_cycle, 5 | 7)
            && matches!(self.active_transparent(&scope, 0x4f02)?, [0..=3]))
        .then_some(scope)
    }

    // An OTA change to another ADF must not invalidate the selected client.
    // Mandatory service admission checks all advertised AIDs together.
    fn eap_services(&self, selected: Option<&[u8]>) -> Result<BTreeMap<&[u8], &[u8]>> {
        let mut found = BTreeMap::new();
        let Some(dir) = self.entry(&[], 0x2f00) else {
            return Ok(found);
        };
        let [kind, 0x21, 0, len @ 1..=255] = dir.descriptor.as_slice() else {
            return Ok(found);
        };
        if kind & 7 != 2 || !matches!(dir.life_cycle, 5 | 7) {
            return Ok(found);
        }
        for mut record in self
            .content(&[], 0x2f00)
            .ok_or(Error::Encoding)?
            .chunks_exact(usize::from(*len))
        {
            let Ok(mut app) = required(&mut record, 0x61) else {
                continue;
            };
            let Ok(aid) = required(&mut app, 0x4f) else {
                continue;
            };
            if selected.is_some_and(|id| id != aid) {
                continue;
            }
            while !app.is_empty() {
                let (tag, mut template) = take(&mut app)?;
                if tag != 0x73 {
                    continue;
                }
                while !template.is_empty() {
                    let (tag, service) = take(&mut template)?;
                    if tag == 0xa0 && found.insert(aid, service).is_some() {
                        return Err(Error::Encoding);
                    }
                }
            }
        }
        Ok(found)
    }

    fn usim_aka(&self, aid: &[u8]) -> bool {
        super::is_usim_aid(aid)
            && self.provisioning.iter().any(|p| {
                p.tag == 0xa4
                    && self
                        .provisioned_directory(&p.scope)
                        .is_some_and(|dir| dir.application == aid)
            })
    }

    /// Permanent EAP-AKA NAI for the selected USIM (RFC 4187 §4.1.1
    /// and 3GPP TS 23.003 §14.3). Recheck the current files on each use.
    pub fn eap_aka_identity(&self, aid: &[u8]) -> Option<Vec<u8>> {
        let adf = self.adf(aid)?;
        if !aid.starts_with(super::IMSI_USIM_PREFIX)
            || !self.usim_aka(aid)
            || !matches!(adf.life_cycle, 5 | 7)
        {
            return None;
        }
        let mnc = self.active_transparent(&adf.path, 0x6fad)?.get(3)? & 15;
        permanent_identity(self.active_transparent(&adf.path, 0x6f07)?, mnc)
    }

    // TCA §8.1 makes PE-EAP optional. Generic File Management may have
    // created the DFs, so enumerate EF.DIR after all PEs and also require
    // every explicit PE-EAP to have an advertised binding.
    pub(super) fn supports_eap(&self, accepts: &dyn Fn(EapClient<'_>) -> bool) -> bool {
        let mut clients = BTreeSet::new();
        let Ok(services) = self.eap_services(None) else {
            return false;
        };
        for (aid, service) in services {
            let Ok(bindings) = methods(service) else {
                return false;
            };
            for (fid, method) in bindings {
                let Some(scope) = self.eap_scope(aid, fid) else {
                    return false;
                };
                if !clients.insert(scope) {
                    return false;
                }
                let supported = if method == [23] {
                    self.eap_aka_identity(aid).is_some()
                } else {
                    accepts(EapClient {
                        iccid: super::swap_iccid_nibbles(self.iccid),
                        aid,
                        fid,
                        method,
                        gsm_authentication: method == [18]
                            && self.usim_aka(aid)
                            && self
                                .application_content(aid, 0x6f38)
                                .and_then(|ust| ust.get(4))
                                .is_some_and(|byte| byte & 0x20 != 0),
                    })
                };
                if !supported {
                    return false;
                }
            }
        }
        !clients.is_empty()
            && self
                .provisioning
                .iter()
                .filter(|p| p.tag == 0xbb)
                .all(|p| clients.contains(p.scope.as_slice()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aka_realm_uses_the_mnc_length_from_ef_ad() {
        let mut imsi = [8, 0x29, 0x44, 0x70, 0x10, 0, 0, 0, 0x10];
        assert_eq!(
            permanent_identity(&imsi, 2).unwrap(),
            b"0244070100000001@wlan.mnc007.mcc244.3gppnetwork.org"
        );
        assert_eq!(
            permanent_identity(&imsi, 3).unwrap(),
            b"0244070100000001@wlan.mnc070.mcc244.3gppnetwork.org"
        );
        assert!(permanent_identity(&imsi, 0xf).is_none());
        assert!(permanent_identity(&imsi[..8], 2).is_none());
        imsi[2] = 0xf4;
        assert!(permanent_identity(&imsi, 2).is_none());
    }

    #[test]
    fn expanded_ietf_methods_share_their_single_octet_assignment() {
        let mut list = [
            0x80, 9, 4, 254, 0, 0, 0, 0, 0, 0, 13, 0x81, 4, 0x6d, 0x34, 0x6d, 0x35, 0x82, 1, b'E',
        ];
        assert_eq!(method_for(&list, 0x6d35), Ok(Some(&[13][..])));
        for invalid in [0, 1, 2, 3, 4, 254] {
            list[10] = invalid;
            assert_eq!(method_for(&list, 0x6d35), Err(Error::Encoding));
        }
        list[10] = 4;
        list[6] = 1;
        assert_eq!(method_for(&list, 0x6d35), Ok(Some(&list[3..11])));
    }

    #[test]
    fn types_and_files_match_one_to_one_including_expanded_methods() {
        let list = [
            0x80, 9, 4, 254, 1, 2, 3, 4, 5, 6, 7, 0x81, 4, 0x6d, 0x34, 0x6d, 0x35, 0x82, 1, b'E',
        ];
        assert_eq!(method_for(&list, 0x6d34), Ok(Some(&[4][..])));
        assert_eq!(method_for(&list, 0x6d35), Ok(Some(&list[3..11])));
        assert_eq!(method_for(&list, 0x6d36), Ok(None));
        for n in 0..list.len() {
            assert_eq!(method_for(&list[..n], 0x6d34), Err(Error::Encoding));
        }
        let duplicate = [
            0x80, 2, 4, 4, 0x81, 4, 0x6d, 0x34, 0x6d, 0x35, 0x82, 1, b'E',
        ];
        assert_eq!(method_for(&duplicate, 0x6d35), Err(Error::Encoding));
        let mut invalid = list;
        invalid[16] = 0x34;
        assert_eq!(method_for(&invalid, 0x6d34), Err(Error::Encoding));
        invalid = list;
        invalid[3] = 13;
        assert_eq!(method_for(&invalid, 0x6d35), Err(Error::Encoding));
    }
}
