//! ETSI TS 102 310 §5.2 and TCA §§8.2, 8.3.4.7.
use super::{required, take, BTreeSet, Error, InstalledProfile, Result};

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

fn method_for(mut service: &[u8], fid: u16) -> Result<Option<&[u8]>> {
    let mut types = required(&mut service, 0x80)?;
    let mut files = required(&mut service, 0x81)?;
    required(&mut service, 0x82)?; // application label
    if !service.is_empty() || types.is_empty() {
        return Err(Error::Encoding);
    }
    let mut found = None;
    let mut seen = BTreeSet::new();
    let mut seen_files = BTreeSet::new();
    while !types.is_empty() {
        let (method, rest) = split_eap_type(types).ok_or(Error::Encoding)?;
        if matches!(method, [0..=3 | 254] | [254, 0, 0, 0, 0, 0, 0, 3]) {
            return Err(Error::Encoding);
        }
        types = rest;
        let (file, rest) = files.split_first_chunk::<2>().ok_or(Error::Encoding)?;
        files = rest;
        if !seen.insert(method) || !seen_files.insert(*file) {
            return Err(Error::Encoding);
        }
        if u16::from_be_bytes(*file) == fid {
            found = Some(method);
        }
    }
    if !files.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(found)
}

impl InstalledProfile {
    /// Resolve a DF.EAP against the current EF.DIR, including OTA changes.
    pub fn eap_method(&self, aid: &[u8], fid: u16) -> Result<Option<&[u8]>> {
        let Some(dir) = self.entry(&[], 0x2f00) else {
            return Ok(None);
        };
        let [kind, 0x21, 0, len @ 1..=255] = dir.descriptor.as_slice() else {
            return Ok(None);
        };
        if kind & 7 != 2 {
            return Ok(None);
        }
        let mut found = None;
        for mut record in self
            .content(&[], 0x2f00)
            .ok_or(Error::Encoding)?
            .chunks_exact(usize::from(*len))
        {
            let Ok(mut app) = required(&mut record, 0x61) else {
                continue;
            };
            if required(&mut app, 0x4f) != Ok(aid) {
                continue;
            }
            while !app.is_empty() {
                let (tag, mut template) = take(&mut app)?;
                if tag != 0x73 {
                    continue;
                }
                while !template.is_empty() {
                    let (tag, service) = take(&mut template)?;
                    if tag == 0xa0 {
                        if found.is_some() {
                            return Err(Error::Encoding);
                        }
                        found = Some(method_for(service, fid)?);
                    }
                }
            }
        }
        Ok(found.flatten())
    }

    // The header precedes both EF.DIR and the PE-EAPs. Check the actual
    // EF.ICCID and every requested client once personalization is complete.
    pub(super) fn supports_eap(&self, accepts: &dyn Fn(EapClient<'_>) -> bool) -> bool {
        let mut clients = self
            .provisioning
            .iter()
            .filter(|p| p.tag == 0xbb)
            .peekable();
        clients.peek().is_some()
            && clients.all(|pe| {
                let [a, b, hi, lo] = pe.scope.as_slice() else {
                    return false;
                };
                let Some(adf) = self.directory(&[*a, *b]).filter(|d| d.is_application()) else {
                    return false;
                };
                let aid = &adf.application;
                let fid = u16::from_be_bytes([*hi, *lo]);
                let Ok(Some(method)) = self.eap_method(aid, fid) else {
                    return false;
                };
                matches!(self.content(&pe.scope, 0x4f02), Some([0..=3]))
                    && self
                        .entry(&pe.scope, 0x4f02)
                        .is_some_and(|f| f.descriptor.first().is_some_and(|v| v & 7 == 1))
                    && accepts(EapClient {
                        iccid: super::swap_iccid_nibbles(self.iccid),
                        aid,
                        fid,
                        method,
                        gsm_authentication: method == [18]
                            && super::is_usim_aid(aid)
                            && self
                                .application_content(aid, 0x6f38)
                                .and_then(|ust| ust.get(4))
                                .is_some_and(|byte| byte & 0x20 != 0)
                            && self.provisioning.iter().any(|p| {
                                p.tag == 0xa4
                                    && self
                                        .provisioned_directory(&p.scope)
                                        .is_some_and(|dir| dir.application == *aid)
                            }),
                    })
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
