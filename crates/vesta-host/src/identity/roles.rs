//! Certificate role and extension constraints from SGP.22 §4.5.2.1.
use super::required_extension;
use crate::der::{end, next, single, take, Result};
use openssl::nid::Nid;
use openssl::x509::X509;
use vesta_card::Sw;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningChain {
    O,
    Ov3,
    A,
    B,
    C,
}

#[derive(Clone, Copy)]
pub(super) enum Role {
    Ci,
    CiSubCa,
    EumSubCa,
    Euicc(SigningChain),
    Eum(SigningChain),
    DpSubCa,
    DsSubCa,
    DpAuthV3,
    DpPbV3,
    DsAuthV3,
    DpAuth,
    DpPb,
    DsAuth,
}

impl Role {
    pub(super) fn policy(self) -> &'static [u8] {
        match self {
            Self::Ci => &[0],
            Self::CiSubCa => &[0, 0],
            Self::EumSubCa => &[0, 0, 0, 0],
            Self::Euicc(SigningChain::O) => &[1],
            Self::Eum(SigningChain::O) => &[2],
            Self::DpSubCa => &[0, 0, 1],
            Self::DsSubCa => &[0, 0, 2],
            Self::DpAuthV3 => &[0, 0, 1, 1],
            Self::DpPbV3 => &[0, 0, 1, 2],
            Self::DsAuthV3 => &[0, 0, 2, 1],
            Self::DpAuth => &[4],
            Self::DpPb => &[5],
            Self::DsAuth => &[7],
            Self::Eum(_) => &[0, 0, 0],
            Self::Euicc(_) => &[0, 0, 0, 0, 0],
        }
    }
}

pub(super) fn role_policy(cert: &X509, critical: bool) -> Result<Vec<u8>> {
    let policy = required_extension(cert, &[0x55, 0x1d, 0x20], critical)?;
    let mut outer = policy.as_slice();
    let mut policies = next(&mut outer, 0x30)?.value;
    end(outer)?;
    let mut info = next(&mut policies, 0x30)?.value;
    end(policies)?;
    let oid = next(&mut info, 6)?.value;
    Ok(oid
        .strip_prefix(&[0x67, 0x81, 0x12, 1, 2, 1])
        .ok_or(Sw::DATA)?
        .to_vec())
}

pub(super) fn check_role(cert: &X509, role: Role) -> Result<()> {
    if role_policy(
        cert,
        !matches!(role, Role::EumSubCa | Role::DpSubCa | Role::DsSubCa),
    )? != role.policy()
    {
        return Err(Sw::DATA);
    }
    if cert.version() != 2 || super::optional_extension(cert, &[0x55, 0x1d, 0x2e])?.is_some() {
        return Err(Sw::DATA);
    }
    let ski = required_extension(cert, &[0x55, 0x1d, 0x0e], false)?;
    if single(&ski, 4)?.is_empty() {
        return Err(Sw::DATA);
    }
    let usage = required_extension(cert, &[0x55, 0x1d, 0x0f], true)?;
    // SGP.22 tables 10–15. The encodings include the BIT STRING's unused-bit count.
    let valid_usage = match role {
        Role::Ci | Role::CiSubCa | Role::Eum(SigningChain::A | SigningChain::C) => {
            usage == [3, 2, 1, 0x06]
        }
        Role::Eum(SigningChain::O) => matches!(usage.as_slice(), [3, 2, 1, 0x06] | [3, 2, 2, 0x04]),
        Role::DpSubCa | Role::DsSubCa => {
            matches!(usage.as_slice(), [3, 2, 1, 0x06] | [3, 2, 2, 0x04])
        }
        Role::Eum(_) | Role::EumSubCa => usage == [3, 2, 2, 0x04],
        _ => usage == [3, 2, 7, 0x80],
    };
    if !valid_usage {
        return Err(Sw::DATA);
    }
    let constraints: Option<&[u8]> = match role {
        Role::Ci | Role::CiSubCa => Some(&[0x30, 3, 1, 1, 0xff]),
        Role::Eum(SigningChain::O) | Role::EumSubCa | Role::DpSubCa | Role::DsSubCa => {
            Some(&[0x30, 6, 1, 1, 0xff, 2, 1, 0])
        }
        Role::Eum(_) => Some(&[0x30, 6, 1, 1, 0xff, 2, 1, 1]),
        _ => None,
    };
    if let Some(expected) = constraints {
        if required_extension(cert, &[0x55, 0x1d, 0x13], true)? != expected {
            return Err(Sw::DATA);
        }
    }
    if matches!(
        role,
        Role::Ci | Role::CiSubCa | Role::Eum(_) | Role::EumSubCa
    ) {
        registered_id(cert)?;
    }
    if matches!(role, Role::Ci)
        && (super::crypto(cert.subject_name().try_cmp(cert.issuer_name()))?
            != std::cmp::Ordering::Equal
            || !super::crypto(cert.verify(super::crypto(cert.public_key())?.as_ref()))?)
    {
        return Err(Sw::DATA);
    }
    Ok(())
}

// SGP.22 §4.5.2.1.0.3 constrains the organization and EIN separately.
// OpenSSL enforces the actual directoryName subtree during path validation.
pub(super) fn check_v3_eum(eum: &X509, eid: &[u8]) -> Result<()> {
    let names = required_extension(eum, &[0x55, 0x1d, 0x1e], true)?;
    let fields = single(&names, 0x30)?;
    let mut subtrees = single(fields, 0xa0)?;
    if subtrees.is_empty() {
        return Err(Sw::DATA);
    }
    while !subtrees.is_empty() {
        let subtree = next(&mut subtrees, 0x30)?.value;
        let name = single(single(subtree, 0xa4)?, 0x30)?;
        let mut attribute = single(single(name, 0x31)?, 0x30)?;
        if next(&mut attribute, 6)?.value != [0x55, 4, 10] || take(&mut attribute)?.value.is_empty()
        {
            return Err(Sw::DATA);
        }
        end(attribute)?;
    }
    let eins = required_extension(eum, &[0x67, 0x81, 0x12, 1, 2, 2, 0], false)?;
    check_permitted_eins(&eins, eid)
}

fn subject_attribute(cert: &X509, nid: Nid) -> Result<Option<String>> {
    let mut entries = cert.subject_name().entries_by_nid(nid);
    let Some(entry) = entries.next() else {
        return Ok(None);
    };
    if entries.next().is_some() {
        return Err(Sw::DATA);
    }
    Ok(Some(entry.data().to_string().map_err(|_| Sw(0x6982))?))
}

fn asn1_text(tag: u16, value: &[u8]) -> Option<String> {
    match tag {
        0x0c => core::str::from_utf8(value).ok().map(str::to_owned),
        0x12 | 0x13 | 0x14 | 0x16 | 0x1a => {
            Some(value.iter().map(|&byte| char::from(byte)).collect())
        }
        0x1c if value.len().is_multiple_of(4) => value
            .as_chunks::<4>()
            .0
            .iter()
            .map(|bytes| char::from_u32(u32::from_be_bytes(*bytes)))
            .collect(),
        0x1e if value.len().is_multiple_of(2) => char::decode_utf16(
            value
                .as_chunks::<2>()
                .0
                .iter()
                .map(|bytes| u16::from_be_bytes(*bytes)),
        )
        .collect::<core::result::Result<String, _>>()
        .ok(),
        _ => None,
    }
}

fn ein_constraint_matches(subject: &X509, name: &[u8]) -> Result<bool> {
    let mut rdns = single(name, 0x30)?;
    let mut organization = None;
    let mut iin = None;
    while !rdns.is_empty() {
        let mut attributes = next(&mut rdns, 0x31)?.value;
        let mut attribute = next(&mut attributes, 0x30)?.value;
        end(attributes)?;
        let oid = next(&mut attribute, 6)?.value;
        let value = take(&mut attribute)?;
        end(attribute)?;
        match oid {
            [0x55, 0x04, 0x0a] if organization.is_none() => {
                organization = asn1_text(value.tag, value.value);
                if organization.is_none() {
                    return Ok(false);
                }
            }
            [0x55, 0x04, 0x05] if iin.is_none() => iin = Some(value.value),
            _ => return Ok(false),
        }
    }
    let (Some(organization), Some(iin)) = (organization, iin) else {
        return Ok(false);
    };
    if !(1..=8).contains(&iin.len()) || !iin.iter().all(u8::is_ascii_digit) {
        return Ok(false);
    }
    let Some(subject_organization) = subject_attribute(subject, Nid::ORGANIZATIONNAME)? else {
        return Ok(false);
    };
    let Some(subject_serial) = subject_attribute(subject, Nid::SERIALNUMBER)? else {
        return Ok(false);
    };
    let iin = core::str::from_utf8(iin).map_err(|_| Sw::DATA)?;
    Ok(subject_organization == organization && subject_serial.starts_with(iin))
}

pub(super) fn ein_name_constraints_match(subject: &X509, eum: &X509) -> Result<bool> {
    let Some((critical, constraints)) = super::find_extension(eum, &[0x55, 0x1d, 0x1e])? else {
        return Ok(false);
    };
    if !critical {
        return Ok(false);
    }
    let mut fields = single(&constraints, 0x30)?;
    let mut matched = false;
    while !fields.is_empty() {
        let permitted = next(&mut fields, 0xa0)?;
        let mut subtrees = permitted.value;
        if subtrees.is_empty() {
            return Ok(false);
        }
        while !subtrees.is_empty() {
            let mut subtree = next(&mut subtrees, 0x30)?.value;
            let name = next(&mut subtree, 0xa4)?.value;
            end(subtree)?;
            matched |= ein_constraint_matches(subject, name)?;
        }
    }
    Ok(matched)
}

fn check_permitted_eins(extension: &[u8], eid: &[u8]) -> Result<()> {
    let mut list = single(extension, 0x30)?;
    let mut matched = false;
    while !list.is_empty() {
        let ein = next(&mut list, 0x13)?.value;
        if !(1..=30).contains(&ein.len()) || !ein.iter().all(u8::is_ascii_digit) {
            return Err(Sw::DATA);
        }
        matched |= eid.starts_with(ein);
    }
    matched.then_some(()).ok_or(Sw::DATA)
}

pub(super) fn role_oid(cert: &X509, role: Role) -> Result<Vec<u8>> {
    check_role(cert, role)?;
    registered_id(cert)
}

pub(super) fn registered_id(cert: &X509) -> Result<Vec<u8>> {
    let names = required_extension(cert, &[0x55, 0x1d, 0x11], false)?;
    let mut outer = names.as_slice();
    let mut list = next(&mut outer, 0x30)?.value;
    end(outer)?;
    let oid = next(&mut list, 0x88)?.value;
    end(list)?;
    crate::der::validate_oid(oid)?;
    Ok(oid.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::wrap;

    const EUM: &[u8] =
        include_bytes!("../../../../docs/references/gsma/sgp26-test-identity/eum.der");
    const EUICC: &[u8] =
        include_bytes!("../../../../docs/references/gsma/sgp26-test-identity/euicc.der");
    const ROOT: &[u8] =
        include_bytes!("../../../../docs/references/gsma/sgp26-test-identity/ci.der");

    #[test]
    fn variant_o_eum_accepts_optional_crl_sign() {
        let mut der = EUM.to_vec();
        let position = der
            .windows(4)
            .position(|window| window == [3, 2, 2, 0x04])
            .unwrap();
        der[position..position + 4].copy_from_slice(&[3, 2, 1, 0x06]);
        let eum = X509::from_der(&der).unwrap();
        assert_eq!(check_role(&eum, Role::Eum(SigningChain::O)), Ok(()));
    }

    #[test]
    fn variant_o_name_constraints_match_ein_prefixes() {
        let subject = X509::from_der(EUICC).unwrap();
        let eum = X509::from_der(EUM).unwrap();
        let root = X509::from_der(ROOT).unwrap();
        assert_eq!(ein_name_constraints_match(&subject, &eum), Ok(true));
        assert_eq!(ein_name_constraints_match(&root, &eum), Ok(false));
    }

    #[test]
    fn permitted_eins_match_whole_decimal_prefixes_and_validate_every_entry() {
        let eid = b"89049032123451234512345678901235";
        let list = |eins: &[&[u8]]| {
            wrap(
                0x30,
                &eins
                    .iter()
                    .flat_map(|ein| wrap(0x13, ein))
                    .collect::<Vec<_>>(),
            )
        };
        assert_eq!(
            check_permitted_eins(&list(&[b"42", b"89049032"]), eid),
            Ok(())
        );
        for eins in [
            &[][..],
            &[b"".as_slice()],
            &[b"049032"],
            &[b"89049033"],
            &[b"89049032", b"A"],
        ] {
            assert_eq!(check_permitted_eins(&list(eins), eid), Err(Sw::DATA));
        }
    }
}
