//! Certificate role and extension constraints from SGP.22 §4.5.2.1.
use super::required_extension;
use crate::der::{end, next, single, take, Result};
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
    let expected_usage = match role {
        Role::Ci | Role::CiSubCa | Role::Eum(SigningChain::A | SigningChain::C) => [3, 2, 1, 0x06], // keyCertSign, cRLSign
        Role::DpSubCa | Role::DsSubCa if usage == [3, 2, 1, 6] => [3, 2, 1, 6],
        Role::Eum(_) | Role::EumSubCa | Role::DpSubCa | Role::DsSubCa => [3, 2, 2, 0x04], // keyCertSign (no EUM SubCA)
        _ => [3, 2, 7, 0x80], // digitalSignature
    };
    if usage != expected_usage {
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
