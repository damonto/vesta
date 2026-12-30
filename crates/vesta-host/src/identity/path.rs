//! Validate the provisioned SGP.22 path in wire order, including the Variant O EIN constraint.
use super::{crypto, issued_by, roles, SigningChain, X509};
use pkcs8::{der::Decode, AssociatedOid};
use std::time::SystemTime;
use vesta_card::{Result, Sw};
use x509_cert::{
    ext::pkix::{
        name::GeneralName, BasicConstraints, CertificatePolicies, ExtendedKeyUsage,
        InhibitAnyPolicy, KeyUsage, NameConstraints, PolicyConstraints, PolicyMappings,
        SubjectAltName,
    },
    name::Name,
};

fn check_extensions(cert: &X509, now: SystemTime) -> Result<()> {
    let tbs = cert.tbs();
    let validity = tbs.validity();
    if now < validity.not_before.to_system_time() || now > validity.not_after.to_system_time() {
        return Err(Sw(0x6982));
    }
    for ext in tbs.extensions().into_iter().flatten() {
        let bytes = ext.extn_value.as_bytes();
        match ext.extn_id {
            KeyUsage::OID => {
                crypto(KeyUsage::from_der(bytes))?;
            }
            BasicConstraints::OID => {
                crypto(BasicConstraints::from_der(bytes))?;
            }
            NameConstraints::OID => {
                crypto(NameConstraints::from_der(bytes))?;
            }
            CertificatePolicies::OID => {
                let policies = crypto(CertificatePolicies::from_der(bytes))?;
                if policies.0.len() != 1 || policies.0[0].policy_qualifiers.is_some() {
                    return Err(Sw::DATA);
                }
            }
            PolicyMappings::OID
            | PolicyConstraints::OID
            | ExtendedKeyUsage::OID
            | InhibitAnyPolicy::OID => return Err(Sw::DATA),
            _ if ext.critical => return Err(Sw::DATA),
            _ => (),
        }
    }
    Ok(())
}

fn in_subtree(name: &Name, base: &Name) -> bool {
    let mut rdns = name.iter_rdn();
    base.iter_rdn()
        .all(|expected| rdns.next() == Some(expected))
}

fn check_names(issuer: &X509, children: &[&X509]) -> Result<()> {
    let Some((critical, names)) = crypto(issuer.tbs().get_extension::<NameConstraints>())? else {
        return Ok(());
    };
    if !critical {
        return Err(Sw::DATA);
    }
    let permitted = names.permitted_subtrees.ok_or(Sw::DATA)?;
    if permitted.is_empty() || names.excluded_subtrees.is_some() {
        return Err(Sw::DATA);
    }
    let bases = permitted
        .iter()
        .map(|subtree| match &subtree.base {
            GeneralName::DirectoryName(base)
                if !base.is_empty() && subtree.minimum == 0 && subtree.maximum.is_none() =>
            {
                Ok(base)
            }
            _ => Err(Sw::DATA),
        })
        .collect::<Result<Vec<_>>>()?;
    let permits = |name: &Name| bases.iter().any(|base| in_subtree(name, base));
    for &child in children {
        let tbs = child.tbs();
        if !(permits(tbs.subject())
            || children.len() == 1
                && roles::check_role(issuer, roles::Role::Eum(SigningChain::O)).is_ok()
                && roles::ein_name_constraints_match(child, issuer)?)
        {
            return Err(Sw(0x6982));
        }
        if let Some(san) = child.extension(SubjectAltName::OID) {
            let mut names = crate::der::single(san.extn_value.as_bytes(), 0x30)?;
            if names.is_empty() {
                return Err(Sw::DATA);
            }
            while !names.is_empty() {
                let entry = crate::der::take(&mut names)?;
                if entry.tag == 0x88 {
                    crate::der::validate_oid(entry.value)?;
                } else if let GeneralName::DirectoryName(name) =
                    crypto(GeneralName::from_der(entry.raw))?
                {
                    if !permits(&name) {
                        return Err(Sw(0x6982));
                    }
                }
            }
        }
    }
    Ok(())
}

pub(super) fn verify(leaf: &X509, root: &X509, issuers: &[&X509]) -> Result<()> {
    let now = SystemTime::now();
    check_extensions(leaf, now)?;
    let mut children = vec![leaf];
    for issuer in issuers.iter().copied().chain([root]) {
        let child = children.last().ok_or(Sw::DATA)?;
        let tbs = issuer.tbs();
        check_extensions(issuer, now)?;
        if !issued_by(child, issuer)
            || child.tbs().issuer() != tbs.subject()
            || children.contains(&issuer)
        {
            return Err(Sw(0x6982));
        }
        let (_, constraints) = crypto(tbs.get_extension::<BasicConstraints>())?.ok_or(Sw::DATA)?;
        let (_, usage) = crypto(tbs.get_extension::<KeyUsage>())?.ok_or(Sw::DATA)?;
        if !usage.key_cert_sign()
            || !constraints.ca
            || constraints
                .path_len_constraint
                .is_some_and(|limit| children.len() - 1 > usize::from(limit))
        {
            return Err(Sw(0x6982));
        }
        child.verify_certificate(issuer)?;
        check_names(issuer, &children)?;
        children.push(issuer);
    }
    Ok(())
}
