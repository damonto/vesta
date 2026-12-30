use super::ec::{Curve, SignatureEncoding, ECDSA_SHA256, EC_PUBLIC_KEY};
use pkcs8::{
    der::{self, asn1::OctetString, Decode, Encode},
    spki::{AlgorithmIdentifierOwned, AlgorithmIdentifierRef, SubjectPublicKeyInfoOwned},
    AssociatedOid, ObjectIdentifier,
};
use std::collections::BTreeSet;
use vesta_card::{Result, Sw};
use x509_cert::{
    ext::{
        pkix::{AuthorityKeyIdentifier, SubjectKeyIdentifier},
        Extension,
    },
    Certificate, TbsCertificate,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct X509 {
    cert: Certificate,
    subject_id: Option<OctetString>,
    authority_id: Option<OctetString>,
}

impl X509 {
    pub(crate) fn from_der(bytes: &[u8]) -> der::Result<Self> {
        let cert = Certificate::from_der(bytes)?;
        let mut seen = BTreeSet::new();
        let mut subject_id = None;
        let mut authority_id = None;
        for ext in cert.tbs_certificate().extensions().into_iter().flatten() {
            if !seen.insert(ext.extn_id) {
                return Err(der::ErrorKind::Failed.into());
            }
            let bytes = ext.extn_value.as_bytes();
            match ext.extn_id {
                SubjectKeyIdentifier::OID => {
                    subject_id = Some(SubjectKeyIdentifier::from_der(bytes)?.0)
                }
                AuthorityKeyIdentifier::OID => {
                    authority_id = AuthorityKeyIdentifier::from_der(bytes)?.key_identifier
                }
                _ => (),
            }
        }
        Ok(Self {
            cert,
            subject_id,
            authority_id,
        })
    }

    pub(crate) fn to_der(&self) -> der::Result<Vec<u8>> {
        self.cert.to_der()
    }

    pub(crate) fn tbs(&self) -> &TbsCertificate {
        self.cert.tbs_certificate()
    }

    pub(crate) fn extension(&self, oid: ObjectIdentifier) -> Option<&Extension> {
        self.tbs()
            .extensions()?
            .iter()
            .find(|ext| ext.extn_id == oid)
    }

    pub(crate) fn required_extension(
        &self,
        oid: ObjectIdentifier,
        critical: bool,
    ) -> Result<&[u8]> {
        self.extension(oid)
            .filter(|ext| ext.critical == critical)
            .map(|ext| ext.extn_value.as_bytes())
            .ok_or(Sw::DATA)
    }

    pub(crate) fn subject_key_id(&self) -> Option<&[u8]> {
        self.subject_id.as_ref().map(OctetString::as_bytes)
    }
    pub(crate) fn authority_key_id(&self) -> Option<&[u8]> {
        self.authority_id.as_ref().map(OctetString::as_bytes)
    }
    pub(crate) fn spki(&self) -> &SubjectPublicKeyInfoOwned {
        self.tbs().subject_public_key_info()
    }
    pub(crate) fn point(&self) -> Result<&[u8]> {
        self.spki().subject_public_key.as_bytes().ok_or(Sw::DATA)
    }
    pub(crate) fn curve_oid(&self) -> Result<ObjectIdentifier> {
        let algorithm = &self.spki().algorithm;
        if algorithm.oid != EC_PUBLIC_KEY {
            return Err(Sw::DATA);
        }
        AlgorithmIdentifierRef::from(algorithm)
            .parameters_oid()
            .map_err(|_| Sw(0x6982))
    }
    pub(crate) fn curve(&self) -> Result<Curve> {
        Curve::from_oid(self.curve_oid()?).ok_or(Sw::DATA)
    }
    pub(crate) fn verify_signed(
        &self,
        algorithm: &AlgorithmIdentifierOwned,
        tbs: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        if algorithm.oid != ECDSA_SHA256 || algorithm.parameters.is_some() {
            return Err(Sw::DATA);
        }
        self.curve()?.verify_prehash(
            self.point()?,
            &super::sha256(tbs),
            signature,
            SignatureEncoding::Der,
        )
    }
    pub(crate) fn signature_algorithm(&self) -> Result<&AlgorithmIdentifierOwned> {
        let algorithm = self.cert.signature_algorithm();
        if algorithm != self.tbs().signature() {
            return Err(Sw::DATA);
        }
        Ok(algorithm)
    }

    pub(crate) fn verify_certificate(&self, issuer: &Self) -> Result<()> {
        issuer.verify_signed(
            self.signature_algorithm()?,
            &self.tbs().to_der().map_err(|_| Sw(0x6982))?,
            self.cert.signature().as_bytes().ok_or(Sw::DATA)?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_cert::ext::pkix::{CertificatePolicies, KeyUsage};

    #[test]
    fn rejects_duplicate_extension_oids_when_loading_the_certificate() {
        let mut der =
            include_bytes!("../../../../docs/references/gsma/sgp26-test-identity/eum.der").to_vec();
        let cert = X509::from_der(&der).unwrap();
        assert!(cert.extension(KeyUsage::OID).is_some());
        let policy = CertificatePolicies::OID.to_der().unwrap();
        let offset = der
            .windows(policy.len())
            .position(|field| field == policy)
            .unwrap();
        der[offset..offset + policy.len()].copy_from_slice(&KeyUsage::OID.to_der().unwrap());
        assert!(X509::from_der(&der).is_err());
    }
}
