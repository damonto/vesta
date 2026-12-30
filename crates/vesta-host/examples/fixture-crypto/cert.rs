use super::{read_key, save, Error};
use clap::Args;
use pkcs8::{
    der::{
        asn1::{Any, BitString, Ia5String, OctetString},
        Decode, Encode, EncodePem,
    },
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef},
    AssociatedOid, LineEnding,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    path::PathBuf,
    time::Duration,
};
use vesta_host::ec::{Curve, PrivateKey, SignatureEncoding, ECDSA_SHA256, EC_PUBLIC_KEY};
use x509_cert::{
    builder::{profile::BuilderProfile, Builder, CertificateBuilder},
    crl::{CertificateList, TbsCertList},
    ext::{
        pkix::{
            constraints::name::GeneralSubtree,
            name::{DistributionPointName, GeneralName},
            AuthorityKeyIdentifier, BasicConstraints, CrlNumber, IssuingDistributionPoint,
            KeyUsage, KeyUsages, NameConstraints, SubjectAltName, SubjectKeyIdentifier,
        },
        Extension, Extensions, ToExtension,
    },
    name::Name,
    serial_number::SerialNumber,
    time::{Time, Validity},
    Certificate, TbsCertificate, Version,
};

struct Profile {
    issuer: Name,
    subject: Name,
    extensions: Extensions,
}

impl BuilderProfile for Profile {
    fn get_issuer(&self, _: &Name) -> Name {
        self.issuer.clone()
    }
    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _: SubjectPublicKeyInfoRef<'_>,
        _: SubjectPublicKeyInfoRef<'_>,
        _: &TbsCertificate,
    ) -> x509_cert::builder::Result<Extensions> {
        Ok(self.extensions.clone())
    }
}

pub(super) fn public_key(key: &PrivateKey) -> Result<SubjectPublicKeyInfoOwned, Error> {
    Ok(SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: EC_PUBLIC_KEY,
            parameters: Some(Any::encode_from(&key.curve().oid())?),
        },
        subject_public_key: BitString::from_bytes(&key.public_point())?,
    })
}

fn authority_id(issuer: &Certificate, key: &PrivateKey) -> Result<AuthorityKeyIdentifier, Error> {
    let issuer = issuer.tbs_certificate();
    let spki = issuer.subject_public_key_info();
    let curve = Curve::from_oid(
        pkcs8::spki::AlgorithmIdentifierRef::from(&spki.algorithm).parameters_oid()?,
    )
    .ok_or("unknown issuer curve")?;
    if spki.algorithm.oid != EC_PUBLIC_KEY
        || !key.matches(
            curve,
            spki.subject_public_key
                .as_bytes()
                .ok_or("invalid issuer point")?,
        )
    {
        return Err("issuer certificate and signing key disagree".into());
    }
    let (_, id) = issuer
        .get_extension::<SubjectKeyIdentifier>()?
        .ok_or("issuer missing key identifier")?;
    Ok(AuthorityKeyIdentifier {
        key_identifier: Some(id.0),
        ..Default::default()
    })
}

fn certificate(
    profile: Profile,
    validity: Validity,
    key: SubjectPublicKeyInfoOwned,
    signer: &PrivateKey,
) -> Result<Certificate, Error> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes)?;
    let serial = SerialNumber::new(&bytes)?;
    let builder = CertificateBuilder::new(profile, serial, validity, key)?;
    match signer {
        PrivateKey::P256(key) => {
            Ok(builder
                .build::<_, p256::ecdsa::DerSignature>(&p256::ecdsa::SigningKey::from(key))?)
        }
        PrivateKey::BrainpoolP256r1(key) => Ok(
            builder.build::<_, bp256::r1::ecdsa::DerSignature>(&ecdsa::SigningKey::from(key))?
        ),
        _ => Err("expected a P-256 or Brainpool P256r1 issuer".into()),
    }
}

#[derive(Args)]
pub(super) struct Issue {
    key: PathBuf,
    issuer: PathBuf,
    signing_key: PathBuf,
    subject: Name,
    #[arg(long, default_value_t = 7)]
    days: u16,
    #[arg(long)]
    expired: bool,
    #[arg(long = "permit")]
    permitted: Vec<Name>,
}

impl Issue {
    pub(super) fn run(self) -> Result<Vec<u8>, Error> {
        let mut template = Vec::new();
        io::stdin().lock().read_to_end(&mut template)?;
        let template = Certificate::from_der(&template)?;
        let issuer = Certificate::from_der(&fs::read(self.issuer)?)?;
        let signer = read_key(&self.signing_key)?;
        let key = public_key(&read_key(&self.key)?)?;
        let mut extensions = template
            .tbs_certificate()
            .extensions()
            .ok_or("missing template extensions")?
            .clone();
        extensions.retain(|ext| {
            !matches!(
                ext.extn_id,
                SubjectKeyIdentifier::OID | AuthorityKeyIdentifier::OID
            )
        });
        let ski = SubjectKeyIdentifier(OctetString::new(
            sha1::Sha1::digest(key.subject_public_key.raw_bytes()).as_slice(),
        )?);
        extensions.push(ski.to_extension(&self.subject, &[])?);
        extensions.push(authority_id(&issuer, &signer)?.to_extension(&self.subject, &[])?);
        if !self.permitted.is_empty() {
            extensions.retain(|ext| ext.extn_id != NameConstraints::OID);
            let names = self
                .permitted
                .into_iter()
                .map(|name| GeneralSubtree {
                    base: GeneralName::DirectoryName(name),
                    minimum: 0,
                    maximum: None,
                })
                .collect();
            extensions.push(
                NameConstraints {
                    permitted_subtrees: Some(names),
                    excluded_subtrees: None,
                }
                .to_extension(&self.subject, &[])?,
            );
        }
        let profile = Profile {
            issuer: issuer.tbs_certificate().subject().clone(),
            subject: self.subject,
            extensions,
        };
        let validity = if self.expired {
            Validity::new(
                "2020-01-01T00:00:00Z".parse()?,
                "2020-01-02T00:00:00Z".parse()?,
            )
        } else {
            Validity::from_now(Duration::from_secs(u64::from(self.days) * 86400))?
        };
        Ok(certificate(profile, validity, key, &signer)?.to_der()?)
    }
}

pub(super) fn localhost(path: PathBuf) -> Result<Vec<u8>, Error> {
    let key = PrivateKey::generate(Curve::P256).map_err(|_| "TLS key generation failed")?;
    let public = public_key(&key)?;
    let subject: Name = "CN=localhost".parse()?;
    let ski = SubjectKeyIdentifier(OctetString::new(
        sha1::Sha1::digest(public.subject_public_key.raw_bytes()).as_slice(),
    )?);
    let aki = AuthorityKeyIdentifier {
        key_identifier: Some(ski.0.clone()),
        ..Default::default()
    };
    let san = SubjectAltName(vec![
        GeneralName::DnsName(Ia5String::new("localhost")?),
        GeneralName::IpAddress(OctetString::new([127, 0, 0, 1])?),
    ]);
    let extensions = vec![
        BasicConstraints {
            ca: false,
            path_len_constraint: None,
        }
        .to_extension(&subject, &[])?,
        KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(&subject, &[])?,
        ski.to_extension(&subject, &[])?,
        aki.to_extension(&subject, &[])?,
        san.to_extension(&subject, &[])?,
    ];
    let cert = certificate(
        Profile {
            issuer: subject.clone(),
            subject,
            extensions,
        },
        Validity::from_now(Duration::from_secs(7 * 86400))?,
        public,
        &key,
    )?;
    save(path, key.pkcs8_pem()?.as_bytes())?;
    Ok(cert.to_pem(LineEnding::LF)?.into_bytes())
}

#[derive(Args)]
pub(super) struct Crl {
    issuer: PathBuf,
    signing_key: PathBuf,
    this_update: Time,
    url: String,
    #[arg(long)]
    ca_only: bool,
}

impl Crl {
    pub(super) fn run(self) -> Result<Vec<u8>, Error> {
        let issuer = Certificate::from_der(&fs::read(self.issuer)?)?;
        let signer = read_key(&self.signing_key)?;
        let name = issuer.tbs_certificate().subject();
        let aki = Extension {
            critical: true,
            ..authority_id(&issuer, &signer)?.to_extension(name, &[])?
        };
        let scope = IssuingDistributionPoint {
            distribution_point: Some(DistributionPointName::FullName(vec![
                GeneralName::UniformResourceIdentifier(Ia5String::new(&self.url)?),
            ])),
            only_contains_user_certs: !self.ca_only,
            only_contains_ca_certs: self.ca_only,
            only_some_reasons: None,
            indirect_crl: false,
            only_contains_attribute_certs: false,
        };
        let algorithm = AlgorithmIdentifierOwned {
            oid: ECDSA_SHA256,
            parameters: None,
        };
        let tbs = TbsCertList {
            version: Version::V2,
            signature: algorithm.clone(),
            issuer: name.clone(),
            this_update: self.this_update,
            next_update: Some("2027-07-01T00:00:00Z".parse()?),
            revoked_certificates: None,
            crl_extensions: Some(vec![
                aki,
                scope.to_extension(name, &[])?,
                CrlNumber::try_from(1u8)?.to_extension(name, &[])?,
            ]),
        };
        let signed = signer
            .sign_prehash(&Sha256::digest(tbs.to_der()?), SignatureEncoding::Der)
            .map_err(|_| "CRL signing failed")?;
        let list: CertificateList = CertificateList {
            tbs_cert_list: tbs,
            signature_algorithm: algorithm,
            signature: BitString::from_bytes(&signed)?,
        };
        Ok(list.to_der()?)
    }
}
