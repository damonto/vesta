//! Provisioned SM-DP+ and SM-DS credentials. The RSP session retains the
//! specific authenticated peer through PrepareDownload, RPM and notifications.
use super::roles::{check_role, Role};
use super::server_chain::ServerChain;
use super::{
    credential_directories, crypto, issued_by, key_id, optional_cert,
    AuthenticationCertificateError, Identity,
};
use crate::{der, Error};
use openssl::x509::X509;
use std::{fs, io, path::Path, sync::Arc};
use vesta_card::{Addresses, Sw};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ServerRole {
    Profile,
    Discovery,
}

impl ServerRole {
    pub(super) fn prefix(self) -> &'static str {
        match self {
            Self::Profile => "dp",
            Self::Discovery => "ds",
        }
    }

    fn auth_roles(self) -> (Role, Role) {
        match self {
            Self::Profile => (Role::DpAuth, Role::DpAuthV3),
            Self::Discovery => (Role::DsAuth, Role::DsAuthV3),
        }
    }

    fn validate_address(self, address: &str) -> Result<(), Error> {
        let host = match (self, address.rsplit_once(':')) {
            // Local SM-DP+ test servers can listen on an explicit HTTPS port.
            (Self::Profile, Some((host, port))) => {
                if !port.bytes().all(|b| b.is_ascii_digit())
                    || !port.parse::<u16>().is_ok_and(|port| port != 0)
                {
                    return Err("invalid SM-DP+ port".into());
                }
                host
            }
            _ => address,
        };
        Addresses::validate_name(host).map_err(|_| "invalid RSP server FQDN".into())
    }
}

struct Pins {
    auth: X509,
    binding: Option<X509>,
}

struct ServerPolicy {
    address: String,
    role: ServerRole,
    oid: Vec<u8>,
    chain: ServerChain,
    pins: Option<Pins>,
}

impl ServerPolicy {
    fn load(
        dir: &Path,
        address: String,
        role: ServerRole,
        default_root: &X509,
    ) -> Result<Self, Error> {
        let root_file = match role {
            ServerRole::Profile => "server-ci.der",
            ServerRole::Discovery => "ds-ci.der",
        };
        let root = optional_cert(&dir.join(root_file))?.unwrap_or_else(|| default_root.clone());
        let chain = ServerChain::load(dir, role, root)?;
        let auth_path = dir.join(format!("{}auth.der", role.prefix()));
        let oid_path = dir.join(format!("{}-oid.der", role.prefix()));
        let (oid, pins) = match fs::read(oid_path) {
            Ok(der) => {
                if auth_path.try_exists()?
                    || role == ServerRole::Profile && dir.join("dppb.der").try_exists()?
                {
                    return Err("configure either server certificate pins or a service OID".into());
                }
                let oid = der::single(&der, 6).map_err(|_| "invalid configured server OID")?;
                der::validate_oid(oid).map_err(|_| "invalid configured server OID")?;
                (oid.to_vec(), None)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let auth = X509::from_der(&fs::read(auth_path)?)?;
                let (original, v3) = role.auth_roles();
                let oid = chain.check(&auth, original, v3)?;
                let binding = match role {
                    ServerRole::Profile => {
                        let pb = X509::from_der(&fs::read(dir.join("dppb.der"))?)?;
                        if chain.check(&pb, Role::DpPb, Role::DpPbV3)? != oid {
                            return Err("DPauth and DPpb identifiers differ".into());
                        }
                        Some(pb)
                    }
                    ServerRole::Discovery => None,
                };
                (oid, Some(Pins { auth, binding }))
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            address,
            role,
            oid,
            chain,
            pins,
        })
    }

    fn matches_address(&self, address: &[u8]) -> bool {
        // Preserve explicit ports in laboratory SM-DP+ addresses.
        let configured = self.address.as_bytes();
        if configured.contains(&b':') {
            return configured.eq_ignore_ascii_case(address);
        }
        configured
            .strip_suffix(b".")
            .unwrap_or(configured)
            .eq_ignore_ascii_case(address.strip_suffix(b".").unwrap_or(address))
    }
}

// Authentication, stapled CRLs, RPM and discovery use the certificate from this session.
pub(crate) struct Server {
    policy: Arc<ServerPolicy>,
    pub auth: X509,
}

impl Server {
    pub fn is_discovery(&self) -> bool {
        self.policy.role == ServerRole::Discovery
    }

    pub fn oid(&self) -> &[u8] {
        &self.policy.oid
    }

    pub fn root(&self) -> &X509 {
        &self.policy.chain.root
    }

    pub fn issuers(&self) -> Vec<&X509> {
        self.policy
            .chain
            .issuers
            .iter()
            .chain([self.root()])
            .collect()
    }

    #[cfg(test)]
    pub fn binding(&self) -> Option<&X509> {
        self.policy.pins.as_ref()?.binding.as_ref()
    }

    pub fn binding_certificate(&self, der: &[u8]) -> der::Result<X509> {
        if self.is_discovery() {
            return Err(Sw::CONDITIONS);
        }
        let pb = crypto(X509::from_der(der))?;
        if let Some(pins) = &self.policy.pins {
            if crypto(pins.binding.as_ref().ok_or(Sw::CONDITIONS)?.to_der())? != der {
                return Err(Sw(0x6982));
            }
        }
        // The auth and binding leaves must carry the same service OID and
        // name the same issuing key (§5.7.5). check() validates that exact path.
        let oid = self
            .policy
            .chain
            .check(&pb, Role::DpPb, Role::DpPbV3)
            .map_err(|_| Sw(0x6982))?;
        if oid != self.policy.oid {
            return Err(Sw(0x6982));
        }
        Ok(pb)
    }
}

#[derive(Default)]
pub(crate) struct Servers {
    peers: Vec<Arc<ServerPolicy>>,
    roots: Vec<X509>,
    trust_presented_chains: bool,
}

impl Servers {
    pub(super) fn load(dir: &Path, dp_address: String, card_root: &X509) -> Result<Self, Error> {
        if dp_address == "--trusted-ci" {
            return Self::from_trust_anchors(dir);
        }
        let dp = ServerPolicy::load(dir, dp_address, ServerRole::Profile, card_root)?;
        let default_root = dp.chain.root.clone();
        let mut servers = Self::default();
        servers.add(dp)?;
        match fs::read_to_string(dir.join("ds-address")) {
            Ok(value) => {
                let address = value.trim();
                Addresses::validate_name(address).map_err(|_| "invalid SM-DS address")?;
                servers.add(ServerPolicy::load(
                    dir,
                    address.into(),
                    ServerRole::Discovery,
                    &default_root,
                )?)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        for (subdir, role) in [
            ("smdp", ServerRole::Profile),
            ("smds", ServerRole::Discovery),
        ] {
            for path in credential_directories(&dir.join(subdir))? {
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or("invalid RSP server name")?;
                role.validate_address(name)?;
                servers.add(ServerPolicy::load(&path, name.into(), role, &default_root)?)?;
            }
        }
        Ok(servers)
    }

    fn from_trust_anchors(dir: &Path) -> Result<Self, Error> {
        let mut servers = Self {
            trust_presented_chains: true,
            ..Default::default()
        };
        for file in [
            "dpauth.der",
            "dppb.der",
            "dsauth.der",
            "ds-address",
            "server-ci.der",
            "ds-ci.der",
            "dp-subca.der",
            "dp-ci-subca.der",
            "ds-subca.der",
            "ds-ci-subca.der",
            "dp-oid.der",
            "ds-oid.der",
            "smdp",
            "smds",
        ] {
            if dir.join(file).try_exists()? {
                return Err(
                    "use a separate identity directory for CI-based server authorization".into(),
                );
            }
        }
        for path in credential_directories(&dir.join("rsp-roots"))? {
            let root = X509::from_der(&fs::read(path.join("ci.der"))?)?;
            check_role(&root, Role::Ci).map_err(|_| "invalid RSP trust anchor")?;
            super::rsp_curve(&root).map_err(|_| "unsupported RSP trust anchor algorithm")?;
            servers.add_root(&root)?;
        }
        if servers.roots.is_empty() {
            return Err("CI-based authorization requires rsp-roots/<name>/ci.der".into());
        }
        Ok(servers)
    }

    fn add(&mut self, server: ServerPolicy) -> Result<(), Error> {
        if self
            .peers
            .iter()
            .any(|p| p.role == server.role && p.matches_address(server.address.as_bytes()))
        {
            return Err("duplicate RSP server address for the same role".into());
        }
        self.add_root(&server.chain.root)?;
        self.peers.push(Arc::new(server));
        Ok(())
    }

    fn add_root(&mut self, root: &X509) -> Result<(), Error> {
        if let Some(existing) = self.roots.iter().find(|r| key_id(r) == key_id(root)) {
            if !existing
                .public_key()?
                .public_eq(root.public_key()?.as_ref())
            {
                return Err("distinct server root keys have the same CI identifier".into());
            }
        } else {
            self.roots.push(root.clone());
        }
        Ok(())
    }

    pub fn verification_roots(&self) -> &[X509] {
        &self.roots
    }

    pub fn signed_discovery(&self) -> bool {
        self.trust_presented_chains
            || self
                .peers
                .iter()
                .any(|server| server.role == ServerRole::Discovery)
    }

    pub fn has_v3_chain(&self) -> bool {
        self.trust_presented_chains
            || self
                .peers
                .iter()
                .any(|server| !server.chain.issuers.is_empty())
    }

    pub fn authenticate(
        &self,
        address: &[u8],
        der: &[u8],
        chain_der: Option<&[u8]>,
    ) -> Result<Server, AuthenticationCertificateError> {
        use AuthenticationCertificateError::{InvalidCertificate, InvalidOid, UnknownCi};
        let cert = X509::from_der(der).map_err(|_| InvalidCertificate)?;
        super::certificate_curve(&cert)?;
        let mut remaining = chain_der.unwrap_or_default();
        let mut issuers = Vec::new();
        if chain_der == Some(&[]) {
            return Err(InvalidCertificate);
        }
        while !remaining.is_empty() {
            if issuers.len() == 2 {
                return Err(InvalidCertificate);
            }
            let raw = der::next(&mut remaining, 0x30).map_err(|_| InvalidCertificate)?;
            issuers.push(X509::from_der(raw.raw).map_err(|_| InvalidCertificate)?);
        }
        let last = issuers.last().unwrap_or(&cert);
        if last.authority_key_id().is_none() {
            return Err(InvalidCertificate);
        }
        let root = self
            .roots
            .iter()
            .find(|r| issued_by(last, r))
            .ok_or(UnknownCi)?;
        let (dp, ds) = if issuers.is_empty() {
            (Role::DpAuth, Role::DsAuth)
        } else {
            (Role::DpAuthV3, Role::DsAuthV3)
        };
        let role = if check_role(&cert, dp).is_ok() {
            ServerRole::Profile
        } else if check_role(&cert, ds).is_ok() {
            ServerRole::Discovery
        } else {
            // §5.7.13 gives an invalid certification path precedence over an invalid role.
            let path = issuers.iter().collect::<Vec<_>>();
            Identity::verify_chain(&cert, root, &path).map_err(|_| InvalidCertificate)?;
            return Err(InvalidOid);
        };
        if self.trust_presented_chains {
            let address = std::str::from_utf8(address).map_err(|_| InvalidCertificate)?;
            role.validate_address(address)
                .map_err(|_| InvalidCertificate)?;
            let chain = ServerChain::presented(role, root.clone(), issuers)
                .map_err(|_| InvalidCertificate)?;
            let (original, v3) = role.auth_roles();
            let oid = chain
                .check(&cert, original, v3)
                .map_err(|_| InvalidCertificate)?;
            let policy = ServerPolicy {
                address: address.into(),
                role,
                oid,
                chain,
                pins: None,
            };
            return Ok(Server {
                policy: Arc::new(policy),
                auth: cert,
            });
        }
        let peer = self
            .peers
            .iter()
            .find(|server| server.role == role && server.matches_address(address))
            .ok_or(InvalidCertificate)?;
        if peer.chain.issuers != issuers || !issued_by(last, &peer.chain.root) {
            return Err(InvalidCertificate);
        }
        if let Some(pins) = &peer.pins {
            if pins.auth.to_der().map_err(|_| InvalidCertificate)? != der {
                return Err(InvalidCertificate);
            }
        }
        let (original, v3) = peer.role.auth_roles();
        let oid = peer
            .chain
            .check(&cert, original, v3)
            .map_err(|_| InvalidCertificate)?;
        if oid != peer.oid {
            return Err(InvalidCertificate);
        }
        Ok(Server {
            policy: Arc::clone(peer),
            auth: cert,
        })
    }

    #[cfg(test)]
    pub(crate) fn primary(&self) -> Server {
        let policy = Arc::clone(&self.peers[0]);
        let auth = policy.pins.as_ref().unwrap().auth.clone();
        Server { policy, auth }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::wrap;
    use std::process::Command;

    fn fixture(suffix: &str) -> Vec<u8> {
        let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../vesta-testkit/fixtures/standards/SGP.26_v3.0.2-2026_files_v2.zip");
        let output = Command::new("unzip")
            .arg("-p")
            .arg(archive)
            .arg(format!("*/{suffix}"))
            .output()
            .unwrap();
        assert!(output.status.success());
        output.stdout
    }

    #[test]
    #[ignore = "requires the SGP.26 chain variants in VESTA_TEST_LAB"]
    fn ci_authorization_verifies_presented_paths_for_both_roles() {
        let lab = std::path::PathBuf::from(std::env::var_os("VESTA_TEST_LAB").unwrap());
        let dir = std::env::temp_dir().join(format!("vesta-rsp-trust-{}", std::process::id()));
        let anchors = dir.join("rsp-roots");
        fs::create_dir(&dir).unwrap();
        let signer = X509::from_der(&fs::read(lab.join("identity/ci.der")).unwrap()).unwrap();
        let load = || Servers::load(&dir, "--trusted-ci".into(), &signer);
        assert!(load().is_err());
        for scenario in ["", "variant-a-card", "variant-b-card", "variant-c-card"] {
            let peer_dir = lab.join(scenario).join("identity");
            let read = |name: &str| fs::read(peer_dir.join(name)).unwrap();
            let anchor = anchors.join(if scenario.is_empty() {
                "original"
            } else {
                scenario
            });
            fs::create_dir_all(&anchor).unwrap();
            fs::copy(peer_dir.join("ci.der"), anchor.join("ci.der")).unwrap();
            let servers = load().unwrap();
            for (prefix, auth_name) in [("dp", "dpauth.der"), ("ds", "dsauth.der")] {
                let raw = read(auth_name);
                let issuers: Vec<_> = ["-subca.der", "-ci-subca.der"]
                    .into_iter()
                    .filter_map(|suffix| {
                        optional_cert(&peer_dir.join(format!("{prefix}{suffix}"))).unwrap()
                    })
                    .map(|cert| cert.to_der().unwrap())
                    .collect();
                let chain = issuers.concat();
                let chain_arg = (!chain.is_empty()).then_some(chain.as_slice());
                let auth = |addr: &[u8], path| servers.authenticate(addr, &raw, path);
                let server = auth(b"new.service.example", chain_arg).unwrap();
                assert_eq!(server.is_discovery(), prefix == "ds");
                assert_eq!(server.issuers().len(), issuers.len() + 1);
                assert_eq!(
                    server.binding_certificate(&read("dppb.der")).is_ok(),
                    prefix == "dp"
                );
                assert!(auth(b"bad/name", chain_arg).is_err());
                if issuers.len() == 2 {
                    let reversed = [issuers[1].clone(), issuers[0].clone()].concat();
                    assert!(auth(b"new.service.example", Some(&reversed)).is_err());
                    assert!(auth(b"new.service.example", Some(&issuers[1])).is_err());
                }
            }
        }
        fs::write(dir.join("dp-oid.der"), wrap(6, &[42, 1])).unwrap();
        assert!(load().is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn configured_entity_requires_its_issuer_role_address_and_registered_id() {
        use AuthenticationCertificateError::{InvalidCertificate, InvalidOid, UnknownCi};
        let dir = std::env::temp_dir().join(format!("vesta-rsp-entity-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let variant = |name: &str| fixture(&format!("Valid Test Cases/Variant O/{name}"));
        let leaf = |number: &str, role: &str| {
            variant(&format!(
                "SM-DP+/SM_DP{role}/CERT_S_SM_DP{number}{role}_VARO_SIG_NIST.der"
            ))
        };
        let auth = leaf("", "auth");
        let binding = leaf("", "pb");
        let ds = variant("SM-DS/SM_DSauth/CERT_S_SM_DSauth_VARO_SIG_NIST.der");
        let root = X509::from_der(&variant("CI/CERT_CI_SIG_NIST.der")).unwrap();
        fs::write(dir.join("ds-address"), "ds.example").unwrap();
        fs::write(dir.join("ds-oid.der"), wrap(6, &[0x88, 0x37, 15])).unwrap();
        fs::write(dir.join("dp-oid.der"), wrap(6, &[0x88, 0x37, 10])).unwrap();
        let load = || Servers::load(&dir, "dp.example".into(), &root);
        let servers = load().unwrap();
        fs::write(dir.join("dppb.der"), &binding).unwrap();
        assert!(load().is_err()); // ambiguous pin and rotation configuration
        fs::remove_dir_all(&dir).unwrap();

        let authenticate = |address: &[u8], cert: &[u8]| servers.authenticate(address, cert, None);
        let peer = authenticate(b"DP.EXAMPLE.", &auth).unwrap();
        assert_eq!(peer.auth.to_der().unwrap(), auth);
        assert_eq!(
            peer.binding_certificate(&binding)
                .unwrap()
                .to_der()
                .unwrap(),
            binding
        );
        for wrong in [&auth, &ds, &leaf("2", "pb")] {
            assert!(peer.binding_certificate(wrong).is_err());
        }
        let ds_peer = authenticate(b"ds.example", &ds).unwrap();
        assert!(ds_peer.is_discovery());
        assert!(ds_peer.binding_certificate(&binding).is_err());
        let wrong_root = variant("SM-DP+/SM_DPauth/CERT_S_SM_DPauth_VARO_SIG_BRP.der");
        let tampered = fixture("Invalid Test Cases/Variant O/SM-DP+/SM_DPauth/Invalid Signature/CERT_S_SM_DPauth_INV_SIGN_NIST_VARO.der");
        for (address, cert, reason) in [
            ("dp.example", binding, InvalidOid),
            ("dp.example", leaf("2", "auth"), InvalidCertificate),
            ("ds.example", auth, InvalidCertificate),
            ("dp.example", wrong_root, UnknownCi),
            ("dp.example", tampered, InvalidCertificate),
        ] {
            assert_eq!(authenticate(address.as_bytes(), &cert).err(), Some(reason));
        }
    }
}
