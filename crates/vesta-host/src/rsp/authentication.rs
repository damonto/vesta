use super::{Authenticated, PreparedDownload, Session};
use crate::{
    backend::{sql, Backend},
    identity::{crypto, ephemeral, verify, CardSigner, Identity, Server},
};
use openssl::{ec::EcKey, pkey::Private};
use rusqlite::Connection;
use std::sync::Arc;
use vesta_card::Result;
use vesta_rsp::provisioning::protocol_error;

struct LinuxAuth<'a> {
    id: &'a Identity,
    db: &'a Connection,
}
impl vesta_rsp::authentication::AuthenticationPlatform for LinuxAuth<'_> {
    type Server = Server;
    type Signer = Arc<CardSigner>;
    fn server(
        &self,
        address: &[u8],
        cert: &[u8],
        chain: Option<&[u8]>,
    ) -> std::result::Result<Server, u32> {
        self.id
            .servers
            .authenticate(address, cert, chain)
            .map_err(|e| e as u32)
    }
    fn verify(&self, peer: &Server, input: &[u8], signature: &[u8]) -> bool {
        verify(&peer.auth, input, signature).is_ok()
    }
    fn select(&self, legacy: Option<&[u8]>, v3: Option<&[u8]>) -> Option<Self::Signer> {
        self.id.signers.select(legacy, v3).cloned()
    }
    fn check_crls(&self, peer: &Server, list: &[u8]) -> Result<Option<u32>> {
        sql(crate::crl::check(
            self.db,
            &peer.issuers(),
            &peer.auth,
            list,
        ))
    }
    fn contains(&self, iccid: &[u8]) -> Result<bool> {
        sql(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE iccid=?)",
            [iccid],
            |row| row.get(0),
        ))
    }
    fn sign(&self, signer: &Self::Signer, input: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let sig = signer.sign(input)?;
        let mut certs = crypto(signer.euicc.to_der())?;
        certs.extend(crypto(signer.issuers.encoded(0xa0))?);
        Ok((sig, certs))
    }
}

fn log_prepare_download_replay(
    key: &EcKey<Private>,
    public: &[u8],
    binding: &openssl::x509::X509,
    session: &Session,
) -> std::result::Result<(), crate::Error> {
    if !log::log_enabled!(log::Level::Debug) {
        return Ok(());
    }
    let auth = session
        .authenticated
        .as_ref()
        .ok_or("missing authenticated server")?;
    let issuers = auth.server.issuers();
    let mut chain = Vec::new();
    for cert in &issuers[..issuers.len().saturating_sub(1)] {
        chain.extend_from_slice(&cert.to_der()?);
    }
    let signer = auth.signer.id();
    let pkey = openssl::pkey::PKey::from_ec_key(key.clone())?;
    let pem = zeroize::Zeroizing::new(pkey.private_key_to_pem_pkcs8()?);
    log::debug!(
        "PrepareDownload replay tx.bin={:02X?} ephemeral-key.pem={:02X?} ephemeral-otpk.bin={public:02X?} \
         binding.der={:02X?} server-address.txt={:02X?} server-auth.der={:02X?} \
         server-intermediates.der={chain:02X?} signer-ci.bin={:02X?} signer-v3.txt={}",
        session.tx,
        pem.as_slice(),
        binding.to_der()?,
        session.server_address,
        auth.server.auth.to_der()?,
        signer.ci,
        u8::from(signer.v3),
    );
    Ok(())
}

impl Session {
    // SGP.22 §5.7.5 assigns distinct protocol errors in this order.
    fn verify_prepare_download(
        &self,
        certificate: &[u8],
        signed: &[u8],
        signature: &[u8],
        transaction: &[u8],
    ) -> std::result::Result<openssl::x509::X509, u32> {
        let server = self.profile_server().ok_or(4u32)?;
        if self.tx.is_empty()
            || self.device_change.is_some()
            || self.ephemeral.is_some()
            || self.download.is_some()
        {
            return Err(4);
        }
        let pb = server.binding_certificate(certificate).map_err(|_| 1u32)?;
        verify(&pb, &[signed, &self.card_sig].concat(), signature).map_err(|_| 2u32)?;
        if self.tx != transaction {
            return Err(5);
        }
        Ok(pb)
    }
}

impl Backend<'_> {
    pub(super) fn authenticate(&mut self, id: &Identity, body: &[u8]) -> Result<Vec<u8>> {
        // AuthenticateServer consumes the previous RSP session. Publish its
        // replacement only after building the complete signed response.
        let challenge = std::mem::take(self.session).challenge;

        let platform = LinuxAuth { id, db: self.db };
        let (reply, accepted) = vesta_rsp::authentication::authenticate(
            &platform,
            body,
            challenge,
            self.info2.as_deref().map_err(|sw| *sw),
        )?;
        if let Some(auth) = accepted {
            log::debug!(
                "AuthenticateServer accepted port={} transaction={:02X?} server={}",
                self.port,
                auth.tx,
                String::from_utf8_lossy(&auth.server_address)
            );
            *self.session = Session {
                port: Some(self.port),
                authenticated: Some(Authenticated {
                    server: auth.server,
                    signer: auth.signer,
                }),
                tx: auth.tx,
                server_address: auth.server_address,
                card_sig: auth.card_sig,
                ..Default::default()
            };
        }
        Ok(reply)
    }

    pub(super) fn prepare(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        let request = vesta_rsp::authentication::Prepare::parse(body)?;
        let tx = request.tx;
        let binding = match self.session.verify_prepare_download(
            request.cert.raw,
            request.signed.raw,
            request.sig.value,
            tx.value,
        ) {
            Ok(binding) => binding,
            Err(code) => {
                let transaction = if code == 5 {
                    &self.session.tx
                } else {
                    tx.value
                };
                let response = protocol_error(0xbf21, transaction, code);
                *self.session = Session::default();
                return Ok(response);
            }
        };
        let (key, public) = ephemeral(&binding)?;
        if let Err(error) = log_prepare_download_replay(&key, &public, &binding, self.session) {
            log::debug!("Failed to log PrepareDownload replay: {error}");
        }
        let reply = request.response(&public, |input| self.session.signer()?.sign(input))?;
        self.session.ephemeral = Some(PreparedDownload {
            key,
            public,
            binding,
        });
        log::debug!(
            "PrepareDownload accepted port={} transaction={:02X?}",
            self.port,
            tx.value
        );
        Ok(reply)
    }
}

#[cfg(test)]
mod negotiation_tests {
    use crate::der::wrap;
    use vesta_card::Sw;
    use vesta_rsp::provisioning::{server_options, ServerOptions};

    #[test]
    fn unsupported_key_selection_still_parses_the_complete_signed_context() {
        let options = |extra: &[u8], caps: &[u8]| {
            let context = [
                wrap(0x80, &[3, 1, 0]),
                wrap(0x81, &[0xff]),
                wrap(0x82, &[1; 20]),
                extra.to_vec(),
            ]
            .concat();
            [wrap(0xa5, &context), wrap(0x86, caps)].concat()
        };
        let services = wrap(0xa3, &wrap(6, &[0x2a, 3]));
        assert_eq!(
            server_options(&options(&services, &[3, 0x18])),
            Ok(ServerOptions {
                stapled: true,
                signing_key_v3: Some(&[1; 20])
            })
        );
        for invalid in [wrap(0xa3, &wrap(6, &[0x80])), wrap(0x82, &[])] {
            assert_eq!(server_options(&options(&invalid, &[0])), Err(Sw::DATA));
        }
        for caps in [&[][..], &[0, 0], &[8, 0], &[2, 0x18]] {
            assert_eq!(server_options(&options(&services, caps)), Err(Sw::DATA));
        }
        assert_eq!(server_options(&[]), Ok(ServerOptions::default()));
    }
}
