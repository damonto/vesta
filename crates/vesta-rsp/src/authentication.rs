//! AuthenticateServer and PrepareDownload (SGP.22 §§5.7.13 and 5.7.5).
use crate::{der::*, provisioning::*};
use alloc::vec::Vec;
use vesta_card::Sw;

/// Certificate, credential and directory operations for a single APDU.
/// The caller commits any CRL clock updates with the APDU.
pub trait AuthenticationPlatform {
    type Server;
    type Signer;
    fn server(
        &self,
        address: &[u8],
        certificate: &[u8],
        chain: Option<&[u8]>,
    ) -> core::result::Result<Self::Server, u32>;
    fn verify(&self, server: &Self::Server, input: &[u8], signature: &[u8]) -> bool;
    fn select(&self, legacy: Option<&[u8]>, v3: Option<&[u8]>) -> Option<Self::Signer>;
    fn check_crls(&self, server: &Self::Server, list: &[u8]) -> Result<Option<u32>>;
    fn contains(&self, iccid: &[u8]) -> Result<bool>;
    /// Return the encoded signature and certificate chain in wire order.
    fn sign(&self, signer: &Self::Signer, input: &[u8]) -> Result<(Vec<u8>, Vec<u8>)>;
}

pub struct Accepted<P: AuthenticationPlatform> {
    pub server: P::Server,
    pub signer: P::Signer,
    pub tx: Vec<u8>,
    pub server_address: Vec<u8>,
    pub card_sig: Vec<u8>,
}

/// Consume the previous challenge before calling. Only a fully signed
/// response publishes the next authentication session.
pub fn authenticate<P: AuthenticationPlatform>(
    platform: &P,
    mut body: &[u8],
    challenge: Option<[u8; 16]>,
    info2: Result<&[u8]>,
) -> Result<(Vec<u8>, Option<Accepted<P>>)> {
    let reject = |reply| Ok((reply, None));
    let signed = next(&mut body, 0x30)?;
    let sig = next(&mut body, 0x5f37)?;
    let kid = if body.first() == Some(&4) {
        Some(next(&mut body, 4)?.value)
    } else {
        None
    };
    let cert = next(&mut body, 0x30)?;
    let ctx = take(&mut body)?;
    if !matches!(ctx.tag, 0xa0..=0xa3) {
        return Err(Sw::DATA);
    }
    let other_certs = if body.first() == Some(&0xa1) {
        Some(next(&mut body, 0xa1)?.value)
    } else {
        None
    };
    let crls = if body.first() == Some(&0xa2) {
        Some(next(&mut body, 0xa2)?.value)
    } else {
        None
    };
    end(body)?;
    let mut fields = signed.value;
    let tx = match next(&mut fields, 0x80) {
        Ok(tx) if (1..=16).contains(&tx.value.len()) => tx,
        _ if vesta_card::RSP_V3 => return reject(protocol_error(0xbf38, &[], 8)),
        _ => return Err(Sw::DATA),
    };
    let Some(challenge) = challenge else {
        return reject(protocol_error(0xbf38, tx.value, 4));
    };
    let echo = next(&mut fields, 0x81)?;
    let addr = next(&mut fields, 0x83)?;
    let server = next(&mut fields, 0x84)?;
    if !vesta_card::RSP_V3 {
        if kid.is_none() || ctx.tag != 0xa0 || other_certs.is_some() || crls.is_some() {
            return Err(Sw::DATA);
        }
        end(fields)?;
        legacy_authentication_context(ctx.value)?;
    }
    let options = server_options(fields)?;
    if server.value.len() != 16 {
        return Err(Sw::DATA);
    }
    let peer = match platform.server(addr.value, cert.raw, other_certs) {
        Ok(signer) => signer,
        Err(reason) => return reject(protocol_error(0xbf38, tx.value, reason)),
    };
    let error = |code| protocol_error(0xbf38, tx.value, code);
    if !platform.verify(&peer, signed.raw, sig.value) {
        return reject(error(2));
    }
    if challenge.as_slice() != echo.value {
        return reject(error(6));
    }
    let Some(signer) = platform.select(kid, options.signing_key_v3) else {
        return reject(error(7));
    };
    let err = match (options.stapled, crls) {
        (true, Some(list)) => platform.check_crls(&peer, list)?.unwrap_or(0),
        (true, None) => 9,
        (false, Some(_)) => 13,
        (false, None) => 0,
    };
    if err != 0 {
        return reject(protocol_error(0xbf38, tx.value, err));
    }
    let mut context = ctx.value;
    if ctx.tag == 0xa3 {
        validate_oid(next(&mut context, 0x80)?.value)?;
        core::str::from_utf8(next(&mut context, 0x81)?.value).map_err(|_| Sw::DATA)?;
        end(context)?;
    } else if ctx.tag != 0xa0 {
        let iccid = next(&mut context, 0x5a)?.value;
        if iccid.len() != 10 {
            return Err(Sw::DATA);
        }
        if ctx.tag == 0xa1 && !platform.contains(iccid)? {
            return reject(protocol_error(0xbf38, tx.value, 14));
        }
    }
    let euicc = wrap(
        0x30,
        &[tx.raw, addr.raw, server.raw, info2?, ctx.raw].concat(),
    );
    let (card_sig, certificates) = platform.sign(&signer, &euicc)?;
    let response = wrap(
        0xbf38,
        &wrap(0xa0, &[euicc.as_slice(), &card_sig, &certificates].concat()),
    );

    Ok((
        response,
        Some(Accepted {
            server: peer,
            signer,
            tx: tx.value.into(),
            server_address: addr.value.into(),
            card_sig,
        }),
    ))
}

/// Borrow the signed DER verbatim until signature verification finishes.
pub struct Prepare<'a> {
    pub signed: Field<'a>,
    pub sig: Field<'a>,
    pub cc: Option<Field<'a>>,
    pub cert: Field<'a>,
    pub tx: Field<'a>,
}
impl<'a> Prepare<'a> {
    pub fn parse(mut body: &'a [u8]) -> Result<Self> {
        let signed = next(&mut body, 0x30)?;
        let sig = next(&mut body, 0x5f37)?;
        let cc = if body.first() == Some(&4) {
            Some(next(&mut body, 4)?)
        } else {
            None
        };
        let cert = next(&mut body, 0x30)?;
        end(body)?;
        let mut fields = signed.value;
        let tx = next(&mut fields, 0x80)?;
        let flag = next(&mut fields, 1)?;
        if fields.starts_with(&[0x5f, 0x49]) {
            next(&mut fields, 0x5f49)?;
        }
        // rpmPending informs the LPA about a separate operation. It remains
        // part of the authenticated SmdpSigned2 even on a single-port card.
        if vesta_card::RSP_V3 && fields.first() == Some(&0x05) {
            end(next(&mut fields, 0x05)?.value)?;
        }
        end(fields)?;
        if !(1..=16).contains(&tx.value.len())
            || !matches!((flag.value, cc), ([0], None) | ([0xff], Some(_)))
            || cc.is_some_and(|c| c.value.len() != 32)
        {
            return Err(Sw::DATA);
        }
        Ok(Self {
            signed,
            sig,
            cc,
            cert,
            tx,
        })
    }
    pub fn response(
        &self,
        public: &[u8],
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>>,
    ) -> Result<Vec<u8>> {
        let euicc = wrap(
            0x30,
            &[
                self.tx.raw,
                &wrap(0x5f49, public),
                self.cc.map(|c| c.raw).unwrap_or_default(),
            ]
            .concat(),
        );
        let signature = sign(&[euicc.as_slice(), self.sig.raw].concat())?;
        Ok(wrap(0xbf21, &wrap(0xa0, &[euicc, signature].concat())))
    }
}
