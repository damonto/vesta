//! GlobalPlatform Card Specification §§9.1.3, 11.1.6 and Appendix C.
use super::{wire, CardProfile, Command, Result, SecurityDomain, Sw};
use crate::SecurityDomainBackend;
use alloc::vec::Vec;

const SECURITY: Sw = Sw(0x6982);

pub(super) fn delegated(sd: &SecurityDomain<'_>) -> bool {
    sd.privileges.first().is_some_and(|bits| bits & 0x20 != 0)
}

/// The closest Authorized Management ancestor owns this management subtree.
pub(super) fn root<'a>(profile: &'a CardProfile, aid: &[u8]) -> Result<Option<&'a [u8]>> {
    profile.image.management_root(aid).map_err(|_| SECURITY)
}

pub(super) struct Authorities<'a> {
    verifier: SecurityDomain<'a>,
    generator: Option<SecurityDomain<'a>>,
}

impl<'a> Authorities<'a> {
    pub(super) fn resolve(profile: &'a CardProfile, actor: &SecurityDomain<'_>) -> Result<Self> {
        if !(delegated(actor)
            || actor
                .privileges
                .get(1)
                .is_some_and(|flags| flags & 0x40 != 0))
            || actor.life_cycle != 15
            || actor.conflicting_management_privileges()
        {
            return Err(SECURITY);
        }
        let scope = root(profile, actor.aid)?.ok_or(SECURITY)?;
        let mut verifier = None;
        let mut generator = None;
        for domain in profile.image.security_domains() {
            let verifies = domain
                .privileges
                .get(1)
                .is_some_and(|bits| bits & 0x20 != 0);
            let confirms = domain
                .privileges
                .get(2)
                .is_some_and(|bits| bits & 0x80 != 0);
            if !(verifies || confirms) || root(profile, domain.aid)? != Some(scope) {
                continue;
            }
            if domain.life_cycle != 15
                || delegated(&domain)
                || (verifies && verifier.replace(domain.aid).is_some())
                || (confirms && generator.replace(domain).is_some())
            {
                return Err(SECURITY);
            }
        }
        Ok(Self {
            verifier: profile
                .image
                .security_domains()
                .find(|domain| Some(domain.aid) == verifier)
                .ok_or(SECURITY)?,
            generator,
        })
    }

    pub(super) fn token_id<'b>(
        &self,
        profile: &CardProfile,
        mut fields: &'b [u8],
    ) -> Result<Option<&'b [u8]>> {
        let identity = profile
            .image
            .management_data(&self.verifier)
            .map_err(|_| Sw::DATA)?;
        let mut identifier = None;
        for tag in [0x42, 0x45, 0x5f20, 0x93] {
            if fields.is_empty() {
                break;
            }
            let mut after = fields;
            let (actual, value) = wire::take(&mut after)?;
            if actual != tag {
                continue;
            }
            if value.is_empty()
                || (tag == 0x42 && identity.provider_id != Some(value))
                || (tag == 0x45 && identity.image_number != Some(value))
            {
                return Err(Sw::DATA);
            }
            if tag == 0x93 {
                identifier = Some(value);
            }
            fields = after;
        }
        if !fields.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(identifier)
    }

    pub(super) fn verify(
        &self,
        backend: &mut dyn SecurityDomainBackend,
        c: &Command,
        signed: &[u8],
        token: &[u8],
    ) -> Result<usize> {
        let mut message = alloc::vec![c.p1, c.p2];
        if let Ok(short) = u8::try_from(signed.len()) {
            message.push(short);
        } else {
            message.push(0);
            message.extend_from_slice(
                &u16::try_from(signed.len())
                    .map_err(|_| Sw::LENGTH)?
                    .to_be_bytes(),
            );
        }
        message.extend_from_slice(signed);
        self.verify_message(backend, &message, token)
    }

    pub(super) fn verify_message(
        &self,
        backend: &mut dyn SecurityDomainBackend,
        message: &[u8],
        token: &[u8],
    ) -> Result<usize> {
        match self
            .verifier
            .management_token_public_key()
            .map_err(|_| SECURITY)?
        {
            Some(key) => backend.verify_public_token(key, message, token),
            None => self
                .verifier
                .verify_management_token(message, token)
                .map_err(|_| SECURITY),
        }
    }

    /// Prepare and sign before the registry mutation. Advance only after it succeeds.
    pub(super) fn receipt(
        &self,
        backend: &mut dyn SecurityDomainBackend,
        profile: &CardProfile,
        token_id: Option<&[u8]>,
        context: &[u8],
    ) -> Result<Option<Confirmation>> {
        let Some(generator) = &self.generator else {
            return Ok(None);
        };
        let objects = profile
            .image
            .management_data(generator)
            .map_err(|_| Sw::DATA)?;
        let identity = [
            objects.provider_id.unwrap_or_default(),
            objects.image_number.unwrap_or_default(),
        ]
        .concat();
        if identity.is_empty() {
            return Err(Sw::CONDITIONS);
        }
        let iccid = profile.wire_iccid();
        let counter = backend.receipt_counter(&iccid, generator.aid)?;
        counter.checked_add(1).ok_or(Sw::CONDITIONS)?;
        let mut message = alloc::vec![2];
        message.extend_from_slice(&counter.to_be_bytes());
        append_lv(&mut message, &identity)?;
        if let Some(id) = token_id {
            append_lv(&mut message, id)?;
        }
        let data_len = message.len();
        message.extend_from_slice(context);
        let signature = generator
            .sign_management_receipt(&message)
            .map_err(|_| SECURITY)?;
        let len = u8::try_from(1 + signature.len() + data_len).map_err(|_| Sw::LENGTH)?;
        if len > 254 {
            return Err(Sw::LENGTH);
        }
        let mut response = Vec::new();
        if len >= 128 {
            response.push(0x81);
        }
        response.push(len);
        append_lv(&mut response, &signature)?;
        response.extend_from_slice(&message[..data_len]);
        Ok(Some(Confirmation {
            response,
            counter,
            domain: generator.aid.into(),
            iccid,
        }))
    }
}

pub(super) fn append_lv(message: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    message.push(u8::try_from(value.len()).map_err(|_| Sw::LENGTH)?);
    message.extend_from_slice(value);
    Ok(())
}

pub(super) struct Confirmation {
    response: Vec<u8>,
    domain: Vec<u8>,
    iccid: [u8; 10],
    counter: u16,
}

pub(super) fn finish(
    backend: &mut dyn SecurityDomainBackend,
    prepared: Option<Confirmation>,
) -> Result<Vec<u8>> {
    let Some(confirmation) = prepared else {
        return Ok(alloc::vec![0]);
    };
    backend.advance_receipt_counter(
        &confirmation.iccid,
        &confirmation.domain,
        confirmation.counter,
    )?;
    Ok(confirmation.response)
}
