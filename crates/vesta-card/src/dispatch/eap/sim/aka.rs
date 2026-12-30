//! RFC 4187 full authentication with the selected USIM's UMTS security context.
use super::{
    expand, response, signed_response, verify, wire, Attributes, Client, MethodError, MethodResult,
    INVALID,
};
use crate::{wire::take_lv, CardBackend, CardProfile, Sw};
use alloc::{vec, vec::Vec};
use sha1::{Digest, Sha1};
use zeroize::Zeroizing;

enum UsimResponse<'a> {
    Authenticated {
        res: &'a [u8],
        ck: &'a [u8; 16],
        ik: &'a [u8; 16],
    },
    SynchronizationFailure(&'a [u8; 14]),
}

impl<'a> UsimResponse<'a> {
    fn parse(encoded: &'a [u8]) -> Option<Self> {
        let (&tag, mut fields) = encoded.split_first()?;
        let first = take_lv(&mut fields)?;
        match tag {
            0xdc if fields.is_empty() => Some(Self::SynchronizationFailure(first.try_into().ok()?)),
            0xdb if (4..=16).contains(&first.len()) => {
                let ck = take_lv(&mut fields)?.try_into().ok()?;
                let ik = take_lv(&mut fields)?.try_into().ok()?;
                if !fields.is_empty() && !matches!(fields, [8, kc @ ..] if kc.len() == 8) {
                    return None;
                }
                Some(Self::Authenticated { res: first, ck, ik })
            }
            _ => None,
        }
    }
}

impl Client {
    pub(super) fn aka_identity(&mut self, input: &[u8], fields: &[u8]) -> MethodResult<Vec<u8>> {
        // §§4.1.5, 9.1. Each request must be stronger than the previous one.
        let attrs = Attributes::parse(self.method, fields, &[10, 13, 17])?;
        let round = attrs.identity_request()?.ok_or(INVALID)?;
        if round <= self.start_round {
            return Err(INVALID);
        }
        self.identity.clone_from(&self.permanent);
        let mut out = Vec::new();
        wire::identity(&mut out, &self.identity)?;
        let reply = response(self.method, input[1], 5, &out);
        let digest = self.checkcode.get_or_insert_with(Sha1::new);
        digest.update(input);
        digest.update(&reply);
        self.start_round = round;
        Ok(reply)
    }

    pub(super) fn aka_challenge(
        &mut self,
        input: &[u8],
        fields: &[u8],
        profile: &CardProfile,
        backend: &mut impl CardBackend,
    ) -> MethodResult<Vec<u8>> {
        let attrs = Attributes::parse(self.method, fields, &[1, 2, 11, 129, 130, 134, 135])?;
        let rand = attrs.required(1)?;
        let autn = attrs.required(2)?;
        let mac = attrs.required(11)?;
        if rand.len() != 20 || autn.len() != 20 || mac.len() != 20 {
            return Err(INVALID);
        }
        // TS 31.102 §7.1.2. Leave AUTN, SQN and the authentication counter
        // with the same backend as a direct USIM AUTHENTICATE command.
        let mut command = [16; 34];
        command[1..17].copy_from_slice(&rand[4..]);
        command[18..].copy_from_slice(&autn[4..]);
        let id = input[1];
        let result = match backend.authenticate_naa(profile, &self.aid, 0x81, &command) {
            Ok(value) => Zeroizing::new(value),
            Err(Sw(0x9862)) => {
                self.fail();
                return Ok(response(self.method, id, 2, &[]));
            }
            Err(sw) => return Err(MethodError::Backend(sw)),
        };
        let (res, ck, ik) =
            match UsimResponse::parse(&result).ok_or(MethodError::Backend(Sw::DATA))? {
                UsimResponse::Authenticated { res, ck, ik } => (res, ck, ik),
                UsimResponse::SynchronizationFailure(auts) => {
                    // §9.6. Await a fresh challenge with the same identity.
                    self.start_round = 3;
                    let mut out = vec![4, 4];
                    out.extend_from_slice(auts);
                    return Ok(response(self.method, id, 4, &out));
                }
            };
        // RFC 4187 §§7 and 9.3. The master key input orders IK before CK.
        let mut mk = Sha1::new();
        mk.update(&self.identity);
        mk.update(ik);
        mk.update(ck);
        let mk = Zeroizing::new(mk.finalize().into());
        let keys = expand(&mk);
        verify(&keys[16..32], input, mac, &[])?;
        if let Some(checkcode) = attrs.get(134) {
            match &self.checkcode {
                None if checkcode.len() == 4 => (),
                Some(digest) if checkcode[4..] == digest.clone().finalize()[..] => (),
                _ => return Err(INVALID),
            }
        }
        // §4.1.1.8 permits a permanent-identity peer to ignore new aliases.
        // Check encrypted attribute framing and padding before releasing RES.
        if attrs.encrypted() {
            let plain = attrs.decrypt(&keys[..16])?;
            let inner = Attributes::nested(self.method, &plain, &[6, 132, 133])?;
            inner.identity(132)?;
            inner.identity(133)?;
        }
        // §10.8 encodes the bit count, excluding zero padding.
        let len = res.len() as u8;
        let mut out = vec![3, 1 + len.div_ceil(4), 0, len * 8];
        out.extend(res);
        out.resize(out.len().next_multiple_of(4), 0);
        self.result_indication = attrs.result_indication(&mut out);
        let reply = signed_response(self.method, &keys[16..32], id, 1, &mut out, &[])?;
        self.keys = Some(keys);
        Ok(reply)
    }
}
