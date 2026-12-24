//! GP §§9.1.3, 11.1.6 and Appendix C.4–C.5.
use super::{field, CardProfile, Command, Load, LoadPhase, Result, SecurityDomain, Sw, Vec};
use crate::security_domain::delegation::{append_lv, root, Authorities, Confirmation};
use crate::{wire, SecurityDomainBackend};
use alloc::borrow::Cow;

struct Request<'a> {
    signed: &'a [u8],
    token: &'a [u8],
    reference: Option<&'a [u8]>,
    fields: [&'a [u8]; 5],
    parameter_lv: &'a [u8],
}
impl<'a> Request<'a> {
    fn parse(cmd: &Command, data: &'a [u8]) -> Result<Self> {
        let mut tail = data;
        let mut fields = [&[][..]; 5];
        let mut reference = None;
        let mut parameter_lv = &[][..];
        let count = match (cmd.ins, cmd.p1, cmd.p2) {
            (0xe6, 2, 0) | (0xe6, 0x0e, 1) => 4,
            (0xe6, 4 | 8 | 12 | 0x10 | 0x40, 0) | (0xe6, 0x0e, 3) => 5,
            _ => return Err(Sw::PARAM),
        };
        for slot in &mut fields[..count] {
            parameter_lv = tail;
            *slot = field(&mut tail)?;
        }
        parameter_lv = &parameter_lv[..parameter_lv.len() - tail.len()];
        let mut params = fields[count - 1];
        while !params.is_empty() {
            let (tag, value) = wire::take(&mut params)?;
            if tag == 0xb6 && reference.replace(value).is_some() {
                return Err(Sw::DATA);
            }
        }
        let signed = &data[..data.len() - tail.len()];
        let token = field(&mut tail)?;
        if !tail.is_empty() {
            return Err(Sw::DATA);
        }
        Ok(Self {
            signed,
            token,
            reference,
            fields,
            parameter_lv,
        })
    }

    fn receipt_fields(
        &self,
        profile: &CardProfile,
        actor: &SecurityDomain<'_>,
        scope: &[u8],
        cmd: &Command,
    ) -> Result<Vec<u8>> {
        use crate::security_domain::{visible_entries, RegistryObject};
        let [first, second, instance, privileges, _] = self.fields;
        let mut fields = Vec::new();
        let entry = || {
            visible_entries(profile, None, 0x70)
                .into_iter()
                .find(|e| e.aid == instance)
                .ok_or(Sw::UNKNOWN)
        };
        let within = |sd| {
            if root(profile, sd)? == Some(scope) {
                Ok(())
            } else {
                Err(Sw(0x6982))
            }
        };
        if matches!(cmd.p1, 8 | 0x10 | 0x40)
            && profile
                .image
                .security_domains()
                .any(|domain| domain.aid == instance)
        {
            within(instance)?;
        }
        match cmd.p1 {
            2 => {
                let owner = if second.is_empty() { actor.aid } else { second };
                within(owner)?;
                append_lv(&mut fields, first)?;
                append_lv(&mut fields, owner)?;
            }
            4 | 12 => {
                append_lv(&mut fields, first)?;
                append_lv(&mut fields, instance)?;
            }
            8 => {
                let RegistryObject::Application {
                    package: Some(package),
                    ..
                } = entry()?.object
                else {
                    return Err(Sw::UNKNOWN);
                };
                append_lv(&mut fields, package)?;
                append_lv(&mut fields, instance)?;
            }
            0x10 | 0x40 => {
                if instance.is_empty() && (cmd.p1 == 0x10 || !first.is_empty()) {
                    return Err(Sw(0x6982));
                }
                let source = if first.is_empty() {
                    &[][..]
                } else {
                    let owner = entry()?.parent;
                    within(owner)?;
                    within(first)?;
                    owner
                };
                for v in [source, instance, first] {
                    append_lv(&mut fields, v)?;
                }
                if cmd.p1 == 0x40 {
                    append_lv(&mut fields, privileges)?;
                    fields.extend_from_slice(self.parameter_lv);
                }
            }
            _ => return Err(Sw::PARAM),
        }
        Ok(fields)
    }
}

/// GP Amendment F Annex B. An AM domain can accept a signed management
/// request in an ANY_AUTHENTICATED session instead of using the BF20 rules.
/// This only selects the verification path. It grants no authority by itself.
pub(in crate::security_domain) fn presents_token(
    cmd: &Command,
    data: &[u8],
    pending: Option<&Load>,
) -> Result<bool> {
    match (cmd.ins, cmd.p1, cmd.p2) {
        (0xe6, 2 | 4 | 8 | 12 | 0x10 | 0x40, 0) | (0xe6, 0x0e, 3) => {
            Ok(!Request::parse(cmd, data)?.token.is_empty())
        }
        (0xe8, _, _) => Ok(pending.is_some_and(|load| {
            load.phase == LoadPhase::Separate && load.delegated_request.is_some()
        })),
        (0xe4, _, _) if data.first() == Some(&0x4f) => {
            let mut tail = data;
            wire::field(&mut tail, 0x4f)?;
            if tail.first() == Some(&0xb6) {
                wire::field(&mut tail, 0xb6)?;
            }
            Ok(!tail.is_empty() && !wire::field(&mut tail, 0x9e)?.is_empty() && tail.is_empty())
        }
        _ => Ok(false),
    }
}

pub(in crate::security_domain) struct Prepared<'a> {
    pub(super) load_request: Option<&'a [u8]>,
    pub(in crate::security_domain) data: Cow<'a, [u8]>,
    pub(in crate::security_domain) receipt: Option<Confirmation>,
}
impl<'a> Prepared<'a> {
    pub(in crate::security_domain) fn new(
        rsp: &mut dyn SecurityDomainBackend,
        profile: &CardProfile,
        actor: &SecurityDomain<'_>,
        cmd: &Command,
        data: &'a [u8],
        pending: Option<&Load>,
        token: bool,
    ) -> Result<Self> {
        let normal = Cow::Borrowed(data);
        if actor.privileges[0] & 0x20 == 0 && !token {
            super::authorized(actor)?;
            return Ok(Self {
                data: normal,
                receipt: None,
                // A final combined INSTALL can carry a token signing both requests.
                load_request: ((cmd.ins, cmd.p1, cmd.p2) == (0xe6, 0x0e, 1)).then_some(data),
            });
        }
        let services = Authorities::resolve(profile, actor)?;
        if (cmd.ins, cmd.p1, cmd.p2) == (0xe6, 0x0e, 1) {
            let begin = Request::parse(cmd, data)?;
            if !begin.token.is_empty() || begin.fields[2].is_empty() {
                return Err(Sw(0x6982));
            }
            return Ok(Self {
                data: normal,
                load_request: Some(data),
                receipt: None,
            });
        }
        if cmd.ins == 0xe8 && pending.is_some_and(|load| load.phase == LoadPhase::Combined) {
            return Ok(Self {
                data: normal,
                load_request: None,
                receipt: None,
            });
        }
        if (cmd.ins, cmd.p1, cmd.p2) == (0xe6, 0x0e, 3) {
            let load = pending
                .filter(|l| l.phase == LoadPhase::AwaitingInstall)
                .ok_or(Sw::CONDITIONS)?;
            let begin = Request::parse(
                &Command { p2: 1, ..*cmd },
                load.delegated_request.as_deref().ok_or(Sw::CONDITIONS)?,
            )?;
            let end = Request::parse(cmd, data)?;
            // GP C.4.7 binds both INSTALL requests, with the transmitted AIDs
            // (including omitted AIDs) and their independent length fields.
            let mut message = alloc::vec![0x0e, 1];
            append_lv(&mut message, begin.signed)?;
            message.extend_from_slice(&[0x0e, 3]);
            append_lv(&mut message, end.signed)?;
            let minimum = services.verify_message(rsp, &message, end.token)?;
            if load.hash.len() < minimum || root(profile, &load.owner)? != root(profile, actor.aid)?
            {
                return Err(Sw(0x6982));
            }
            let first_id = services.token_id(profile, begin.reference.unwrap_or_default())?;
            let last_id = services.token_id(profile, end.reference.unwrap_or_default())?;
            let mut fields = Vec::new();
            for aid in [&load.aid[..], end.fields[2], &load.owner] {
                append_lv(&mut fields, aid)?;
            }
            let receipt = services.receipt(rsp, profile, last_id.or(first_id), &fields)?;
            let mut normalized = end.signed.to_vec();
            normalized.push(0);
            return Ok(Self {
                data: Cow::Owned(normalized),
                load_request: None,
                receipt,
            });
        }
        let (header, body) = if cmd.ins == 0xe8 {
            (
                Command {
                    ins: 0xe6,
                    p1: 2,
                    p2: 0,
                    ..*cmd
                },
                pending
                    .and_then(|l| l.delegated_request.as_deref())
                    .ok_or(Sw::CONDITIONS)?,
            )
        } else {
            (Command { ..*cmd }, data)
        };
        let request = Request::parse(&header, body)?;
        let token_id = services.token_id(profile, request.reference.unwrap_or_default())?;
        let minimum = services.verify(rsp, &header, request.signed, request.token)?;
        if header.p1 == 2 && request.fields[2].len() < minimum {
            return Err(Sw(0x6982));
        }
        let fields = request.receipt_fields(
            profile,
            actor,
            root(profile, actor.aid)?.ok_or(Sw(0x6982))?,
            &header,
        )?;
        let complete = if cmd.ins == 0xe8 {
            cmd.p1 & 0x80 != 0
        } else {
            (cmd.ins, cmd.p1) != (0xe6, 2)
        };
        let receipt = if complete {
            services.receipt(rsp, profile, token_id, &fields)?
        } else {
            None
        };
        Ok(Self {
            load_request: ((cmd.ins, cmd.p1) == (0xe6, 2)).then_some(data),
            data: if cmd.ins == 0xe8 {
                normal
            } else {
                let mut normalized = request.signed.to_vec();
                normalized.push(0);
                Cow::Owned(normalized)
            },
            receipt,
        })
    }
}
