use super::{tls12, tls13, wire, Config, Profile, Result, INVALID};
use x25519_dalek::{PublicKey, StaticSecret};

const X25519: u16 = 29;
const GCM13: u16 = 0x1301;
const CCM13: u16 = 0x1304;

pub(super) fn client(
    config: &Config,
    random: &[u8; 32],
    ephemeral: Option<&StaticSecret>,
) -> Result<Vec<u8>> {
    let mut body = vec![3, 3];
    body.extend(random);
    body.push(0);
    let mut suites = Vec::new();
    let mut extensions = Vec::new();
    if let Profile::Prose { server_name, .. } = &config.profile {
        let mut name = vec![0];
        wire::put_vector(&mut name, server_name.as_bytes())?;
        let mut list = Vec::new();
        wire::put_vector(&mut list, &name)?;
        wire::extension(&mut extensions, 0, &list)?;
    }
    if ephemeral.is_some() {
        suites.extend(GCM13.to_be_bytes());
        suites.extend(CCM13.to_be_bytes());
    }
    let tls12 = config.profile.tls12_suite();
    if let Some(suite) = tls12 {
        suites.extend((suite as u16).to_be_bytes());
        wire::extension(&mut extensions, 0xff01, &[0])?;
        wire::extension(&mut extensions, 23, &[])?;
        if suite == tls12::Suite::Cbc {
            wire::extension(&mut extensions, 22, &[])?;
        }
    }
    wire::put_vector(&mut body, &suites)?;
    body.extend([1, 0]);
    if let Some(secret) = ephemeral {
        let versions: &[u8] = if tls12.is_some() {
            &[4, 3, 4, 3, 3]
        } else {
            &[2, 3, 4]
        };
        wire::extension(&mut extensions, 43, versions)?;
        wire::extension(&mut extensions, 10, &[0, 2, 0, X25519 as u8])?;
        let mut share = vec![0, 36, 0, X25519 as u8, 0, 32];
        share.extend(PublicKey::from(secret).as_bytes());
        wire::extension(&mut extensions, 51, &share)?;
        wire::extension(&mut extensions, 13, &[0, 2, 4, 3])?;
        wire::extension(&mut extensions, 45, &[2, 1, 0])?;
        let mut identity = Vec::new();
        wire::put_vector(&mut identity, &config.identity)?;
        identity.extend([0; 4]);
        let mut offered = Vec::new();
        wire::put_vector(&mut offered, &identity)?;
        offered.extend([0, 33, 32]);
        offered.extend([0; 32]);
        wire::extension(&mut extensions, 41, &offered)?;
    }
    wire::put_vector(&mut body, &extensions)?;
    let mut message = wire::handshake(1, &body)?;
    if ephemeral.is_some() {
        let start = message.len() - 35;
        let binder = tls13::binder(&config.psk, &message[..start])?;
        message[start + 3..].copy_from_slice(&binder);
    }
    Ok(message)
}

pub(super) enum Negotiated {
    Tls12(tls12::Hello),
    Tls13(tls13::Suite, Option<PublicKey>),
}

pub(super) fn server(config: &Config, mut body: &[u8]) -> Result<Negotiated> {
    if wire::word(&mut body)? != 0x0303 {
        return Err(INVALID);
    }
    let random: [u8; 32] = wire::take(&mut body, 32)?.try_into().map_err(|_| INVALID)?;
    let session_id = wire::vector8(&mut body)?;
    let suite_id = wire::word(&mut body)?;
    if session_id.len() > 32 || wire::byte(&mut body)? != 0 {
        return Err(INVALID);
    }
    let mut extensions = if body.is_empty() {
        Default::default()
    } else {
        wire::extensions(body)?
    };
    if let Some(version) = extensions.remove(&43) {
        if !config.profile.offers_tls13()
            || version != [3, 4]
            || !session_id.is_empty()
            || extensions.remove(&41) != Some(&[0, 0][..])
        {
            return Err(INVALID);
        }
        let suite = match suite_id {
            GCM13 => tls13::Suite::Gcm,
            CCM13 => tls13::Suite::Ccm,
            _ => return Err(INVALID),
        };
        let peer = if let Some(mut share) = extensions.remove(&51) {
            if wire::word(&mut share)? != X25519 {
                return Err(INVALID);
            }
            let bytes: [u8; 32] = wire::vector16(&mut share)?
                .try_into()
                .map_err(|_| INVALID)?;
            wire::end(share)?;
            Some(PublicKey::from(bytes))
        } else {
            None
        };
        if !extensions.is_empty() {
            return Err(INVALID);
        }
        return Ok(Negotiated::Tls13(suite, peer));
    }
    let suite = config
        .profile
        .tls12_suite()
        .filter(|suite| *suite as u16 == suite_id)
        .ok_or(INVALID)?;
    if config.profile.offers_tls13() && matches!(&random[24..], b"DOWNGRD\x00" | b"DOWNGRD\x01") {
        return Err(INVALID);
    }
    for (&kind, &value) in &extensions {
        match kind {
            0 if matches!(config.profile, Profile::Prose { .. }) && value.is_empty() => (),
            22 if suite == tls12::Suite::Cbc && value.is_empty() => (),
            23 if value.is_empty() => (),
            0xff01 if value == [0] => (),
            _ => return Err(INVALID),
        }
    }
    Ok(Negotiated::Tls12(tls12::Hello {
        random,
        suite,
        received_hint: false,
        encrypt_then_mac: extensions.contains_key(&22),
        extended_master_secret: extensions.contains_key(&23),
    }))
}

pub(super) fn encrypted_extensions(body: &[u8]) -> Result<()> {
    let mut extensions = wire::extensions(body)?;
    if let Some(mut list) = extensions.remove(&10) {
        let groups = wire::vector16(&mut list)?;
        if groups.is_empty() || !groups.len().is_multiple_of(2) {
            return Err(INVALID);
        }
        wire::end(list)?;
    }
    if !extensions.is_empty() {
        return Err(INVALID);
    }
    Ok(())
}
