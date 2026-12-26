//! SGP.22 §4.3 factory certification data for EUICCInfo2.
use super::{uri, wire, Card, Result, Sw};
use alloc::{string::String, vec::Vec};

pub(super) struct CertificationData {
    label: String,
    discovery_url: String,
}

impl Default for CertificationData {
    fn default() -> Self {
        Self {
            // RFC 5612 reserves enterprise number 32473 for examples.
            label: "1.3.6.1.4.1.32473/Vesta simulator".into(),
            discovery_url: String::new(),
        }
    }
}

impl CertificationData {
    pub(super) fn encode(&self, data: &mut Vec<u8>) {
        let mut fields = wire::tlv(0x80, self.label.as_bytes());
        wire::put(&mut fields, 0x81, self.discovery_url.as_bytes());
        wire::put(data, 0xac, &fields);
    }
}

impl Card {
    /// Set the GSMA eUICC Protection Profile version in EUICCInfo2 (SGP.22 §4.3).
    /// V255.255.255 identifies a Field-Test eUICC.
    pub fn set_pp_version(&mut self, version: [u8; 3]) {
        self.pp_version = Some(version);
    }

    /// Explicit protection profile version, or `None` while the card still
    /// reports the Field-Test default.
    pub fn pp_version(&self) -> Option<[u8; 3]> {
        self.pp_version
    }

    /// Set the EUM's SAS-UP accreditation number in EUICCInfo2 (SGP.22 §4.3).
    pub fn set_sas_accreditation_number(&mut self, number: &str) -> Result<()> {
        if number.chars().count() > 64 {
            return Err(Sw::DATA);
        }
        self.sas_accreditation_number = String::from(number);
        Ok(())
    }

    /// Set the DLOA platform label and optional discovery base URL. SGP.22
    /// encodes an absent alternate registrar as an empty UTF8String.
    pub fn set_certification_data(&mut self, label: &str, discovery_url: &str) -> Result<()> {
        if !valid_platform_label(label) || !valid_discovery_url(discovery_url) {
            return Err(Sw::DATA);
        }
        self.certification = CertificationData {
            label: label.into(),
            discovery_url: discovery_url.into(),
        };
        Ok(())
    }
}

// GlobalPlatform Digital Letter of Approval v1.0 §§3.1 and 7.1.1.
pub(super) fn valid_platform_label(label: &str) -> bool {
    let Some((oid, identifier)) = label.split_once('/') else {
        return false;
    };
    if label.len() >= 120
        || identifier.is_empty()
        || identifier.starts_with(' ')
        || !identifier
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && !matches!(b, b'"' | b'\''))
    {
        return false;
    }
    let mut arcs = oid.split('.');
    let Some(first @ ("0" | "1" | "2")) = arcs.next() else {
        return false;
    };
    let Some(second) = arcs.next() else {
        return false;
    };
    let decimal = |arc: &str| {
        !arc.is_empty()
            && (arc.len() == 1 || !arc.starts_with('0'))
            && arc.bytes().all(|b| b.is_ascii_digit())
    };
    decimal(second)
        && (first == "2" || second.parse::<u8>().is_ok_and(|arc| arc < 40))
        && arcs.all(decimal)
}

// GlobalPlatform DLOA §7.1.2 and RFC 3986. Preserve the factory spelling,
// including percent escapes, in the signed EUICCInfo2.
fn valid_discovery_url(url: &str) -> bool {
    if url.is_empty() {
        return true;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if url.len() > 200
        || !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
    {
        return false;
    }
    let (location, query) = rest
        .split_once('?')
        .map_or((rest, None), |(l, q)| (l, Some(q)));
    let (authority, path) = location.split_once('/').unwrap_or((location, ""));
    if !uri::host_port(authority) || !valid_uri_component(path) {
        return false;
    }
    query.is_none_or(|q| {
        q.split('&').all(|param| {
            param.split_once('=').is_some_and(|(name, value)| {
                !name.is_empty() && valid_query_component(name) && valid_query_component(value)
            })
        })
    })
}

fn valid_query_component(value: &str) -> bool {
    value.split('?').all(valid_uri_component)
}

fn valid_uri_component(text: &str) -> bool {
    uri::component(text, b"$&+,;=:@/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_url_checks_spdm_authority_path_and_parameters() {
        for url in [
            "",
            "http://example.test",
            "HTTPS://[2001:db8::1]:65535/a",
            "https://registry.example./path%20with/slashes?a=%26&b=one?two",
        ] {
            assert!(valid_discovery_url(url), "{url}");
        }
        for url in [
            "relative",
            "ftp://example.test",
            "https:///missing",
            "http://bad host",
            "http://bad-.example",
            "http://[bad]/a",
            "http://[::1]host",
            "http://example.test:65536",
            "http://x/#frag",
            "https://x/%1",
            "https://x/?=bad",
            "https://x/?name",
            "https://x/?a=%gg",
            "http://x/é",
        ] {
            assert!(!valid_discovery_url(url), "{url}");
        }
        let maximum = alloc::format!("https://x/{}", "a".repeat(190));
        assert!(valid_discovery_url(&maximum));
        assert!(!valid_discovery_url(&(maximum + "a")));
    }
}
