//! TS 31.102 §4.2.46 and TS 51.011 §10.5.16 leave the meaning of
//! explicit EF.CMI identifiers to the issuer. The card handles the default.
use crate::input::{parse_hex_octets, parse_iccid};
use crate::Error;
use std::{fs, io::ErrorKind, path::Path};
use vesta_card::{GsmDiallingNumber, Sw};

#[derive(Clone, Copy)]
enum Comparison {
    Exact,
    Prefix,
}

impl Comparison {
    fn parse(name: &str) -> Result<Self, Error> {
        match name {
            "exact" => Ok(Self::Exact),
            "prefix" => Ok(Self::Prefix),
            _ => Err("expected exact or prefix in bdn.tsv".into()),
        }
    }

    fn matches(self, stored: GsmDiallingNumber<'_>, requested: GsmDiallingNumber<'_>) -> bool {
        fn number(digits: &[u8]) -> &[u8] {
            digits.split(|&d| d == 0x0c).next().unwrap_or_default()
        }
        let pattern = number(stored.digits);
        let dialled = number(requested.digits);
        stored.ton_npi == requested.ton_npi
            && !pattern.is_empty()
            && match self {
                Self::Exact => pattern.len() == dialled.len(),
                Self::Prefix => pattern.len() <= dialled.len(),
            }
            && pattern
                .iter()
                .zip(dialled)
                .all(|(&p, &d)| if p == 0x0d { d <= 9 } else { p == d })
    }
}

struct Rule {
    iccid: [u8; 10],
    aid: Option<Vec<u8>>,
    method: u8,
    call: Comparison,
    ss: Comparison,
}

pub(crate) struct Rules(Vec<Rule>);

impl Rules {
    pub(super) fn load(dir: &Path) -> Result<Self, Error> {
        match fs::read_to_string(dir.join("bdn.tsv")) {
            Ok(text) => Self::parse(&text),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self(Vec::new())),
            Err(e) => Err(e.into()),
        }
    }

    fn parse(text: &str) -> Result<Self, Error> {
        let mut result = Self(Vec::new());
        for line in text.lines() {
            let fields: Vec<_> = line.split('\t').collect();
            let [iccid, app, method, call, ss] = fields.as_slice() else {
                return Err("expected five fields in bdn.tsv".into());
            };
            let iccid = parse_iccid(iccid)?;
            let aid = if *app == "gsm" {
                None
            } else {
                let aid = parse_hex_octets(app)?;
                if aid.len() > 16 || !vesta_profile::is_usim_aid(&aid) {
                    return Err("expected gsm or a USIM AID in bdn.tsv".into());
                }
                Some(aid)
            };
            let method = parse_hex_octets(method)?;
            let [method @ 0..=254] = method.as_slice() else {
                return Err("expected an EF.CMI method from 00 to FE in bdn.tsv".into());
            };
            if result.find(&iccid, aid.as_deref(), *method).is_some() {
                return Err("duplicate EF.CMI method for application in bdn.tsv".into());
            }
            result.0.push(Rule {
                iccid,
                aid,
                method: *method,
                call: Comparison::parse(call)?,
                ss: Comparison::parse(ss)?,
            });
        }
        Ok(result)
    }

    fn find(&self, iccid: &[u8; 10], aid: Option<&[u8]>, method: u8) -> Option<&Rule> {
        self.0
            .iter()
            .find(|r| r.iccid == *iccid && r.aid.as_deref() == aid && r.method == method)
    }

    pub(crate) fn matches(
        &self,
        iccid: &[u8; 10],
        aid: Option<&[u8]>,
        method: u8,
        ss: bool,
        stored: GsmDiallingNumber<'_>,
        requested: GsmDiallingNumber<'_>,
    ) -> Result<bool, Sw> {
        let rule = self.find(iccid, aid, method).ok_or(Sw::CONDITIONS)?;
        let comparison = if ss { rule.ss } else { rule.call };
        Ok(comparison.matches(stored, requested))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GSM: &str = "89000123456789012341\tgsm\t42\tprefix\texact";
    const USIM: &str = "89000123456789012341\ta0000000871002ff49ff0589\t42\texact\tprefix";

    fn international(digits: &[u8]) -> GsmDiallingNumber<'_> {
        GsmDiallingNumber {
            ton_npi: 0x91,
            digits,
        }
    }

    #[test]
    fn methods_are_scoped_to_profile_application_and_operation() {
        let rules = Rules::parse(&format!("{GSM}\n{USIM}\n")).unwrap();
        let iccid = parse_iccid("89000123456789012341").unwrap();
        let aid = parse_hex_octets("a0000000871002ff49ff0589").unwrap();
        let matches = |id: &[u8; 10], app: Option<&[u8]>, method, ss| {
            rules.matches(
                id,
                app,
                method,
                ss,
                international(&[1, 2]),
                international(&[1, 2, 3]),
            )
        };
        for ss in [false, true] {
            assert_eq!(matches(&iccid, None, 0x42, ss), Ok(!ss));
            assert_eq!(matches(&iccid, Some(&aid), 0x42, ss), Ok(ss));
            assert_eq!(
                matches(&iccid, Some(&aid[..7]), 0x42, ss),
                Err(Sw::CONDITIONS)
            );
            assert_eq!(matches(&[0; 10], None, 0x42, ss), Err(Sw::CONDITIONS));
            assert_eq!(matches(&iccid, None, 0, ss), Err(Sw::CONDITIONS));
        }
    }

    #[test]
    fn comparisons_check_ton_npi_length_and_control_digits() {
        for comparison in [Comparison::Exact, Comparison::Prefix] {
            let matches = |digits: &[u8]| {
                comparison.matches(international(&[1, 13, 12, 3]), international(digits))
            };
            assert!(matches(&[1, 9, 12, 4]));
            assert!(matches(&[1, 0]));
            assert!(!matches(&[1]));
            assert!(!matches(&[1, 10]));
            assert!(!matches(&[1, 13]));
            assert!(!matches(&[2, 3]));
            assert!(!comparison.matches(international(&[12]), international(&[1])));
            assert!(!comparison.matches(
                international(&[1]),
                GsmDiallingNumber {
                    ton_npi: 0x81,
                    digits: &[1]
                }
            ));
        }
    }

    #[test]
    fn rejects_invalid_or_duplicate_rules() {
        for row in [
            GSM.replace("8900", "80"),
            GSM.replace("gsm", "a0000000871004"),
            GSM.replace("42", "ff"),
            GSM.replace("42", "0042"),
            GSM.replace("prefix", "unknown"),
            GSM.replace("exact", ""),
            format!("{GSM}\t"),
            format!("{GSM}\n{GSM}"),
            format!("{USIM}\n{}", USIM.replace("a000", "A000")),
        ] {
            assert!(Rules::parse(&row).is_err());
        }
        for method in ["00", "FE"] {
            assert!(Rules::parse(&GSM.replace("42", method)).is_ok());
        }
    }
}
