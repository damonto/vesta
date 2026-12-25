//! SEAC master and client rule edits. Persistence follows aggregate validation.
use crate::der::{end, next, take, wrap, Field};
use crate::{Result as CardResult, Sw};
use alloc::{collections::BTreeMap, vec::Vec};
use vesta_profile::ara::RuleSet;

struct Rule<'a> {
    target: Field<'a>,
    permissions: BTreeMap<u16, &'a [u8]>,
}

impl<'a> Rule<'a> {
    fn parse(mut data: &'a [u8]) -> CardResult<Self> {
        let target = next(&mut data, 0xe1)?;
        let mut values = next(&mut data, 0xe3)?.value;
        end(data)?;
        let mut permissions = BTreeMap::new();
        while !values.is_empty() {
            let field = take(&mut values)?;
            if permissions.insert(field.tag, field.value).is_some() {
                return Err(Sw::DATA);
            }
        }
        Ok(Self {
            target,
            permissions,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let values: Vec<_> = self
            .permissions
            .iter()
            .flat_map(|(tag, value)| wrap(*tag, value))
            .collect();
        wrap(0xe2, &[self.target.raw, &wrap(0xe3, &values)].concat())
    }
}

// Strip extension objects only in the three containers defined by SEAC §5.1.1.
fn recognized(parent: u16, mut input: &[u8], discarded: &mut bool) -> CardResult<Vec<u8>> {
    let mut output = Vec::new();
    while !input.is_empty() {
        let child = take(&mut input)?;
        match (parent, child.tag) {
            (0xe2, 0xe1 | 0xe3) => output.extend(recognized(child.tag, child.value, discarded)?),
            (0xe1, 0x4f | 0xc0 | 0xc1 | 0xca) | (0xe3, 0xd0 | 0xd1 | 0xdb) => {
                output.extend(child.raw)
            }
            _ => *discarded = true,
        }
    }
    Ok(wrap(parent, &output))
}

pub fn edited(
    mut records: &[u8],
    mut command: &[u8],
    refresh: [u8; 8],
) -> CardResult<(RuleSet, u16)> {
    let field = take(&mut command)?;
    end(command)?;
    let mut rules = Vec::new();
    while !records.is_empty() {
        rules.push(Rule::parse(next(&mut records, 0xe2)?.value)?);
    }
    let mut arg = field.value;
    let cleaned;
    let mut discarded = false;
    match field.tag {
        0xf0 => {
            cleaned = recognized(0xe2, next(&mut arg, 0xe2)?.value, &mut discarded)?;
            end(arg)?;
            RuleSet::parse(&cleaned, refresh).map_err(|_| Sw::DATA)?;
            let new = Rule::parse(next(&mut cleaned.as_slice(), 0xe2)?.value)?;
            if let Some(old) = rules
                .iter_mut()
                .find(|r| r.target.value == new.target.value)
            {
                old.permissions.extend(new.permissions);
            } else {
                rules.push(new);
            }
        }
        0xf1 if arg.is_empty() => rules.clear(),
        0xf1 => {
            let selector = take(&mut arg)?;
            end(arg)?;
            match selector.tag {
                0x4f | 0xc0 | 0xe1 => {
                    let len = rules.len();
                    rules.retain(|r| {
                        if selector.tag == 0xe1 {
                            r.target.value != selector.value
                        } else {
                            !r.target.value.starts_with(selector.raw)
                        }
                    });
                    if rules.len() == len {
                        return Err(Sw::UNKNOWN);
                    }
                }
                0xe2 => {
                    let selector = Rule::parse(selector.value)?;
                    if selector.permissions.is_empty()
                        || !selector
                            .permissions
                            .iter()
                            .all(|(tag, v)| matches!(tag, 0xd0 | 0xd1 | 0xdb) && v.is_empty())
                    {
                        return Err(Sw::DATA);
                    }
                    let rule = rules
                        .iter_mut()
                        .find(|r| r.target.value == selector.target.value)
                        .ok_or(Sw::UNKNOWN)?;
                    rule.permissions
                        .retain(|tag, _| !selector.permissions.contains_key(tag));
                    rules.retain(|r| !r.permissions.is_empty());
                }
                _ => return Err(Sw::DATA),
            }
        }
        0xf2 if arg.is_empty() => (),
        _ => return Err(Sw::DATA),
    }
    let data: Vec<_> = rules.iter().flat_map(Rule::encode).collect();
    let rules = RuleSet::parse(&data, refresh).map_err(|e| match e {
        vesta_profile::Error::Limit => Sw(0x6a84),
        _ => Sw::DATA,
    })?;
    Ok((rules, if discarded { 0x6382 } else { 0x9000 }))
}
