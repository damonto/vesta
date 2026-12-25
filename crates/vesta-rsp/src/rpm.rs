//! SGP.22 §§2.10 and 5.7.25. Bind each package to one common-authentication session.
use crate::der::*;
use alloc::vec::Vec;
use vesta_card::{Card, CardProfile, Sw};
pub const MAX_PACKAGE: usize = 1057;

pub fn terminated(reason: u8) -> Vec<u8> {
    wrap(0x30, &wrap(2, &[reason]))
}

enum Command<'a> {
    List(&'a [u8]),
    ContactPcmp(&'a [u8; 10]),
    Delete(&'a [u8; 10]),
    SetEnabled(&'a [u8; 10], bool),
    Update(&'a [u8; 10], &'a [u8]),
}

fn command(mut fields: &[u8]) -> Result<(Command<'_>, bool)> {
    let keep_going = fields.first() == Some(&0x80);
    if keep_going {
        end(next(&mut fields, 0x80)?.value)?;
    }
    let details = take(&mut fields)?;
    end(fields)?;
    let command = match details.tag {
        0xa4 => Command::List(details.value),
        0xa1..=0xa3 | 0xa5 | 0xa6 => {
            let mut fields = details.value;
            let iccid = next(&mut fields, 0x5a)?
                .value
                .try_into()
                .map_err(|_| Sw::DATA)?;
            let cmd = if details.tag == 0xa5 {
                let metadata = next(&mut fields, 0xbf2a)?.value;
                // A truncated field terminates the package, even when this command
                // specifies continueOnFailure. The card checks metadata semantics.
                let mut items = metadata;
                while !items.is_empty() {
                    take(&mut items)?;
                }
                Command::Update(iccid, metadata)
            } else if details.tag == 0xa6 {
                if !fields.is_empty() {
                    core::str::from_utf8(next(&mut fields, 0x0c)?.value).map_err(|_| Sw::DATA)?;
                }
                Command::ContactPcmp(iccid)
            } else if details.tag == 0xa3 {
                Command::Delete(iccid)
            } else {
                Command::SetEnabled(iccid, details.tag == 0xa1)
            };
            end(fields)?;
            cmd
        }
        _ => return Err(Sw::DATA),
    };
    Ok((command, keep_going))
}

pub enum Change<'a> {
    Deleted(&'a [u8; 10]),
    Updated(&'a CardProfile),
}

/// Execute a verified package. Persist changes in command order inside the
/// caller's transaction. Discard the working card if a callback fails.
pub fn execute(
    card: &mut Card,
    manager: &[u8],
    ci: &[u8; 20],
    target_port: Option<u8>,
    mut package: &[u8],
    mut persist: impl FnMut(Change<'_>) -> Result<()>,
) -> Result<Vec<u8>> {
    if package.len() > MAX_PACKAGE {
        return Ok(wrap(0xa0, &terminated(6)));
    }
    let mut switch = vesta_card::RpmPackageState::default();
    let mut previous_switch = None;
    let mut results = Vec::new();
    let overflow = terminated(1);
    while !package.is_empty() {
        let Ok((cmd, keep_going)) = next(&mut package, 0x30).and_then(|seq| command(seq.value))
        else {
            results.extend(terminated(2));
            break;
        };
        let reserve = if package.is_empty() {
            0
        } else {
            overflow.len()
        };
        let remaining = Card::MAX_RPM_RESULTS - results.len() - reserve;
        let contact = matches!(cmd, Command::ContactPcmp(_));
        let (entry, success) = match cmd {
            Command::ContactPcmp(iccid) => {
                let address = card.rpm_contact_pcmp(iccid, manager, ci);
                let result = match address {
                    Ok(address) => wrap(0xa0, &wrap(0x80, address.as_bytes())),
                    Err(code) => uint(0x81, code.into()),
                };
                (
                    wrap(0x30, &[wrap(0x5a, iccid), wrap(0xa0, &result)].concat()),
                    address.is_ok(),
                )
            }
            Command::List(request) => match card.rpm_profile_list(request, manager, ci) {
                Ok(reply) => (
                    wrap(0x30, &wrap(0xbf2d, &wrap(0xbf2d, &reply))),
                    reply.first() == Some(&0xa0),
                ),
                Err(error) => {
                    results.extend(terminated(if error == Sw::LENGTH { 1 } else { 2 }));
                    break;
                }
            },
            Command::Update(iccid, request) => {
                // SEQUENCE, ten-byte ICCID and one-byte UpdateMetadataResponse (9F2A).
                if remaining < 18 {
                    results.extend_from_slice(&overflow);
                    break;
                }
                let code = match card.rpm_update_metadata(iccid, manager, ci, request) {
                    Ok(profile) => {
                        persist(Change::Updated(profile))?;
                        0
                    }
                    Err(code) => code as u8,
                };
                let entry = wrap(
                    0x30,
                    &[wrap(0x5a, iccid), uint(0x9f2a, code.into())].concat(),
                );
                (entry, code == 0)
            }
            Command::SetEnabled(iccid, _) | Command::Delete(iccid) => {
                if remaining < 20 {
                    results.extend_from_slice(&overflow);
                    break;
                }
                let (tag, code) = if let Command::SetEnabled(_, enable) = cmd {
                    if previous_switch.is_some_and(|was_enable| was_enable || !enable) {
                        results.extend(terminated(4));
                        break;
                    }
                    previous_switch = Some(enable);
                    let code =
                        card.rpm_set_enabled(&mut switch, iccid, manager, ci, enable, target_port)?;
                    (if enable { 0xbf31 } else { 0xbf32 }, code)
                } else {
                    let (code, deleted) =
                        card.rpm_delete_in_package(&mut switch, iccid, manager, ci)?;
                    if deleted {
                        persist(Change::Deleted(iccid))?;
                    }
                    (0xbf33, code)
                };
                let entry = wrap(
                    0x30,
                    &[wrap(0x5a, iccid), wrap(tag, &uint(0x80, code.into()))].concat(),
                );
                (entry, code == 0)
            }
        };
        if entry.len() > remaining {
            results.extend_from_slice(&overflow);
            break;
        }
        results.extend(entry);
        if !success && !keep_going {
            break;
        }
        if contact && !package.is_empty() {
            results.extend(terminated(5));
            break;
        }
    }
    card.finish_rpm_switch(switch)?;
    Ok(wrap(0xa0, &results))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn command_results_match_asn1_and_stop_on_damaged_commands() {
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        let list = [0x30, 11, 0xa4, 9, 0xa0, 4, 0x80, 2, 42, 3, 0x5c, 1, 0x5a];
        let empty = [0x30, 8, 0xbf, 0x2d, 5, 0xbf, 0x2d, 2, 0xa0, 0];
        let unknown = [0x30, 4, 0x80, 0, 0xa9, 0];
        let pkg = [list.as_slice(), &unknown, &list].concat();
        assert_eq!(
            execute(&mut card, &[], &[0; 20], None, &pkg, |_| unreachable!()).unwrap(),
            wrap(0xa0, &[empty.as_slice(), &[0x30, 3, 2, 1, 2]].concat())
        );
        assert_eq!(
            execute(
                &mut card,
                &[],
                &[0; 20],
                None,
                &[0; 1058],
                |_| unreachable!()
            )
            .unwrap(),
            wrap(0xa0, &[0x30, 3, 2, 1, 6])
        );
    }

    #[test]
    fn invalid_switch_sequences_terminate_at_the_first_excess_command() {
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        let id = wrap(0x5a, &[0; 10]);
        let command = |tag| wrap(0x30, &[wrap(0x80, &[]), wrap(tag, &id)].concat());
        let denied = |tag| wrap(0x30, &[id.clone(), wrap(tag, &uint(0x80, 7))].concat());
        let enable = command(0xa1);
        let disable = command(0xa2);
        for (commands, replies) in [
            (vec![&enable, &disable], vec![denied(0xbf31), terminated(4)]),
            (vec![&enable, &enable], vec![denied(0xbf31), terminated(4)]),
            (
                vec![&disable, &disable],
                vec![denied(0xbf32), terminated(4)],
            ),
            (
                vec![&disable, &enable, &disable],
                vec![denied(0xbf32), denied(0xbf31), terminated(4)],
            ),
        ] {
            let package: Vec<_> = commands.into_iter().flatten().copied().collect();
            let result =
                execute(&mut card, &[], &[0; 20], None, &package, |_| unreachable!()).unwrap();
            assert_eq!(result, wrap(0xa0, &replies.concat()));
        }
    }

    #[test]
    fn damaged_update_fields_terminate_even_with_continue_on_failure() {
        let mut card = Card::new(vesta_card::Eid::EXAMPLE);
        let update = |metadata: &[u8]| {
            let fields = [wrap(0x5a, &[0x12; 10]), wrap(0xbf2a, metadata)].concat();
            wrap(0x30, &[wrap(0x80, &[]), wrap(0xa5, &fields)].concat())
        };
        let damaged = update(&[0x92, 2, b'a']);
        let valid = update(&wrap(0x92, b"new name"));
        let pkg = [damaged, valid].concat();
        assert_eq!(
            execute(&mut card, &[], &[0; 20], None, &pkg, |_| unreachable!()).unwrap(),
            wrap(0xa0, &terminated(2)),
        );
    }
}
