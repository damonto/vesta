//! TS 31.102 §5.4.13 and TS 102 223 §§6.8.7, 8.20 and 8.74.
use super::{conditional_response_object, proactive, take, Card, Result, Sw};

impl Card {
    pub(super) fn start_usim_pairing(&mut self) {
        self.port.pairing_identities.clear();
        let Some(profile) = self.active_profile() else {
            return;
        };
        // TS 102 223 §5.2, terminal profile byte 18 bit 7.
        let supports_sv = self
            .port
            .terminal_profile
            .get(17)
            .is_some_and(|b| b & 0x40 != 0);
        self.port.usim_pairing_queue = profile
            .image
            .directories()
            .filter(|dir| dir.is_application() && !dir.is_terminated())
            .filter_map(|dir| {
                let kind =
                    crate::pairing::pairing_kind(&profile.image, &dir.application, supports_sv)?;
                Some((dir.application.clone(), kind))
            })
            .collect();
    }

    // A command fetched before TERMINAL PROFILE keeps its TERMINAL RESPONSE.
    pub(super) fn pending_pairing_kind(&self) -> Option<IdentityKind> {
        if self.port.terminated || self.port.fetched && !self.port.pairing_fetched {
            return None;
        }
        self.port.usim_pairing_queue.front().map(|(_, kind)| *kind)
    }
}

/// Qualifiers and data object tags for PROVIDE LOCAL INFORMATION.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdentityKind {
    Imei,
    Imeisv,
}

impl IdentityKind {
    pub(super) fn qualifier(self) -> u8 {
        match self {
            Self::Imei => 1,
            Self::Imeisv => 8,
        }
    }

    pub(super) fn command(self) -> [u8; 11] {
        [
            0xd0,
            9,
            0x81,
            3,
            1,
            0x26,
            self.qualifier(),
            0x82,
            2,
            0x81,
            0x82,
        ]
    }

    pub(super) fn response(self, mut data: &[u8]) -> Result<Option<&[u8]>> {
        let result = proactive::terminal_result(&self.command(), data).map_err(|_| Sw::DATA)?;
        let (tag, len) = match self {
            Self::Imei => (0x14, 8),
            Self::Imeisv => (0x62, 9),
        };
        // Device identities are outside the minimum set (§6.8.0). The common
        // response parser checks them when comprehension is required.
        let mut identity = None;
        while let Some((id, required, value)) = take(&mut data)? {
            if id == tag {
                identity.get_or_insert(value);
            } else if required && id > 3 && !conditional_response_object(id) {
                return Err(Sw::DATA);
            }
        }
        if result <= 2 {
            identity
                // Ignore extensions to a known data object (§6.10.8).
                .and_then(|value| value.get(..len))
                .map(Some)
                .ok_or(Sw::DATA)
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_terminal_profile_starts_pairing_before_a_queued_command() {
        use crate::cat::{poll::PollCommand, SystemCommand};

        let image = vesta_profile::install(include_bytes!(
            "../../../vesta-testkit/fixtures/tca/8.2.3.33-v3.der"
        ))
        .unwrap();
        let mut card = Card::new(crate::Eid::EXAMPLE);
        card.add_profile(crate::CardProfile {
            image: image.into(),
            details: Default::default(),
            isdp_aid: crate::FIRST_ISDP_AID.to_vec(),
            enabled: true,
            class: 0,
            name: Some(Default::default()),
            nickname: Default::default(),
            provider: Some(Default::default()),
        })
        .unwrap();
        card.power_on();
        // A pending command may belong to the platform before profile download.
        card.port.system_command = Some(SystemCommand::Poll(PollCommand::Off));
        let fetch = [0x80, 0x12, 0, 0, 0];
        assert_eq!(card.transmit(&fetch), [0x69, 0x85]);
        assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 1, 1]), [0x91, 11]);
        let pairing = card.transmit(&fetch);
        assert_eq!(pairing[5], 0x26);
        assert_eq!(
            card.transmit(&[0x80, 0x14, 0, 0, 8, 0x81, 3, 1, 0x26, pairing[6], 0x83, 1, 0x30]),
            [0x91, 11]
        );
        let polling = card.transmit(&fetch);
        assert_eq!(&polling[5..7], &[4, 0]);
        assert_eq!(card.transmit(&[0x80, 0x10, 0, 0, 1, 1]), [0x90, 0]);
        assert_eq!(card.transmit(&fetch), [0x69, 0x85]);
        assert_eq!(
            card.transmit(&[0x80, 0x14, 0, 0, 8, 0x81, 3, 1, 4, 0, 0x83, 1, 0]),
            [0x90, 0]
        );
    }

    #[test]
    fn terminal_profile_preserves_pending_and_already_fetched_refresh() {
        let order = include_bytes!("../../../vesta-testkit/fixtures/tca/8.2.3.33-v3.der");
        let fetch = [0x80, 0x12, 0, 0, 0];
        let profile = [0x80, 0x10, 0, 0, 1, 0xff];
        for already_fetched in [false, true] {
            let mut card = Card::new(crate::Eid::EXAMPLE);
            card.add_profile(crate::CardProfile {
                image: vesta_profile::install(order).unwrap().into(),
                details: Default::default(),
                enabled: true,
                class: 0,
                isdp_aid: crate::FIRST_ISDP_AID.to_vec(),
                nickname: Default::default(),
                name: Some(Default::default()),
                provider: Some(Default::default()),
            })
            .unwrap();
            card.power_on();
            card.port.reset_requested = true;
            card.port.refresh_qualifier = 4;
            let refresh_response = [
                0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 1, 4, 0x82, 2, 0x82, 0x81, 0x83, 1, 0,
            ];
            if already_fetched {
                assert_eq!(&card.transmit(&fetch)[5..7], &[1, 4]);
                assert_eq!(card.transmit(&profile), [0x90, 0]);
                assert_eq!(card.transmit(&refresh_response), [0x91, 11]);
            } else {
                assert_eq!(card.transmit(&profile), [0x91, 11]);
            }
            let pli = card.transmit(&fetch);
            assert_eq!(pli[5], 0x26);
            let response = [
                0x80, 0x14, 0, 0, 12, 0x81, 3, 1, 0x26, pli[6], 0x82, 2, 0x82, 0x81, 0x83, 1, 0x30,
            ];
            let result = card.transmit(&response);
            if already_fetched {
                assert_eq!(result, [0x90, 0]);
            } else {
                assert_eq!(result, [0x91, 11]);
                assert_eq!(&card.transmit(&fetch)[5..7], &[1, 4]);
                assert_eq!(card.transmit(&refresh_response), [0x90, 0]);
            }
            assert!(!card.proactive_pending());
        }
    }

    #[test]
    fn provide_local_information_decodes_the_requested_identity() {
        for (kind, qualifier, tag, identity) in [
            (
                IdentityKind::Imei,
                1,
                0x94,
                &[0x1a, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54][..],
            ),
            (
                IdentityKind::Imeisv,
                8,
                0xe2,
                &[0x13, 0x32, 0x54, 0x76, 0x98, 0x10, 0x32, 0x54, 0xf6][..],
            ),
        ] {
            assert_eq!(
                kind.command(),
                [0xd0, 9, 0x81, 3, 1, 0x26, qualifier, 0x82, 2, 0x81, 0x82]
            );
            let mut data =
                alloc::vec![0x81, 3, 1, 0x26, qualifier, 0x82, 2, 0x82, 0x81, 0x83, 1, 0x30];
            assert_eq!(kind.response(&data), Ok(None));
            data[11] = 0;
            assert_eq!(kind.response(&data), Err(Sw::DATA));
            data.extend([tag, identity.len() as u8]);
            data.extend(identity);
            assert_eq!(kind.response(&data), Ok(Some(identity)));
            let mut extended = data.clone();
            extended[13] += 1;
            extended.push(0xff);
            extended.drain(5..9);
            extended.extend([0xe3, 1, 0]); // Battery state belongs to another PLI qualifier.
            extended.extend([0xc6, 4, 1, 2, 3, 4]); // cdma2000 ESN
            extended.extend([0xed, 7, 1, 2, 3, 4, 5, 6, 7]); // cdma2000 MEID
            assert_eq!(kind.response(&extended), Ok(Some(identity)));
            data[12] = if tag == 0x94 { 0xe2 } else { 0x94 };
            assert_eq!(kind.response(&data), Err(Sw::DATA));
        }
    }
}
