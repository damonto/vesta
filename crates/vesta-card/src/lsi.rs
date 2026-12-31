//! Physical-interface APDU routing (ETSI TS 102 221 §§7.5, 11.1.25 and SGP.22 §3.4.1.1).
use super::{wire, ApduTransport, Command, Result, Sw};
use alloc::{vec, vec::Vec};

/// Operations on the logical secure elements behind a single physical interface.
pub trait LogicalElements {
    /// Receives protocol status words as well as errors raised by the host.
    type Error: From<Sw>;
    fn transmit(&mut self, port: u8, apdu: &[u8]) -> core::result::Result<Vec<u8>, Self::Error>;
    /// Whether the last transmitted command left a T=0 response on the basic channel.
    fn basic_response_pending(&self, port: u8) -> bool;
    /// Return the logical ATR after resetting just this LSE.
    fn reset(&mut self, port: u8) -> core::result::Result<Vec<u8>, Self::Error>;
    /// Invalidate pending T=0 GET RESPONSE and ENVELOPE state on this LSE.
    fn interrupt_t0(&mut self, port: u8) -> core::result::Result<(), Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MepMode {
    A1 = 1,
    A2 = 2,
    B = 3,
}

impl MepMode {
    pub(super) fn dedicated_isdr(self) -> bool {
        matches!(self, Self::A1 | Self::A2)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Configuration {
    pub highest_lsi: u8,
    pub max_enabled_profiles: u8,
    pub mode: Option<MepMode>,
}

impl super::Card {
    fn port_occupied_or_reserved(&self, port: &super::PortState) -> bool {
        port.pending_refresh.is_some_and(|(_, enable)| enable)
            || port.pending_rpm.is_some_and(|plan| plan.enable.is_some())
            || self.profiles.active_index(port.number).is_some()
    }

    pub(super) fn profile_limit_reached(&self) -> bool {
        self.mep_limit.is_some_and(|limit| {
            self.port_states()
                .filter(|port| self.port_occupied_or_reserved(port))
                .count()
                >= usize::from(limit)
        })
    }

    pub(super) fn available_profile_port(&self, preferred: Option<u8>) -> Option<u8> {
        // SEP policy is evaluated against its single port before reporting occupancy.
        if self.mep_limit.is_none() {
            return (!self.mep_mode.dedicated_isdr()).then_some(0);
        }
        if self.profile_limit_reached() {
            return None;
        }
        let preferred = preferred.filter(|_| self.mep_mode != MepMode::A2);
        self.port_states()
            .filter(|p| {
                (!self.mep_mode.dedicated_isdr() || p.number != 0)
                    && p.number <= self.highest_negotiated_port
                    && preferred.is_none_or(|n| p.number == n)
                    && !p.terminated
                    && !self.port_occupied_or_reserved(p)
            })
            .map(|p| p.number)
            .min_by_key(|&n| (n != self.port.number, n))
    }
}

/// One physical activation using APDU-based LSI selection (without NAD multiplexing or SWP).
pub struct LsiBase {
    modes: Vec<MepMode>,
    max_lsi: u8,
    max_profiles: u8,
    selected: u8,
    negotiated: Option<Configuration>,
    pending: Vec<u8>,
    retry_header: Option<[u8; 4]>,
    lost_response_port: Option<u8>,
}

impl LsiBase {
    pub fn new(max_lsi: u8, max_profiles: u8, modes: &[MepMode]) -> Result<Self> {
        if !(1..=31).contains(&max_lsi)
            || !(1..=max_lsi + 1).contains(&max_profiles)
            || modes.is_empty()
            || modes
                .iter()
                .enumerate()
                .any(|(i, mode)| modes[..i].contains(mode))
        {
            return Err(Sw::PARAM);
        }
        Ok(Self {
            modes: modes.into(),
            max_lsi,
            max_profiles,
            selected: 0,
            negotiated: None,
            pending: Vec::new(),
            retry_header: None,
            lost_response_port: None,
        })
    }

    /// Called by the physical interface at power-up or warm reset, before the next APDU.
    pub fn restart(&mut self) {
        self.selected = 0;
        self.negotiated = None;
        self.pending.clear();
        self.retry_header = None;
        self.lost_response_port = None;
    }

    pub fn configuration(&self) -> Option<Configuration> {
        self.negotiated
    }

    pub fn selected_port(&self) -> u8 {
        self.selected
    }

    pub fn transmit<L: LogicalElements>(
        &mut self,
        logical: &mut L,
        protocol: ApduTransport,
        raw: &[u8],
    ) -> core::result::Result<Vec<u8>, L::Error> {
        // T=0 maps a case 4 CONFIGURE to a case 3 TPDU and GET RESPONSE.
        // A logical channel's own pending response is independent of this one.
        if let Some(header) = self.retry_header.take() {
            if raw.len() == 5 && raw[..4] == header && protocol == ApduTransport::T0 {
                let length = self.pending.len() as u8;
                if raw[4] == length {
                    let mut response = core::mem::take(&mut self.pending);
                    response.extend([0x90, 0]);
                    return Ok(response);
                }
                self.retry_header = Some(header);
                return Ok(vec![0x6c, length]);
            }
            self.pending.clear();
        }
        let fetch = !self.pending.is_empty() && matches!(raw, [0x80 | 0, 0xc0, ..]);
        if !fetch {
            if !self.pending.is_empty() && protocol == ApduTransport::T0 {
                self.lost_response_port = Some(self.selected);
            }
            self.pending.clear();
            if !raw.starts_with(&[0x80, 0x7c]) {
                let lost = self.lost_response_port == Some(self.selected);
                if lost && protocol == ApduTransport::T0 && matches!(raw, [0 | 0x80, 0xc0, 0, 0, _])
                {
                    self.lost_response_port = None;
                    logical.interrupt_t0(self.selected)?;
                    return Err(Sw(0x6f00).into());
                }
                let reply = logical.transmit(self.selected, raw)?;
                // A new basic-channel continuation supersedes the lost CONFIGURE.
                if lost && logical.basic_response_pending(self.selected) {
                    self.lost_response_port = None;
                }
                return Ok(reply);
            }
        }
        if protocol == ApduTransport::T0 && !fetch {
            logical.interrupt_t0(self.selected)?;
        }
        let mut data = if fetch {
            let data = Command::parse(raw).and_then(|c| self.fetch(c));
            if matches!(&data, Err(sw) if sw.0 >> 8 != 0x6c) {
                self.pending.clear();
            }
            data?
        } else {
            let c = Command::parse(raw)?;
            let header = [c.cla, c.ins, c.p1, c.p2];
            let case_two = c.data.is_empty() && c.le.is_some();
            let response = self.manage(logical, protocol, c)?;
            if protocol == ApduTransport::T0 && case_two && !response.is_empty() {
                // Retry with the exact length without resetting the LSE a second time.
                self.retry_header = Some(header);
                self.pending = response;
                return Err(Sw::correct_length(self.pending.len()).into());
            }
            response
        };
        let sw = if self.pending.is_empty() {
            0x9000u16
        } else {
            0x6100 | self.pending.len() as u16
        };
        data.extend(sw.to_be_bytes());
        Ok(data)
    }

    fn fetch(&mut self, c: Command<'_>) -> Result<Vec<u8>> {
        if c.p1 != 0 || c.p2 != 0 {
            return Err(Sw::PARAM);
        }
        let le =
            c.le.filter(|_| !c.extended && c.data.is_empty())
                .ok_or(Sw::LENGTH)?;
        if le > self.pending.len() {
            return Err(Sw::correct_length(self.pending.len()));
        }
        let tail = self.pending.split_off(le);
        Ok(core::mem::replace(&mut self.pending, tail))
    }

    fn manage<L: LogicalElements>(
        &mut self,
        logical: &mut L,
        protocol: ApduTransport,
        c: Command<'_>,
    ) -> core::result::Result<Vec<u8>, L::Error> {
        if c.extended {
            return Err(Sw::LENGTH.into());
        }
        if c.p1 == 4 {
            if c.p2 != 0 {
                return Err(Sw::PARAM.into());
            }
            if self.negotiated.is_some() {
                return Err(Sw::CONDITIONS.into());
            }
            let t0_tpdu = protocol == ApduTransport::T0 && c.le.is_none();
            if c.data.is_empty() || !(t0_tpdu || c.le == Some(256)) {
                return Err(Sw::LENGTH.into());
            }
            let response = self.configure(c.data)?;
            if t0_tpdu {
                self.pending = response;
                return Ok(Vec::new());
            }
            return Ok(response);
        }
        let config = self.negotiated.ok_or(Sw::CONDITIONS)?;
        let highest = config.highest_lsi;
        if c.p2 > highest || c.p1 > 3 || (c.p1 == 3 && c.p2 != 0) {
            return Err(Sw::PARAM.into());
        }
        let t0_case_one = c.p1 == 0 && c.t0_case_one(protocol);
        if !c.data.is_empty() || (!t0_case_one && c.le != (c.p1 != 0).then_some(256)) {
            return Err(Sw::LENGTH.into());
        }
        let data = match c.p1 {
            0 => Vec::new(),
            1 => {
                let atr = logical.reset(c.p2)?;
                if self.lost_response_port == Some(c.p2) {
                    self.lost_response_port = None;
                }
                wire::tlv(0x80, &atr)
            }
            2 => return Err(Sw(0x6a81).into()),
            3 => return Ok(wire::tlv(0x80, &[0xff])),
            _ => return Err(Sw::PARAM.into()),
        };
        self.selected = c.p2;
        Ok(data)
    }

    fn configure(&mut self, mut data: &[u8]) -> Result<Vec<u8>> {
        let mut highest = None;
        let mut options = None;
        let mut modes = None;
        let mut count = None;
        while !data.is_empty() {
            let tag = wire::read_tag(&mut data)?;
            let value = wire::take_value(&mut data)?;
            match (tag, value) {
                (Some(0x80), [n]) if highest.is_none() => highest = Some(self.max_lsi.min(*n)),
                (Some(0x81), [n]) if options.is_none() => options = Some(*n),
                (Some(0x90), list) if modes.is_none() && (1..=3).contains(&list.len()) => {
                    modes = Some(list)
                }
                (Some(0x91), [n]) if count.is_none() && *n > 0 => count = Some(*n),
                (Some(0x80 | 0x81 | 0x90 | 0x91), _) => return Err(Sw::DATA),
                _ => (), // Ignore additional TLVs, including unknown long tags.
            }
        }
        let highest = highest.ok_or(Sw::DATA)?;
        let count = count.ok_or(Sw::DATA)?.min(self.max_profiles);
        let mode = modes.ok_or(Sw::DATA)?.iter().find_map(|requested| {
            self.modes
                .iter()
                .copied()
                .find(|m| *m as u8 == *requested && (*m == MepMode::B || highest > 0))
        });
        let capacity = if matches!(mode, Some(MepMode::A1 | MepMode::A2)) {
            highest
        } else {
            highest + 1
        };
        let mut response = wire::tlv(0x80, &[highest]);
        let mut supported = vec![mode.map_or(0, |m| m as u8)];
        supported.extend(self.modes.iter().map(|m| *m as u8));
        wire::put(&mut response, 0x90, &supported);
        wire::put(&mut response, 0x91, &[count.min(capacity)]);
        self.negotiated = Some(Configuration {
            highest_lsi: highest,
            max_enabled_profiles: count.min(capacity),
            mode,
        });
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use MepMode::{A1, A2, B};

    #[derive(Default)]
    struct Elements {
        resets: Vec<u8>,
    }

    impl LogicalElements for Elements {
        type Error = Sw;
        fn transmit(&mut self, port: u8, _: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![port, 0x90, 0])
        }
        fn reset(&mut self, port: u8) -> Result<Vec<u8>> {
            self.resets.push(port);
            Ok(crate::ATR.to_vec())
        }
        fn basic_response_pending(&self, _: u8) -> bool {
            false
        }
        fn interrupt_t0(&mut self, _: u8) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn t0_correction_resets_the_target_once_and_restart_returns_to_port_zero() {
        let mut base = LsiBase::new(1, 2, &[B]).unwrap();
        let mut ends = Elements::default();
        let mut send = |raw: &[u8]| {
            base.transmit(&mut ends, ApduTransport::T0, raw)
                .unwrap_or_else(|sw| sw.0.to_be_bytes().to_vec())
        };
        assert_eq!(
            send(&[0x80, 0x7c, 4, 0, 9, 0x80, 1, 1, 0x90, 1, 3, 0x91, 1, 2]),
            [0x61, 10]
        );
        assert_eq!(send(&[0, 0xc0, 0, 0, 0]), [0x6c, 10]);
        assert_eq!(send(&[0, 0xc0, 0, 0, 3]), [0x80, 1, 1, 0x61, 7]);
        assert_eq!(
            send(&[0, 0xc0, 0, 0, 7]),
            [0x90, 2, 3, 3, 0x91, 1, 2, 0x90, 0]
        );
        let mut expected = wire::tlv(0x80, crate::ATR);
        let le = u8::try_from(expected.len()).unwrap();
        expected.extend_from_slice(&[0x90, 0]);
        assert_eq!(send(&[0x80, 0x7c, 1, 1, 0]), [0x6c, le]);
        assert_eq!(send(&[0x80, 0x7c, 1, 1, 0]), [0x6c, le]);
        assert_eq!(send(&[0x80, 0x7c, 1, 1, le]), expected);
        assert_eq!(send(&[0, 0xa4, 0, 12]), [1, 0x90, 0]);
        assert_eq!(ends.resets, [1]);
        base.restart();
        assert_eq!(base.selected_port(), 0);
        assert_eq!(base.configuration(), None);
        assert_eq!(
            base.transmit(&mut ends, ApduTransport::T0, &[0x80, 0x7c, 0, 1]),
            Err(Sw::CONDITIONS)
        );
    }

    #[test]
    fn physical_lsi_selection_uses_the_negotiated_range_without_a_common_mep_mode() {
        let mut ends = Elements::default();
        let mut base = LsiBase::new(1, 2, &[B]).unwrap();
        let protocol = ApduTransport::T0;
        let mut send = |raw: &[u8]| {
            base.transmit(&mut ends, protocol, raw)
                .unwrap_or_else(|sw| sw.0.to_be_bytes().to_vec())
        };
        let configure = [0x80, 0x7c, 4, 0, 9, 0x80, 1, 1, 0x90, 1, 1, 0x91, 1, 2];
        assert_eq!(send(&configure), [0x61, 10]);
        assert_eq!(send(&[0x80, 0x7c, 0, 1]), [0x90, 0]);
        assert_eq!(send(&[0x80, 0x7c, 0, 2]), [0x6a, 0x86]);
        assert_eq!(send(&[0, 0xa4, 0, 12]), [1, 0x90, 0]);
        assert_eq!(send(&[0x80, 0x7c, 0, 0]), [0x90, 0]);
        assert_eq!(send(&[0, 0xc0, 0, 0, 0]), [0x6f, 0]);
    }

    #[test]
    fn gsma_mode_negotiation_examples() {
        let offer = [0x80, 1, 2, 0x90, 2, 3, 1, 0x91, 1, 2];
        for (highest, modes, response) in [
            (
                2,
                &[A2, A1][..],
                &[0x80, 1, 2, 0x90, 3, 1, 2, 1, 0x91, 1, 2][..],
            ),
            (
                1,
                &[A1, A2, B],
                &[0x80, 1, 1, 0x90, 4, 3, 1, 2, 3, 0x91, 1, 2],
            ),
            (2, &[A2], &[0x80, 1, 2, 0x90, 2, 0, 2, 0x91, 1, 2]),
        ] {
            let mut base = LsiBase::new(highest, 2, modes).unwrap();
            assert_eq!(base.configure(&offer).unwrap(), response);
        }
    }

    #[test]
    fn negotiation_is_atomic_and_skips_future_tlvs() {
        let mut base = LsiBase::new(31, 32, &[B]).unwrap();
        for offer in [
            &[0x80, 1, 1, 0x90, 1, 3][..],
            &[0x80, 1, 1, 0x90, 1, 3, 0x91, 1, 0],
            &[0x80, 1, 1, 0x90, 1, 3, 0x91, 1, 1, 0x80, 1, 2],
            &[0x80, 1, 1, 0x90, 1, 3, 0x91, 1, 1, 0x9f, 0x81],
        ] {
            assert_eq!(base.configure(offer), Err(Sw::DATA));
            assert_eq!(base.configuration(), None);
        }
        let offer = [
            0x80, 1, 255, 0x81, 1, 1, 0x9f, 0x81, 0x23, 1, 7, 0x90, 1, 3, 0x91, 1, 255,
        ];
        assert_eq!(
            base.configure(&offer).unwrap(),
            [0x80, 1, 31, 0x90, 2, 3, 3, 0x91, 1, 32]
        );
        assert_eq!(base.configuration().unwrap().max_enabled_profiles, 32);
    }
}
