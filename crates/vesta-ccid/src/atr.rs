//! ISO/IEC 7816-3 ATR fields used by this fixed-clock T=0/T=1 reader.

use super::{ReaderCard, Voltage};

const ICC_MUTE: u8 = 0xfe;
const BAD_TS: u8 = 0xf8;
const BAD_TCK: u8 = 0xf7;
const CLASS_NOT_SUPPORTED: u8 = 0xf5;
const LOWEST_VOLTAGE_FIRST: [Voltage; 3] = [Voltage::ClassC, Voltage::ClassB, Voltage::ClassA];

#[derive(Debug, PartialEq, Eq)]
enum AtrError {
    Corrupt(u8),
    Unsupported,
    ModeChangeAvailable,
    WrongVoltage(u8),
}

impl AtrError {
    fn unsupported_mode(ta2: Option<u8>) -> Self {
        // ISO/IEC 7816-3 §8.3. A specific-mode card with TA2 bit 8
        // clear can offer a different mode after a warm reset.
        if ta2.is_some_and(|byte| byte & 0x80 == 0) {
            Self::ModeChangeAvailable
        } else {
            Self::Unsupported
        }
    }
}

impl Voltage {
    fn class_bit(self) -> u8 {
        1 << (self as u8 - 1)
    }
}

pub(super) struct Activation {
    pub protocol: u8,
    pub voltage: Voltage,
    protocols: u16,
    // In negotiable mode TA1 bounds the PPS request. In specific mode the
    // active parameter bytes already contain the only supported setting.
    pps_limit: Option<u8>,
    t0: [u8; 5],
    t1: [u8; 7],
}

impl Activation {
    pub fn reset(card: &mut impl ReaderCard, requested: u8) -> Result<(Self, Vec<u8>), u8> {
        let mut available = match requested {
            0 => 0b111,
            1..=3 => 1 << (requested - 1),
            _ => return Err(CLASS_NOT_SUPPORTED),
        };
        let mut retries = 3;
        let mut tried_mode_change = false;
        while let Some(applied) = LOWEST_VOLTAGE_FIRST
            .into_iter()
            .find(|v| available & v.class_bit() != 0)
        {
            // TS 102 221 §6.2.0. Start at the lowest voltage. Silence advances
            // one class, while a valid ATR can identify the next class directly.
            let atr = card.power_on_at(applied);
            log::debug!("ICC power-on voltage={applied:?} ATR={atr:02X?}");
            if atr.is_empty() {
                available &= !applied.class_bit();
            } else {
                match Self::parse(&atr, applied) {
                    Ok(active) => return Ok((active, atr)),
                    Err(AtrError::WrongVoltage(classes)) => {
                        available &= classes;
                        if available == 0 {
                            return Err(CLASS_NOT_SUPPORTED);
                        }
                    }
                    Err(AtrError::Corrupt(_)) if retries > 0 => {
                        retries -= 1;
                        continue;
                    }
                    Err(AtrError::Corrupt(error)) => return Err(error),
                    Err(AtrError::ModeChangeAvailable) if !tried_mode_change => {
                        tried_mode_change = true;
                        continue;
                    }
                    Err(AtrError::Unsupported | AtrError::ModeChangeAvailable) => return Err(0xf6),
                }
            }
            if available != 0 {
                card.power_off();
                retries = 3;
                tried_mode_change = false;
            }
        }
        Err(ICC_MUTE)
    }

    fn parse(atr: &[u8], voltage: Voltage) -> Result<Self, AtrError> {
        let (&ts, rest) = atr.split_first().ok_or(AtrError::Corrupt(ICC_MUTE))?;
        let convention = match ts {
            0x3b => 0,
            0x3f => 2,
            _ => return Err(AtrError::Corrupt(BAD_TS)),
        };
        let (&t0, mut tail) = rest.split_first().ok_or(AtrError::Corrupt(ICC_MUTE))?;
        if atr.len() > 33 {
            return Err(AtrError::Corrupt(ICC_MUTE));
        }
        let mut active = Self {
            protocol: 0,
            voltage,
            protocols: 0,
            pps_limit: None,
            t0: [0x11, 0, 0, 10, 0],
            t1: [0x11, 0x10, 0, 0x4d, 0, 32, 0],
        };
        active.t0[1] |= convention;
        active.t1[1] |= convention;
        let mut y = t0;
        let mut previous = None;
        let mut specific = None;
        let mut fi_di = 0x11;
        let mut first_protocol = None;
        let mut tck = false;
        // A corrupted ATR requires a reset at the same voltage. Classify
        // unsupported parameters only once its structure and TCK are valid.
        let mut unsupported = false;
        let (mut ifsc, mut waiting, mut checksum) = (None, None, None);
        let mut global_ta = None;
        let mut group = 1;
        loop {
            let mut next = |flag| -> Result<Option<u8>, AtrError> {
                if y & flag == 0 {
                    return Ok(None);
                }
                let (&byte, rest) = tail.split_first().ok_or(AtrError::Corrupt(ICC_MUTE))?;
                tail = rest;
                Ok(Some(byte))
            };
            let (ta, tb, tc, td) = (next(0x10)?, next(0x20)?, next(0x40)?, next(0x80)?);
            match group {
                1 => {
                    fi_di = ta.unwrap_or(0x11);
                    active.t0[2] = tc.unwrap_or(0);
                    active.t1[2] = active.t0[2];
                }
                2 => {
                    specific = ta;
                    active.t0[3] = tc.unwrap_or(10);
                }
                // The first TA, TB and TC for a type need not occur in the
                // same group (TS 102 221 §§6.3.3, 7.2.3).
                _ if previous == Some(15) => global_ta = global_ta.or(ta),
                _ if previous == Some(1) => {
                    ifsc = ifsc.or(ta);
                    waiting = waiting.or(tb);
                    checksum = checksum.or(tc);
                }
                _ => {}
            }
            let Some(td) = td else { break };
            let protocol = td & 15;
            // ISO/IEC 7816-3 §8.2.3: TD1 offers a transmission protocol,
            // and later TD bytes may repeat a type or introduce a higher one.
            unsupported |= (group == 1 && protocol == 15) || previous.is_some_and(|p| p > protocol);
            tck |= protocol != 0;
            if protocol != 15 {
                first_protocol.get_or_insert(protocol);
                active.protocols |= 1 << protocol;
            }
            previous = Some(protocol);
            y = td;
            group += 1;
        }
        if tail.len() != usize::from(t0 & 15) + usize::from(tck) {
            return Err(AtrError::Corrupt(ICC_MUTE));
        }
        if tck && rest.iter().fold(0u8, |xor, byte| xor ^ byte) != 0 {
            return Err(AtrError::Corrupt(BAD_TCK));
        }
        // TS 102 221 §§6.1–6.2. Check the complete ATR before using its
        // class indication; evaluate communication parameters at the selected voltage.
        let classes = global_ta
            .filter(|ta| ta & 0x3f != 0)
            .map_or(Voltage::ClassA.class_bit(), |ta| ta & 7);
        if classes & voltage.class_bit() == 0 {
            return Err(AtrError::WrongVoltage(classes));
        }
        if let Some(global) = global_ta {
            let clock_stop = global >> 6;
            active.t0[4] = clock_stop;
            active.t1[4] = clock_stop;
        }
        if let Some(ifsc) = ifsc {
            unsupported |= matches!(ifsc, 0 | 255);
            active.t1[5] = ifsc;
        }
        if let Some(wait) = waiting {
            // ISO/IEC 7816-3 §11.4.3 permits all four CWI bits.
            unsupported |= wait >> 4 > 9;
            active.t1[3] = wait;
        }
        if let Some(checksum) = checksum {
            unsupported |= checksum > 1;
            active.t1[1] |= checksum;
        }
        if unsupported {
            return Err(AtrError::unsupported_mode(specific));
        }
        if active.protocols == 0 {
            active.protocols = 1; // implicit T=0
        }
        if let Some(ta2) = specific {
            // In specific mode the ICC is already using the indicated
            // parameters. TA2 bit 5 denotes implicitly defined parameters.
            if ta2 & 0x10 != 0 || super::descriptors::data_rate(fi_di).is_none() {
                return Err(AtrError::unsupported_mode(specific));
            }
            active.t0[0] = fi_di;
            active.t1[0] = fi_di;
            active.protocol = ta2 & 15;
            active.protocols = 1 << active.protocol;
        } else {
            active.pps_limit = Some(fi_di);
            active.protocol = first_protocol.unwrap_or(0);
        }
        // TC2 describes T=0 only. ISO/IEC 7816-3 §10.2 reserves WI=0
        // in the ATR. CCID SetParameters has its own host field encoding.
        if active.protocol > 1 || (active.protocols & 1 != 0 && active.t0[3] == 0) {
            return Err(AtrError::unsupported_mode(specific));
        }
        Ok(active)
    }

    /// Validate the entire request before applying any parameters. Report the
    /// first rejected field in CCID wire order.
    pub fn negotiate(&self, protocol: u8, requested: &[u8]) -> Result<Vec<u8>, u8> {
        if protocol > 1 {
            return Err(7);
        }
        let defaults = self.parameters(protocol);
        if requested.len() != defaults.len() {
            return Err(1);
        }
        if self.protocols & (1 << protocol) == 0 {
            return Err(7);
        }
        if requested[0] != defaults[0]
            && !self
                .pps_limit
                .is_some_and(|limit| supports_pps(limit, requested[0]))
        {
            return Err(10);
        }
        if requested[1] & !2 != defaults[1] & !2 {
            return Err(11);
        }
        if protocol == 1 && requested[3] >> 4 > 9 {
            return Err(13);
        }
        // CCID §6.1.7 encodes low as 1, high as 2, either as 3.
        // Each requested stop level must be allowed by the ATR.
        if requested[4] & !defaults[4] != 0 {
            return Err(14);
        }
        if protocol == 1 {
            if matches!(requested[5], 0 | 255) {
                return Err(15);
            }
            if requested[6] != 0 {
                return Err(16);
            }
        }
        // Bit 1 reports the convention observed in TS, even if the host sent
        // the opposite value (CCID §6.1.7).
        let mut effective = requested.to_vec();
        effective[1] = defaults[1];
        Ok(effective)
    }

    pub fn parameters(&self, protocol: u8) -> &[u8] {
        if protocol == 0 {
            &self.t0
        } else {
            &self.t1
        }
    }
}

// ISO/IEC 7816-3 §9.2 bounds F and D separately, using the factors from
// tables 7 and 8 rather than their encoded indices. In particular Di=8
// encodes 12, between the values encoded by Di=4 and Di=5.
fn supports_pps(limit: u8, requested: u8) -> bool {
    let supports_512 = match limit >> 4 {
        0 | 1 => false, // F = 372
        2..=6 | 9..=13 => true,
        _ => return false,
    };
    let max_d = match limit & 15 {
        d @ 1..=7 => 1 << (d - 1),
        8 => 12,
        9 => 20,
        _ => return false,
    };
    match requested {
        0x01 | 0x11 => true, // Both encode 372/1 and support the fixed 4 MHz clock.
        0x94 => supports_512 && max_d >= 8,
        0x95 => supports_512 && max_d >= 16,
        0x96 => supports_512 && max_d >= 32,
        0x97 => supports_512 && max_d >= 64,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checked(mut atr: Vec<u8>) -> Vec<u8> {
        atr.push(atr[1..].iter().fold(0, |xor, b| xor ^ b));
        atr
    }

    #[test]
    fn protocol_types_start_with_a_protocol_and_remain_in_order() {
        for atr in [vec![0x3b, 0x80, 0x0f], vec![0x3b, 0x80, 0x81, 0]] {
            assert_eq!(
                Activation::parse(&checked(atr), Voltage::ClassA).err(),
                Some(AtrError::Unsupported)
            );
        }
        let atr = checked(vec![0x3b, 0x80, 0x80, 0x81, 0x81, 0x0f]);
        let card = Activation::parse(&atr, Voltage::ClassA).unwrap();
        assert_eq!(card.protocol, 0);
        assert!(card.negotiate(1, card.parameters(1)).is_ok());
    }

    #[test]
    fn t1_interface_parameters_use_each_fields_first_occurrence() {
        // TA3=64, TB4=0x35 and TC5=0. TA4=255 must not replace TA3.
        let atr = checked(vec![0x3b, 0x80, 0x81, 0x91, 64, 0xb1, 255, 0x35, 0x41, 0]);
        let card = Activation::parse(&atr, Voltage::ClassA).unwrap();
        assert_eq!(card.parameters(1), [0x11, 0x10, 0, 0x35, 0, 64, 0]);
    }

    #[test]
    fn atr_waiting_integer_applies_only_to_offered_t0() {
        let parse = |bytes: &[u8]| Activation::parse(bytes, Voltage::ClassA);
        assert_eq!(parse(&[0x3b, 0]).unwrap().parameters(0)[3], 10);
        assert_eq!(
            parse(&[0x3b, 0x80, 0x40, 0]).err(),
            Some(AtrError::Unsupported)
        );
        for wi in [1, 10, 255] {
            let card = parse(&[0x3b, 0x80, 0x40, wi]).unwrap();
            assert_eq!(card.parameters(0)[3], wi);
            let mut host = card.parameters(0).to_vec();
            host[3] = 0;
            assert_eq!(card.negotiate(0, &host), Ok(host));
        }
        let both = checked(vec![0x3b, 0x80, 0xc0, 0, 1]);
        assert_eq!(parse(&both).err(), Some(AtrError::Unsupported));
        let only_t1 = checked(vec![0x3b, 0x80, 0x41, 0]);
        assert_eq!(parse(&only_t1).unwrap().protocol, 1);
    }

    #[test]
    fn t1_waiting_integers_use_the_full_ccid_character_wait_range() {
        let t1_atr = |wait| checked(vec![0x3b, 0x80, 0x81, 0x21, wait]);
        let card = Activation::parse(&t1_atr(0x9f), Voltage::ClassA).unwrap();
        assert_eq!(card.parameters(1)[3], 0x9f);
        let mut request = card.parameters(1).to_vec();
        for wait in [0, 5, 13, 14, 15, 0x90, 0x9f] {
            request[3] = wait;
            assert_eq!(card.negotiate(1, &request).unwrap(), request);
        }
        request[3] = 0xa0;
        assert_eq!(card.negotiate(1, &request), Err(13));
        assert_eq!(
            Activation::parse(&t1_atr(0xa0), Voltage::ClassA).err(),
            Some(AtrError::Unsupported)
        );
    }

    #[test]
    fn negotiated_clock_levels_follow_global_atr_capabilities() {
        for (capability, allowed) in [
            (0, &[0][..]),
            (1, &[0, 1][..]),
            (2, &[0, 2][..]),
            (3, &[0, 1, 2, 3][..]),
        ] {
            let atr = checked(vec![0x3b, 0x80, 0x80, 0x1f, capability << 6 | 1]);
            let card = Activation::parse(&atr, Voltage::ClassA).unwrap();
            let mut request = card.parameters(0).to_vec();
            for level in 0..=4 {
                request[4] = level;
                let result = card.negotiate(0, &request);
                if allowed.contains(&level) {
                    assert_eq!(result.unwrap(), request);
                } else {
                    assert_eq!(result, Err(14));
                }
            }
        }
    }

    #[test]
    fn negotiable_and_specific_uicc_parameters() {
        // ETSI TS 102 221 Annex D, example 2. The card proposes faster PPS
        // parameters in TA1. Vesta selects the default factors until the host selects enhanced parameters.
        let mut atr = vec![0x3b, 0x97, 0x95, 0x80, 0xb1, 0xfe, 0x00, 0x1f, 0x42];
        atr.extend_from_slice(&[0x80, 0x31, 0xa0, 0x73, 0xbe, 0x21, 0x17]);
        let activation = Activation::parse(&checked(atr), Voltage::ClassB).unwrap();
        assert_eq!(activation.protocol, 0);
        assert_eq!(activation.parameters(1), [0x11, 0x10, 0, 0, 1, 254, 0]);
        assert!(activation.negotiate(1, activation.parameters(1)).is_ok());

        // Fi index zero also encodes 372, with a 4 MHz clock limit.
        let base = Activation::parse(&[0x3b, 0x10, 0x01], Voltage::ClassA).unwrap();
        let mut request = base.parameters(0).to_vec();
        request[0] = 0x01;
        assert_eq!(base.negotiate(0, &request).unwrap(), request);
        let unsupported = Activation::parse(&[0x3b, 0x10, 0x95], Voltage::ClassA).unwrap();
        request[0] = 0x96;
        assert_eq!(unsupported.negotiate(0, &request), Err(10));

        // Warm reset indicating T=1 and explicit, fixed-speed parameters.
        let specific = checked(vec![0x3b, 0x90, 0x11, 0x11, 0x81]);
        let activation = Activation::parse(&specific, Voltage::ClassA).unwrap();
        assert_eq!(activation.protocol, 1);
        assert_eq!(activation.negotiate(0, activation.parameters(0)), Err(7));
        let faster = checked(vec![0x3b, 0x90, 0x95, 0x11, 0x81]);
        let fast = Activation::parse(&faster, Voltage::ClassA).unwrap();
        assert_eq!(fast.parameters(1)[0], 0x95);
        let mut slower = fast.parameters(1).to_vec();
        slower[0] = 0x94;
        assert_eq!(fast.negotiate(1, &slower), Err(10));
    }

    #[test]
    fn negotiable_pps_selects_supported_rates_within_both_atr_limits() {
        for (ta1, slow, fast, usim) in [
            (0x96, true, true, true),    // F=512, D=32
            (0x27, true, true, true),    // F=558, D=64
            (0x98, true, false, false),  // F=512, D=12
            (0x99, true, true, false),   // F=512, D=20
            (0x17, false, false, false), // F=372, D=64
            (0x9a, false, false, false), // reserved D
            (0xe7, false, false, false), // reserved F
        ] {
            let card = Activation::parse(&[0x3b, 0x10, ta1], Voltage::ClassA).unwrap();
            let mut request = card.parameters(0).to_vec();
            for (factors, allowed) in [(0x94, slow), (0x95, fast), (0x96, usim)] {
                request[0] = factors;
                let result = card.negotiate(0, &request);
                if allowed {
                    assert_eq!(result.as_deref(), Ok(request.as_slice()));
                } else {
                    assert_eq!(result, Err(10));
                }
            }
        }
    }
}
