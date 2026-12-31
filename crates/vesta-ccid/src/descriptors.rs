//! USB identity and link capabilities of the single-slot CCID device.
use crate::{VoltageSupport, MAX_FRAME};

/// Reader clock frequency in kHz.
pub const CLOCK: u32 = 4000;
// Default (372,1), then the UICC speed enhancements (512,8), (512,16), (512,32) and (512,64).
pub const RATES: [u32; 5] = [10_753, 62_500, 125_000, 250_000, 500_000];

pub(crate) fn data_rate(fi_di: u8) -> Option<u32> {
    match fi_di {
        0x01 | 0x11 => Some(RATES[0]),
        0x94 => Some(RATES[1]),
        0x95 => Some(RATES[2]),
        0x96 => Some(RATES[3]),
        0x97 => Some(RATES[4]),
        _ => None,
    }
}
// CCID 1.1 §5.1. Collect the response on the original logical channel.
pub(crate) const GET_RESPONSE_CLASS: u8 = 0xff;
pub(crate) const ENVELOPE_CLASS: u8 = 0;
pub(crate) const MAX_IFSD: u8 = 254;
pub const BULK_PACKET: u8 = 64;
// pid.codes' shared test PID, for private simulation only.
pub const VID: u16 = 0x1209;
pub const PID: u16 = 0x0001;

pub(crate) fn descriptor(
    kind: u8,
    index: u8,
    language: u16,
    voltage_support: VoltageSupport,
    pin: bool,
) -> Option<Vec<u8>> {
    match (kind, index, language) {
        (1, 0, 0) => {
            let mut device = vec![18, 1, 0x00, 0x02, 0, 0, 0, 64];
            device.extend_from_slice(&VID.to_le_bytes());
            device.extend_from_slice(&PID.to_le_bytes());
            device.extend_from_slice(&[0, 1, 1, 2, 3, 1]);
            Some(device)
        }
        (2, 0, 0) => Some(configuration(voltage_support, pin)),
        (3, 0, _) => Some(vec![4, 3, 0x09, 0x04]),
        (3, i @ 1..=3, 0x0409 | 0) => {
            let s = ["Vesta", "Vesta virtual eUICC reader", "VESTA-1"][i as usize - 1];
            let mut descriptor = vec![(s.len() * 2 + 2) as u8, 3];
            for ch in s.encode_utf16() {
                descriptor.extend_from_slice(&ch.to_le_bytes());
            }
            Some(descriptor)
        }
        _ => None,
    }
}

fn configuration(voltage_support: VoltageSupport, pin: bool) -> Vec<u8> {
    // Full-speed USB 2.0 device, one interface, bulk OUT/IN and interrupt IN.
    let mut d = vec![9, 2, 93, 0, 1, 1, 0, 0x80, 50, 9, 4, 0, 0, 3, 0x0b, 0, 0, 0];
    d.extend_from_slice(&[54, 0x21, 0x10, 0x01, 0, voltage_support.bits()]);
    d.extend_from_slice(&3u32.to_le_bytes()); // T=0 and T=1
    d.extend_from_slice(&CLOCK.to_le_bytes());
    d.extend_from_slice(&CLOCK.to_le_bytes());
    d.push(1);
    d.extend_from_slice(&RATES[0].to_le_bytes());
    d.extend_from_slice(&RATES[RATES.len() - 1].to_le_bytes());
    d.push(RATES.len() as u8);
    d.extend_from_slice(&u32::from(MAX_IFSD).to_le_bytes());
    d.extend_from_slice(&[0; 8]); // synch protocols, mechanics
    d.extend_from_slice(&0x0004_05bau32.to_le_bytes());
    d.extend_from_slice(&(MAX_FRAME as u32).to_le_bytes());
    d.extend_from_slice(&[GET_RESPONSE_CLASS, ENVELOPE_CLASS, 0, 0, u8::from(pin), 1]);
    d.extend_from_slice(&[
        7,
        5,
        0x01,
        2,
        BULK_PACKET,
        0,
        0,
        7,
        5,
        0x82,
        2,
        BULK_PACKET,
        0,
        0,
        7,
        5,
        0x83,
        3,
        8,
        0,
        16,
    ]);
    debug_assert_eq!(d.len(), d[2] as usize);
    d
}
