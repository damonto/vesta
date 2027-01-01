//! In-memory Linux transport fixture for two LSEs, with one installed UPP per LSE.
use std::{error::Error, fs};
use vesta_card::{
    lsi::{LogicalElements, LsiBase, MepMode},
    ApduTransport, Card, CardProfile, Result as CardResult,
};
use vesta_ccid::{Protocol, ReaderCard, VoltageSupport};

struct Elements([Card; 2]);

impl LogicalElements for Elements {
    type Error = vesta_card::Sw;
    fn transmit(&mut self, port: u8, apdu: &[u8]) -> CardResult<Vec<u8>> {
        Ok(self.0[usize::from(port)].transmit(apdu))
    }

    fn reset(&mut self, port: u8) -> CardResult<Vec<u8>> {
        Ok(self.0[usize::from(port)].reset_port())
    }

    fn basic_response_pending(&self, port: u8) -> bool {
        self.0[usize::from(port)].basic_t0_response_pending()
    }

    fn interrupt_t0(&mut self, port: u8) -> CardResult<()> {
        self.0[usize::from(port)].interrupt_t0();
        Ok(())
    }
}

struct Slot {
    elements: Elements,
    base: LsiBase,
    protocol: ApduTransport,
}

impl ReaderCard for Slot {
    fn voltage_support(&self) -> VoltageSupport {
        const { VoltageSupport::from_bits(vesta_card::VOLTAGE_CLASSES).unwrap() }
    }

    fn power_on(&mut self) -> Vec<u8> {
        self.base.restart();
        let [basic, other] = &mut self.elements.0;
        other.power_on();
        basic.power_on_with_lsi()
    }

    fn power_off(&mut self) {
        self.base.restart();
        for card in &mut self.elements.0 {
            card.power_off();
        }
    }

    fn set_protocol(&mut self, protocol: Protocol) {
        self.protocol = match protocol {
            Protocol::T0 => ApduTransport::T0,
            Protocol::T1 { ifsc, ifsd, nad } => ApduTransport::T1 { ifsc, ifsd, nad },
        };
        for card in &mut self.elements.0 {
            card.set_transport(self.protocol);
        }
    }

    fn transmit(&mut self, apdu: &[u8]) -> Vec<u8> {
        self.base
            .transmit(&mut self.elements, self.protocol, apdu)
            .unwrap_or_else(|sw| sw.0.to_be_bytes().to_vec())
    }
}

fn card(upp: &str) -> Result<Card, Box<dyn Error>> {
    let mut card = Card::new(vesta_card::Eid::EXAMPLE);
    let image = vesta_profile::install(&fs::read(upp)?).map_err(|_| "invalid test UPP")?;
    card.add_profile(CardProfile {
        image: image.into(),
        details: Default::default(),
        isdp_aid: vesta_card::FIRST_ISDP_AID.to_vec(),
        provider: Some(String::new()),
        name: Some(String::new()),
        nickname: String::new(),
        class: 2,
        enabled: true,
    })
    .map_err(|_| "invalid test profile")?;
    Ok(card)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [address, first, second] = args.as_slice() else {
        return Err("usage: lsi_reader ADDRESS PORT_0_UPP PORT_1_UPP".into());
    };
    let slot = Slot {
        base: LsiBase::new(1, 2, &[MepMode::B]).map_err(|_| "invalid LSI capabilities")?,
        elements: Elements([card(first)?, card(second)?]),
        protocol: ApduTransport::T0,
    };
    Ok(vesta_cli::serve_usbip(address, slot, None)?)
}
