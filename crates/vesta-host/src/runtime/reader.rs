//! Translate reader and logical interface callbacks into card operations.
use super::Host;
use vesta_card::{lsi, ApduTransport};
use vesta_ccid::{ReaderCard, VoltageSupport};

impl ReaderCard for Host {
    fn voltage_support(&self) -> VoltageSupport {
        const { VoltageSupport::from_bits(vesta_card::VOLTAGE_CLASSES).unwrap() }
    }

    fn set_protocol(&mut self, protocol: vesta_ccid::Protocol) {
        self.card.set_transport(match protocol {
            vesta_ccid::Protocol::T0 => ApduTransport::T0,
            vesta_ccid::Protocol::T1 { ifsc, ifsd, nad } => ApduTransport::T1 { ifsc, ifsd, nad },
        });
    }
    fn power_on(&mut self) -> Vec<u8> {
        self.session = Default::default();
        if self.failed {
            return vec![];
        }
        if let Some(base) = &mut self.base {
            base.restart();
            self.card.apply_lsi_configuration(None);
        }
        self.reset_interface(None).unwrap_or_else(|e| {
            eprintln!("card reset failed: {e}");
            self.failed = true;
            vec![]
        })
    }
    fn power_off(&mut self) {
        self.card.power_off();
        self.session = Default::default();
    }
    fn response_abandoned(&mut self) {
        self.card.interrupt_direct_receipt();
    }

    fn response_delivered(&mut self, response: &[u8]) {
        if !self.failed && self.card.direct_receipt_delivered(response) {
            if let Err(error) =
                self.card_transaction(|card, handler| card.finish_direct_receipt(handler))
            {
                eprintln!("card storage error after OTA receipt delivery: {error}");
                self.failed = true;
            }
        }
    }

    fn transmit(&mut self, cmd: &[u8]) -> Vec<u8> {
        if self.failed {
            return vec![0x65, 0x81];
        }
        if let Some(mut base) = self.base.take() {
            let protocol = self.card.transport();
            let response = base.transmit(self, protocol, cmd);
            self.card.apply_lsi_configuration(base.configuration());
            self.base = Some(base);
            return response;
        }
        lsi::LogicalElements::transmit(self, 0, cmd)
    }
}

impl lsi::LogicalElements for Host {
    fn basic_response_pending(&self, port: u8) -> bool {
        self.card.current_port() == port && self.card.basic_t0_response_pending()
    }

    fn interrupt_t0(&mut self, port: u8) -> vesta_card::Result<()> {
        self.card.select_port(port)?;
        self.card_transaction(|card, backend| card.interrupt_t0_with(backend))
            .map_err(|error| {
                eprintln!("card storage error after interrupted Java send: {error}");
                self.failed = true;
                vesta_card::Sw(0x6581)
            })
    }

    fn reset(&mut self, port: u8) -> vesta_card::Result<Vec<u8>> {
        self.reset_interface(Some(port)).map_err(|e| {
            eprintln!("logical reset failed: {e}");
            self.failed = true;
            vesta_card::Sw(0x6581)
        })
    }

    fn transmit(&mut self, port: u8, cmd: &[u8]) -> Vec<u8> {
        if let Err(sw) = self.card.select_port(port) {
            return sw.0.to_be_bytes().to_vec();
        }
        let failure_status = self.card.storage_failure_status(cmd);
        match self.exchange(cmd) {
            Ok(data) => data,
            Err(e) => {
                eprintln!("card storage error: {e}");
                self.failed = true;
                failure_status.0.to_be_bytes().to_vec()
            }
        }
    }
}
