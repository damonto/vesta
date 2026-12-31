//! Physical activation, logical interface routing and response delivery.
use super::Host;
use crate::{Error, HostError};
use vesta_card::{
    lsi::{self, LogicalElements},
    ApduTransport, Sw,
};

/// Keep protocol status words and failed host operations distinct through MANAGE LSI.
pub(crate) enum ElementError {
    Status(Sw),
    Host { status: Sw, cause: Error },
}

impl From<Sw> for ElementError {
    fn from(status: Sw) -> Self {
        Self::Status(status)
    }
}

impl Host {
    pub(crate) fn check_ready(&self) -> Result<(), HostError> {
        if self.failed {
            Err(HostError::RequiresReopen)
        } else {
            Ok(())
        }
    }

    pub(crate) fn activate(&mut self) -> Result<Vec<u8>, HostError> {
        self.check_ready()?;
        self.session = Default::default();
        if let Some(base) = &mut self.base {
            base.restart();
            self.card.apply_lsi_configuration(None);
        }
        self.reset_interface(None).map_err(|error| self.fail(error))
    }

    pub(crate) fn deactivate(&mut self) {
        self.card.power_off();
        self.session = Default::default();
    }

    pub(crate) fn set_contact_protocol(&mut self, protocol: vesta_ccid::Protocol) {
        self.card.set_transport(match protocol {
            vesta_ccid::Protocol::T0 => ApduTransport::T0,
            vesta_ccid::Protocol::T1 { ifsc, ifsd, nad } => ApduTransport::T1 { ifsc, ifsd, nad },
        });
    }

    pub(crate) fn command(&mut self, raw: &[u8]) -> Result<Vec<u8>, (Sw, HostError)> {
        self.check_ready().map_err(|error| (Sw(0x6581), error))?;
        let result = if let Some(mut base) = self.base.take() {
            let result = base.transmit(self, self.card.transport(), raw);
            self.card.apply_lsi_configuration(base.configuration());
            self.base = Some(base);
            result
        } else {
            LogicalElements::transmit(self, 0, raw)
        };
        match result {
            Ok(data) => Ok(data),
            Err(ElementError::Status(sw)) => Ok(sw.0.to_be_bytes().to_vec()),
            Err(ElementError::Host { status, cause }) => Err((status, self.fail(cause))),
        }
    }

    pub(crate) fn finish_response(&mut self, response: &[u8]) -> Result<(), Error> {
        if !self.failed && self.card.direct_receipt_delivered(response) {
            self.card_transaction(|card, backend| card.finish_direct_receipt(backend))
                .inspect_err(|_| self.failed = true)?;
        }
        Ok(())
    }

    pub(crate) fn fail(&mut self, error: Error) -> HostError {
        self.failed = true;
        HostError::Runtime(error)
    }
}

#[cfg(any(test, feature = "cli-support"))]
impl vesta_ccid::ReaderCard for Host {
    fn voltage_support(&self) -> vesta_ccid::VoltageSupport {
        const { vesta_ccid::VoltageSupport::from_bits(vesta_card::VOLTAGE_CLASSES).unwrap() }
    }

    fn set_protocol(&mut self, protocol: vesta_ccid::Protocol) {
        self.set_contact_protocol(protocol);
    }

    fn power_on(&mut self) -> Vec<u8> {
        self.activate().unwrap_or_else(|error| {
            log::error!("card reset failed: {error}");
            vec![]
        })
    }

    fn power_off(&mut self) {
        self.deactivate();
    }

    fn response_abandoned(&mut self) {
        self.card.interrupt_direct_receipt();
    }

    fn response_delivered(&mut self, response: &[u8]) {
        if let Err(error) = self.finish_response(response) {
            log::error!("card storage error after OTA receipt delivery: {error}");
        }
    }

    fn transmit(&mut self, raw: &[u8]) -> Vec<u8> {
        self.command(raw).unwrap_or_else(|(status, error)| {
            log::error!("card storage error: {error}");
            status.0.to_be_bytes().to_vec()
        })
    }
}

impl lsi::LogicalElements for Host {
    type Error = ElementError;

    fn basic_response_pending(&self, port: u8) -> bool {
        self.card.current_port() == port && self.card.basic_t0_response_pending()
    }

    fn interrupt_t0(&mut self, port: u8) -> Result<(), ElementError> {
        self.card.select_port(port)?;
        self.card_transaction(|card, backend| card.interrupt_t0_with(backend))
            .map_err(|cause| ElementError::Host {
                status: Sw(0x6581),
                cause,
            })
    }

    fn reset(&mut self, port: u8) -> Result<Vec<u8>, ElementError> {
        self.reset_interface(Some(port))
            .map_err(|cause| ElementError::Host {
                status: Sw(0x6581),
                cause,
            })
    }

    fn transmit(&mut self, port: u8, cmd: &[u8]) -> Result<Vec<u8>, ElementError> {
        self.card.select_port(port)?;
        let status = self.card.storage_failure_status(cmd);
        self.exchange(cmd)
            .map_err(|cause| ElementError::Host { status, cause })
    }
}
