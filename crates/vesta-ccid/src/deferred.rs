//! Schedule card operations while the reader continues servicing USB requests.
use crate::{atr, descriptors, Reader, ReaderCard, T0Transport, VoltageSupport};
use std::time::Duration;

/// A card endpoint that queues potentially blocking operations on its worker.
pub trait DeferredCard: ReaderCard {
    fn start_activation(&mut self, voltages: VoltageSupport);
    /// A T=0 transfer carries its continuation state. T=1 passes the APDU directly.
    fn start_transfer(&mut self, command: &[u8], t0: Option<T0Transport>);
}

/// The ATR and negotiated slot state, or a CCID activation error, from the worker.
pub struct ActivationResult(atr::ActivationResult);

impl ActivationResult {
    pub fn reset(card: &mut impl ReaderCard, voltages: VoltageSupport) -> Self {
        Self(atr::Activation::reset(card, voltages))
    }
}

impl<C: DeferredCard> Reader<C> {
    /// Return a CCID reply header and schedule any activation or APDU on the endpoint.
    /// Complete a scheduled operation before delivering its final DataBlock.
    pub fn exchange_deferred(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        self.exchange_with(
            frame,
            |reader, voltages| {
                reader.card.start_activation(voltages);
                None
            },
            |reader, command| {
                reader.clock_status = 0;
                let t0 = (reader.protocol == 0).then_some(reader.t0_classes);
                reader.t0_classes.clear_pending_warning();
                reader.card.start_transfer(command, t0);
                Ok(Vec::new())
            },
        )
    }

    /// Apply the worker's activation result for the pending command.
    pub fn complete_activation(&mut self, result: ActivationResult) -> Result<Vec<u8>, u8> {
        self.finish_activation(result.0)
    }

    /// Restore T=0 continuation state and validate a completed response APDU.
    pub fn complete_transfer(
        &mut self,
        t0: Option<T0Transport>,
        response: Vec<u8>,
    ) -> Result<Vec<u8>, u8> {
        if let Some(t0) = t0 {
            self.t0_classes = t0;
        }
        self.validate_response(response)
    }
}

impl<C: ReaderCard> Reader<C> {
    /// Half the active protocol's waiting time, capped at one second.
    pub fn time_extension_interval(&self) -> Option<Duration> {
        let activation = self.activation.as_ref()?;
        let factor = if self.protocol == 0 {
            // TS 102 221 §7.2.2.1. WWT depends on Fi and WI, independently of Di.
            let fi = if self.parameters[0] >> 4 == 9 {
                512
            } else {
                372
            };
            let wi = match self.parameters[3] {
                0 => activation.parameters(0)[3],
                host => host,
            };
            fi * u64::from(wi)
        } else {
            // Omitting the eleven additional ETUs in BWT schedules the extension early.
            372 << (self.parameters[3] >> 4)
        };
        Some(Duration::from_micros(
            (960 * factor * 1000 / u64::from(descriptors::CLOCK) / 2).min(1_000_000),
        ))
    }
}
