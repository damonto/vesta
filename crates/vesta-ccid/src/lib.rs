//! Single-slot USB CCID reader and contact-protocol transport.
mod atr;
pub mod deferred;
mod delivery;
pub mod descriptors;
mod pin;
mod t0;
mod voltage;

pub use delivery::PendingResponse;
pub use pin::ReaderPin;
use std::sync::Arc;
pub use t0::T0Transport;
pub use voltage::{Voltage, VoltageSupport};

/// Active contact protocol. T=1 sizes count information bytes in one block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    T0,
    T1 { ifsc: u8, ifsd: u8, nad: u8 },
}

/// Card-side interface. Calling power_on on an active slot resets the card.
pub trait ReaderCard {
    /// Voltages the slot can supply, sampled when the reader is created.
    /// An integrated reader can restrict these to the classes its fixed card accepts.
    fn voltage_support(&self) -> VoltageSupport {
        VoltageSupport::ALL
    }
    fn power_on(&mut self) -> Vec<u8>;
    /// Voltage-sensitive cards can return an empty ATR when the supply is too low.
    fn power_on_at(&mut self, _voltage: Voltage) -> Vec<u8> {
        self.power_on()
    }
    fn power_off(&mut self);
    /// Called after successful activation, parameter negotiation or parameter reset.
    fn set_protocol(&mut self, _protocol: Protocol) {}
    fn transmit(&mut self, apdu: &[u8]) -> Vec<u8>;
    /// The transport has completed delivery of the response APDU.
    fn response_delivered(&mut self, _response: &[u8]) {}
    /// The transport discarded an unfinished response while the slot stayed powered.
    fn response_abandoned(&mut self) {}
}

// Extended case 4 APDU: header + 3-byte Lc + 65535 data bytes + 2-byte Le.
pub(crate) const MAX_DATA: usize = 65544;
const MAX_RESPONSE: usize = 65536 + 2;
/// Largest complete CCID message advertised by this reader.
pub const MAX_FRAME: usize = 10 + MAX_DATA;

pub struct Reader<C> {
    card: C,
    voltage_support: VoltageSupport,
    activation: Option<atr::Activation>,
    abort: Option<u8>,
    // Bulk-OUT and control requests can reach the reader in either order.
    deferred_abort: Option<[u8; 10]>,
    command_chain: Option<(u8, Vec<u8>)>,
    pin: Option<Arc<ReaderPin>>,
    t0_classes: T0Transport,
    clock_status: u8,
    protocol: u8,
    parameters: Vec<u8>,
}

impl<C: ReaderCard> Reader<C> {
    pub fn new(card: C) -> Self {
        let voltage_support = card.voltage_support();
        Self::with_capabilities(card, voltage_support, None)
    }

    /// Configure the slot from the physical card's voltage and reader PIN capabilities.
    pub fn with_capabilities(
        card: C,
        voltage_support: VoltageSupport,
        pin: Option<Arc<ReaderPin>>,
    ) -> Self {
        Self {
            card,
            voltage_support,
            activation: None,
            abort: None,
            deferred_abort: None,
            command_chain: None,
            pin,
            t0_classes: Default::default(),
            clock_status: 1,
            protocol: 0,
            parameters: Vec::new(),
        }
    }

    /// Access the card endpoint, including its response delivery callbacks.
    pub fn card_mut(&mut self) -> &mut C {
        &mut self.card
    }

    /// Read a USB descriptor with this slot's voltage and PIN capabilities.
    pub fn descriptor(&self, kind: u8, index: u8, language: u16) -> Option<Vec<u8>> {
        descriptors::descriptor(
            kind,
            index,
            language,
            self.voltage_support,
            self.pin.is_some(),
        )
    }

    pub fn is_active(&self) -> bool {
        self.activation.is_some()
    }

    /// The control ABORT arrived ahead of the matching bulk ABORT.
    pub fn abort_requested(&self) -> bool {
        self.abort.is_some()
    }

    /// A bulk ABORT is waiting for its control request.
    pub fn awaiting_abort_control(&self) -> bool {
        self.deferred_abort.is_some()
    }

    /// Power off an interrupted activation, including one still running on the card.
    pub fn cancel_activation(&mut self) {
        if !self.is_active() {
            self.card.power_off();
        }
        self.power_off();
    }

    /// Retire an APDU that will never be delivered and discard its T=0 continuation.
    pub fn abandon_response(&mut self) {
        self.t0_classes.clear_pending_warning();
        self.card.response_abandoned();
    }

    /// Remove transient state when USB disconnects or is deconfigured.
    pub fn disconnect(&mut self) {
        self.power_off();
        self.reset_exchange();
    }

    fn power_off(&mut self) {
        if self.activation.take().is_some() {
            self.card.power_off();
        }
        self.clock_status = 1;
        self.t0_classes = Default::default();
    }

    /// Retire pending CCID command and abort state on an interface reset.
    pub fn reset_exchange(&mut self) {
        self.abort = None;
        self.deferred_abort = None;
        self.command_chain = None;
        self.t0_classes.clear_pending_warning();
    }

    fn set_parameters(&mut self, protocol: u8, parameters: Vec<u8>) {
        log::debug!("CCID negotiate protocol=T{protocol} parameters={parameters:02X?}");
        self.clock_status = 0;
        if self.protocol != protocol {
            self.t0_classes.clear_pending_warning();
        }
        self.protocol = protocol;
        let active = if protocol == 0 {
            Protocol::T0
        } else {
            // Automatic IFSD exchange (dwFeatures bit 10) occurs before the
            // first T=1 APDU. IFSC and NAD come from the active ICC parameters.
            Protocol::T1 {
                ifsc: parameters[5],
                ifsd: descriptors::MAX_IFSD,
                nad: parameters[6],
            }
        };
        self.parameters = parameters;
        self.card.set_protocol(active);
    }

    fn transmit(&mut self, command: &[u8]) -> Result<Vec<u8>, u8> {
        self.clock_status = 0;
        let response = if self.protocol == 0 {
            self.t0_classes.transmit(&mut self.card, command)
        } else {
            self.card.transmit(command)
        };
        self.validate_response(response)
    }

    fn validate_response(&mut self, response: Vec<u8>) -> Result<Vec<u8>, u8> {
        // CCID §6.2.1. A completed response APDU includes both status bytes.
        let error = match response.len() {
            0 | 1 => 0xfe, // ICC_MUTE: ICC stopped before the status trailer
            2..=MAX_RESPONSE => return Ok(response),
            _ => 0xfc, // XFR_OVERRUN
        };
        self.card.response_abandoned();
        Err(error)
    }

    // CCID 1.1 §§6.1.4 and 6.2.1. Every legal response APDU fits in
    // one of this device's advertised messages.
    fn transfer(
        &mut self,
        operation: u8,
        level: u16,
        data: &[u8],
        transmit: impl FnOnce(&mut Self, &[u8]) -> Result<Vec<u8>, u8>,
    ) -> Result<(Vec<u8>, u8), u8> {
        let chain = self.command_chain.take();
        let result = match (level, chain) {
            (0, None) => transmit(self, data),
            (1, None) => {
                self.command_chain = Some((operation, data.to_vec()));
                return Ok((Vec::new(), 0x10));
            }
            (2 | 3, Some((previous, mut partial))) if previous == operation => {
                if partial.len() + data.len() > MAX_DATA {
                    return Err(1); // dwLength
                }
                partial.extend_from_slice(data);
                if level == 3 {
                    self.command_chain = Some((operation, partial));
                    return Ok((Vec::new(), 0x10));
                }
                transmit(self, &partial)
            }
            _ => return Err(8), // unexpected wLevelParameter
        };
        Ok((result?, 0))
    }

    /// Receive the control half of an ABORT for slot zero. The returned bulk-IN
    /// response, if any, completes an earlier bulk-OUT half.
    pub fn abort_request(&mut self, seq: u8) -> Option<Vec<u8>> {
        self.abort = Some(seq);
        let command = self.deferred_abort.take()?;
        self.exchange(&command)
    }

    /// Process one complete CCID bulk OUT message. An incomplete header cannot
    /// identify a slot/sequence. A bulk ABORT can also defer its response until
    /// the matching control request arrives.
    pub fn exchange(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        self.exchange_with(
            frame,
            |r, voltages| Some(atr::Activation::reset(&mut r.card, voltages)),
            Self::transmit,
        )
    }

    fn power_on(
        &mut self,
        power_select: u8,
        activate: impl FnOnce(&mut Self, VoltageSupport) -> Option<atr::ActivationResult>,
    ) -> Result<Vec<u8>, u8> {
        let active = self.activation.as_ref().map(|a| a.voltage);
        let Some(voltages) = self.voltage_support.select(power_select, active) else {
            // CCID table 6.1-2: a bPowerSelect error leaves the ICC inactive.
            self.disconnect();
            return Err(7);
        };
        self.command_chain = None;
        self.t0_classes.clear_pending_warning();
        match activate(self, voltages) {
            Some(result) => self.finish_activation(result),
            None => Ok(Vec::new()), // The USB worker completes the reserved DataBlock.
        }
    }

    fn finish_activation(&mut self, result: atr::ActivationResult) -> Result<Vec<u8>, u8> {
        match result {
            Ok((activation, atr)) => {
                self.set_parameters(
                    activation.protocol,
                    activation.parameters(activation.protocol).to_vec(),
                );
                self.activation = Some(activation);
                Ok(atr)
            }
            Err(error) => {
                self.card.power_off();
                self.activation = None;
                self.t0_classes = Default::default();
                self.clock_status = 1;
                Err(error)
            }
        }
    }

    fn exchange_with(
        &mut self,
        frame: &[u8],
        activate: impl FnOnce(&mut Self, VoltageSupport) -> Option<atr::ActivationResult>,
        transmit: impl FnOnce(&mut Self, &[u8]) -> Result<Vec<u8>, u8>,
    ) -> Option<Vec<u8>> {
        let h: &[u8; 10] = frame.get(..10)?.try_into().ok()?;
        let data = &frame[10..];
        log::debug!(
            "CCID request type=0x{:02X} slot={} seq={} frame={frame:02X?}",
            h[0],
            h[5],
            h[6]
        );
        let mut response = Vec::new();
        let ty = match h[0] {
            0x62 | 0x6f | 0x69 => 0x80, // DataBlock
            0x61 | 0x6c | 0x6d => 0x82, // Parameters
            0x6b => 0x83,               // Escape
            0x73 => 0x84,               // DataRateAndClockFrequency
            _ => 0x81,                  // SlotStatus
        };
        let mut param = 0;
        let len = u32::from_le_bytes(h[1..5].try_into().unwrap()) as usize;
        let expected_length = match h[0] {
            0x62 | 0x63 | 0x65 | 0x6a | 0x6c | 0x6d | 0x6e | 0x72 => Some(0),
            0x73 => Some(8),
            0x61 if h[7] == 0 => Some(5),
            0x61 if h[7] == 1 => Some(7),
            _ => None,
        };
        let bad_length =
            len != data.len() || len > MAX_DATA || expected_length.is_some_and(|n| n != len);
        let error = if h[5] == 0 && self.abort.is_some() && h[0] != 0x72 {
            Some(0xff) // CCID §5.3.1: fail commands until the matching bulk Abort.
        } else if bad_length {
            if h[0] == 0x61 && h[5] == 0 && self.activation.is_some() {
                response.extend_from_slice(&self.parameters);
            }
            Some(1) // dwLength
        } else if h[5] != 0 {
            Some(5) // bSlot
        } else if self.deferred_abort.is_some() {
            Some(0xe0) // CMD_SLOT_BUSY
        } else {
            match h[0] {
                0x62 => match self.power_on(h[7], activate) {
                    Ok(atr) => {
                        response = atr;
                        None
                    }
                    Err(error) => Some(error),
                },
                0x63 => {
                    self.disconnect();
                    None
                }
                0x65 => None,
                // CCID §6.1.10: the card is present but has no active protocol.
                0x6a if self.activation.is_none() => Some(0xf6),
                0x6a if h[7] & !3 != 0 => Some(7),
                0x6a => {
                    self.t0_classes.set(h[7], h[8], h[9]);
                    None
                }
                0x6e if self.activation.is_none() => Some(0xfe),
                0x6e => match h[7] {
                    0 => {
                        self.clock_status = 0;
                        None
                    }
                    1 if self.parameters[4] != 0 => {
                        // Choose low when the ICC accepts either level.
                        self.clock_status = if self.parameters[4] == 2 { 2 } else { 1 };
                        None
                    }
                    1 => Some(0), // ICC does not permit clock stop
                    _ => Some(7),
                },
                0x6b if h[7..10] == [0; 3] && data == [0] => {
                    response.extend_from_slice(env!("CARGO_PKG_VERSION").as_bytes());
                    None
                }
                0x69 if self.pin.is_none() => Some(0),
                0x69 | 0x6f if self.activation.is_none() => Some(0xfe),
                0x69 | 0x6f => match self.transfer(
                    h[0],
                    u16::from_le_bytes([h[8], h[9]]),
                    data,
                    |reader, bytes| {
                        if h[0] == 0x69 {
                            let command = reader.pin.as_ref().ok_or(0u8)?.verify(bytes)?;
                            transmit(reader, &command)
                        } else {
                            transmit(reader, bytes)
                        }
                    },
                ) {
                    Ok((bytes, chain_parameter)) => {
                        response = bytes;
                        param = chain_parameter;
                        None
                    }
                    Err(error) => Some(error),
                },
                0x61 | 0x6c | 0x6d if self.activation.is_none() => Some(0xfe),
                0x61 => {
                    let update = self.activation.as_ref()?.negotiate(h[7], data);
                    let error = match update {
                        Ok(params) => {
                            self.set_parameters(h[7], params);
                            None
                        }
                        Err(offset) => Some(offset),
                    };
                    // CCID §6.2.3: also return current settings on parameter errors.
                    response.extend_from_slice(&self.parameters);
                    error
                }
                0x6c | 0x6d => {
                    if h[0] == 0x6d {
                        let activation = self.activation.as_ref()?;
                        self.set_parameters(
                            activation.protocol,
                            activation.parameters(activation.protocol).to_vec(),
                        );
                    }
                    response.extend_from_slice(&self.parameters);
                    None
                }
                0x73 => {
                    // Automatic clock and rate selection follows SetParameters.
                    let rate = self.activation.as_ref().map_or(descriptors::RATES[0], |_| {
                        descriptors::data_rate(self.parameters[0]).expect("validated Fi/Di")
                    });
                    response.extend_from_slice(&descriptors::CLOCK.to_le_bytes());
                    response.extend_from_slice(&rate.to_le_bytes());
                    None
                }
                0x72 => {
                    if self.abort.is_none() {
                        self.deferred_abort = Some(*h);
                        return None;
                    } else if self.abort == Some(h[6]) {
                        self.abort = None;
                        self.command_chain = None;
                        None
                    } else {
                        Some(0xff)
                    }
                }
                _ => Some(0), // unsupported command
            }
        };
        let icc_status = if h[5] != 0 {
            2
        } else if self.activation.is_some() {
            0
        } else {
            1
        };
        if ty == 0x81 {
            param = self.clock_status;
        }
        let status = icc_status | if error.is_some() { 0x40 } else { 0 };
        if ty == 0x82 {
            param = self.protocol;
        }
        let mut out = vec![ty];
        out.extend_from_slice(&(response.len() as u32).to_le_bytes());
        out.extend_from_slice(&[h[5], h[6], status, error.unwrap_or(0), param]);
        out.extend_from_slice(&response);
        Some(out)
    }
}

#[cfg(test)]
mod tests;
