//! TS 31.111 §§6.6.40 and 7.10, terminal class n.
use super::{proactive, take, wire, Card, Result, Sw, SystemCommand};
use alloc::vec::Vec;
use vesta_profile::geolocation::{LocationError, LocationReport};

#[derive(Debug, Eq, PartialEq)]
pub enum GeographicalLocationResult {
    /// The terminal could not perform the proactive command. Contains its general result.
    TerminalFailure(u8),
    NoFix,
    Gad(Vec<u8>),
    Nmea(Vec<u8>),
}

impl GeographicalLocationResult {
    pub fn information(&self) -> core::result::Result<LocationReport<'_>, LocationError> {
        match self {
            Self::TerminalFailure(0x20) => Err(LocationError::FunctionDisabled),
            Self::TerminalFailure(_) => Err(LocationError::UnableToProcessCommand),
            Self::NoFix => Ok(LocationReport::no_fix()),
            Self::Gad(data) => LocationReport::from_gad(data),
            Self::Nmea(data) => LocationReport::from_nmea(data),
        }
    }
}

pub(crate) struct LocationSession {
    listener: Option<vesta_profile::GeographicalLocationListener>,
    iccid: [u8; 10],
    /// None while waiting for ENVELOPE. Removed when the consumer takes the result.
    result: Option<GeographicalLocationResult>,
}

impl Card {
    /// Request a fresh position for the native application on the current profile.
    /// Supply the six TS 31.111 §8.94 parameters and optional alpha/icon TLV values.
    /// Drive FETCH, TERMINAL RESPONSE and ENVELOPE before consuming the result.
    pub fn request_geographical_location(
        &mut self,
        parameters: [u8; 6],
        alpha: Option<&[u8]>,
        icon: Option<[u8; 2]>,
    ) -> Result<()> {
        if !self.powered
            || self.port.terminated
            || self.proactive_pending()
            || self.port.location.is_some()
        {
            return Err(Sw::CONDITIONS);
        }
        if self
            .port
            .terminal_profile
            .get(29)
            .is_none_or(|v| v & 0x20 == 0)
        {
            return Err(Sw(0x6a81));
        }
        let iccid = self.active_profile().ok_or(Sw::CONDITIONS)?.wire_iccid();
        let [accuracy, vertical, velocity, gad, nmea, time] = parameters;
        if !matches!(accuracy, 0..=0x7f | 0x81)
            || vertical > 0x81
            || velocity > 15
            || gad > 0x7f
            || nmea > 15
            || !(2..=7).contains(&time)
            || icon.is_some_and(|[qualifier, record]| {
                qualifier > 1
                    || record == 0
                    || (qualifier == 1 && alpha.is_none_or(<[u8]>::is_empty))
            })
        {
            return Err(Sw::DATA);
        }
        if alpha.is_some_and(|v| v.len() > 235) {
            return Err(Sw::LENGTH);
        }
        let mut fields = alloc::vec![0x81, 3, 1, 0x16, 0, 0x82, 2, 0x81, 0x82];
        if let Some(value) = alpha {
            fields.extend(wire::tlv(0x85, value));
        }
        if let Some(value) = icon {
            fields.extend(wire::tlv(0x9e, &value));
        }
        fields.extend(wire::tlv(0xf6, &parameters));
        let command = wire::tlv(0xd0, &fields);
        if command.len() > 256 {
            return Err(Sw::LENGTH);
        }
        self.port.system_command = Some(SystemCommand::GeographicalLocation { iccid, command });
        Ok(())
    }

    pub(super) fn location_response(
        &mut self,
        iccid: [u8; 10],
        command: &[u8],
        data: &[u8],
    ) -> Result<()> {
        if self
            .active_profile()
            .is_none_or(|p| p.wire_iccid() != iccid)
        {
            return Err(Sw::CONDITIONS);
        }
        let code = proactive::terminal_result(command, data).map_err(|_| Sw::DATA)?;
        self.port.location = Some(LocationSession {
            listener: None,
            iccid,
            result: (code >= 0x10).then_some(GeographicalLocationResult::TerminalFailure(code)),
        });
        Ok(())
    }

    pub(super) fn register_location_listener(
        &mut self,
        listener: vesta_profile::GeographicalLocationListener,
    ) -> Result<()> {
        let iccid = self.active_profile().ok_or(Sw::CONDITIONS)?.wire_iccid();
        if self.port.location.is_some() {
            return Err(Sw::CONDITIONS);
        }
        self.port.location = Some(LocationSession {
            iccid,
            listener: Some(listener),
            result: None,
        });
        Ok(())
    }

    pub(super) fn receive_location_report(&mut self, mut fields: &[u8]) -> Result<Vec<u8>> {
        let profile = self.active_profile().ok_or(Sw::CONDITIONS)?;
        let iccid = profile.wire_iccid();
        if let Some(listener) = self
            .port
            .location
            .as_ref()
            .and_then(|state| state.listener.as_ref())
        {
            let app = profile
                .image
                .applets
                .iter()
                .find(|app| listener.belongs_to(app));
            // The terminal may retry after the owner finishes its other proactive exchange.
            if app.is_some_and(vesta_profile::Applet::toolkit_callback_suspended) {
                return Err(Sw(0x9300));
            }
        }
        let state = self
            .port
            .location
            .as_mut()
            .filter(|state| state.iccid == iccid && state.result.is_none())
            .ok_or(Sw::CONDITIONS)?;
        if !matches!(take(&mut fields)?, Some((2, _, [0x82, 0x81, ..]))) {
            return Err(Sw::DATA);
        }
        let [_, gad, nmea] = super::envelope_fields(fields, [2, 0x77, 0x78])?;
        let result = match (gad, nmea) {
            (Some(value), None) => {
                LocationReport::from_gad(value).map_err(|_| Sw::DATA)?;
                GeographicalLocationResult::Gad(value.into())
            }
            (None, Some(value)) => {
                LocationReport::from_nmea(value).map_err(|_| Sw::DATA)?;
                GeographicalLocationResult::Nmea(value.into())
            }
            (None, None) => GeographicalLocationResult::NoFix,
            (Some(_), Some(_)) => return Err(Sw::DATA),
        };
        if let Some(listener) = state.listener.take() {
            self.port.location = None;
            let report = result.information().map_err(|_| Sw::DATA)?;
            let channels = self.other_applet_channels(0);
            let available = !self.proactive_pending();
            let command = self.with_applet_security(
                0,
                &channels,
                &mut crate::Unsupported,
                |apps, session| {
                    // Deleting an applet also discards its outstanding listener.
                    let Some(app) = apps.iter().find(|app| listener.belongs_to(app)) else {
                        return Ok(None);
                    };
                    // TS 31.130 Annex A: exceptions escaping the listener are ignored.
                    Ok(app
                        .deliver_location_report(listener, report, available, session)
                        .ok()
                        .flatten()
                        .map(|command| (app.aid().to_vec(), command)))
                },
            )?;
            if let Some((owner, command)) = command {
                self.offer_location_callback_command(owner, command);
            }
        } else {
            state.result = Some(result);
        }
        Ok(Vec::new())
    }

    /// Consume the native client's response once, on the issuing port and profile.
    pub fn take_geographical_location_result(&mut self) -> Option<GeographicalLocationResult> {
        let iccid = self.active_profile()?.wire_iccid();
        let state = self.port.location.as_ref()?;
        if state.iccid != iccid || state.result.is_none() {
            return None;
        }
        self.port.location.take()?.result
    }
}
