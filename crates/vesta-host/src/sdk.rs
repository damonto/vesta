use crate::{runtime::Host, Error, OpenOptions};
use std::{fmt, path::Path};
use vesta_ccid::T0Transport;

/// Contact protocol used for one physical activation.
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
pub enum Protocol {
    T0,
    #[default]
    T1,
}

impl From<Protocol> for vesta_ccid::Protocol {
    fn from(protocol: Protocol) -> Self {
        match protocol {
            Protocol::T0 => Self::T0,
            Protocol::T1 => Self::T1 {
                ifsc: 32,
                ifsd: 254,
                nad: 0,
            },
        }
    }
}

/// One complete response APDU, including SW1 and SW2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApduResponse(Vec<u8>);

impl ApduResponse {
    /// The complete response including its two-byte status word.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Response payload before SW1 and SW2.
    pub fn data(&self) -> &[u8] {
        &self.0[..self.0.len() - 2]
    }

    /// The big-endian SW1/SW2 pair, for example `0x9000`.
    pub fn status_word(&self) -> u16 {
        u16::from_be_bytes(
            *self
                .0
                .last_chunk()
                .expect("response contains a status word"),
        )
    }

    /// Take ownership of the complete response without copying it.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Errors from the host. Card status words are available on [`ApduResponse`].
#[derive(Debug)]
#[non_exhaustive]
pub enum HostError {
    Configuration(Error),
    Create(Error),
    Open(Error),
    /// Execution or reset failed. Drop the card and reopen its committed database.
    Runtime(Error),
    /// The command committed, then completing delivery of this response failed.
    AfterResponse {
        response: ApduResponse,
        source: Error,
    },
    /// A previous host failure invalidated this open card.
    RequiresReopen,
}

impl HostError {
    pub(crate) fn configuration(source: impl Into<Error>) -> Self {
        Self::Configuration(source.into())
    }
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(error)
            | Self::Create(error)
            | Self::Open(error)
            | Self::Runtime(error) => error.fmt(f),
            Self::AfterResponse { source, .. } => write!(
                f,
                "command committed but response completion failed: {source}"
            ),
            Self::RequiresReopen => f.write_str("card runtime failed; reopen the database"),
        }
    }
}

impl std::error::Error for HostError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Configuration(error)
            | Self::Create(error)
            | Self::Open(error)
            | Self::Runtime(error)
            | Self::AfterResponse { source: error, .. } => Some(error.as_ref()),
            Self::RequiresReopen => None,
        }
    }
}

/// An exclusively opened card database. Each [`Session`] borrows its card.
pub struct Card {
    pub(crate) host: Host,
}

impl Card {
    /// Recover the installed profiles and committed state of an existing database.
    pub fn open(path: impl AsRef<Path>, options: OpenOptions) -> Result<Self, HostError> {
        let host = Host::open_configured(path.as_ref(), options.identity, crate::RSP_V3)
            .map_err(HostError::Open)?;
        Ok(Self { host })
    }

    /// Apply power and select the protocol for subsequent complete command APDUs.
    pub fn power_on(&mut self, protocol: Protocol) -> Result<Session<'_>, HostError> {
        let atr = activate(&mut self.host, protocol)?;
        Ok(Session {
            host: &mut self.host,
            protocol,
            atr,
            t0: T0Transport::default(),
        })
    }
}

fn activate(host: &mut Host, protocol: Protocol) -> Result<Vec<u8>, HostError> {
    let atr = host.activate()?;
    host.set_contact_protocol(protocol.into());
    Ok(atr)
}

/// One powered physical interface, including its logical channels and T=0 transport state.
/// Dropping the session powers off the interface and releases the borrow of its card.
pub struct Session<'card> {
    host: &'card mut Host,
    protocol: Protocol,
    atr: Vec<u8>,
    t0: T0Transport,
}

impl Session<'_> {
    /// The physical ATR from the most recent activation or warm reset.
    pub fn atr(&self) -> &[u8] {
        &self.atr
    }

    /// Warm reset the physical interface, then restore this session's selected protocol.
    pub fn reset(&mut self) -> Result<(), HostError> {
        self.atr = activate(self.host, self.protocol)?;
        self.t0 = Default::default();
        Ok(())
    }

    /// Exchange one complete command APDU and acknowledge the resulting response once.
    /// Inspect [`HostError::AfterResponse`] for a command that committed before a delivery failure.
    pub fn transmit(&mut self, command: &[u8]) -> Result<ApduResponse, HostError> {
        self.host.check_ready()?;
        let response = match self.protocol {
            Protocol::T0 => self
                .t0
                .try_transmit(command, |tpdu| self.host.command(tpdu)),
            Protocol::T1 => self.host.command(command),
        }
        .map_err(|(_, error)| error)?;
        if response.len() < 2 {
            return Err(self.host.fail("incomplete response APDU".into()));
        }
        let response = ApduResponse(response);
        match self.host.finish_response(response.as_bytes()) {
            Ok(()) => Ok(response),
            Err(source) => Err(HostError::AfterResponse { response, source }),
        }
    }

    /// End this activation and release the card for another power-on.
    pub fn power_off(self) {}
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        self.host.deactivate();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_commit_invalidates_the_card_until_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("card.redb");
        let mut config = crate::FactoryConfig::new("89049032123451234512345678901235").unwrap();
        config.certification_data = Some(("1.3.6.1.4.1.32473/Failure test".into(), String::new()));
        config.ports = crate::RSP_V3.then_some(crate::MepPorts {
            mode: crate::MepMode::B,
            total: 2,
        });
        crate::create_card(&path, &config).unwrap();
        for protocol in [Protocol::T0, Protocol::T1] {
            let mut card = Card::open(&path, OpenOptions::default()).unwrap();
            let mut session = card.power_on(protocol).unwrap();
            let command = if crate::RSP_V3 {
                let configure = [0x80, 0x7c, 4, 0, 9, 0x80, 1, 1, 0x90, 1, 3, 0x91, 1, 2, 0];
                assert_eq!(session.transmit(&configure).unwrap().status_word(), 0x9000);
                [0x80, 0x7c, 1, 1, 0] // Reset logical port one through MANAGE LSI.
            } else {
                [0, 0x70, 0, 0, 1]
            };
            session.host.db.fail_next_commit();
            assert!(matches!(
                session.transmit(&command),
                Err(HostError::Runtime(_))
            ));
            // A locally rejected T=0 APDU must also observe the failed state.
            assert!(matches!(
                session.transmit(&[0, 0, 0, 0, 0, 0, 0, 1]),
                Err(HostError::RequiresReopen)
            ));
            assert!(matches!(session.reset(), Err(HostError::RequiresReopen)));
            session.power_off();
            assert!(matches!(
                card.power_on(protocol),
                Err(HostError::RequiresReopen)
            ));
            drop(card);
            let mut reopened = Card::open(&path, OpenOptions::default()).unwrap();
            let mut session = reopened.power_on(protocol).unwrap();
            assert_eq!(
                session.transmit(&[0, 0x70, 0, 0, 1]).unwrap().as_bytes(),
                [1, 0x90, 0]
            );
        }
    }
}
