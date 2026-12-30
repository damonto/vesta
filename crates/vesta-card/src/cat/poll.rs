//! System POLL INTERVAL and POLLING OFF (TS 102 223 §§6.4.6, 6.4.14).
use super::{command_performed, take, Result, Sw};
use alloc::{vec, vec::Vec};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PollCommand {
    Interval([u8; 2]),
    Off,
}

pub(super) fn duration_seconds(value: &[u8]) -> Result<u16> {
    let tenths = vesta_profile::apdu::poll_duration_tenths(value).ok_or(Sw::DATA)?;
    Ok(tenths.div_ceil(10) as u16)
}

impl PollCommand {
    fn duration(seconds: u16) -> [u8; 2] {
        // The requested interval is a maximum. Round down to whole minutes
        // when seconds no longer fit in the one-byte Duration value.
        if seconds <= 255 {
            [1, seconds as u8]
        } else {
            [0, (seconds / 60) as u8]
        }
    }

    fn kind(self) -> u8 {
        match self {
            Self::Interval(_) => 3,
            Self::Off => 4,
        }
    }

    pub(super) fn length(self) -> usize {
        match self {
            Self::Interval(_) => 15,
            Self::Off => 11,
        }
    }

    pub(super) fn encode(self) -> Vec<u8> {
        let mut cmd = vec![
            0xd0,
            (self.length() - 2) as u8,
            0x81,
            3,
            1,
            self.kind(),
            0,
            0x82,
            2,
            0x81,
            0x82,
        ];
        if let Self::Interval(duration) = self {
            cmd.extend([0x84, 2]);
            cmd.extend(duration);
        }
        cmd
    }
}

#[derive(Default, PartialEq, Eq)]
pub(crate) struct Polling {
    pub(crate) active_seconds: Option<u16>,
    attempted: Option<PollCommand>,
}

impl Polling {
    pub(crate) fn checkpoint(&self) -> Vec<u8> {
        let mut bytes = self.active_seconds.unwrap_or(0).to_be_bytes().to_vec();
        if let Some(attempt) = self.attempted {
            bytes.push(attempt.kind());
            if let PollCommand::Interval(duration) = attempt {
                bytes.extend(duration);
            }
        }
        bytes
    }

    pub(crate) fn from_checkpoint(bytes: &[u8]) -> Result<Self> {
        let (seconds, attempt) = bytes.split_first_chunk::<2>().ok_or(Sw::DATA)?;
        let active_seconds = match u16::from_be_bytes(*seconds) {
            0 => None,
            n @ 1..=15300 => Some(n),
            _ => return Err(Sw::DATA),
        };
        let attempted = match attempt {
            [] => None,
            [4] => Some(PollCommand::Off),
            &[3, unit @ 0..=1, count @ 1..=255] => Some(PollCommand::Interval([unit, count])),
            _ => return Err(Sw::DATA),
        };
        Ok(Self {
            active_seconds,
            attempted,
        })
    }

    pub(super) fn next_command(
        &mut self,
        request: Option<u16>,
        profile: &[u8],
    ) -> Option<PollCommand> {
        let capabilities = profile.get(2).copied().unwrap_or(0);
        let next = match request {
            Some(seconds) if capabilities & 0x20 != 0 => {
                Some(PollCommand::Interval(PollCommand::duration(seconds)))
            }
            None if self.active_seconds.is_some() && capabilities & 0x40 != 0 => {
                Some(PollCommand::Off)
            }
            _ => None,
        };
        if self.attempted == next {
            return None;
        }
        self.attempted = next;
        next
    }

    // TS 102 223 §7.5.22. A terminal may poll faster than the shortest
    // maximum requested by the applets.
    pub(super) fn negotiate(&mut self, seconds: u16, maximum: Option<u16>) -> Result<Vec<u8>> {
        // TS 102 241 §6.7.1.4. This response already negotiates the new
        // request. Do not issue a duplicate proactive command afterwards.
        self.attempted = Some(maximum.map_or(PollCommand::Off, |limit| {
            PollCommand::Interval(PollCommand::duration(limit))
        }));
        let Some(maximum) = maximum.filter(|&limit| limit < seconds) else {
            self.active_seconds = Some(seconds);
            return Ok(Vec::new());
        };
        let duration = PollCommand::duration(maximum);
        self.active_seconds = Some(duration_seconds(&duration)?);
        Ok(vec![0x91, 1, 2, 0x84, 2, duration[0], duration[1]])
    }

    pub(super) fn respond(&mut self, command: PollCommand, mut data: &[u8]) -> Result<()> {
        if !command_performed(data, command.kind(), 0)? {
            return Ok(());
        }
        if command == PollCommand::Off {
            self.active_seconds = None;
            return Ok(());
        }
        while let Some((tag, _, value)) = take(&mut data)? {
            if tag != 4 {
                continue;
            }
            self.active_seconds = Some(duration_seconds(value)?);
            return Ok(());
        }
        Err(Sw::DATA)
    }
}
