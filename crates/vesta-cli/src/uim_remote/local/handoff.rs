//! Profile operations that require an exclusive T=1 session after withdrawal.
use super::isdr;
use super::Status::{self, Failed, Invalid, Stale};
use vesta_card::der;
use vesta_host::{cli_support::ReaderBackend, Protocol};

#[derive(Debug)]
pub(super) struct Mutation {
    switch: Option<Switch>,
    command: Vec<u8>,
    previous: Option<[u8; 10]>,
}

impl Mutation {
    /// Prepare a complete short STORE DATA command before withdrawing the card.
    pub(super) fn prepare(
        tag: u16,
        request: &[u8],
        previous: Option<[u8; 10]>,
    ) -> Result<Self, Status> {
        let value = der::single(request, tag).map_err(|_| Invalid)?;
        let switch = match tag {
            0xbf31 | 0xbf32 => Some(Switch::parse(tag as u8, value)?),
            _ => None,
        };
        if request.len() > u8::MAX as usize {
            return Err(Invalid);
        }
        Ok(Self {
            switch,
            command: request.to_vec(),
            previous,
        })
    }

    /// Called only after withdrawal was acknowledged and T=0 powered down.
    pub(super) fn execute(&self, reader: &mut impl ReaderBackend) -> Result<Vec<u8>, Status> {
        let result = if reader.power_on().is_empty() {
            Err(Failed)
        } else {
            reader.set_protocol(Protocol::T1.into());
            self.apply(reader)
        };
        reader.power_off();
        if reader.failed() {
            return Err(Failed);
        }
        result
    }

    fn apply(&self, reader: &mut impl ReaderBackend) -> Result<Vec<u8>, Status> {
        // Power-up can commit a pending switch. Recheck before mutating the card.
        if isdr::active_iccid(reader, Protocol::T1)? != self.previous {
            return Err(Stale);
        }
        let reply = isdr::exchange(reader, Protocol::T1, &self.command)?;
        if let Some(switch) = &self.switch {
            if reply == [0xbf, switch.tag, 3, 0x80, 1, 0, 0x90, 0] {
                // A successful write can already be durable. A failed readback
                // must never look like pre-execution contention to the caller.
                let current = isdr::active_iccid(reader, Protocol::T1).map_err(|_| Failed)?;
                switch.verify(current)?;
            }
        }
        Ok(reply)
    }
}

#[derive(Debug)]
struct Switch {
    tag: u8,
    target: [u8; 10],
}

impl Switch {
    fn parse(tag: u8, mut fields: &[u8]) -> Result<Self, Status> {
        let selector = der::next(&mut fields, 0xa0).map_err(|_| Invalid)?;
        if fields != [0x81, 1, 0] {
            return Err(Invalid);
        }
        let target = der::single(selector.value, 0x5a)
            .map_err(|_| Invalid)?
            .try_into()
            .map_err(|_| Invalid)?;
        Ok(Self { tag, target })
    }

    fn verify(&self, current: Option<[u8; 10]>) -> Result<(), Status> {
        // Disabling a test Profile can restore the preceding operational Profile.
        if (current == Some(self.target)) != (self.tag == 0x31) {
            return Err(Failed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disable_accepts_the_restored_operational_profile() {
        let test = [0x11; 10];
        let operational = [0x22; 10];
        let mut fields = [&[0xa0, 12, 0x5a, 10][..], &test, &[0x81, 1, 0]].concat();
        let disable = Switch::parse(0x32, &fields).unwrap();
        let enable = Switch::parse(0x31, &fields).unwrap();
        assert_eq!(disable.verify(Some(operational)), Ok(()));
        assert_eq!(disable.verify(None), Ok(()));
        assert_eq!(disable.verify(Some(test)), Err(Failed));
        assert_eq!(enable.verify(Some(test)), Ok(()));
        assert_eq!(enable.verify(Some(operational)), Err(Failed));
        *fields.last_mut().unwrap() = 0xff;
        assert!(matches!(Switch::parse(0x31, &fields), Err(Invalid)));
    }

    #[test]
    fn source_profile_changes_survive_each_power_cycle() {
        use crate::reader_tests::open_reader;
        use crate::uim_remote::tests::create_operational_card;
        use vesta_ccid::ReaderCard;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("source.redb");
        let iccid = create_operational_card(&path);
        let id = der::wrap(0x5a, &iccid);
        let switch = [der::wrap(0xa0, &id), der::wrap(0x81, &[0])].concat();
        let rename = [id.clone(), der::wrap(0x90, b"Source")].concat();
        let change = |tag: u16, fields: &[u8], previous| {
            let command = Mutation::prepare(tag, &der::wrap(tag, fields), previous).unwrap();
            command.execute(&mut open_reader(&path))
        };
        let nicknames = || {
            let mut reader = open_reader(&path);
            reader.power_on();
            reader.set_protocol(Protocol::T0.into());
            let reply = super::super::inspect(&mut reader, &[0xbf, 0x2d, 3, 0x5c, 1, 0x90]);
            reader.power_off();
            reply
        };
        let success = |tag| Ok(vec![0xbf, tag, 3, 0x80, 1, 0, 0x90, 0]);
        assert_eq!(change(0xbf31, &switch, None), success(0x31));
        assert_eq!(change(0xbf29, &rename, Some(iccid)), success(0x29));
        let entry = der::wrap(0xe3, &der::wrap(0x90, b"Source"));
        assert_eq!(nicknames(), der::wrap(0xbf2d, &der::wrap(0xa0, &entry)));
        assert_eq!(change(0xbf32, &switch, None), Err(Stale));
        assert_eq!(change(0xbf32, &switch, Some(iccid)), success(0x32));
        assert_eq!(change(0xbf33, &id, Some(iccid)), Err(Stale));
        assert_eq!(change(0xbf33, &id, None), success(0x33));
        assert_eq!(nicknames(), [0xbf, 0x2d, 2, 0xa0, 0]);
    }
}
