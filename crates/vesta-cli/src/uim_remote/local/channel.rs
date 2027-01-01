//! Virtual ISD-R channel and online RSP session.
use super::Status::{self, Busy, Invalid, Stale, Unsupported};
use super::{handoff::Mutation, isdr};
use vesta_card::der;
use vesta_host::{cli_support::ReaderBackend, Protocol};

pub(super) enum Reply {
    Data(Vec<u8>),
    Write(Mutation),
}

pub(super) struct Channel {
    pub(super) token: [u8; 16],
    active: Option<[u8; 10]>,
    segment: Vec<u8>,
    block: u8,
    pending: Vec<u8>,
    offset: usize,
    provisioning: bool,
}

impl Channel {
    pub(super) fn check_active(&self, reader: &mut impl ReaderBackend) -> Result<(), Status> {
        if self.active != isdr::active_iccid(reader, Protocol::T0)? {
            return Err(Stale);
        }
        Ok(())
    }

    pub(super) fn new(token: [u8; 16], active: Option<[u8; 10]>) -> Self {
        Self {
            token,
            active,
            segment: Vec::new(),
            block: 0,
            pending: Vec::new(),
            offset: 0,
            provisioning: false,
        }
    }

    pub(super) fn provisioning(&self) -> bool {
        self.provisioning
    }

    pub(super) fn abort(&mut self) {
        self.provisioning = false;
        self.segment.clear();
        self.pending.clear();
        self.offset = 0;
        self.block = 0;
    }

    fn page(&mut self, le: u8) -> Reply {
        let count = if le == 0 { 256 } else { le as usize };
        let end = (self.offset + count).min(self.pending.len());
        let mut data = self.pending[self.offset..end].to_vec();
        self.offset = end;
        let left = self.pending.len() - end;
        if left == 0 {
            self.pending = Vec::new();
            self.offset = 0;
            data.extend([0x90, 0]);
        } else {
            data.extend([0x61, left.min(256) as u8]);
        }
        Reply::Data(data)
    }

    pub(super) fn exchange(
        &mut self,
        reader: &mut impl ReaderBackend,
        apdu: &[u8],
        supported: bool,
        other_provisioning: bool,
    ) -> Result<Reply, Status> {
        if let [0x81, 0xc0, 0, 0, le] = apdu {
            if self.pending.is_empty() {
                return Err(Invalid);
            }
            return Ok(self.page(*le));
        }
        let [0x81, 0xe2, p1 @ (0x11 | 0x91), p2, lc, data @ .., le] = apdu else {
            return Err(Invalid);
        };
        if !self.pending.is_empty()
            || *lc == 0
            || data.len() != usize::from(*lc)
            || self.block != *p2
            || (self.block == u8::MAX && *p1 == 0x11)
        {
            self.segment.clear();
            self.block = 0;
            return Err(Invalid);
        }
        self.segment.extend(data);
        if *p1 == 0x11 {
            self.block += 1;
            return Ok(Reply::Data(vec![0x90, 0]));
        }
        self.block = 0;
        let request = std::mem::take(&mut self.segment);
        // Group headers and BPP segments are not necessarily complete TLVs.
        // Leave their length and ordering checks to the RSP decoder.
        let tag = der::header(&request).map_err(|_| Invalid)?.0;
        let provisioning = match tag {
            0xbf20 | 0xbf22 | 0xbf28 | 0xbf2b | 0xbf2d | 0xbf3c | 0xbf3e | 0xbf43 => false,
            _ if other_provisioning => return Err(Busy),
            0xbf30 => false,
            0xbf29 | 0xbf31..=0xbf33 => {
                if self.provisioning {
                    return Err(Busy);
                }
                self.check_active(reader)?;
                return Mutation::prepare(tag, &request, self.active).map(Reply::Write);
            }
            0xbf2e | 0xbf38 | 0xbf21 | 0xbf36 | 0xbf41 | 0xbf45 | 0xa0..=0xa3 | 0x86..=0x88 => {
                if !supported || (tag == 0xbf45 && !vesta_card::RSP_V3) {
                    return Err(Unsupported);
                }
                // Closing a logical channel does not reset the port. Only a
                // fresh challenge can replace a previous client's RSP state.
                if tag != 0xbf2e && !self.provisioning {
                    return Err(Stale);
                }
                true
            }
            _ => return Err(Unsupported),
        };
        self.check_active(reader)?;
        let mut reply = isdr::exchange(reader, Protocol::T0, &request)?;
        if provisioning {
            self.provisioning = retains_session(tag, &reply);
        }
        if !reply.ends_with(&[0x90, 0]) {
            return Ok(Reply::Data(reply));
        }
        reply.truncate(reply.len() - 2);
        self.pending = reply;
        Ok(self.page(*le))
    }
}

// Inspect only session boundaries. The card validates ES10 content and
// sequencing. An unsuccessful cancellation must not unlock a live download.
fn retains_session(tag: u16, reply: &[u8]) -> bool {
    let success = reply.strip_suffix(&[0x90, 0]);
    let body = success.and_then(|data| der::single(data, tag).ok());
    let accepted = body.is_some_and(|value| der::single(value, 0xa0).is_ok());
    match tag {
        0xbf2e => body.is_some_and(|value| der::single(value, 0x80).is_ok_and(|c| c.len() == 16)),
        0xbf38 | 0xbf21 => accepted,
        0xbf41 => !accepted,
        0xbf45 => false,
        // BPP delivery returns empty intermediate acknowledgements and
        // a signed installation result on success or failure.
        _ => success == Some(&[]),
    }
}
