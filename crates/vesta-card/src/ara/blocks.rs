//! Access rule transfers across personalization sessions (SEAC Table 6-13).
use super::*;

/// SEAC Table 6-13 offsets count bytes of the complete FF40 response.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Block {
    offset: usize,
    length: usize,
}

impl Block {
    pub(super) fn strip(input: &mut &[u8]) -> Result<Option<Self>> {
        if input.first() != Some(&0xe7) {
            return Ok(None);
        }
        let (_, bytes) = wire::take(input)?;
        let &[hi, lo, length] = bytes else {
            return Err(Sw::DATA);
        };
        Ok(Some(Self {
            offset: usize::from(u16::from_be_bytes([hi, lo])),
            length: length.into(),
        }))
    }

    // P1 may leave a GP personalization session open after a complete E7
    // block. F0 then declares the whole rule while E7 delimits this fragment.
    pub(super) fn complete(input: &[u8], read: bool) -> bool {
        let mut body = input;
        match Self::strip(&mut body) {
            Ok(Some(block)) if !read => {
                if block.offset == 0
                    && (wire::read_tag(&mut body) != Ok(Some(0xf0))
                        || wire::take_length(&mut body).is_err())
                {
                    return false;
                }
                body.len() == block.length
            }
            Ok(_) => wire::single(body).is_ok(),
            Err(_) => false,
        }
    }

    fn end(self) -> usize {
        self.offset + self.length
    }
}

/// Kept on the authenticated channel across successive personalization sessions.
#[derive(Default)]
pub(crate) enum Blocks {
    #[default]
    Idle,
    Reading {
        response: Vec<u8>,
        previous: (usize, usize),
    },
    Writing {
        data: Vec<u8>,
        total: usize,
        previous: (usize, usize),
    },
    Written {
        previous: (usize, usize),
        payload: Vec<u8>,
        status: u16,
    },
    Stale,
}

impl Blocks {
    pub(super) fn invalidate(&mut self) {
        *self = match self {
            Self::Reading { .. } | Self::Stale => Self::Stale,
            _ => Self::Idle,
        };
    }

    pub(super) fn read(&mut self, block: Block, initial: Option<Vec<u8>>) -> Result<Vec<u8>> {
        if let Some(response) = initial {
            if block.offset != 0 {
                return Err(Sw::DATA);
            }
            *self = Self::Reading {
                response,
                previous: (0, 0),
            };
        }
        let Self::Reading { response, previous } = self else {
            return Err(if matches!(self, Self::Stale) {
                Sw(0x6984)
            } else {
                Sw::CONDITIONS
            });
        };
        let interval = (block.offset, block.end());
        if (interval != *previous && block.offset != previous.1) || block.offset > response.len() {
            return Err(Sw::DATA);
        }
        *previous = interval;
        Ok(response[block.offset..block.end().min(response.len())].to_vec())
    }
}

pub(super) enum Write {
    Pending(u16),
    Commit(Vec<u8>),
}

impl Blocks {
    pub(super) fn write(&mut self, block: Block, body: &[u8]) -> Result<Write> {
        let interval = (block.offset, block.end());
        if let Self::Written {
            previous,
            payload,
            status,
        } = self
        {
            if *previous == interval && payload == body {
                return Ok(Write::Pending(*status));
            }
        }
        let mut payload = body;
        if block.offset == 0 {
            if wire::read_tag(&mut payload)? != Some(0xf0) {
                return Err(Sw::CONDITIONS);
            }
            let total = wire::take_length(&mut payload)?;
            if total == 0
                || total > MAX_SEGMENT
                || block.length > total
                || payload.len() != block.length
            {
                return Err(Sw::DATA);
            }
            if let Self::Writing {
                data,
                total: expected,
                previous,
            } = self
            {
                if *previous != interval || total != *expected || data.as_slice() != payload {
                    return Err(Sw::DATA);
                }
            } else {
                *self = Self::Writing {
                    data: Vec::new(),
                    total,
                    previous: interval,
                };
            }
        }
        let Self::Writing {
            data,
            total,
            previous,
        } = self
        else {
            return Err(Sw::DATA);
        };
        if payload.len() != block.length || block.end() > *total {
            return Err(Sw::DATA);
        }
        if block.offset == data.len() {
            data.extend_from_slice(payload);
        } else if interval != *previous || data.get(block.offset..block.end()) != Some(payload) {
            return Err(Sw::DATA);
        }
        *previous = interval;
        Ok(if data.len() == *total {
            Write::Commit(tlv(0xf0, data))
        } else {
            Write::Pending(0x9000)
        })
    }

    pub(super) fn committed(block: Block, body: &[u8], status: u16) -> Self {
        Self::Written {
            previous: (block.offset, block.end()),
            payload: body.into(),
            status,
        }
    }
}
