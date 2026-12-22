//! Preferred User Zone List programming (C.S0065-C §§5.2.50–51, 9.4.2.4–5).
mod query;
mod records;
mod updates;

use super::{ProgrammingFiles, Result, Sw};
use alloc::{vec, vec::Vec};
pub(in crate::naa) use query::Pages;
pub(super) use query::Query;
use records::List;
pub(in crate::naa) use updates::Updates;

pub(super) const EF_PUZL: u16 = 0x6f53;
pub(super) const EF_MAXPUZL: u16 = 0x6f54;
type Decode<T> = core::result::Result<T, u8>;

#[derive(Clone, Copy)]
struct Limits {
    bytes: usize,
    count: usize,
}

impl Limits {
    fn max_zone(self) -> usize {
        // A list with one record still needs the 52-bit header.
        self.bytes.saturating_sub(7).min(0xfff)
    }

    fn fits(self, bytes: usize, count: usize) -> bool {
        bytes <= self.bytes && count <= self.count
    }
}

impl ProgrammingFiles<'_> {
    fn user_zones(&self, write: bool) -> Result<Option<(&[u8], Limits)>> {
        if self.image.entry(self.path, EF_PUZL).is_none() {
            return Ok(None);
        }
        let file = self.binary(EF_PUZL, write)?;
        let limits = if self.image.entry(self.path, EF_MAXPUZL).is_some() {
            let &[a, b, c, high, low] = self.binary(EF_MAXPUZL, false)? else {
                return Err(Sw::DATA);
            };
            Limits {
                bytes: (u32::from_be_bytes([0, a, b, c]) as usize).min(file.len()),
                count: usize::from(u16::from_be_bytes([high, low]) >> 4),
            }
        } else {
            // Both EFs are optional. The shortest revision-2 zone is seven octets.
            Limits {
                bytes: file.len().min(0xff_ffff),
                count: (file.len().saturating_sub(7) / 7).min(0xfff),
            }
        };
        if limits.bytes < 7 {
            return Err(Sw::DATA);
        }
        Ok(Some((file, limits)))
    }

    pub(super) fn query_zones(
        &self,
        pages: &mut Pages,
        query: Query,
        locked: bool,
    ) -> Result<Vec<u8>> {
        let block = query.block();
        if locked {
            return Ok(vec![block, 10, 0]);
        }
        if block > 3 {
            return Ok(vec![block, 7, 0]);
        }
        let Some((file, limits)) = self.user_zones(false)? else {
            return Ok(vec![block, 7, 0]);
        };
        let list = List::read(file, false).map_err(|_| Sw::DATA)?;
        if !limits.fits(list.size(), list.zones.len()) {
            return Err(Sw::DATA);
        }
        Ok(query.response(&list, limits, pages, self.origin))
    }

    pub(super) fn download_zone(
        &self,
        pending: &mut Updates,
        block: u8,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        if block > 4 {
            return Ok(vec![block, 7, 0]);
        }
        let Some((file, limits)) = self.user_zones(true)? else {
            return Ok(vec![block, 7, 0]);
        };
        let list = match List::read(file, block == 4 || pending.has_flags()) {
            Ok(list) => list,
            Err(code) => return Ok(vec![block, code, 0]),
        };
        Ok(pending.download(&list, limits, block, data))
    }

    pub(super) fn zone_write(&self, pending: &Updates) -> Result<Option<Vec<u8>>> {
        let Some((file, limits)) = self.user_zones(true)? else {
            return Ok(None);
        };
        Ok(pending.apply(file, limits).ok())
    }
}
