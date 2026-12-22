//! Record search for UICC and classic SIM file commands and their Java Card views.
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SearchError {
    InvalidMode,
    RecordNotFound,
    InvalidLayout,
}

/// TS 51.011 §9.2.7 and TS 43.019 SIMView.seek use record prefixes.
/// The current and returned indices are zero-based. An unset pointer starts
/// relative searches at the first or last record, according to direction.
pub fn gsm_seek(
    bytes: &[u8],
    size: usize,
    mode: u8,
    current: Option<usize>,
    pattern: &[u8],
) -> Option<usize> {
    if size == 0 || !bytes.len().is_multiple_of(size) || pattern.is_empty() {
        return None;
    }
    let records = bytes.chunks_exact(size);
    let count = records.len();
    let mut records = records.enumerate();
    let matches = |(_, record): &(_, &[u8])| record.starts_with(pattern);
    let (index, _) = match mode {
        0 => records.find(matches),
        1 => records.rfind(matches),
        2 => records
            .skip(current.map_or(0, |i| i.saturating_add(1)))
            .find(matches),
        3 => records.take(current.unwrap_or(count)).rfind(matches),
        _ => None,
    }?;
    Some(index)
}

pub struct SearchResult {
    pub records: Vec<u8>,
    /// The first match also sets the pointer when the caller requested no output.
    pub first: Option<u8>,
}

pub struct RecordSearch {
    direction: u8,
    offset: u8,
    after_byte: bool,
    number: u8,
}

impl RecordSearch {
    pub fn new(mode: u8, number: u8, indication: [u8; 2]) -> Result<Self, SearchError> {
        let (direction, offset, after_byte) = match (mode, indication) {
            (4 | 5, _) => (mode, 0, false),
            (6, [ind @ (4..=7 | 12..=15), offset]) => (ind & 7, offset, ind & 8 != 0),
            _ => return Err(SearchError::InvalidMode),
        };
        if direction >= 6 && number != 0 {
            return Err(SearchError::InvalidMode);
        }
        Ok(Self {
            direction,
            offset,
            after_byte,
            number,
        })
    }

    /// Record numbers, including the optional current pointer, are one-based.
    pub fn find(
        &self,
        bytes: &[u8],
        size: usize,
        current: Option<u8>,
        cyclic: bool,
        pattern: &[u8],
        limit: usize,
    ) -> Result<SearchResult, SearchError> {
        if size == 0 || !bytes.len().is_multiple_of(size) || bytes.len() / size > 254 {
            return Err(SearchError::InvalidLayout);
        }
        let count = (bytes.len() / size) as u8;
        if current.is_some_and(|n| n == 0 || n > count) {
            return Err(SearchError::RecordNotFound);
        }
        let start = match (self.direction, self.number, current) {
            (4 | 5, 0, Some(n)) => n,
            (4 | 5, n, _) => n,
            (6, _, Some(n)) if n == count && cyclic => 1,
            (6, _, n) => n.unwrap_or(0) + 1,
            (7, _, None) => count,
            (7, _, Some(1)) if cyclic => count,
            (7, _, Some(n)) => n - 1,
            _ => return Err(SearchError::RecordNotFound),
        };
        if !(1..=count).contains(&start) {
            return Err(SearchError::RecordNotFound);
        }
        let forward = self.direction & 1 == 0;
        let steps = if forward { count - start + 1 } else { start };
        let mut matches = (0..steps)
            .map(move |i| if forward { start + i } else { start - i })
            .filter(move |&n| {
                let base = usize::from(n - 1) * size;
                let record = &bytes[base..base + size];
                let offset = if self.after_byte {
                    record.iter().position(|&b| b == self.offset).map(|p| p + 1)
                } else {
                    Some(usize::from(self.offset))
                };
                offset.and_then(|p| record.get(p..)).is_some_and(|s| {
                    pattern.is_empty() || s.windows(pattern.len()).any(|v| v == pattern)
                })
            })
            .peekable();
        Ok(SearchResult {
            first: matches.peek().copied(),
            records: matches.take(limit).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::gsm_seek;

    #[test]
    fn gsm_seek_matches_prefixes_and_never_wraps() {
        let records = [0x41, 0, 0, 0x41, 0x41, 1];
        let seek = |mode, current| gsm_seek(&records, 2, mode, current, &[0x41]);
        assert_eq!(seek(0, Some(2)), Some(0));
        assert_eq!(seek(1, Some(0)), Some(2));
        assert_eq!(seek(2, None), Some(0));
        assert_eq!(seek(3, None), Some(2));
        assert_eq!(seek(2, Some(0)), Some(2));
        assert_eq!(seek(3, Some(2)), Some(0));
        assert_eq!(seek(2, Some(2)), None);
        assert_eq!(seek(3, Some(0)), None);
    }
}
