//! C.S0023-D §4.5.10 defines the card-side selectors; C.S0016-D §3.5.6
//! defines the revision-2 response blocks. APDU offsets address octets,
//! while SEGMENT_SEQ on the air counts successive segments, starting at zero.
use super::records::{List, Zone, ZoneId};
use super::Limits;
use crate::naa::fields::FieldWriter;
use crate::{Result, Sw};
use alloc::{collections::BTreeMap, vec, vec::Vec};

const MAX_BODY: usize = 253;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Point {
    Priorities(u16),
    Zone(ZoneId, u16),
    List(u16, u16),
}

struct Page {
    start: Point,
    sequence: u16,
    next: Option<(Point, u16)>,
}

/// One continuation per logical channel and block. Reissuing the previous
/// selector reuses its sequence. A seek starts a new transfer.
#[derive(Default)]
pub(in crate::naa) struct Pages(BTreeMap<(usize, u8), Page>);

impl Pages {
    pub(in crate::naa) fn retain_selected(
        &mut self,
        channels: &[Option<crate::Channel>],
        aid: &[u8],
    ) {
        self.0.retain(|&(channel, _), _| {
            channels
                .get(channel)
                .and_then(Option::as_ref)
                .is_some_and(|ch| ch.aid == aid)
        });
    }

    fn render(
        &mut self,
        stream: (usize, u8),
        start: Point,
        maximum: u8,
        render: impl FnOnce(&mut Page) -> (u8, Vec<u8>),
    ) -> (u8, Vec<u8>) {
        let sequence = self.0.get(&stream).map_or(0, |previous| {
            if start == previous.start {
                previous.sequence
            } else {
                previous
                    .next
                    .filter(|(point, _)| *point == start)
                    .map_or(0, |(_, seq)| seq)
            }
        });
        let mut page = Page {
            start,
            sequence,
            next: None,
        };
        let (code, data) = render(&mut page);
        if code == 0 && maximum != 0 {
            self.0.insert(stream, page);
        }
        (code, data)
    }
}

#[derive(Clone, Copy)]
pub(in crate::naa::programming) enum Query {
    Dimensions,
    Priorities {
        index: u16,
        maximum: u8,
    },
    Zone {
        id: u16,
        sid: u16,
        offset: u16,
        maximum: u8,
    },
    List {
        index: u16,
        offset: u16,
        maximum: u8,
    },
    Unsupported(u8),
}

impl Query {
    pub(in crate::naa::programming) fn parse(data: &[u8]) -> Result<Self> {
        fn field(high: u8, low: u8, max: u16) -> Result<u16> {
            let n = u16::from_be_bytes([high, low]);
            (n <= max).then_some(n).ok_or(Sw::DATA)
        }
        match *data {
            [0] => Ok(Self::Dimensions),
            [1, a, b, maximum] => Ok(Self::Priorities {
                index: field(a, b, 0xfff)?,
                maximum,
            }),
            [2, a, b, c, d, e, f, maximum] => Ok(Self::Zone {
                id: u16::from_be_bytes([a, b]),
                sid: field(c, d, 0x7fff)?,
                offset: field(e, f, 0xfff)?,
                maximum,
            }),
            [3, a, b, c, d, maximum] => Ok(Self::List {
                index: field(a, b, 0xfff)?,
                offset: field(c, d, 0xfff)?,
                maximum,
            }),
            [block @ 4..=255] => Ok(Self::Unsupported(block)),
            _ => Err(Sw::LENGTH),
        }
    }

    pub(in crate::naa::programming) fn block(self) -> u8 {
        match self {
            Self::Dimensions => 0,
            Self::Priorities { .. } => 1,
            Self::Zone { .. } => 2,
            Self::List { .. } => 3,
            Self::Unsupported(block) => block,
        }
    }

    pub(super) fn response(
        self,
        list: &List,
        limits: Limits,
        pages: &mut Pages,
        channel: usize,
    ) -> Vec<u8> {
        let block = self.block();
        if list.zones.is_empty() {
            return vec![block, 0x11, 0];
        }
        let stream = (channel, block);
        let (result, body) = match self {
            Self::Dimensions => (0, dimensions(list, limits)),
            Self::Priorities { index, maximum } => {
                pages.render(stream, Point::Priorities(index), maximum, |page| {
                    priorities(list, index, maximum, page)
                })
            }
            Self::Zone {
                id,
                sid,
                offset,
                maximum,
            } => {
                let key = ZoneId { id, sid };
                pages.render(stream, Point::Zone(key, offset), maximum, |page| {
                    single_zone(list, key, offset, maximum, page)
                })
            }
            Self::List {
                index,
                offset,
                maximum,
            } => pages.render(stream, Point::List(index, offset), maximum, |page| {
                list_segments(list, index, offset, maximum, page)
            }),
            Self::Unsupported(_) => (7, Vec::new()),
        };
        let mut reply = vec![block, result, body.len() as u8];
        reply.extend(body);
        reply
    }
}

fn dimensions(list: &List, limits: Limits) -> Vec<u8> {
    let [a, b, revision, flags, display] = list.flags;
    let mut out = FieldWriter::default();
    out.push(16, u32::from(u16::from_be_bytes([a, b])));
    out.push(8, u32::from(revision));
    out.push(24, limits.bytes as u32);
    out.push(24, list.size() as u32);
    out.push(12, limits.count as u32);
    out.push(12, list.zones.len() as u32);
    out.push(12, limits.max_zone() as u32);
    // The query reverses the order of UZ_ORIG_ONLY and UZ_TEMP_SUBSC.
    out.push(1, u32::from((flags >> 4) & 1));
    out.push(1, u32::from((flags >> 5) & 1));
    out.push(4, u32::from(flags & 15));
    out.push(8, u32::from(display));
    out.push(9, 0x1ff); // Circle, polygon, linear and zone types 1 through 6.
    out.finish()
}

fn starting_at(list: &List, index: u16) -> Option<&[Zone]> {
    list.zones
        .get(usize::from(index.checked_sub(1)?)..)
        .filter(|zones| !zones.is_empty())
}

fn priorities(list: &List, index: u16, maximum: u8, page: &mut Page) -> (u8, Vec<u8>) {
    let entries = starting_at(list, index);
    let zones = entries.unwrap_or_default();
    // The header is 25 bits and each ID/SID/priority tuple uses 35 bits.
    let count = zones
        .len()
        .min(usize::from(maximum))
        .min((8 * MAX_BODY - 25) / 35);
    let last = entries.is_some() && count == zones.len();
    let mut out = FieldWriter::default();
    out.push(1, u32::from(last));
    out.push(16, u32::from(page.sequence));
    out.push(8, count as u32);
    for zone in &zones[..count] {
        out.push(16, u32::from(zone.key.id));
        out.push(15, u32::from(zone.key.sid));
        out.push(4, u32::from((zone.bytes[0] >> 3) & 15));
    }
    if !last && count > 0 {
        page.next = Some((Point::Priorities(index + count as u16), page.sequence + 1));
    }
    (if entries.is_some() { 0 } else { 2 }, out.finish())
}

fn single_zone(
    list: &List,
    key: ZoneId,
    offset: u16,
    maximum: u8,
    page: &mut Page,
) -> (u8, Vec<u8>) {
    let Some(zone) = list.zones.iter().find(|z| z.key == key) else {
        return (0x10, Vec::new());
    };
    let (valid, last, part) = fragment(
        zone,
        usize::from(offset),
        usize::from(maximum).min(MAX_BODY - 7),
    );
    let mut body = key.id.to_be_bytes().to_vec();
    body.extend((key.sid << 1 | u16::from(last)).to_be_bytes());
    body.extend(page.sequence.to_be_bytes());
    body.push(part.len() as u8);
    body.extend_from_slice(part);
    if !last && !part.is_empty() {
        page.next = Some((
            Point::Zone(key, offset + part.len() as u16),
            page.sequence + 1,
        ));
    }
    (if valid { 0 } else { 2 }, body)
}

fn fragment(zone: &Zone, offset: usize, maximum: usize) -> (bool, bool, &[u8]) {
    let Some(tail) = zone.bytes.get(offset..).filter(|s| !s.is_empty()) else {
        return (false, false, &[]);
    };
    let n = tail.len().min(maximum);
    (true, n == tail.len(), &tail[..n])
}

fn list_segments(
    list: &List,
    index: u16,
    initial_offset: u16,
    maximum: u8,
    page: &mut Page,
) -> (u8, Vec<u8>) {
    let mut body = vec![0];
    let mut seq = page.sequence;
    let mut offset = usize::from(initial_offset);
    let mut maximum = usize::from(maximum);
    let Some(zones) = starting_at(list, index) else {
        let [a, b] = seq.to_be_bytes();
        return (2, vec![1, 0, a, b, 0]);
    };
    for (n, zone) in zones.iter().enumerate() {
        let available = (MAX_BODY - body.len()).saturating_sub(4).min(maximum);
        // §3.3.1.12 requires at least four octets to start a subsequent entry.
        if n > 0 && available < 4 {
            break;
        }
        let (valid, last, part) = fragment(zone, offset, available);
        body[0] += 1;
        body.push(u8::from(last));
        body.extend(seq.to_be_bytes());
        body.push(part.len() as u8);
        body.extend_from_slice(part);
        if !valid {
            return (2, body);
        }
        if !last {
            let point = Point::List(index + n as u16, (offset + part.len()) as u16);
            page.next = Some((point, seq + 1));
            return (0, body);
        }
        maximum -= part.len();
        offset = 0;
        seq = 0;
    }
    (0, body)
}
