//! ISO 7816-4 command body shared by native services and the Java Card runtime.
pub struct CommandBody<'a> {
    pub data: &'a [u8],
    pub le: Option<usize>,
    pub extended: bool,
}

impl<'a> CommandBody<'a> {
    pub fn parse(rest: &'a [u8]) -> Option<Self> {
        let (data, le) = match rest {
            [] => (&[][..], None),
            [le] => (&[][..], Some(short_le(*le))),
            [0, a, b] => (&[][..], Some(long_le(*a, *b))),
            [0, a, b, tail @ ..] => {
                let lc = u16::from_be_bytes([*a, *b]) as usize;
                if lc == 0 || tail.len() < lc {
                    return None;
                }
                let (data, trailer) = tail.split_at(lc);
                let le = match trailer {
                    [] => None,
                    [a, b] => Some(long_le(*a, *b)),
                    _ => return None,
                };
                (data, le)
            }
            [lc, tail @ ..] if *lc != 0 && tail.len() >= *lc as usize => {
                let (data, trailer) = tail.split_at(*lc as usize);
                let le = match trailer {
                    [] => None,
                    [le] => Some(short_le(*le)),
                    _ => return None,
                };
                (data, le)
            }
            _ => return None,
        };
        Some(Self {
            data,
            le,
            extended: rest.len() >= 3 && rest[0] == 0,
        })
    }
}
fn short_le(v: u8) -> usize {
    if v == 0 {
        256
    } else {
        v as usize
    }
}
fn long_le(a: u8, b: u8) -> usize {
    let v = u16::from_be_bytes([a, b]);
    if v == 0 {
        65536
    } else {
        v as usize
    }
}
