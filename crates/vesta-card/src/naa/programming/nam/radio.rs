//! The CDMA and CDMA/analog NAM blocks share their subscriber identity,
//! call termination preferences and home systems (C.S0016-D §§3.5.2, 4.5.2).
use super::{CdmaImsi, FieldWriter, Fields, FilePart, ProgrammingFiles, Result, Sw};
use alloc::{vec, vec::Vec};

const IMSI_M: u16 = 0x6f22;
const ANALOG_HOME: u16 = 0x6f25;
const ANALOG_OPTIONS: u16 = 0x6f26;
const CDMA_HOME: u16 = 0x6f28;
const OVERLOAD_CLASS: u16 = 0x6f2c;
const TERMINATION: u16 = 0x6f2d;
const ANALOG_CHANNELS: u16 = 0x6f2f;
const EQUIPMENT_PARAMETERS: u16 = 0x6f55;

struct Analog {
    first_channel: u16,
    home_sid: u16,
    extended_address: u8,
}

pub(in crate::naa) struct RadioNam {
    analog: Option<Analog>,
    imsi: CdmaImsi,
    overload: u8,
    local: u8,
    local_mask: u8,
    termination: u8,
    homes: Vec<(u16, u16)>,
}

impl RadioNam {
    fn decode(analog: bool, data: &[u8]) -> core::result::Result<Self, u8> {
        let mut fields = Fields::new(data);
        let analog = if analog {
            Some(Analog {
                first_channel: fields.read_word(11)? as u16,
                home_sid: fields.read_word(15)? as u16,
                extended_address: fields.read(1)?,
            })
        } else {
            None
        };
        let imsi = CdmaImsi::read(&mut fields)?;
        let overload = fields.read(4)?;
        let local_mask = if analog.is_some() { 1 } else { 2 };
        let local = fields.read(1)? * local_mask;
        let termination = fields.read(3)?;
        let count = fields.read(8)?;
        if count == 0 {
            return Err(4);
        }
        let mut homes = Vec::new();
        for _ in 0..count {
            let sid = fields.read_word(15)? as u16;
            let nid = fields.read_word(16)? as u16;
            if sid == 0 {
                return Err(4);
            }
            homes.push((sid, nid));
        }
        fields.finish()?;
        Ok(Self {
            analog,
            imsi,
            overload,
            local,
            local_mask,
            termination,
            homes,
        })
    }

    fn retain_other_indicators(&mut self, old: Self) {
        // A later block supersedes only the indicators it actually contains.
        // The two local control bits belong to different modes.
        self.local |= old.local & !self.local_mask;
        self.local_mask |= old.local_mask;
        if self.analog.is_none() {
            self.analog = old.analog;
        }
    }
}

struct AnalogFiles<'a> {
    channels: &'a [u8; 7],
    home: &'a [u8; 2],
    options: u8,
}

struct RadioFiles<'a> {
    imsi: &'a [u8; 10],
    overload: u8,
    termination: u8,
    equipment: &'a [u8; 3],
    homes: &'a [u8],
    analog: Option<AnalogFiles<'a>>,
}

type Writes = Vec<(u16, Vec<u8>)>;

impl<'a> ProgrammingFiles<'a> {
    pub(super) fn has_analog_nam(&self) -> bool {
        [ANALOG_CHANNELS, ANALOG_HOME, ANALOG_OPTIONS]
            .iter()
            .all(|fid| self.image.entry(self.path, *fid).is_some())
    }

    fn fixed<const N: usize>(&self, fid: u16, write: bool) -> Result<&'a [u8; N]> {
        self.binary(fid, write)?.try_into().map_err(|_| Sw::DATA)
    }

    fn radio_files(&self, analog: bool, write: bool) -> Result<RadioFiles<'a>> {
        let analog = if analog {
            Some(AnalogFiles {
                channels: self.fixed(ANALOG_CHANNELS, write)?,
                home: self.fixed(ANALOG_HOME, write)?,
                options: self.fixed::<1>(ANALOG_OPTIONS, write)?[0],
            })
        } else {
            None
        };
        Ok(RadioFiles {
            imsi: self.fixed(IMSI_M, write)?,
            overload: self.fixed::<1>(OVERLOAD_CLASS, write)?[0],
            termination: self.fixed::<1>(TERMINATION, write)?[0],
            equipment: self.fixed(EQUIPMENT_PARAMETERS, write)?,
            homes: self.file_part(self.path, CDMA_HOME, FilePart::AllRecords(5), write)?,
            analog,
        })
    }

    fn home_capacity(&self, records: &[u8]) -> usize {
        // A complete configuration block, including its three-byte header,
        // must fit a short response. Both modes use the same NAM storage.
        let header_bits = if self.has_analog_nam() { 122 } else { 95 };
        (records.len() / 5).min((253 * 8 - header_bits) / 31)
    }

    pub(super) fn radio_configuration(&self, analog: bool) -> Result<Vec<u8>> {
        let files = self.radio_files(analog, false)?;
        let mut fields = FieldWriter::default();
        let &[scm, revision, local] = files.equipment;
        if let Some(files) = &files.analog {
            fields.push(
                11,
                (u16::from_le_bytes([files.channels[0], files.channels[1]]) & 0x7ff).into(),
            );
            fields.push(15, (u16::from_le_bytes(*files.home) & 0x7fff).into());
            fields.push(1, (files.options & 1).into());
            fields.push(8, scm.into());
        } else {
            fields.push(8, (scm & 0x20).into());
        }
        fields.push(8, revision.into());
        let imsi = self.identity_from_file(files.imsi)?;
        imsi.encode(&mut fields);
        let assigned = files.overload & 15;
        let overload = if files.imsi[7] & 0x80 == 0 && assigned < 10 {
            imsi.last_decimal_digit()
        } else {
            assigned
        };
        fields.push(4, overload.into());
        let local_bit = if analog { local & 1 } else { (local >> 1) & 1 };
        fields.push(1, local_bit.into());
        fields.push(3, (files.termination & 7).into());
        let capacity = self.home_capacity(files.homes);
        let homes = files.homes.as_chunks::<5>().0.iter().filter_map(|record| {
            let &[lo, hi, a, b, _] = record;
            let sid = u16::from_le_bytes([lo, hi]) & 0x7fff;
            (sid != 0 && *record != [0xff; 5]).then_some((sid, u16::from_le_bytes([a, b])))
        });
        let count = homes.clone().count();
        if count > capacity {
            return Err(Sw::LENGTH);
        }
        fields.push(8, capacity as u32);
        fields.push(8, count as u32);
        for (sid, nid) in homes {
            fields.push(15, sid.into());
            fields.push(16, nid.into());
        }
        Ok(fields.finish())
    }

    pub(in crate::naa::programming) fn stage_radio(
        &self,
        pending: &mut Option<RadioNam>,
        block: u8,
        data: &[u8],
    ) -> Result<u8> {
        let analog = block == 0;
        if analog && !self.has_analog_nam() {
            return Ok(7);
        }
        let files = self.radio_files(analog, true)?;
        let mut update = match RadioNam::decode(analog, data) {
            Ok(update) => update,
            Err(code) => return Ok(code),
        };
        if update.homes.len() > self.home_capacity(files.homes) {
            return Ok(5);
        }
        if let Some(old) = pending.take() {
            update.retain_other_indicators(old);
        }
        *pending = Some(update);
        Ok(0)
    }

    pub(in crate::naa::programming) fn radio_writes(
        &self,
        update: &RadioNam,
    ) -> Result<Option<Writes>> {
        let files = self.radio_files(update.analog.is_some(), true)?;
        if update.homes.len() > self.home_capacity(files.homes) {
            return Ok(None);
        }
        let mut imsi = *files.imsi;
        update.imsi.program(&mut imsi);
        let mut equipment = *files.equipment;
        equipment[2] = (equipment[2] & !update.local_mask) | update.local;
        let mut homes = files.homes.to_vec();
        for (index, record) in homes.as_chunks_mut::<5>().0.iter_mut().enumerate() {
            let (sid, nid) = update.homes.get(index).copied().unwrap_or_default();
            let [lo, hi] = sid.to_le_bytes();
            record[0] = lo;
            record[1] = (record[1] & 0x80) | hi;
            record[2..4].copy_from_slice(&nid.to_le_bytes());
            // Band class is not transmitted in this parameter block.
        }
        let mut writes = vec![
            (IMSI_M, imsi.to_vec()),
            (
                OVERLOAD_CLASS,
                vec![(files.overload & 0xf0) | update.overload],
            ),
            (
                TERMINATION,
                vec![(files.termination & !7) | update.termination],
            ),
            (EQUIPMENT_PARAMETERS, equipment.to_vec()),
            (CDMA_HOME, homes),
        ];
        if let (Some(analog), Some(files)) = (&update.analog, files.analog) {
            let mut channels = *files.channels;
            let [lo, hi] = analog.first_channel.to_le_bytes();
            channels[0] = lo;
            channels[1] = (channels[1] & !7) | hi;
            let [lo, hi] = analog.home_sid.to_le_bytes();
            writes.push((ANALOG_CHANNELS, channels.to_vec()));
            writes.push((ANALOG_HOME, vec![lo, (files.home[1] & 0x80) | hi]));
            writes.push((
                ANALOG_OPTIONS,
                vec![(files.options & !1) | analog.extended_address],
            ));
        }
        Ok(Some(writes))
    }
}
