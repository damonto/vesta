//! File and BER-TLV cursors shared by persistent RFM and UICC suspension.
use crate::{objects::Transfer, pin::PinSet, wire, wire::field, Channel, Result, Sw};
use alloc::vec::Vec;
use vesta_profile::ProfileFiles;

impl Channel {
    pub(super) fn encode_file_cursor(&self, out: &mut Vec<u8>) {
        if let Some(fid) = self.fid {
            wire::put(out, 0x83, &fid.to_be_bytes());
        }
        if let Some(record) = self.record {
            // Profile record counts fit one byte.
            wire::put(out, 0x84, &[record as u8]);
        }
        for &pin in &self.remote_verified_pins {
            // At most one entry per reference per provisioned PIN scope.
            wire::put(out, 0x85, &(pin as u32).to_be_bytes());
        }
        if let Some(transfer) = &self.object {
            wire::put(out, 0x86, &transfer.checkpoint());
        }
    }

    pub(super) fn decode_file_cursor(
        &mut self,
        data: &mut &[u8],
        tree: Option<ProfileFiles<'_>>,
        remote_pins: Option<&PinSet>,
        valid_file: impl FnOnce(u16) -> bool,
    ) -> Result<()> {
        if data.first() == Some(&0x83) {
            let fid = u16::from_be_bytes(field(data, 0x83)?.try_into().map_err(|_| Sw::DATA)?);
            if !valid_file(fid) {
                return Err(Sw::DATA);
            }
            self.fid = Some(fid);
        }
        if data.first() == Some(&0x84) {
            let &[record] = field(data, 0x84)? else {
                return Err(Sw::DATA);
            };
            let file = tree
                .ok_or(Sw::DATA)?
                .backing_entry(&self.directory, self.fid.ok_or(Sw::DATA)?)
                .ok_or(Sw::DATA)?;
            let &[structure, _, hi, lo] = file.descriptor.as_slice() else {
                return Err(Sw::DATA);
            };
            let size = usize::from(u16::from_be_bytes([hi, lo]));
            if !matches!(structure & 7, 2 | 6)
                || size == 0
                || usize::from(record) >= file.data.len() / size
            {
                return Err(Sw::DATA);
            }
            self.record = Some(usize::from(record));
        }
        while data.first() == Some(&0x85) {
            let index =
                u32::from_be_bytes(field(data, 0x85)?.try_into().map_err(|_| Sw::DATA)?) as usize;
            if !remote_pins.is_some_and(|pins| pins.valid_remote_verification(index))
                || !self.remote_verified_pins.insert(index)
            {
                return Err(Sw::DATA);
            }
        }
        if data.first() == Some(&0x86) {
            let fid = self.fid.ok_or(Sw::DATA)?;
            let tree = tree.ok_or(Sw::DATA)?;
            let file = tree.content_id(&self.directory, fid).ok_or(Sw::DATA)?;
            if tree.ber_capacity(file, 0).is_none() || self.record.is_some() {
                return Err(Sw::DATA);
            }
            self.object = Some(Transfer::from_checkpoint(file, field(data, 0x86)?)?);
        }
        Ok(())
    }
}
