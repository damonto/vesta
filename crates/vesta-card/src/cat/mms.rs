//! Multimedia message submission, retrieval and notification (TS 102 223 §§7.6–7.7).
use super::{ims, take, wire, Card, Result, Sw};
use crate::MessagingBackend;
use alloc::{boxed::Box, vec::Vec};

/// A file path and optional MM identifier echoed by the terminal in its status report.
#[derive(Clone, Copy)]
pub struct MmsTransfer<'a> {
    /// True for SUBMIT MULTIMEDIA MESSAGE, false for RETRIEVE MULTIMEDIA MESSAGE.
    pub submission: bool,
    /// Full path from the MF, without the File List object's file count.
    pub path: &'a [u8],
    pub identifier: &'a [u8],
}

pub enum MmsTransferUpdate<'a> {
    Requested,
    Report { fragment: &'a [u8], last: bool },
}

impl<'a> MmsTransfer<'a> {
    fn parse(submission: bool, file: Option<&'a [u8]>, id: Option<&'a [u8]>) -> Result<Self> {
        let Some([1, path @ ..]) = file else {
            return Err(Sw::DATA);
        };
        if !path.starts_with(&[0x3f, 0])
            || path.len() < 4
            || !path.len().is_multiple_of(2)
            || path[2..].as_chunks::<2>().0.contains(&[0x3f, 0])
            || id.is_some_and(|id| id.is_empty())
        {
            return Err(Sw::DATA);
        }
        Ok(Self {
            submission,
            path,
            identifier: id.unwrap_or_default(),
        })
    }
}

pub(super) struct RequestedTransfer {
    iccid: [u8; 10],
    aid: Vec<u8>,
    path: Vec<u8>,
    id: Vec<u8>,
    submission: bool,
}

impl RequestedTransfer {
    pub(super) fn register(&self, rsp: &mut impl MessagingBackend) -> Result<()> {
        let transfer = MmsTransfer {
            path: &self.path,
            identifier: &self.id,
            submission: self.submission,
        };
        rsp.update_mms_transfer(
            &self.iccid,
            &self.aid,
            transfer,
            MmsTransferUpdate::Requested,
        )
    }
}

impl Card {
    fn mms_recipient(&self) -> Result<([u8; 10], &[u8])> {
        let active = self.active_profile().ok_or(Sw::CONDITIONS)?;
        let selected = self.port.channels[0].as_ref().map(|ch| ch.aid.as_slice());
        let services = ims::Services::read(&active.image, selected);
        let aid = services
            .usim
            .filter(|_| services.usim_supports(67))
            .ok_or(Sw::CONDITIONS)?;
        Ok((active.wire_iccid(), aid))
    }

    // A different USIM may be selected on the basic channel while the terminal
    // processes the proactive command. Capture its recipient before FETCH.
    pub(super) fn mms_command(&self, command: &[u8]) -> Result<Option<Box<RequestedTransfer>>> {
        let (_, mut body) = wire::single(command)?;
        let Some((1, _, [_, kind @ (0x60 | 0x61), _])) = take(&mut body)? else {
            return Ok(None);
        };
        let mut file = None;
        let mut id = None;
        while let Some((tag, _, value)) = take(&mut body)? {
            match tag {
                0x12 => {
                    file.get_or_insert(value);
                }
                0x6b => {
                    id.get_or_insert(value);
                }
                _ => (),
            }
        }
        let transfer = MmsTransfer::parse(*kind == 0x61, file, id)?;
        let (iccid, aid) = self.mms_recipient()?;
        Ok(Some(Box::new(RequestedTransfer {
            iccid,
            aid: aid.to_vec(),
            path: transfer.path.to_vec(),
            id: transfer.identifier.to_vec(),
            submission: transfer.submission,
        })))
    }

    pub(super) fn receive_mms(
        &self,
        tag: u8,
        mut fields: &[u8],
        rsp: &mut impl MessagingBackend,
    ) -> Result<Vec<u8>> {
        let (iccid, aid) = self.mms_recipient()?;
        let report = tag == 0xda;
        let mut devices = None;
        let mut notification = None;
        let mut status = None;
        let mut file = None;
        let mut id = None;
        let mut last = None;
        while let Some((tag, required, value)) = take(&mut fields)? {
            match tag {
                2 => devices.get_or_insert(value),
                0x6f => notification.get_or_insert(value),
                0x70 => last.get_or_insert(value),
                0x12 if report => file.get_or_insert(value),
                0x6b if report => id.get_or_insert(value),
                0x6c if report => status.get_or_insert(value),
                _ if !required => continue,
                _ => return Err(Sw::DATA),
            };
        }
        if !devices.is_some_and(|d| d.starts_with(&[0x83, 0x81]))
            || last.is_some_and(|v| !v.is_empty())
        {
            return Err(Sw::DATA);
        }
        let fragment = match (notification, status) {
            (Some(v), None) | (None, Some(v)) if !v.is_empty() => v,
            _ => return Err(Sw::DATA),
        };
        if report {
            let transfer = MmsTransfer::parse(status.is_some(), file, id)?;
            rsp.update_mms_transfer(
                &iccid,
                aid,
                transfer,
                MmsTransferUpdate::Report {
                    fragment,
                    last: last.is_some(),
                },
            )?;
        } else {
            rsp.receive_mms_notification(&iccid, aid, fragment, last.is_some())?;
        }
        Ok(Vec::new())
    }
}
