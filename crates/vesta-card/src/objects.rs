//! ETSI TS 102 221 §11.3 BER-TLV EF object transfers.
use super::*;
use vesta_profile::{ber_file, ProfileFiles};

#[derive(Clone)]
pub(super) struct Transfer {
    file: usize,
    tag: Vec<u8>,
    write: bool,
    // Encoded object (tag, length and bytes received so far).
    data: Vec<u8>,
    expected: usize,
    end: usize,
    last: usize,
    first: bool,
}

fn object_error(error: ber_file::ObjectError) -> Sw {
    match error {
        ber_file::ObjectError::Data => Sw::DATA,
        ber_file::ObjectError::Length => Sw::LENGTH,
    }
}

pub(super) fn transfers(
    channels: &[Option<Channel>],
    released_channel: Option<usize>,
    id: usize,
) -> impl Clone + Iterator<Item = &Transfer> {
    channels
        .iter()
        .enumerate()
        .filter(move |(i, _)| Some(*i) != released_channel)
        .filter_map(|(_, ch)| ch.as_ref()?.object.as_ref())
        .filter(move |t| t.file == id)
}

impl Transfer {
    pub(super) fn file(&self) -> usize {
        self.file
    }

    pub(super) fn pending_tag(&self) -> Option<&[u8]> {
        (self.reservation() != 0).then_some(&self.tag)
    }

    pub(super) fn reservation(&self) -> usize {
        if self.write && self.end < self.expected {
            self.expected
        } else {
            0
        }
    }

    /// The file identity is stored by the containing selection. Only the two
    /// segment offsets and direction flags are needed in addition to the TLV.
    /// A tag without its length encodes a completed SET DATA deletion.
    pub(super) fn checkpoint(&self) -> Vec<u8> {
        let flags = u8::from(self.write) | (u8::from(self.first) << 1);
        let mut out = vec![flags];
        out.extend(
            u16::try_from(self.last)
                .expect("BER EF segment offset")
                .to_be_bytes(),
        );
        out.extend(
            u16::try_from(self.end)
                .expect("BER EF segment end")
                .to_be_bytes(),
        );
        out.extend_from_slice(if self.data.is_empty() {
            &self.tag
        } else {
            &self.data
        });
        out
    }

    pub(super) fn from_checkpoint(file: usize, bytes: &[u8]) -> Result<Self> {
        let (&[flags, last_hi, last_lo, end_hi, end_lo], object) =
            bytes.split_first_chunk::<5>().ok_or(Sw::DATA)?;
        let write = flags & 1 != 0;
        let first = flags & 2 != 0;
        let last = usize::from(u16::from_be_bytes([last_hi, last_lo]));
        let end = usize::from(u16::from_be_bytes([end_hi, end_lo]));
        if flags > 3 || first != (last == 0) || last > end || object.len() > usize::from(u16::MAX) {
            return Err(Sw::DATA);
        }
        let list = !write && object.first() == Some(&0x5c);
        let tag_len = if list {
            1
        } else {
            ber_file::tag_length(object).map_err(|_| Sw::DATA)?
        };
        let tag = &object[..tag_len];
        let (data, expected) = if write && tag_len == object.len() {
            (&[][..], 0)
        } else {
            let size = ber_file::object_size(object, tag_len).map_err(|_| Sw::DATA)?;
            if size > usize::from(u16::MAX)
                || object.len() > size
                || (!write && object.len() != size)
            {
                return Err(Sw::DATA);
            }
            (object, size)
        };
        if (write && end != data.len()) || end > data.len() || (last == end && expected != 0) {
            return Err(Sw::DATA);
        }
        if write && !first {
            // The first write already received the complete tag and length header.
            ber_file::object_size(&data[..last], tag_len).map_err(|_| Sw::DATA)?;
        }
        if list {
            let (_, mut tags) = wire::single(data)?;
            let mut seen = alloc::collections::BTreeSet::new();
            while !tags.is_empty() {
                let n = ber_file::tag_length(tags).map_err(|_| Sw::DATA)?;
                if !seen.insert(&tags[..n]) {
                    return Err(Sw::DATA);
                }
                tags = &tags[n..];
            }
        }
        Ok(Self {
            file,
            tag: tag.into(),
            write,
            data: data.into(),
            expected,
            end,
            last,
            first,
        })
    }
}

pub(super) fn object_sizes(
    channels: &[Option<Channel>],
    channel: Option<usize>,
    tree: ProfileFiles<'_>,
    id: usize,
    bytes: &[u8],
    free: u32,
) -> Result<(usize, usize, ber_file::Limits)> {
    let used = ber_file::objects(bytes).try_fold(0, |size, item| {
        item.map(|(_, obj)| size + obj.len()).map_err(object_error)
    })?;
    let reserved = transfers(channels, channel, id)
        .map(Transfer::reservation)
        .sum::<usize>();
    let (limits, capacity) = tree.ber_capacity(id, free).ok_or(Sw::DATA)?;
    Ok((
        used,
        capacity.checked_sub(used + reserved).ok_or(Sw::DATA)?,
        limits,
    ))
}

pub(super) fn check_command(c: &Command) -> Result<()> {
    let write = c.ins == 0xdb;
    if c.p1 != 0 || !(matches!(c.p2, 0 | 0x40 | 0x80..=0x9e)) {
        return Err(Sw::PARAM);
    }
    if write && (c.le.is_some() || c.data.is_empty()) {
        return Err(Sw::LENGTH);
    }
    Ok(())
}

/// Transfer one authorized object on either a terminal channel or an RFM session.
pub(super) fn transfer_object<'a>(
    image: &mut InstalledProfile,
    ch: &Channel,
    id: usize,
    c: &Command,
    others: impl Clone + Iterator<Item = &'a Transfer>,
    growth_limit: Option<u32>,
    read_limit: usize,
) -> Result<(Transfer, Vec<u8>, u16)> {
    let bytes = &image.files.get(id).ok_or(Sw::DATA)?.data;
    let objects = ber_file::objects(bytes)
        .collect::<core::result::Result<Vec<_>, _>>()
        .map_err(object_error)?;
    let write = c.ins == 0xdb;
    let first = c.p2 & 0x80 != 0;
    let retransmit = c.p2 == 0x40;
    let mut transfer = if first {
        let list = !write && c.data == [0x5c];
        let n = if list {
            1
        } else {
            ber_file::tag_length(c.data).map_err(object_error)?
        };
        let tag = &c.data[..n];
        if others.clone().any(|t| t.tag == tag && (write || t.write)) {
            return Err(Sw::CONDITIONS);
        }
        let existing = objects.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);
        let (data, expected) = if write {
            let expected = if n == c.data.len() {
                0
            } else {
                ber_file::object_size(c.data, n).map_err(object_error)?
            };
            if expected != 0 && c.data.len() > expected {
                return Err(Sw::LENGTH);
            }
            (
                if expected == 0 {
                    vec![]
                } else {
                    c.data.to_vec()
                },
                expected,
            )
        } else {
            if c.data.len() != n {
                return Err(Sw::DATA);
            }
            let data = if list {
                let mut tags = Vec::new();
                for (tag, _) in &objects {
                    tags.extend_from_slice(tag);
                }
                for t in others.clone().filter(|t| t.reservation() != 0) {
                    tags.extend_from_slice(&t.tag);
                }
                tlv(0x5c, &tags)
            } else {
                existing.ok_or(Sw(0x6a88))?.to_vec()
            };
            let size = data.len();
            (data, size)
        };
        Transfer {
            file: id,
            tag: tag.to_vec(),
            write,
            data,
            expected,
            end: 0,
            last: 0,
            first: true,
        }
    } else {
        let previous = ch
            .object
            .as_ref()
            .filter(|t| t.file == id && t.write == write)
            .ok_or(Sw::PARAM)?;
        if (retransmit && previous.first) || (!retransmit && previous.end >= previous.expected) {
            return Err(Sw::PARAM);
        }
        let mut t = previous.clone();
        if retransmit {
            if write && c.data.len() != t.end - t.last {
                return Err(Sw::CONDITIONS);
            }
            t.end = t.last;
        }
        if write {
            if t.end + c.data.len() > t.expected {
                return Err(Sw::LENGTH);
            }
            t.data.truncate(t.end);
            t.data.extend_from_slice(c.data);
        } else if !c.data.is_empty() {
            return Err(Sw::LENGTH);
        }
        t.first = false;
        t
    };
    transfer.last = transfer.end;
    let (out, sw) = if let Some(limit) = growth_limit {
        transfer.end = transfer.data.len();
        let complete = transfer.end == transfer.expected;
        if first || complete {
            let pending =
                others.clone().map(Transfer::reservation).sum::<usize>() + transfer.reservation();
            let mut packed = Vec::new();
            for (tag, obj) in objects {
                if tag != transfer.tag {
                    packed.extend_from_slice(obj);
                }
            }
            if complete {
                packed.extend_from_slice(&transfer.data);
            }
            let previous = ch.object.as_ref().map(|t| (t.file, t.reservation()));
            image
                .replace_ber_transfer(id, packed, pending, limit, previous)
                .map_err(|error| match error {
                    vesta_profile::Error::Limit | vesta_profile::Error::InsufficientMemory => {
                        Sw(0x6a84)
                    }
                    _ => Sw::DATA,
                })?;
        }
        (vec![], if complete { 0x9000 } else { 0x63f1 })
    } else {
        let limit = read_limit;
        if retransmit
            && ch.object.as_ref().is_some_and(|p| {
                transfer.last.saturating_add(limit).min(transfer.expected) != p.end
            })
        {
            return Err(Sw::CONDITIONS);
        }
        transfer.end = transfer.last.saturating_add(limit).min(transfer.expected);
        (
            transfer.data[transfer.last..transfer.end].to_vec(),
            if transfer.end == transfer.expected {
                0x9000
            } else {
                0x62f1
            },
        )
    };
    Ok((transfer, out, sw))
}

impl Card {
    pub(super) fn object_command(&mut self, i: usize, c: &Command) -> Result<(Vec<u8>, u16)> {
        let write = c.ins == 0xdb;
        check_command(c)?;
        // TS 102 221 §11.3.1.2: RETRIEVE DATA always expects a response.
        // Only a T=0 first-block TPDU omits Le when carrying the tag.
        if !write && c.le.is_none() && (self.transport != ApduTransport::T0 || c.data.is_empty()) {
            return Err(Sw::LENGTH);
        }
        let ch = self.port.channels[i].as_ref().ok_or(Sw::CONDITIONS)?;
        if ch.platform.is_some() {
            return Err(Sw(0x6986));
        }
        if self.current_factory_file(ch, c.p2 & 31).is_some() {
            return Err(Sw(0x6981)); // Transparent EF
        }
        let (p, fid) =
            files::selected_profile_file(&mut self.profiles, self.port.number, ch, c.p2 & 31)?;
        let pins = self
            .pin_sets
            .iter()
            .find(|pins| pins.iccid == p.wire_iccid());
        let quota = write
            .then(|| FileQuota::new(p, 0, self.free_nvm_bytes))
            .transpose()?;
        let image = &mut p.image;
        let file = image.entry(&ch.directory, fid).ok_or(Sw::NOT_FOUND)?;
        if file.is_terminated()
            || image
                .file_tree()
                .file_in_terminated_subtree(&ch.directory, file)
        {
            return Err(Sw(0x6900));
        }
        files::check_sharing(
            self.port.channels.file_contexts(),
            i,
            image,
            &ch.directory,
            Some(fid),
        )?;
        if file.descriptor.first().map(|b| b & 0x3f) != Some(0x39) {
            return Err(Sw(0x6981));
        }
        ch.check_file_access(
            image,
            &ch.directory,
            file,
            pins,
            c,
            if write { 2 } else { 1 },
        )?;
        let id = image.content_id(&ch.directory, fid).ok_or(Sw::DATA)?;
        let (transfer, out, sw) = transfer_object(
            image,
            ch,
            id,
            c,
            transfers(self.port.channels.file_contexts(), Some(i), id),
            quota.as_ref().map(FileQuota::limit),
            c.le.unwrap_or(256).min(256),
        )?;
        // TS 102 221 Annex L.2: a T=0 case 2 TPDU must return exactly P3
        // bytes. Leave the tag pointer in place until the corrected request.
        if !write
            && c.data.is_empty()
            && self.transport == ApduTransport::T0
            && c.le.is_some_and(|le| le > out.len())
        {
            return Err(Sw::correct_length(out.len()));
        }
        if let Some(quota) = quota {
            quota.settle(p, &mut self.free_nvm_bytes);
        }
        let first = c.p2 & 0x80 != 0;
        let retransmit = c.p2 == 0x40;
        let completed = write
            && sw == 0x9000
            && !(retransmit
                && ch
                    .object
                    .as_ref()
                    .is_some_and(|old| old.data == transfer.data));
        let event = write.then(|| {
            // The file update information carries the object's encoded length field.
            let length = transfer
                .data
                .get(transfer.tag.len()..)
                .and_then(|field| {
                    let first = *field.first()?;
                    field.get(
                        ..if first < 128 {
                            1
                        } else {
                            usize::from(first & 127) + 1
                        },
                    )
                })
                .map(<[u8]>::to_vec);
            (transfer.tag.clone(), length)
        });
        let ch = self.port.channels[i].as_mut().ok_or(Sw::CONDITIONS)?;
        ch.object = Some(transfer);
        ch.fid = Some(fid);
        ch.binary_offset = 0;
        ch.record = None;
        if let Some((tag, length)) = event {
            self.object_write_event(i, first, &tag, completed, length.as_deref());
        }
        Ok((out, sw))
    }

    /// A nonvolatile RFM selection survives reset. Rebind its BER transfer to
    /// the same backing EF after the profile compacts its file table.
    pub(super) fn reclaim_port_files(&mut self) {
        let Some(profile) = self
            .profiles
            .iter_mut()
            .find(|p| p.enabled_on(self.port.number))
        else {
            return;
        };
        profile.image.reclaim_deleted_files_on_reset();
        let Some(channel) = self.port.channels.remote_context_mut() else {
            return;
        };
        if let Some(transfer) = &mut channel.object {
            if let Some(id) = channel.fid.and_then(|fid| {
                profile
                    .image
                    .file_tree()
                    .content_id(&channel.directory, fid)
            }) {
                transfer.file = id;
            } else {
                channel.object = None;
            }
        }
    }

    /// APDUs may close channels, replace their selections or erase objects.
    pub(super) fn reconcile_ber_transfers(&mut self) {
        self.reconcile_active_ber_transfers(None);
    }

    /// A running RFM script temporarily owns its channel outside the port slots.
    pub(super) fn reconcile_active_ber_transfers(&mut self, mut remote: Option<&mut Channel>) {
        for profile in &mut self.profiles {
            if profile.enabled && !profile.enabled_on(self.port.number) {
                // Its channel reservations belong to another LSE.
                continue;
            }
            for file in profile.image.take_erased_ber_files() {
                if profile.enabled {
                    for channel in self
                        .port
                        .channels
                        .file_contexts_mut()
                        .iter_mut()
                        .flatten()
                        .chain(remote.as_deref_mut())
                    {
                        if channel
                            .object
                            .as_ref()
                            .is_some_and(|transfer| transfer.file == file)
                        {
                            channel.object = None;
                        }
                    }
                }
            }
            let released = profile.image.release_ber_reservations(|id| {
                if profile.enabled {
                    transfers(self.port.channels.file_contexts(), None, id)
                        .chain(
                            remote
                                .as_deref()
                                .and_then(|ch| ch.object.as_ref())
                                .filter(|t| t.file == id),
                        )
                        .map(Transfer::reservation)
                        .sum()
                } else {
                    0
                }
            });
            profile.details.size -= released;
            self.free_nvm_bytes = self.free_nvm_bytes.saturating_add(released);
        }
    }
}

#[cfg(test)]
mod checkpoint_tests {
    use super::*;

    #[test]
    fn transfer_checkpoints_preserve_segment_offsets_and_validate_the_object() {
        // First GET DATA segment, a later GET DATA segment of a tag list,
        // first and later SET DATA segments, completed write and tag deletion.
        let transfers: &[(&[u8], usize)] = &[
            (&[2, 0, 0, 0, 1, 0x81, 2, 0xaa, 0xbb], 0),
            (&[0, 0, 1, 0, 4, 0x5c, 2, 0x81, 0x82], 0),
            (&[3, 0, 0, 0, 2, 0x82, 3], 5),
            (&[1, 0, 2, 0, 3, 0x82, 3, 0xaa], 5),
            (&[1, 0, 3, 0, 5, 0x82, 3, 0xaa, 0xbb, 0xcc], 0),
            (&[3, 0, 0, 0, 0, 0x9f, 0x23], 0),
        ];
        for &(bytes, pending) in transfers {
            let transfer = Transfer::from_checkpoint(12, bytes).unwrap();
            assert_eq!(transfer.file, 12);
            assert_eq!(transfer.checkpoint(), bytes);
            assert_eq!(transfer.reservation(), pending);
        }
        let invalid: &[&[u8]] = &[
            &[3, 0, 0, 0, 2, 0x81, 0x82],          // truncated length
            &[2, 0, 0, 0, 1, 0x81, 2, 0],          // incomplete read snapshot
            &[0, 0, 1, 0, 9, 0x81, 2, 0, 0],       // read beyond object
            &[3, 0, 1, 0, 2, 0x81, 2],             // invalid first-segment offset
            &[1, 0, 1, 0, 3, 0x81, 2, 0],          // first write omitted its length
            &[1, 0, 2, 0, 5, 0x81, 2, 0],          // write offset beyond buffered bytes
            &[2, 0, 0, 0, 1, 0x5c, 2, 0x81, 0x81], // duplicate list entry
            &[2, 0, 0, 0, 1, 0x5c, 1, 0x9f],       // truncated list entry
            &[2, 0, 0, 0, 0, 0x81],                // a tag alone is only valid for deletion
        ];
        for bytes in invalid {
            assert!(Transfer::from_checkpoint(12, bytes).is_err(), "{bytes:x?}");
        }
    }
}
