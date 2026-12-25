//! Delayed PUSH completion uses the same authenticated keyset as the initiating SMS.
use super::submit;
use crate::scp::scp80::Verified;
use rusqlite::Connection;
use std::sync::Arc;
use vesta_card::{Card, Result, SmsAddress, SmsSubmitRoute, Sw};

enum Address {
    Digits(Vec<u8>),
    Uri(Vec<u8>),
}

impl From<SmsAddress<'_>> for Address {
    fn from(address: SmsAddress<'_>) -> Self {
        match address {
            SmsAddress::Digits(v) => Self::Digits(v.into()),
            SmsAddress::Uri(v) => Self::Uri(v.into()),
        }
    }
}

impl Address {
    fn borrow(&self) -> SmsAddress<'_> {
        match self {
            Self::Digits(v) => SmsAddress::Digits(v),
            Self::Uri(v) => SmsAddress::Uri(v),
        }
    }
}

/// Hold the SMS addresses and the authenticated keyset until a deferred result is known.
pub(super) fn submit_completion(
    verified: Arc<Verified>,
    iccid: [u8; 10],
    route: SmsSubmitRoute<'_>,
    format: impl Fn(&[u8]) -> Result<Vec<u8>> + Send + 'static,
) -> vesta_card::PushReceipt {
    let dest = Address::from(route.destination);
    let sca = route.service_center.map(Address::from);
    Box::new(move |backend, data| {
        let data = format(data)?;
        let packet = verified.receipt(0, &data).map_err(|_| Sw(0x6581))?;
        let route = SmsSubmitRoute {
            destination: dest.borrow(),
            service_center: sca.as_ref().map(Address::borrow),
        };
        backend.replace_push_receipt(&iccid, route, &packet)
    })
}

pub(super) struct Request<'a> {
    pub iccid: [u8; 10],
    pub tar: [u8; 3],
    pub operation: u8,
    pub reply: vesta_card::PushReplyFormat,
    pub fields: &'a [u8],
    pub route: Option<(SmsSubmitRoute<'a>, usize)>,
    pub submit_requested: bool,
}

impl Request<'_> {
    /// Inner errors are application status words. Storage errors abort the APDU transaction.
    pub fn start(
        &self,
        db: &Connection,
        card: &mut Card,
        verified: Arc<Verified>,
    ) -> Result<core::result::Result<Vec<u8>, Sw>> {
        let mut nonce = [0; 4];
        if self.operation == 2 {
            openssl::rand::rand_bytes(&mut nonce).map_err(|_| Sw(0x6581))?;
        }
        let reply = self.reply;
        let interrupted = reply.encode(&[1, 0x64, 0], usize::MAX)?;
        let fallback = verified.receipt(0, &interrupted).map_err(|_| Sw(0x6581))?;
        let iccid = self.iccid;
        let callback: vesta_card::PushReceipt = if fallback.is_empty() {
            Box::new(|_, _| Ok(()))
        } else {
            let Some((route, limit)) = self.route else {
                return Ok(Err(Sw::CONDITIONS));
            };
            let capacity = verified
                .max_response_data(submit::packet_limit(limit, verified.response_header_len()));
            if capacity < interrupted.len() {
                return Ok(Err(Sw::LENGTH));
            }
            submit_completion(Arc::clone(&verified), iccid, route, move |data| {
                reply.encode(data, capacity)
            })
        };
        if let Err(sw) = card.start_ota_push(self.tar, self.operation, self.fields, nonce, callback)
        {
            return Ok(Err(sw));
        }
        // Reserve a durable interrupted-command receipt before returning to the terminal.
        // Reset drops the per-port callback and releases this receipt for delivery.
        if let Some((route, limit)) = self.route.filter(|_| !fallback.is_empty()) {
            submit::queue(db, &iccid, route, limit, &fallback)?;
        }
        let report = if !fallback.is_empty() && !self.submit_requested {
            verified.receipt(8, &[]).map_err(|_| Sw(0x6581))?
        } else {
            Vec::new()
        };
        Ok(Ok(report))
    }
}
