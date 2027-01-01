//! Linux Qualcomm Remote UIM reader. The modem originates card commands.
#[cfg(test)]
mod direct_tests;
mod endpoint;
mod local;
mod session;
mod transport;
mod wire;

use crate::Error;
use session::{Request, Session};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use transport::Transport;
pub use transport::TransportMode;
#[cfg(test)]
use vesta_ccid::ReaderCard;
use vesta_host::cli_support::ReaderBackend;
use wire::{Event, Indication};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(250);

#[derive(Default)]
pub(crate) struct LocalManagement {
    pub provisioning: bool,
}

pub(crate) fn serve(
    mut card: impl ReaderBackend,
    device: &str,
    slot: u32,
    local: Option<LocalManagement>,
    requested_mode: TransportMode,
    stop: &AtomicBool,
) -> Result<(), Error> {
    if !std::path::Path::new(device).is_absolute() {
        return Err("Remote UIM requires an absolute QMI device path".into());
    }
    // Vesta's global TB following T=15 advertises MANAGE LSI on multi-port cards.
    if local.is_some() && card.cold_atr().get(8).is_none_or(|tb| tb & 1 != 0) {
        return Err("local ES10 requires a single-port card".into());
    }
    let mut server = local
        .map(|config| local::Server::bind(device, slot, config))
        .transpose()?;
    // Once an offer is accepted, a proxy outage must never trigger a direct CTL_SYNC.
    let mut accepted_mode = None;
    let mut delay = 1;
    // A shared proxy can retain outstanding transactions after releasing a CID.
    let mut transaction = 0u16;
    while !stop.load(Ordering::Relaxed) {
        if server.as_ref().is_some_and(|s| !s.same_device()) {
            return Err("Remote UIM device changed, refusing to reattach".into());
        }
        let next_mode = accepted_mode.unwrap_or(requested_mode);
        let attempt = Instant::now();
        let local_enabled = server.is_some();
        let mut result = Transport::open(device, next_mode).and_then(|mut transport| {
            let mode = transport.mode();
            run(
                &mut transport,
                &mut card,
                slot,
                server.as_mut(),
                stop,
                &mut transaction,
                || {
                    eprintln!("Remote UIM available on {device}, slot {slot} ({mode})");
                    accepted_mode = Some(mode);
                    if !local_enabled {
                        delay = 1;
                    }
                },
            )
        });
        if let Some(server) = server.as_mut() {
            server.invalidate()?;
            if let Some(change) = result.as_mut().ok().and_then(Option::take) {
                server.complete_handoff(change, &mut card, stop);
            }
        }
        if card.failed() {
            return Err("Remote UIM card storage failure".into());
        }
        if let Err(e) = result {
            if stop.load(Ordering::Relaxed) {
                return Err(format!("Remote UIM shutdown on {device}: {e}").into());
            }
            if accepted_mode.is_none() {
                return Err(format!("Remote UIM on {device}: {e}").into());
            }
            // A modem can repeatedly accept an offer without activating the
            // card. Keep backing off across those short-lived offers.
            if attempt.elapsed() >= Duration::from_secs(60) {
                delay = 1;
            }
            eprintln!("Remote UIM on {device}: {e}. Reconnecting in {delay}s");
            for _ in 0..delay * 4 {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(POLL);
            }
            delay = (delay * 2).min(30);
        }
    }
    Ok(())
}

struct Pending {
    transaction: u16,
    message: u16,
    sent_at: Instant,
}

impl Pending {
    fn deadline(&self) -> Instant {
        self.sent_at + REQUEST_TIMEOUT
    }

    fn matches(&self, transaction: u16, message: u16) -> bool {
        self.transaction == transaction && self.message == message
    }
}

fn run(
    transport: &mut Transport,
    card: &mut impl ReaderBackend,
    slot: u32,
    mut server: Option<&mut local::Server>,
    stop: &AtomicBool,
    transaction: &mut u16,
    mut available: impl FnMut(),
) -> io::Result<Option<local::Change>> {
    let mut session = Session::new(card, slot);
    session.local = server.is_some();
    let mut pending: Option<Pending> = None;
    let mut offered = false;
    let mut request = Some(Request {
        message: wire::EVENT,
        body: wire::event(slot, Event::Available)?,
    });
    let drain_result = loop {
        // A sent response belongs to the card until the modem acknowledges it.
        if stop.load(Ordering::Relaxed) && !session.has_active_exchange() {
            break Ok(());
        }
        if pending.is_none() {
            if request.is_none() {
                // Finish delivering the failing response, but never execute
                // another APDU or advertise a failed card to local clients.
                if !session.has_active_exchange() && session.reader().failed() {
                    break Err(io::Error::other("card storage failure"));
                }
                request = session.next()?;
            }
            if let Some(req) = request.take() {
                *transaction = transaction.wrapping_add(1).max(1);
                transport.send(*transaction, req.message, &req.body)?;
                log::debug!(
                    "Remote UIM slot={slot} request={:#06x} transaction={transaction}",
                    req.message
                );
                pending = Some(Pending {
                    transaction: *transaction,
                    message: req.message,
                    sent_at: Instant::now(),
                });
            }
        }
        let now = Instant::now();
        let request_deadline = pending.as_ref().map(Pending::deadline);
        if let Some(sent) = pending.as_ref().filter(|sent| sent.deadline() <= now) {
            break Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "Remote UIM acknowledgement timed out (message {:#06x}, transaction {})",
                    sent.message, sent.transaction
                ),
            ));
        }
        let deadline = request_deadline.map_or(now + POLL, |deadline| deadline.min(now + POLL));
        if let Some(server) = server.as_deref_mut().filter(|_| offered) {
            let busy = pending.is_some() || session.busy();
            match server.poll(transport, session.reader(), deadline, busy)? {
                // Waiting for the first TPDU also blocks local APDUs. Only an
                // in-flight QMI request should defer activation recovery.
                local::Action::Continue if pending.is_none() && server.stalled(Instant::now()) => {
                    *transaction = transaction.wrapping_add(1).max(1);
                    withdraw(transport, slot, *transaction, false)?;
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "card activation stalled after offer or power loss",
                    ));
                }
                local::Action::Modem => (),
                local::Action::Continue => continue,
                local::Action::Write(change) => {
                    if busy || stop.load(Ordering::Relaxed) || !server.same_device() {
                        server.finish(change, Err(local::Status::Busy));
                        continue;
                    }
                    *transaction = transaction.wrapping_add(1).max(1);
                    if let Err(error) = withdraw(transport, slot, *transaction, true) {
                        server.finish(change, Err(local::Status::Busy));
                        return Err(error);
                    }
                    return Ok(Some(change));
                }
            }
        }
        let Some(frame) = transport.receive(deadline)? else {
            continue;
        };
        match frame.flags {
            2 => {
                let Some(sent) = pending
                    .as_ref()
                    .filter(|sent| sent.matches(frame.transaction, frame.message))
                else {
                    continue;
                };
                if let Err(error) = wire::check_result(&frame.body) {
                    break Err(error);
                }
                log::debug!(
                    "Remote UIM slot={slot} ack={:#06x} transaction={} elapsed_us={}",
                    sent.message,
                    sent.transaction,
                    sent.sent_at.elapsed().as_micros()
                );
                pending = None;
                if !offered {
                    if let Some(server) = server.as_deref_mut() {
                        server.offered();
                    }
                    available();
                    offered = true;
                }
                if frame.message == wire::APDU
                    && session.acknowledged()
                    && !session.reader().failed()
                {
                    if let Some(server) = server.as_deref_mut() {
                        server.confirmed();
                    }
                }
            }
            4 => {
                let Some(ind) = wire::parse_indication(frame.message, &frame.body, slot)? else {
                    continue;
                };
                log::debug!("Remote UIM slot={slot} indication={:#06x}", frame.message);
                if let Indication::Apdu { id, command } = ind {
                    if !stop.load(Ordering::Relaxed) {
                        session.enqueue(id, command)?;
                    }
                    continue;
                }
                // CONNECT may arrive before the modem acknowledges the initial offer.
                if let Some(sent) = pending.take_if(|_| offered) {
                    log::debug!(
                        "Remote UIM slot={slot} indication superseded transaction={}",
                        sent.transaction
                    );
                }
                if stop.load(Ordering::Relaxed) {
                    break Ok(());
                }
                if let Some(server) = server.as_deref_mut() {
                    eprintln!("Remote UIM slot={slot} modem event {ind:?}");
                    server.invalidate()?;
                }
                request = match ind {
                    Indication::Disconnect | Indication::PowerDown => {
                        session.down();
                        None
                    }
                    _ => Some(session.power_up(matches!(ind, Indication::Reset))?),
                };
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected QMI service flags",
                ))
            }
        }
    };
    if stop.load(Ordering::Relaxed) || session.reader().failed() {
        *transaction = transaction.wrapping_add(1).max(1);
        return drain_result
            .and(withdraw(transport, slot, *transaction, false))
            .map(|_| None);
    }
    drain_result.map(|_| None)
}

fn withdraw(
    transport: &mut Transport,
    slot: u32,
    withdraw: u16,
    maintenance: bool,
) -> io::Result<()> {
    transport.send(
        withdraw,
        wire::EVENT,
        &wire::event(slot, Event::Unavailable)?,
    )?;
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    while let Some(frame) = transport.receive(deadline)? {
        if maintenance
            && frame.flags == 4
            && matches!(
                wire::parse_indication(frame.message, &frame.body, slot)?,
                Some(
                    Indication::Apdu { .. }
                        | Indication::Connect
                        | Indication::PowerUp
                        | Indication::Reset
                )
            )
        {
            return Err(io::Error::other("modem activity during withdrawal"));
        }
        if frame.flags == 2 && frame.transaction == withdraw && frame.message == wire::EVENT {
            return wire::check_result(&frame.body);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "Remote UIM withdrawal timed out",
    ))
}

#[cfg(test)]
mod tests;
