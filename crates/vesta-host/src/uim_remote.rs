//! Linux Qualcomm Remote UIM reader. The modem originates card commands.
mod compat;
#[cfg(test)]
mod direct_tests;
mod endpoint;
mod session;
mod transport;
mod wire;

use crate::{runtime::Host, Error};
use session::{Request, Session};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use transport::Transport;
pub(crate) use transport::TransportMode;
use vesta_ccid::ReaderCard;
use wire::{Event, Indication};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(250);
static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

pub(crate) fn serve(
    mut host: Host,
    device: &str,
    slot: u32,
    compat_enabled: bool,
    requested_mode: TransportMode,
) -> Result<(), Error> {
    if !std::path::Path::new(device).is_absolute() {
        return Err("Remote UIM requires an absolute QMI device path".into());
    }
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // This standalone command owns the handlers until process exit.
        if unsafe { libc::signal(signal, stop as *const () as libc::sighandler_t) } == libc::SIG_ERR
        {
            return Err(io::Error::last_os_error().into());
        }
    }
    // Once an offer is accepted, a proxy outage must never trigger a direct CTL_SYNC.
    let mut accepted_mode = None;
    let mut delay = 1;
    // A shared proxy can retain outstanding transactions after releasing a CID.
    let mut transaction = 0u16;
    while !STOP.load(Ordering::Relaxed) {
        let next_mode = accepted_mode.unwrap_or(requested_mode);
        let result = Transport::open(device, next_mode).and_then(|mut transport| {
            let mode = transport.mode();
            run(
                &mut transport,
                &mut host,
                slot,
                compat_enabled,
                &STOP,
                &mut transaction,
                || {
                    eprintln!("Remote UIM available on {device}, slot {slot} ({mode})");
                    accepted_mode = Some(mode);
                    delay = 1;
                },
            )
        });
        if host.failed {
            return Err("Remote UIM card storage failure".into());
        }
        if let Err(e) = result {
            if STOP.load(Ordering::Relaxed) {
                return Err(format!("Remote UIM shutdown on {device}: {e}").into());
            }
            if accepted_mode.is_none() {
                return Err(format!("Remote UIM on {device}: {e}").into());
            }
            eprintln!("Remote UIM on {device}: {e}. Reconnecting in {delay}s");
            for _ in 0..delay * 4 {
                if STOP.load(Ordering::Relaxed) {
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

trait RemoteCard: ReaderCard {
    fn isdr_selected(&self, channel: u8) -> bool;
}

impl RemoteCard for Host {
    fn isdr_selected(&self, channel: u8) -> bool {
        !self.failed && self.card.isdr_selected(channel)
    }
}

fn run(
    transport: &mut Transport,
    card: &mut impl RemoteCard,
    slot: u32,
    compat_enabled: bool,
    stop: &AtomicBool,
    transaction: &mut u16,
    mut available: impl FnMut(),
) -> io::Result<()> {
    let mut session = Session::new(card, slot).with_compat(compat_enabled);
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
                    available();
                    offered = true;
                }
                if frame.message == wire::APDU {
                    session.acknowledged();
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
    if stop.load(Ordering::Relaxed) {
        *transaction = transaction.wrapping_add(1).max(1);
        return drain_result.and(withdraw(transport, slot, *transaction));
    }
    drain_result
}

fn withdraw(transport: &mut Transport, slot: u32, withdraw: u16) -> io::Result<()> {
    transport.send(
        withdraw,
        wire::EVENT,
        &wire::event(slot, Event::Unavailable)?,
    )?;
    let deadline = Instant::now() + REQUEST_TIMEOUT;
    while let Some(frame) = transport.receive(deadline)? {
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
