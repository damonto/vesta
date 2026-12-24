//! GlobalPlatform Java Card API access to the caller's associated Security Domain.
mod scp11;

use super::{keys, AraSession, Card, CardBackend, Command, Result, Sw};
use alloc::{collections::BTreeMap, vec, vec::Vec};
use core::cell::RefCell;
use vesta_profile::{
    Applet, AppletSession, GpChannelOperation as Op, GpChannelService, WritableFiles,
};

#[derive(Default)]
pub(crate) struct State {
    session: Option<AraSession>,
    aborted: bool,
    certificates: super::scp11::Certificates,
    scp11_domain: Option<Vec<u8>>,
    remaining: alloc::collections::VecDeque<u8>,
}
impl State {
    pub(crate) fn check_continuation(&mut self, cmd: Option<&Command>) -> Result<()> {
        self.certificates.check_continuation(cmd)
    }

    pub(crate) fn has_pending_response(&self) -> bool {
        !self.remaining.is_empty()
    }

    fn scp11c_domain(&self) -> Option<&[u8]> {
        self.session
            .as_ref()
            .filter(|session| session.is_scp11c())
            .and(self.scp11_domain.as_deref())
    }

    fn next_page(&mut self) -> Vec<u8> {
        self.remaining
            .drain(..self.remaining.len().min(256))
            .collect()
    }
}
pub(crate) type Sessions = BTreeMap<Vec<u8>, State>;

struct Adapter<'a> {
    iccid: [u8; 10],
    other_scp11c: Vec<Vec<u8>>,
    states: RefCell<&'a mut Sessions>,
    backend: RefCell<&'a mut dyn CardBackend>,
    files: &'a dyn WritableFiles,
}

impl Card {
    pub(super) fn scp11c_domains_except(&self, channel: usize) -> impl Iterator<Item = &[u8]> {
        self.port
            .channels
            .iter()
            .enumerate()
            .filter_map(move |(i, ch)| (i != channel).then_some(ch.as_ref()).flatten())
            .flat_map(|ch| {
                let direct = ch
                    .domain
                    .as_ref()
                    .and_then(|sd| sd.secure.as_ref())
                    .filter(|s| s.is_scp11c())
                    .map(|_| ch.aid.as_slice());
                direct
                    .into_iter()
                    .chain(ch.applet_scp.values().filter_map(State::scp11c_domain))
            })
    }

    pub(crate) fn with_applet_security<T>(
        &mut self,
        channel: usize,
        channels: &[Option<usize>],
        backend: &mut impl CardBackend,
        callback: impl FnOnce(&[Applet], AppletSession<'_>) -> Result<T>,
    ) -> Result<T> {
        let iccid = self.active_profile().ok_or(Sw::CONDITIONS)?.wire_iccid();
        let mut states = core::mem::take(
            &mut self.port.channels[channel]
                .as_mut()
                .ok_or(Sw::CONDITIONS)?
                .applet_scp,
        );
        let other_scp11c = self
            .scp11c_domains_except(channel)
            .map(<[u8]>::to_vec)
            .collect();
        let result = self.with_applets(channels, |apps, session| {
            let service = Adapter {
                iccid,
                other_scp11c,
                states: RefCell::new(&mut states),
                backend: RefCell::new(backend),
                files: session.writable_files.ok_or(Sw::CONDITIONS)?,
            };
            callback(
                apps,
                AppletSession {
                    gp_channel: Some(&service),
                    ..session
                },
            )
        });
        self.port.channels[channel]
            .as_mut()
            .ok_or(Sw::CONDITIONS)?
            .applet_scp = states;
        result
    }
}

impl GpChannelService for Adapter<'_> {
    fn remaining_response(&self, applet: &[u8]) -> usize {
        self.states
            .borrow()
            .get(applet)
            .map_or(0, |state| state.remaining.len())
    }

    fn exchange(
        &self,
        associated: Option<&[u8]>,
        applet: &[u8],
        op: Op,
        input: &[u8],
    ) -> core::result::Result<Vec<u8>, u16> {
        self.exchange_checked(associated, applet, op, input)
            .map_err(|sw| sw.0)
    }
}

impl Adapter<'_> {
    fn exchange_checked(
        &self,
        associated: Option<&[u8]>,
        applet: &[u8],
        op: Op,
        input: &[u8],
    ) -> Result<Vec<u8>> {
        let mut states = self.states.borrow_mut();
        if op == Op::Reset {
            states.remove(applet);
            return Ok(Vec::new());
        }
        let domain = self
            .files
            .associated_domain(associated)
            .ok_or(Sw::CONDITIONS)?;
        if domain.life_cycle & 0x80 != 0 {
            states.remove(applet);
            return Err(Sw::CONDITIONS);
        }
        let state = states.get_mut(applet);
        let level = state
            .as_ref()
            .and_then(|s| s.session.as_ref())
            .map_or(0, |s| s.current_security_level());
        if op == Op::Level {
            return Ok(vec![level]);
        }
        if let Op::Process {
            header: [cla, ins, p1, p2],
            le,
            extended,
            transport,
        } = op
        {
            let class = if cla & 0x40 == 0 {
                cla & 0xfc
            } else {
                (cla & 0x90) | (cla & 0x20) >> 3
            };

            let cmd = Command {
                cla,
                ins,
                p1,
                p2,
                data: input,
                le,
                extended,
            };
            if !(matches!(class, 0x80 | 0x84) || class == 0 && matches!(ins, 0xca | 0xc0)) {
                return Err(Sw::CLASS);
            }
            if ins == 0xc0 && class != 0x84 {
                if !cmd.is_get_response() {
                    return Err(Sw::PARAM);
                }
                let state = state
                    .filter(|s| s.has_pending_response())
                    .ok_or(Sw::CONDITIONS)?;
                return Ok(state.next_page());
            }
            let mutual = cmd.is_scp11_mutual();
            if let Some(s) = states.get_mut(applet) {
                if matches!(ins, 0x50 | 0x82 | 0x2a | 0x78 | 0x7a)
                    || ins == 0xca && scp11::is_data_object(p1, p2)
                {
                    s.remaining.clear();
                }
            }
            if mutual || ins == 0x2a || ins == 0xca && class != 0x84 {
                let occupied = mutual
                    && (self.other_scp11c.iter().any(|aid| aid == domain.aid)
                        || states.iter().any(|(aid, state)| {
                            aid != applet && state.scp11c_domain() == Some(domain.aid)
                        }));
                let state = states.entry(applet.to_vec()).or_default();
                return self.process_scp11(state, associated, applet, &cmd, occupied, transport);
            }
            let state = states.get_mut(applet);
            cmd.check_scp_initiation_length(transport)?;
            match ins {
                0x50 if class == 0x80 => {
                    states.remove(applet);
                    if p2 != 0 {
                        return Err(Sw::PARAM);
                    }
                    let (session, bytes) =
                        keys::start(&domain, &self.iccid, &cmd, *self.backend.borrow_mut())?;
                    states.insert(
                        applet.to_vec(),
                        State {
                            session: Some(session),
                            ..State::default()
                        },
                    );
                    return Ok(bytes);
                }
                0x82 | 0x78 | 0x7a if class == 0x84 => {
                    let state = state.ok_or(Sw(0x6982))?;
                    let session = state.session.as_mut().ok_or(Sw(0x6982))?;
                    if ins == 0x82 && level != 0 || ins != 0x82 && level == 0 {
                        return Err(Sw::CONDITIONS);
                    }
                    let result = session.open([cla, ins, p1, p2], input).and_then(|data| {
                        if ins == 0x82 {
                            Ok(data)
                        } else {
                            session.response_security_control(ins, p1, p2, &data)
                        }
                    });
                    if result.is_err() {
                        state.session = None;
                        state.aborted = level != 0;
                    }
                    return result;
                }
                0x50 | 0x82 | 0x78 | 0x7a => return Err(Sw::CLASS),
                _ => return Err(Sw(0x6d00)),
            }
        }
        if state.as_ref().is_some_and(|s| s.aborted) {
            return Err(Sw::CONDITIONS);
        }
        match op {
            Op::Wrap => {
                let n = input.len().checked_sub(2).ok_or(Sw::LENGTH)?;
                let sw = u16::from_be_bytes([input[n], input[n + 1]]);
                if let Some(s) = state.and_then(|s| s.session.as_ref()) {
                    s.protect_response(input[..n].to_vec(), sw)
                } else {
                    Ok(input[..n].to_vec())
                }
            }
            Op::Unwrap => {
                let cla = *input.first().ok_or(Sw::LENGTH)?;
                let secure = cla & if cla & 0x40 == 0 { 0x0c } else { 0x20 } != 0;
                if !secure
                    && state.as_ref().is_some_and(|s| s.scp11_domain.is_some())
                    && level & 1 != 0
                {
                    let state = state.ok_or(Sw::CONDITIONS)?;
                    state.session = None;
                    state.aborted = true;
                    return Err(Sw(0x6982));
                }
                if !secure || level & 0x33 == 0 {
                    return Ok(input.to_vec());
                }
                let [cla, ins, p1, p2, body @ ..] = input else {
                    return Err(Sw::LENGTH);
                };
                let body = vesta_profile::apdu::CommandBody::parse(body).ok_or(Sw::LENGTH)?;
                if body.le.is_some() {
                    return Err(Sw::LENGTH);
                }
                let state = state.ok_or(Sw::CONDITIONS)?;
                let session = state.session.as_mut().ok_or(Sw::CONDITIONS)?;
                let plain = match session.open_application(
                    [*cla, *ins, *p1, *p2],
                    body.data,
                    body.extended,
                ) {
                    Ok(bytes) => bytes,
                    Err(_) => {
                        state.session = None;
                        state.aborted = true;
                        return Err(Sw(0x6982));
                    }
                };
                let mut result = vec![
                    cla & if cla & 0x40 == 0 { !0x0c } else { !0x20 },
                    *ins,
                    *p1,
                    *p2,
                ];
                if body.extended && !plain.is_empty() {
                    result.push(0);
                    result.extend(
                        u16::try_from(plain.len())
                            .map_err(|_| Sw::LENGTH)?
                            .to_be_bytes(),
                    );
                } else {
                    result.push(u8::try_from(plain.len()).map_err(|_| Sw::LENGTH)?);
                }
                result.extend(plain);
                Ok(result)
            }
            Op::Decrypt | Op::Encrypt => {
                if level & 0xc0 == 0 {
                    return Err(Sw::CONDITIONS);
                }
                state
                    .and_then(|s| s.session.as_ref())
                    .ok_or(Sw::CONDITIONS)?
                    .sensitive_data(input, op == Op::Encrypt)
            }
            _ => Err(Sw::CONDITIONS),
        }
    }
}
