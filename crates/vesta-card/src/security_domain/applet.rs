//! GlobalPlatform Java Card API access to the caller's associated Security Domain.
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
}
pub(crate) type Sessions = BTreeMap<Vec<u8>, State>;

struct Adapter<'a> {
    iccid: [u8; 10],
    states: RefCell<&'a mut Sessions>,
    backend: RefCell<&'a mut dyn CardBackend>,
    files: &'a dyn WritableFiles,
}

impl Card {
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
        let result = self.with_applets(channels, |apps, session| {
            let service = Adapter {
                iccid,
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
            if !matches!(class, 0x80 | 0x84) {
                return Err(Sw::CLASS);
            }
            let cmd = Command {
                cla,
                ins,
                p1,
                p2,
                data: input,
                le,
                extended,
            };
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
                            aborted: false,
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
