//! GlobalPlatform Card API 1.6 registry entry points.
use super::{aid, util, ExceptionClass, Exec, Execution, MethodType, Value, FAULT};
use crate::Error;

// Discriminants match the interface method tokens in globalplatform.exp.
#[repr(u8)]
#[derive(Clone, Copy)]
pub(super) enum Method {
    Deregister,
    Aid,
    Privileges,
    State,
    Associated,
    Privileged,
    Register,
    SetState,
}

impl Method {
    pub(super) fn resolve(token: u8) -> crate::Result<Self> {
        Ok(match token {
            0 => Self::Deregister,
            1 => Self::Aid,
            2 => Self::Privileges,
            3 => Self::State,
            4 => Self::Associated,
            5 => Self::Privileged,
            6 => Self::Register,
            7 => Self::SetState,
            _ => return Err(Error::Unsupported),
        })
    }

    pub(super) fn args(self) -> &'static [MethodType] {
        use MethodType::*;
        match self {
            Self::Deregister | Self::Register | Self::Privileged | Self::SetState => &[Short],
            Self::Privileges => &[Buffer, Short],
            Self::Associated => &[Aid],
            Self::Aid | Self::State => &[],
        }
    }

    pub(super) fn result(self) -> Option<MethodType> {
        match self {
            Self::Deregister | Self::Register => None,
            Self::Aid => Some(MethodType::Aid),
            _ => Some(MethodType::Short),
        }
    }

    pub(super) fn invoke(
        self,
        cx: &mut Execution<'_>,
        args: &[Value],
    ) -> Result<Option<Value>, util::UtilError> {
        use util::UtilError::InvalidArguments;
        use Value::Short;
        let Some((&Value::GpRegistryEntry(owner), args)) = args.split_first() else {
            return Err(InvalidArguments);
        };
        let env = cx.environment;
        let local = owner == env.current;
        let (state, reset, domain, dirty) = if local {
            (
                env.content_state.ok_or(InvalidArguments)?,
                env.card_reset_privilege,
                env.gp_domain,
                cx.dirty,
            )
        } else {
            let app = env.peer_applets.get(owner).ok_or(InvalidArguments)?;
            (
                &app.content_state,
                app.has_card_reset(),
                app.associated_security_domain(),
                &app.dirty,
            )
        };
        let services = env.service_directory.get(owner).and_then(Option::as_deref);
        let result = match (self, args) {
            (Self::Deregister | Self::Register, [Short(value)]) => {
                let name = *value as u16;
                let Some(entry) = services.filter(|_| local) else {
                    cx.raise_with_reason(ExceptionClass::Iso, 0x6985);
                    return Ok(None);
                };
                let register = matches!(self, Self::Register);
                let position = entry.registered().binary_search(&name);
                if register {
                    let occupied = env
                        .service_directory
                        .iter()
                        .flatten()
                        .any(|peer| peer.provides(name));
                    if occupied || !entry.permits(name) {
                        cx.raise_with_reason(ExceptionClass::Iso, 0x6985);
                        return Ok(None);
                    }
                } else if position.is_err() {
                    cx.raise_with_reason(ExceptionClass::Iso, 0x6a88);
                    return Ok(None);
                }
                if !cx.journal_service_change(owner, name, !register, dirty.get()) {
                    return Ok(None);
                }
                match position {
                    Ok(i) => {
                        entry.registered().remove(i);
                    }
                    Err(i) => entry.registered().insert(i, name),
                }
                dirty.set(true);
                return Ok(None);
            }
            (Self::Aid, []) => Value::Aid(owner),
            (Self::State, []) => Short(i16::from(state.get().0 as i8)),
            (Self::Associated, [Value::Null]) => Short(0),
            (Self::Associated, [aid]) => {
                let name = aid::Name::resolve(cx, *aid)?;
                Short(i16::from(domain == Some(name.as_slice())))
            }
            (Self::Privileged, [Short(privilege)]) => Short(i16::from(
                reset && *privilege == 5 || services.is_some() && *privilege == 15,
            )),
            (Self::Privileges, [out, Short(off)]) => {
                let bytes = [u8::from(reset) << 2, u8::from(services.is_some()), 0];
                if util::store_bytes(cx, *out, *off, &bytes)?.is_none() {
                    return Ok(None);
                }
                Short(off.wrapping_add(3))
            }
            (Self::SetState, [Short(requested)]) => {
                let current = state.get();
                let lock = (*requested as u8) & 0x80 != 0;
                let locked = current.0 & 0x80 != 0;
                let next = if !local && (lock || locked) {
                    None
                } else if locked && !lock {
                    Some(super::ContentState(current.0 & 0x7f))
                } else {
                    current.transition(*requested as u8)
                };
                if let Some(next) = next {
                    if !cx.journal_registry_state(owner, current, dirty.get()) {
                        return Ok(None);
                    }
                    state.set(next);
                    dirty.set(true);
                }
                Short(i16::from(next.is_some()))
            }
            _ => return Err(InvalidArguments),
        };
        Ok(Some(result))
    }
}

impl Execution<'_> {
    pub(super) fn lookup_global_service(
        &mut self,
        aid: Value,
        name: u16,
        interface: u16,
    ) -> Exec<Option<Value>> {
        let env = self.environment;
        let provider = if aid == Value::Null {
            env.service_directory
                .iter()
                .position(|entry| entry.as_ref().is_some_and(|e| e.provides(name)))
        } else {
            let requested = aid::Name::resolve(self, aid).map_err(|_| FAULT)?;
            env.aids
                .iter()
                .position(|aid| aid == requested.as_slice())
                .filter(|&i| {
                    env.service_directory
                        .get(i)
                        .and_then(Option::as_ref)
                        .is_some_and(|entry| {
                            entry
                                .declared
                                .iter()
                                .any(|&d| crate::application::GlobalServices::matches(d, name))
                        })
                })
        };
        let Some(provider) = provider else {
            return Ok(Some(Value::Null));
        };
        // GPSystem.GLOBAL_SERVICE_IDENTIFIER is the signed byte 0x80.
        Ok(self
            .get_shareable(Value::Aid(provider), -128)?
            .map(|value| {
                if self.accepts(MethodType::Interface(interface), value) {
                    value
                } else {
                    Value::Null
                }
            }))
    }
}
