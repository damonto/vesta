//! TS 102 241 Annex A. Timer and service identifiers belong exclusively to one Toolkit registry.
use crate::Shared;
use core::cell::Cell;

#[cfg(feature = "std")]
type Pool = std::sync::Mutex<u8>;
#[cfg(not(feature = "std"))]
type Pool = core::cell::RefCell<u8>;

// Each exclusive event has a fixed bit shared by all instances, including locked ones.
pub(crate) type ExclusiveEvents = Identifiers<0>;
pub(crate) type Timers = Identifiers<1>;

pub(crate) struct Identifiers<const FIRST: i16> {
    occupied: Shared<Pool>,
    owned: Cell<u8>,
    limit: u8,
}

impl<const FIRST: i16> Identifiers<FIRST> {
    pub(crate) fn new(peer: Option<&Self>, limit: u8) -> Self {
        Self {
            occupied: peer.map(|p| p.occupied.clone()).unwrap_or_default(),
            owned: Cell::new(0),
            limit,
        }
    }

    fn pool(&self) -> impl core::ops::DerefMut<Target = u8> + '_ {
        #[cfg(feature = "std")]
        {
            self.occupied
                .lock()
                .expect("interrupted identifier allocation")
        }
        #[cfg(not(feature = "std"))]
        {
            self.occupied.borrow_mut()
        }
    }

    pub(crate) fn mask(&self) -> u8 {
        self.owned.get()
    }

    pub(crate) fn allocate(&self) -> Option<i16> {
        let mut pool = self.pool();
        if *pool == u8::MAX || self.mask().count_ones() >= u32::from(self.limit) {
            return None;
        }
        let index = pool.trailing_ones();
        *pool |= 1 << index;
        self.owned.set(self.mask() | (1 << index));
        Some(index as i16 + FIRST)
    }

    pub(crate) fn release(&self, id: i16) -> bool {
        if !(FIRST..FIRST + 8).contains(&id) || self.mask() & (1 << (id - FIRST)) == 0 {
            return false;
        }
        self.restore(self.mask() & !(1 << (id - FIRST)))
    }

    pub(crate) fn restore(&self, owned: u8) -> bool {
        let mut pool = self.pool();
        let others = *pool & !self.mask();
        if owned & others != 0 || owned.count_ones() > u32::from(self.limit) {
            return false;
        }
        *pool = others | owned;
        self.owned.set(owned);
        true
    }
}

impl<const FIRST: i16> Drop for Identifiers<FIRST> {
    fn drop(&mut self) {
        *self.pool() &= !self.mask();
    }
}

/// Only identifier allocation survives the card session. An accepted add or delete
/// updates routing when the terminal response arrives.
pub(crate) struct Services {
    pub(crate) ids: Identifiers<0>,
    session: Cell<ServiceSession>,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ServiceSession {
    pub(crate) declared: u8,
    pending: Option<(u8, bool)>,
}

impl ServiceSession {
    pub(crate) fn suspended_declarations(self) -> Option<u8> {
        self.pending.is_none().then_some(self.declared)
    }

    pub(crate) fn resumed(declared: u8) -> Self {
        Self {
            declared,
            pending: None,
        }
    }
}

impl Services {
    pub(crate) fn new(peer: Option<&Self>, limit: u8) -> Self {
        Self {
            ids: Identifiers::new(peer.map(|p| &p.ids), limit),
            session: Cell::default(),
        }
    }

    pub(crate) fn session(&self) -> ServiceSession {
        self.session.get()
    }

    pub(crate) fn set_session(&self, state: ServiceSession) {
        self.session.set(state);
    }

    pub(crate) fn release(&self, id: i16) -> bool {
        if !self.ids.release(id) {
            return false;
        }
        let mut state = self.session();
        state.declared &= !(1 << id);
        if state
            .pending
            .is_some_and(|(pending, _)| i16::from(pending) == id)
        {
            state.pending = None;
        }
        self.session.set(state);
        true
    }

    pub(crate) fn start(&self, declaration: Option<(u8, bool)>) {
        let mut state = self.session();
        state.pending = declaration;
        self.session.set(state);
    }

    pub(crate) fn finish(&self, success: bool) {
        let mut state = self.session();
        if let Some((id, add)) = state.pending.take() {
            if success {
                if add {
                    state.declared |= 1 << id;
                } else {
                    state.declared &= !(1 << id);
                }
            }
        }
        self.session.set(state);
    }
}
