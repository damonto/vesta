//! PKCS#11 module, authenticated token session and eUICC signing key lifetimes.
use crate::input::parse_hex_octets;
use crate::{Error, HostError};
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    mechanism::Mechanism,
    object::{Attribute, KeyType, ObjectClass, ObjectHandle},
    session::{Session, UserType},
    types::RawAuthPin,
};
use std::{
    fmt,
    path::Path,
    sync::{Arc, Mutex},
};

struct Module(Pkcs11);

impl Drop for Module {
    fn drop(&mut self) {
        let _ = self.0.clone().finalize();
    }
}

struct TokenSession {
    // PKCS#11 sessions must be closed before C_Finalize.
    session: Session,
    _module: Arc<Module>,
}

/// An initialized native module. Load it once per provider in the process.
/// Its sessions keep it initialized until the last handle is dropped.
pub struct Pkcs11Module {
    inner: Arc<Module>,
}

impl Pkcs11Module {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, HostError> {
        let path = path.as_ref();
        if !path.is_absolute() {
            return Err(HostError::configuration(
                "expected an absolute PKCS#11 module path",
            ));
        }
        let client = Pkcs11::new(path).map_err(HostError::configuration)?;
        client
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(HostError::configuration)?;
        Ok(Self {
            inner: Arc::new(Module(client)),
        })
    }

    /// Log in to the token with the given serial and select its hexadecimal CKA_ID.
    /// The PIN is consumed as raw bytes. Clone the returned signer for other cards.
    pub fn login(
        &self,
        serial: &str,
        key_id: &str,
        pin: Vec<u8>,
    ) -> Result<Pkcs11Signer, HostError> {
        let session = self
            .authenticate(serial, &RawAuthPin::new(Box::new(pin)))
            .map_err(HostError::Configuration)?;
        Pkcs11Signer::find(Arc::new(Mutex::new(session)), key_id).map_err(HostError::Configuration)
    }

    fn authenticate(&self, serial: &str, pin: &RawAuthPin) -> Result<TokenSession, Error> {
        if serial.trim().is_empty() {
            return Err("expected a PKCS#11 token serial".into());
        }
        let client = &self.inner.0;
        let mut matched = None;
        for slot in client.get_slots_with_token()? {
            let info = client.get_token_info(slot)?;
            if info.serial_number() == serial && matched.replace(slot).is_some() {
                return Err("ambiguous PKCS#11 token serial".into());
            }
        }
        let session = client.open_ro_session(matched.ok_or("PKCS#11 token missing")?)?;
        session.login_with_raw(UserType::User, pin)?;
        Ok(TokenSession {
            session,
            _module: Arc::clone(&self.inner),
        })
    }
}

/// A key in an authenticated token session. Clones share the session and serialize its operations.
#[derive(Clone)]
pub struct Pkcs11Signer {
    token: Arc<Mutex<TokenSession>>,
    handle: ObjectHandle,
}

impl fmt::Debug for Pkcs11Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11Signer").finish_non_exhaustive()
    }
}

impl Pkcs11Signer {
    /// Select another signing key on the same authenticated token by hexadecimal CKA_ID.
    pub fn with_key_id(&self, id: &str) -> Result<Self, HostError> {
        Self::find(Arc::clone(&self.token), id).map_err(HostError::Configuration)
    }

    fn find(token: Arc<Mutex<TokenSession>>, id: &str) -> Result<Self, Error> {
        let id = parse_hex_octets(id)?;
        if id.is_empty() {
            return Err("empty PKCS#11 key ID".into());
        }
        let keys = token
            .lock()
            .map_err(|_| "PKCS#11 session unavailable")?
            .session
            .find_objects(&[
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::KeyType(KeyType::EC),
                Attribute::Token(true),
                Attribute::Sign(true),
                Attribute::Sensitive(true),
                Attribute::Extractable(false),
                Attribute::Id(id),
            ])?;
        let [key] = keys.as_slice() else {
            return Err(
                "expected one sensitive, non-extractable EC signing key with that ID".into(),
            );
        };
        Ok(Self {
            token,
            handle: *key,
        })
    }

    pub(super) fn sign(&self, digest: &[u8; 32]) -> crate::der::Result<Vec<u8>> {
        let result = self
            .token
            .lock()
            .map_err(|_| vesta_card::Sw(0x6982))?
            .session
            .sign(&Mechanism::Ecdsa, self.handle, digest)
            .map_err(|_| vesta_card::Sw(0x6982))?;
        if result.len() != 64 {
            return Err(vesta_card::Sw(0x6982));
        }
        Ok(result)
    }
}
