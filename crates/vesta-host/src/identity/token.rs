//! Linux PKCS#11 signer for the long-lived eUICC identity key.
use crate::cli::parse_hex_octets;
use crate::Error;
use cryptoki::{
    context::{CInitializeArgs, CInitializeFlags, Pkcs11},
    mechanism::Mechanism,
    object::{Attribute, KeyType, ObjectClass, ObjectHandle},
    session::{Session, UserType},
    types::RawAuthPin,
};
use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex},
};

pub(crate) struct TokenConfig<'a> {
    pub module: &'a Path,
    pub serial: &'a str,
    pub key_id: &'a str,
    pub pin_file: &'a Path,
}

struct Module(Pkcs11);

impl Drop for Module {
    fn drop(&mut self) {
        let _ = self.0.clone().finalize();
    }
}

struct TokenSession {
    // PKCS#11 sessions must be closed before C_Finalize.
    session: Session,
    _module: Module,
}

pub(super) struct TokenKey {
    token: Arc<Mutex<TokenSession>>,
    handle: ObjectHandle,
}

impl TokenKey {
    pub fn open(config: TokenConfig<'_>) -> Result<Self, Error> {
        if !config.module.is_absolute() || config.serial.trim().is_empty() {
            return Err("expected an absolute PKCS#11 module path and token serial".into());
        }
        let client = Pkcs11::new(config.module)?;
        client.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))?;
        let module = Module(client);
        let mut matched = None;
        for slot in module.0.get_slots_with_token()? {
            let info = module.0.get_token_info(slot)?;
            if info.serial_number() == config.serial && matched.replace(slot).is_some() {
                return Err("ambiguous PKCS#11 token serial".into());
            }
        }
        let session = module
            .0
            .open_ro_session(matched.ok_or("PKCS#11 token missing")?)?;
        let pin = RawAuthPin::new(Box::new(fs::read(config.pin_file)?));
        session.login_with_raw(UserType::User, &pin)?;
        drop(pin);
        let token = Arc::new(Mutex::new(TokenSession {
            session,
            _module: module,
        }));
        Self::find(token, config.key_id)
    }

    pub fn additional(&self, id: &str) -> Result<Self, Error> {
        Self::find(Arc::clone(&self.token), id)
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

    pub fn sign(&self, digest: &[u8; 32]) -> crate::der::Result<Vec<u8>> {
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
