//! Session handles and values exchanged with the platform backend.
use crate::{CardProfile, Result, Scp81Client, Sw};
use alloc::vec::Vec;

/// Security context owned by a selected access rule application.
pub type AraSession = alloc::boxed::Box<dyn AraManagement>;
/// A selected ARA owns its transient security context until deselection or reset.
pub trait AraManagement: Send {
    /// Identify SCP11c sessions for the one-session-per-Security-Domain rule.
    fn is_scp11c(&self) -> bool {
        false
    }

    /// Enforce certificate authorizations on a decoded management command before execution.
    fn authorize_domain_command(
        &self,
        _profile: &CardProfile,
        _aid: &[u8],
        _header: [u8; 4],
        _clear: &[u8],
        _personalization_target: Option<&[u8]>,
    ) -> Result<()> {
        if self.current_security_level() & 0x40 != 0 {
            return Err(Sw::CONDITIONS);
        }
        Ok(())
    }

    /// Width of the command MAC for this session.
    fn command_mac_len(&self) -> usize {
        8
    }

    /// GlobalPlatform Current Security Level, encoded according to table 10-1.
    fn current_security_level(&self) -> u8;
    /// Unwrap and verify consecutive AES key replacements under this session's static DEK.
    /// The destination length specifies the number of keys. The first three
    /// bytes of the result per key hold its KCV in command order.
    fn unwrap_scp03_keyset(
        &self,
        _version: u8,
        _fields: &[u8],
        _width: usize,
        _keys: &mut [u8],
    ) -> Result<[u8; 9]> {
        Err(Sw(0x6a81))
    }

    /// Change response security and wrap the acknowledgement at the previous level.
    fn response_security_control(
        &mut self,
        _ins: u8,
        _p1: u8,
        _p2: u8,
        _data: &[u8],
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// Protect the complete response before APDU transport segmentation.
    fn protect_response(&self, data: Vec<u8>, _status: u16) -> Result<Vec<u8>> {
        if self.current_security_level() & 0x10 != 0 {
            return Err(Sw(0x6a81));
        }
        Ok(data)
    }

    /// Verify a protected application command on its dedicated security session.
    fn open_application(
        &mut self,
        header: [u8; 4],
        protected: &[u8],
        _extended: bool,
    ) -> Result<Vec<u8>> {
        self.open(header, protected)
    }

    /// Sensitive data service provided by this Security Domain.
    fn sensitive_data(&self, _data: &[u8], _encrypt: bool) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    fn open(&mut self, header: [u8; 4], protected: &[u8]) -> Result<Vec<u8>>;
}

/// Transient CSIM Mobile IP registration sequence owned by one logical channel.
pub trait MobileIpSession: Send {
    fn command(
        &mut self,
        profile: &CardProfile,
        aid: &[u8],
        option: u8,
        block: u8,
        data: &[u8],
    ) -> Result<Vec<u8>>;
}

/// Result of routing an SMS-PP ENVELOPE after transport reassembly.
pub enum SmsPpOutcome {
    Reply(Vec<u8>),
    SecuredPacket(Vec<u8>),
}

pub type SmsPpReceiver<'a> = &'a mut dyn FnMut(&[u8]) -> Result<()>;

/// One CSIM MS KEY REQUEST. The platform retains the private exponent until
/// KEY GENERATION REQUEST consumes it or the programming session ends.
pub trait CsimKeyAgreement: Send {
    fn ms_result(&self) -> &[u8; 64];
    fn derive_a_key(&self, bs_result: &[u8]) -> Result<zeroize::Zeroizing<[u8; 8]>>;
}

/// A 3G or eHRPD root key exchange (C.S0016-D §§5.3, 5.5, 5.7, 5.9). The private exponent stays
/// in the platform backend until completion, replacement or session teardown.
pub trait CsimRootKeyAgreement: Send {
    fn ms_result(&self) -> &[u8; 128];
    /// Revision-specific 128-bit root material. Revision 3 uses it as the seed for f0.
    fn derive_root_key(&self, bs_result: &[u8]) -> Result<zeroize::Zeroizing<[u8; 16]>>;
}

/// Operator-provisioned f11 family and last confirmed UIM authentication key.
pub struct CsimUak {
    pub family: zeroize::Zeroizing<[u8; 4]>,
    pub key: zeroize::Zeroizing<[u8; 16]>,
}

/// Key identifiers from C.S0016-D Table 4.5.1.22-1 (first KEY_ID octet).
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CsimService {
    Ims = 0x80,
    Bcmcs = 0x40,
    Wlan = 0x20,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProseResponse {
    Accepted,
    /// TS 24.334 §10.3.2.1.6 suspends this USIM's uploads until power cycle or removal.
    InvalidMessageFormat,
}

pub enum ProseUpload {
    BootstrapRequired,
    Ready {
        row: i64,
        client: alloc::boxed::Box<dyn Scp81Client>,
    },
}

/// TS 51.011 §§10.5.13–16. Digit slices contain one unpacked BCD digit
/// per byte, including dialling control characters and any EF.EXT4 suffix.
pub struct GsmDiallingNumber<'a> {
    pub ton_npi: u8,
    pub digits: &'a [u8],
}

/// TS 31.103 §7.1.2.2 output from the selected ISIM's credential provider.
pub struct IsimDigestResponse {
    pub response: Vec<u8>,
    pub session_key: Vec<u8>,
}

impl Drop for IsimDigestResponse {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.session_key.as_mut_slice().zeroize();
    }
}
