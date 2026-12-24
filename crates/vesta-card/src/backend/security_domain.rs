use crate::{AraRules, AraSession, Result, Sw};
use alloc::vec::Vec;

/// Security domain sessions, delegated management and access rule administration.
pub trait SecurityDomainBackend {
    /// GP §11.3. The next confirmation value belongs to a single receipt SD.
    fn receipt_counter(&mut self, _iccid: &[u8; 10], _domain: &[u8]) -> Result<u16> {
        Err(Sw::CONDITIONS)
    }

    /// Commit together with the registry mutation, using the counter that was signed.
    fn advance_receipt_counter(
        &mut self,
        _iccid: &[u8; 10],
        _domain: &[u8],
        _signed: u16,
    ) -> Result<()> {
        Err(Sw::CONDITIONS)
    }

    /// Verify a GP Appendix C.4 token and return the minimum LFDBH size for LOAD.
    fn verify_public_token(
        &mut self,
        _key: vesta_profile::security_domain::DapPublicKey<'_>,
        _message: &[u8],
        _signature: &[u8],
    ) -> Result<usize> {
        Err(Sw(0x6982))
    }

    /// Verify the signature over the Load File Data Block Hash (GP Appendix C.3).
    fn verify_public_dap(
        &mut self,
        _key: vesta_profile::security_domain::DapPublicKey<'_>,
        _hash: &[u8],
        _signature: &[u8],
    ) -> Result<()> {
        Err(Sw(0x6982))
    }

    /// Verify one reassembled certificate; the reference is [KVN, KID].
    /// Return an opaque context scoped to this SD. An empty leaf context selects
    /// the latest persistent OCE binding at MUTUAL AUTHENTICATE.
    fn verify_scp11_certificate(
        &mut self,
        _domain: &vesta_profile::security_domain::Scp11Domain<'_>,
        _reference: [u8; 2],
        _previous: Option<&[u8]>,
        _certificate: &[u8],
        _last: bool,
    ) -> Result<Vec<u8>> {
        Err(Sw(0x6a81))
    }

    /// A replacement allowlist invalidates this SD's persistent and pending OCE bindings.
    fn invalidate_scp11_peer(&mut self, _iccid: &[u8; 10], _aid: &[u8]) -> Result<()> {
        Ok(())
    }

    /// Establish SCP11 using the selected SD key (KVN, KID) and verified OCE.
    /// If the temporary context is absent, consult the SD's persistent OCE binding.
    fn start_domain_scp11(
        &mut self,
        _domain: &vesta_profile::security_domain::Scp11Domain<'_>,
        _reference: [u8; 2],
        _verified: Option<&[u8]>,
        _request: &[u8],
    ) -> Result<(AraSession, Vec<u8>)> {
        Err(Sw(0x6a81))
    }

    /// Read the certificate store or CA mappings provisioned for the selected SD.
    fn get_scp11_data(
        &mut self,
        domain: &vesta_profile::security_domain::Scp11Domain<'_>,
        tag: u16,
        query: &[u8],
    ) -> Result<Vec<u8>> {
        crate::security_domain::scp11_data(domain, tag, query)
    }

    /// Start the configured SCP03 variant. Provisioned keys may have committed replacements.
    fn start_domain_scp03(
        &mut self,
        _provisioned: Option<(&[u8; 10], &[u8])>,
        _version: u8,
        _keys: [&[u8]; 3],
        _challenge: &[u8],
        _option: u8,
    ) -> Result<(AraSession, Vec<u8>)> {
        Err(Sw(0x6982))
    }

    /// Return the APDU data and newly allocated persistent bytes. The allocation
    /// must fit within `available` before the backend changes persistent state.
    fn ram_put_key(
        &mut self,
        _iccid: &[u8; 10],
        _domain: &vesta_profile::security_domain::SecurityDomain<'_>,
        _packet_version: u8,
        _parameters: [u8; 2],
        _data: &[u8],
        _available: u32,
    ) -> Result<(Vec<u8>, u32)> {
        Err(Sw(0x6a81))
    }

    /// Return (version, AES width in bytes) for key sets persisted by PUT KEY.
    fn stored_domain_keysets(&mut self, _iccid: &[u8; 10], _aid: &[u8]) -> Result<Vec<(u8, u8)>> {
        Ok(Vec::new())
    }

    /// Report each incomplete key set as (version, key width, occupied slot bits).
    fn incomplete_domain_keysets(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
    ) -> Result<Vec<(u8, u8, u8)>> {
        Ok(Vec::new())
    }

    /// Profile key versions whose complete inventory is now maintained by the backend.
    fn managed_key_versions(&mut self, _iccid: &[u8; 10], _aid: &[u8]) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }

    /// Report persisted SCP80 transport keys as (version, key width, occupied slot bits).
    fn transport_key_slots(&mut self, _iccid: &[u8; 10], _aid: &[u8]) -> Result<Vec<(u8, u8, u8)>> {
        Ok(Vec::new())
    }

    /// Add consecutive, previously unused ENC, MAC or DEK slots.
    fn add_domain_keys(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _version: u8,
        _slots: core::ops::Range<usize>,
        _keys: &[u8],
        _provisioned: [Option<&[u8]>; 3],
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Retrieve a complete key set added after Profile installation.
    fn added_domain_keys(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _version: u8,
        _width: usize,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        Err(Sw::UNKNOWN)
    }

    /// Move occupied slots to vacant slots with identical IDs in another version.
    fn move_domain_keys(
        &mut self,
        _iccid: &[u8; 10],
        _domain: &vesta_profile::security_domain::SecurityDomain<'_>,
        _versions: [u8; 2],
        _first: usize,
        _width: usize,
        _keys: &[u8],
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    /// Replace consecutive members of an existing ENC/MAC/DEK set. A backend
    /// supporting partial replacements must preserve the latest committed values.
    fn replace_domain_keys(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _version: u8,
        _provisioned: [&[u8]; 3],
        _first: usize,
        _keys: &[u8],
    ) -> Result<()> {
        Err(Sw(0x6a81))
    }

    fn start_ara(&mut self, _iccid: &[u8; 10], _challenge: &[u8]) -> Result<(AraSession, Vec<u8>)> {
        Err(Sw(0x6982))
    }

    /// Direct management of a provisioned ARA-C uses credentials specific to its AID.
    fn start_ara_client(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _challenge: &[u8],
    ) -> Result<(AraSession, Vec<u8>)> {
        Err(Sw(0x6982))
    }

    /// Apply a native policy update with a limit on the committed master record bytes.
    /// Backends must enforce the limit before publishing the new refresh tag.
    fn edit_ara(
        &mut self,
        _iccid: &[u8; 10],
        _rules: &AraRules,
        _command: &[u8],
        _limit: Option<u32>,
    ) -> Result<(AraRules, u16)> {
        Err(Sw(0x6982))
    }

    /// Remove this imported provider, its rules, keys and association within the APDU transaction.
    fn delete_ara_client(
        &mut self,
        _id: &[u8; 10],
        _aid: &[u8],
        _rules: &AraRules,
    ) -> Result<AraRules> {
        Err(Sw(0x6a81))
    }

    fn edit_ara_client(
        &mut self,
        _iccid: &[u8; 10],
        _aid: &[u8],
        _rules: &AraRules,
        _command: &[u8],
    ) -> Result<(AraRules, u16)> {
        Err(Sw(0x6982))
    }
}
