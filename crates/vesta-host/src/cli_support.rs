//! Services used by the standalone Vesta command and its reader adapters.
use crate::{storage::Store, Card, Error};
use std::path::Path;

#[cfg(feature = "fixture-tools")]
pub use crate::storage::fixture_tools as fixtures;
pub use crate::{
    aka::{
        bcmcs::provision as provision_bcmcs, classic_sim::bind as bind_sim_aka,
        csim_agreement::provision_password, service_credentials::bind as bind_csim_aka,
        uak::provision as provision_uak, voice_group::provision as provision_voice_group,
        wlan::provision as provision_wlan,
    },
    ara::{provision as provision_ara, provision_card, provision_client, provision_keys},
    input::{parse_hex_octets, parse_iccid},
    private_fs::open_private_file,
};

pub fn database_format(path: &Path) -> Result<&'static str, Error> {
    Store::inspect_format(path)
}

pub fn profile_iccid(data: &[u8]) -> Result<[u8; 10], Error> {
    Ok(crate::runtime::profile_image(data)?.iccid)
}

pub fn set_managed_firmware(card: &mut Card, firmware: Option<[u8; 3]>) {
    card.host.card.managed_firmware = firmware;
}

/// Protection negotiated for a volatile eCAT endpoint.
pub enum EcatProtection {
    Encrypted,
    Integrity,
}

impl EcatProtection {
    /// Bind the endpoint to an installed application before powering on the card.
    pub fn bind(
        self,
        card: &mut Card,
        iccid: [u8; 10],
        aid: &[u8],
        terminal: &[u8],
        client: &str,
        psk: [u8; 32],
    ) -> Result<(), Error> {
        let bind = match self {
            Self::Encrypted => vesta_card::Card::configure_ecat_encrypted,
            Self::Integrity => vesta_card::Card::configure_ecat_integrity,
        };
        bind(&mut card.host.card, iccid, aid, terminal, client, psk).map_err(|_| {
            "cannot bind eCAT endpoint, check the installed ICCID, AID, labels and suspension state".into()
        })
    }
}

#[cfg(feature = "fixture-tools")]
pub fn set_write_fault(card: &mut Card, fault: Option<fixtures::WriteFault>) {
    card.host.db.fixture_fault = fault;
}

/// Card events with explicit delivery and the state needed by external readers.
pub trait ReaderBackend: vesta_ccid::ReaderCard {
    /// Preview the cold ATR without powering or resetting the card.
    fn cold_atr(&self) -> Vec<u8>;
    /// Whether the card must be reopened after a host failure.
    fn failed(&self) -> bool;
    /// Check the current selection before serving a cached ISD-R response.
    fn isdr_selected(&self, channel: u8) -> bool;
}

impl ReaderBackend for crate::runtime::Host {
    fn cold_atr(&self) -> Vec<u8> {
        self.card.atr_for_reset(true, self.base.is_some())
    }

    fn failed(&self) -> bool {
        self.failed
    }

    fn isdr_selected(&self, channel: u8) -> bool {
        !self.failed && self.card.isdr_selected(channel)
    }
}

/// Hand the open card to a reader that confirms or abandons its own responses.
pub fn into_reader(card: Card) -> impl ReaderBackend + Send {
    card.host
}

#[cfg(feature = "fixture-tools")]
pub use crate::rsp::seed_notification;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        restart_tests::database_with_upp,
        runtime::Host,
        storage::{
            access::card as card_records,
            testing::{Fault, Write},
        },
    };
    use vesta_ccid::ReaderCard;

    const UPP: &[u8] = include_bytes!("../../vesta-testkit/fixtures/tca/8.2.4.5-v2.der");

    #[test]
    fn a_failed_activation_withholds_the_atr_and_keeps_the_committed_profile() {
        let path = database_with_upp("reader-storage", UPP, None);
        let mut host = Host::open(&path, None).unwrap();
        let iccid = host.card.profiles()[0].wire_iccid();
        host.card
            .restore_switch_state(None, Some((iccid, false)))
            .unwrap();
        host.db.fail_write(Fault::new(Write::Update, "profiles"));
        assert!(host.power_on().is_empty());
        assert!(host.failed());
        drop(host);
        let reopened = Host::open(&path, None).unwrap();
        assert!(reopened.card.profiles()[0].enabled);
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn cold_atr_polling_leaves_a_pending_switch_until_activation() {
        let path = database_with_upp("reader-refresh", UPP, None);
        let mut host = Host::open(&path, None).unwrap();
        let iccid = host.card.profiles()[0].wire_iccid();
        host.db
            .execute(
                card_records::SET_CARD_PORTS_PENDING_ICCID_BY_PORT,
                [iccid.as_slice()],
            )
            .unwrap();
        host.card
            .restore_switch_state(None, Some((iccid, false)))
            .unwrap();
        assert_eq!(host.cold_atr(), vesta_card::ATR);
        assert_eq!(host.cold_atr(), vesta_card::ATR);
        assert_eq!(host.card.pending_refresh(), Some((iccid, false)));
        assert!(host.card.profiles()[0].enabled);
        assert!(!host.power_on().is_empty());
        assert!(host.card.pending_refresh().is_none());
        assert!(!host.card.profiles()[0].enabled);
        drop(host);
        let reopened = Host::open(&path, None).unwrap();
        assert!(reopened.card.pending_refresh().is_none());
        assert!(!reopened.card.profiles()[0].enabled);
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }
}
