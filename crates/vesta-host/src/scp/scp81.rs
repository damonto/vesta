//! GlobalPlatform Amendment B administration over the card's BIP stream.
pub(crate) use vesta_scp::http;
pub(crate) mod recovery;
use crate::crypto::tls_psk::Transport;
use vesta_card::{Card, Result, Sw};
use vesta_scp::scp81;

fn query_id() -> Result<u16> {
    let mut id = [0; 2];
    getrandom::fill(&mut id).map_err(|_| Sw(0x6581))?;
    Ok(u16::from_be_bytes(id))
}
pub(crate) fn trigger(card: &mut Card, tar: [u8; 3], trigger: &[u8]) -> Result<Vec<u8>> {
    scp81::trigger::<Transport>(card, tar, trigger, query_id)
}
