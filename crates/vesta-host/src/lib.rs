//! A persistent Vesta eUICC driven by in-process power and APDU events.
#![doc = include_str!("../README.md")]

#[cfg(feature = "cli-support")]
pub mod cli_support;
mod config;
pub mod ec;
mod sdk;

pub use config::{
    DownloadIdentity, FactoryConfig, GbaLocalRule, MepPorts, OpenOptions, PeerPolicy,
};
pub use identity::{Pkcs11Module, Pkcs11Signer};
pub use runtime::personalisation::create_card;
pub use sdk::{ApduResponse, Card, HostError, Protocol, Session};
pub use vesta_card::{lsi::MepMode, Eid, RulesAuthorisationTable, TreInfo, RSP_V3};

mod aka;
mod ara;
mod backend;
mod crl;
mod crypto;
mod csim_packet;
mod enterprise;
mod identity;
mod input;
mod messaging;
mod private_fs;
mod prose;
mod rsp;
mod runtime;
mod scp;
mod storage;
mod suci;

use vesta_rsp::{der, download};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[cfg(test)]
mod tests;

#[cfg(test)]
mod restart_tests;

#[cfg(test)]
mod authentication_tests;
