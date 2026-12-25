//! GlobalPlatform secure messaging and remote administration.
#![no_std]
extern crate alloc;
pub mod bsp;
#[cfg(feature = "scp81")]
pub mod http;
pub mod rules;
pub mod scp03;
pub mod scp80;
#[cfg(feature = "scp81")]
pub mod scp81;
