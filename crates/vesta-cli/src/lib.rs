//! USB/IP export shared by the Vesta command and its in-memory reader fixture.
mod usbip;

pub use usbip::serve as serve_usbip;
