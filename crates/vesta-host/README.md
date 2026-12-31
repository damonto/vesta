# Embed a Vesta card

The `vesta-host` crate creates and reopens persistent cards and exchanges APDUs in the calling process. Use `vesta serve` from `vesta-cli` for USB/IP, vpcd or Remote UIM connections.

Add a local checkout to your application's `Cargo.toml`.

```toml
[dependencies]
vesta-host = { path = "../vesta/crates/vesta-host" }
```

For a Git dependency, pin the commit containing the SDK using `rev`.

```toml
[dependencies]
vesta-host = { git = "https://github.com/damonto/vesta", rev = "<SDK commit SHA>" }
```

The default edition is `rsp-v2`. For SGP.22 v3.1 set `default-features = false, features = ["rsp-v3"]` on the dependency and supply the platform's DLOA certification data at creation.

This program creates `card.redb` in the current directory, powers on the card and opens logical channel 1. On subsequent runs, start at `Card::open` to reuse the database.

```rust,no_run
use vesta_host::{create_card, Card, FactoryConfig, HostError, OpenOptions, Protocol};

fn main() -> Result<(), HostError> {
    let path = "card.redb";
    let mut config = FactoryConfig::new("89049032123451234512345678901235")?;
    if vesta_host::RSP_V3 {
        config.certification_data = Some(("1.3.6.1.4.1.32473/Test card".into(), String::new()));
    }
    create_card(path, &config)?;

    let mut card = Card::open(path, OpenOptions::default())?;
    let mut session = card.power_on(Protocol::T1)?;
    assert!(!session.atr().is_empty());
    let response = session.transmit(&[0x00, 0x70, 0x00, 0x00, 0x01])?;
    assert_eq!(response.data(), &[1]);
    assert_eq!(response.status_word(), 0x9000);
    session.power_off();
    Ok(())
}
```

Each session sends complete command APDUs. `Protocol::T0` performs the reader's ENVELOPE, corrected-length and GET RESPONSE exchanges. `Protocol::T1` passes each command directly to the card. `Session::reset` performs a warm reset. Dropping a session powers off the card. Dropping the card releases the database.

A successful exchange returns response data followed by SW1 and SW2, including card error status words. After a host runtime failure, drop the session and card and reopen the database. A T=0 exchange can span several TPDUs, so inspect the committed state before retrying a command. `HostError::AfterResponse` carries the committed command's response when the follow-up delivery transaction fails.

The library sends diagnostics to the application's `log` implementation. Debug logs can contain ephemeral download keys, PINs, profile data and certificates. Keep them private.

## Open a card with a download identity

Set `OpenOptions::identity` when the application needs profile downloads. The identity directory uses the same certificates and server configuration as `vesta serve`. Select a configured SM-DP+ address or use `PeerPolicy::TrustedCi` with the directory's RSP trust anchors.

```rust,no_run
use vesta_host::{Card, DownloadIdentity, OpenOptions, PeerPolicy, Pkcs11Module};

fn open_for_download() -> Result<Card, Box<dyn std::error::Error>> {
    let module = Pkcs11Module::load("/usr/lib/pkcs11/vendor.so")?;
    let signer = module.login("12345678", "01", std::fs::read("/run/secrets/token-pin")?)?;
    let identity = DownloadIdentity {
        directory: "identity".into(),
        peer: PeerPolicy::SmdpAddress("smdp.example".into()),
        token: Some(signer),
    };
    Ok(Card::open("card.redb", OpenOptions { identity: Some(identity) })?)
}
```

Set `token: None` to use the identity directory's PEM signing key. For PKCS#11, pass the exact PIN bytes and the hexadecimal key ID matching the eUICC certificate. Load each native module once per process. Clone the authenticated signer or `OpenOptions` to open multiple card databases with the same identity. Use `signer.with_key_id(...)` for another eUICC key on the same token. Each card keeps its signing session and module alive until its last user drops them. [Identity directory layout](https://github.com/damonto/vesta/blob/main/docs/configuration.md#download-identities)
