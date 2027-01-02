# Embed a Vesta card

Use `vesta-host` to create a persistent card and exchange APDUs in a Rust application. For USB/IP, vpcd or Remote UIM, use [`vesta serve`](https://github.com/damonto/vesta/blob/main/docs/reader.md).

## Add the dependency

For a checkout next to your application, add the following to `Cargo.toml`. For a Git dependency, replace `path` with `git = "https://github.com/damonto/vesta"` and pin the commit with `rev`.

```toml
[dependencies]
vesta-host = { path = "../vesta/crates/vesta-host" }
```

The default feature is `rsp-v2`. For SGP.22 v3.1, add `default-features = false, features = ["rsp-v3"]` to the dependency and supply your platform's DLOA certification data when you create the card. The example uses a test label.

## Create and power on a card

Run this example in a directory where `card.redb` does not exist. It opens logical channel 1 and checks for status `9000`. To reuse the card, skip creation and start at `Card::open`.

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

`Card::open` takes exclusive access to the database until you drop the card. A `Session` borrows the card until you call `power_off` or drop the session. Call `Session::reset` for a warm reset.

## Handle APDU results

Send one complete command APDU per `Session::transmit` call. `Protocol::T1` passes it directly to the card. `Protocol::T0` handles ENVELOPE, length correction and GET RESPONSE, so one call can span several card transactions.

| Result | Action |
| --- | --- |
| `Ok(response)` | Check `response.status_word()` even if the call succeeded. Use `data()` for the payload or `as_bytes()` for the full response including SW1 and SW2. |
| `HostError::Runtime` or `HostError::RequiresReopen` | Drop the session and card, reopen the database and inspect committed state before retrying. |
| `HostError::AfterResponse` | The command committed and the follow-up delivery transaction failed. Keep the returned `response`, reopen the card and avoid replaying the command blindly. |

Keep debug logs private. The library uses your application's `log` implementation and can log download keys, PINs, profile data and certificates.

## Open a card with a download identity

Set `OpenOptions::identity` for profile downloads. Use the [same identity directory as the CLI](https://github.com/damonto/vesta/blob/main/docs/configuration.md#download-identities) and an EID matching the eUICC certificate. Choose `PeerPolicy::SmdpAddress` for a configured server or `PeerPolicy::TrustedCi` for the directory's RSP trust anchors.

Set `token: None` to use the directory's PEM signing key. For PKCS#11, replace the example paths, token serial, hexadecimal key ID and server address with your settings. The PIN file must contain the exact PIN bytes.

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

Load each native module once per process. Clone the authenticated signer or `OpenOptions` to share an identity across card databases. For another key on the same token, use `signer.with_key_id(...)`. The signing session and module stay alive until the last user drops them.
