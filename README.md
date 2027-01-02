# Vesta

Vesta is a consumer eUICC emulator written in Rust. Connect a Local Profile Assistant (LPA) to download, install and manage test eSIM profiles. Vesta keeps the card state in a local database so you can reopen the same card after a restart.

Vesta exports a USB/IP reader on Linux, Windows and macOS. Linux also supports vpcd and Qualcomm Remote UIM. See [reader compatibility](docs/design/interoperability.md) for tested client configurations.

## Quick start

[Download an `rsp-v2` release](https://github.com/damonto/vesta/releases) for your platform and extract it. This example uses SGP.22 v2.5 and a local USB/IP reader. For SGP.22 v3.1, use the [v3 initialization instructions](docs/running.md#initialize-a-card).

Run these commands from the extracted directory with a new database path and a 32-digit test EID. On Windows, use `.\vesta.exe` in PowerShell in place of `./vesta`.

```sh
./vesta init vesta.redb 89049032123451234512345678901235
./vesta serve vesta.redb --listen-address 127.0.0.1:3240
```

Leave Vesta running. [Attach the reader](docs/reader.md#attach-the-reader) at bus ID `1-1` and open it in your LPA. The new card has an empty profile list. To reopen it later, run only the `serve` command.

Downloads require a signing identity and a matching server. Follow the [Linux download guide](docs/download.md) to install and enable a test profile. Keep card files private and use the supplied credentials only with test services.

## Documentation

- [Install or build Vesta](docs/running.md) and [configure a card](docs/configuration.md).
- [Connect a reader or modem](docs/reader.md).
- [Embed Vesta in a Rust application](crates/vesta-host/README.md).
- [Browse the documentation](docs/README.md) or [contribute](CONTRIBUTING.md).

If you are reading this file in a release archive, open the [documentation on GitHub](https://github.com/damonto/vesta/tree/main/docs).
