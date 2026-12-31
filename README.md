# Vesta

Vesta is a consumer eUICC emulator written in Rust. Use a Local Profile Assistant (LPA) to download, install and manage test eSIM profiles. It serves the card over USB/IP or, on Linux, directly to a Qualcomm modem using Remote UIM, and saves card state across restarts.

## Quick start

Download the package for Linux x86_64, Linux ARM64, Windows x64 or Apple Silicon (macOS 15 or later) from [GitHub Releases](https://github.com/damonto/vesta/releases). Choose `rsp-v2` (SGP.22 v2.5) or `rsp-v3` (SGP.22 v3.1) for your test environment. [Installation guide](docs/running.md)

Run these commands from the extracted release directory. For `rsp-v3`, add `--certification-data PLATFORM_LABEL DISCOVERY_BASE_URL` to `init` using your platform's DLOA information. [Certification settings](docs/configuration.md#certification-and-discovery)

```sh
./vesta init vesta.redb 89049032123451234512345678901235
./vesta serve vesta.redb --listen-address 127.0.0.1:3240
```

Use a new database path and a 32-digit EID. Leave Vesta running, then follow the [reader guide](docs/reader.md) to attach it and connect your LPA. A new card starts with an empty profile list.

To download a test profile, follow the [controlled download walkthrough](docs/design/interoperability.md#controlled-download), which sets up a matching test identity, server and LPA.

## Project status

Recorded Linux runs cover test-profile download, installation, enablement and reading the enabled profile after a restart. A tester confirmed card access through the RSP v2 CCID reader on macOS 27.3. Full SGP.22 v3.1 conformance, Java Card TCK acceptance and native Windows reader operation remain unverified. [Interoperability results](docs/design/interoperability.md)

## Documentation

- [Run Vesta](docs/running.md) and [configure a card](docs/configuration.md).
- [Use a Qualcomm modem with Remote UIM](docs/reader.md#offer-the-card-to-a-qualcomm-modem).
- [Embed a card in a Rust program](crates/vesta-host/README.md) to exchange APDUs in process.
- [Browse all documentation](docs/README.md) for usage guides, design and coverage.
- [Contribute](CONTRIBUTING.md) for development conventions and required checks.

The release archive includes this README; browse the [online documentation](https://github.com/damonto/vesta/tree/main/docs) for the linked guides.
