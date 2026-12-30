# Vesta

Vesta is a consumer eUICC emulator written in Rust. Use a Local Profile Assistant (LPA) to download, install and manage test eSIM profiles. It serves the card over USB/IP or, on Linux, directly to a Qualcomm modem using Remote UIM, and saves card state across restarts.

## Quick start

The build targets are Linux (x86_64 and ARM64), Windows (x64) and macOS (Apple Silicon). Check [GitHub Releases](https://github.com/damonto/vesta/releases) for available packages. Choose `rsp-v2` (SGP.22 v2.5) or `rsp-v3` (SGP.22 v3.1) for your test environment. See the [installation guide](docs/running.md) for requirements, archive verification and building from source.

Run these commands from the extracted release directory. For `rsp-v3`, add `--certification-data PLATFORM_LABEL DISCOVERY_BASE_URL` to `init` using your platform's DLOA information. [Certification settings](docs/configuration.md#certification-and-discovery)

```sh
./vesta init card.db 89049032123451234512345678901235
./vesta serve card.db --listen-address 127.0.0.1:3240
```

Use a new database path and a 32-digit EID. Leave Vesta running, then follow the [reader guide](docs/reader.md) to attach it and connect your LPA. A new card starts with an empty profile list.

To download a test profile, follow the [controlled download walkthrough](docs/design/interoperability.md#controlled-download), which sets up a matching test identity, server and LPA.

## Project status

Recorded Linux runs cover test-profile download, installation, enablement and reading the enabled profile after a restart. Full SGP.22 v3.1 conformance, Java Card TCK acceptance and native Windows or macOS reader operation remain unverified. See the [interoperability results](docs/design/interoperability.md) for the tested scenarios.

## Documentation

- [Run Vesta](docs/running.md) and [configure a card](docs/configuration.md).
- [Use a Qualcomm modem with Remote UIM](docs/reader.md#offer-the-card-to-a-qualcomm-modem).
- [Browse all documentation](docs/README.md) for usage guides, design and coverage.
- [Contribute](CONTRIBUTING.md) for development conventions and required checks.

The release archive includes this README; browse the [online documentation](https://github.com/damonto/vesta/tree/main/docs) for the linked guides.
