# Reader interoperability

Use the [reader guide](../reader.md) to connect a client and the [Linux download guide](../download.md) to install a test profile. The results below describe the scope of previous checks. A packaged binary can pass the [CI smoke test](../development/releases.md) without exercising a native PC/SC driver or an LPA.

## Recorded results

| Connection | Verified behavior | Limits |
| --- | --- | --- |
| Linux USB/IP and CCID | The Linux virtual controller, libccid and pcsc-lite negotiated T=0 and T=1. With osmo-smdpp, lpac installed a profile, delivered its receipt and enabled it. After restart and reattachment, euicc-go read the same enabled ICCID. | Uses test credentials and a local SM-DP+. |
| macOS USB/IP and CCID | PC/SC detected the reader and a user confirmed card access with an RSP v2 build advertising 3 V and 1.8 V. | Download and activation were not verified. |
| Windows USB/IP | CI checks the exporter's device list on loopback. | Native attachment and PC/SC operation remain unverified. |
| Linux vpcd | With pcsc-lite 2.5.5, scriptor read the EID and empty directory over T=0 and T=1. lpac 2.3.0 read the card information and directory over T=0. | This lpac driver requests only T=0. Downloads, activation and remote operation remain unverified over vpcd. |
| [Qualcomm Remote UIM](../reader.md#offer-the-card-to-a-qualcomm-modem) | An EM12-G A21 returned the ATR and EF.ICCID. An LPA read the enabled profile after a reader restart using [temporary logical channels](uim-remote-unix-socket.md#sharing-one-card). | Live modem provisioning and network authentication were not covered by that check. |
| [Remote UIM management socket](uim-remote-unix-socket.md#online-provisioning) | An LPA installed a disabled profile on both RSP editions. A failed receipt delivery left the receipt queued. A successful retry cleared it across restart. | The QMUX and SM-DP+ peers were simulated. |

For service-specific results, see [TS.48 orders](../references/ts48/README.md), [SGP.23 card cases](sgp23-card-cases.md), [eCAT](ecat.md) and [SIM applications](sim-coverage.md). These checks do not establish full SGP.22 conformance, Java Card TCK acceptance or physical secure element validation.

## Verify a reader change

1. [Attach the reader](../reader.md) and check the EID and initial profile list. For native desktop checks, use the [Windows and macOS probe](../../crates/vesta-testkit/tools/native-probes.md).
2. For provisioning changes, [download and enable a profile](../download.md) and check the notification queue. Verify the enabled ICCID after reopening the card.
3. Record the OS, driver and client versions, RSP edition, negotiated protocol and steps completed. Separate results from hardware, simulated peers and direct USB/IP clients.

For automated Linux checks with a second LPA, see [reader integration tests](../development/testing.md#reader-integration-tests).
