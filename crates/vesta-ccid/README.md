# vesta-ccid

`vesta-ccid` implements a single-slot USB CCID reader with short and extended APDUs over T=0 or T=1. Card implementations connect through the `ReaderCard` interface. The CLI exports the reader over USB/IP to one client at a time. Its in-memory multi-port fixture shows how to export another `ReaderCard` with `vesta_cli::serve_usbip`. [Reader fixture](../vesta-cli/examples/lsi_reader.rs)

For attachment, PC/SC setup and LPA commands, see the [Linux reader guide](../../docs/reader.md).

The reader uses bus ID `1-1` and the shared private-test VID/PID `1209:0001`. A distributed reader needs its own [USB identifier](https://pid.codes/1209/0001/).

Other APDU transports can use `T0Transport::default()` and `transmit(&mut card, command)` with a `ReaderCard` whose active protocol is T=0. The adapter handles short and extended APDUs, ENVELOPE fragmentation, GET RESPONSE and warning status continuation. Replace it with a fresh default value after reset or power loss. The caller owns response validation and delivery callbacks; `T0Transport` does not signal delivery for intermediate TPDUs.

## Reader implementation

| Layer | Entry point |
| --- | --- |
| Slot activation, warm reset, voltage, protocol and data rate | [ReaderCard and command dispatch](src/lib.rs) · [ATR parsing](src/atr.rs) |
| T=0 case handling, ENVELOPE fragmentation and GET RESPONSE | [T=0 transport](src/t0.rs) |
| Deferred activation, APDU completion and waiting times | [CCID worker interface](src/deferred.rs) |
| USB/IP requests, endpoint state and response delivery | [CLI exporter](../vesta-cli/src/usbip.rs) · [USB/IP session](../vesta-cli/src/usbip/session.rs) |
| Activation failures, clock state, time extensions, aborts and APDU transport | [Reader tests](src/tests.rs) · [Cross-component CCID tests](../vesta-testkit/tests/ccid.rs) |

## Annex J reader commands on Linux

The Escape payload `00` returns the ASCII reader version. To test direct PIN verification, pass `--reader-pin-file FILE` to `vesta serve`. Use an owner-only regular file containing 4–8 disposable PIN digits and an optional trailing newline. The reader fills the eight-byte PIN field of a UICC VERIFY APDU. The card reports the outcome in its status word.

Prepare the [public fixture lab](../../docs/development/testing.md#run-all-tests-with-public-fixtures) and set `VESTA_TEST_LAB` to its path. Run the descriptor and TS.48 USIM PIN2 retry checks from the workspace root with Python 3.11 or later and `cryptography` installed. Add `--pcsc` to exercise `FEATURE_VERIFY_PIN_DIRECT` through libccid and the system daemon. This option requires pyscard and permission to attach the virtual device.

```sh
python3 crates/vesta-testkit/tools/check-ccid-pin.py --vesta target/debug/vesta --lab "$VESTA_TEST_LAB"
```
