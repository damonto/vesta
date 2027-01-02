# vesta-ccid

`vesta-ccid` implements a single-slot USB CCID reader for short and extended APDUs over T=0 and T=1. To attach the reader to a PC/SC client or LPA, follow the [reader guide](../../docs/reader.md).

## Reader implementation

Implement [`ReaderCard`](src/lib.rs) and pass it to `Reader::new`. The [multi-port example](../vesta-cli/examples/lsi_reader.rs) shows how to export a custom card using `vesta_cli::serve_usbip`. The CLI accepts one USB/IP client at a time and uses bus ID `1-1`. The shared VID/PID `1209:0001` is for private testing. Obtain a [dedicated USB identifier](https://pid.codes/1209/0001/) before distribution.

| Event | Integration contract |
| --- | --- |
| Activation | Return the ATR from `power_on`. A second activation while powered performs a warm reset. Use `set_protocol` to apply the negotiated contact protocol. |
| Command | `transmit` returns response bytes including SW1 and SW2. The [deferred interface](src/deferred.rs) supports time extensions during activation and command execution. |
| Delivery | The [transport](src/delivery.rs) calls `response_delivered` once after the final write or acknowledgement. If it discards the response while the card remains powered, it calls `response_abandoned`. |
| Shutdown | `power_off` ends the card session. Reset any per-session transport state. |

Other transports can reuse [`T0Transport`](src/t0.rs). With an active T=0 card, create the adapter with `T0Transport::default()` and call `transmit(&mut card, command)` for each complete APDU. The adapter handles ENVELOPE fragmentation, length correction, GET RESPONSE and warning continuations. The caller validates and confirms the final response. Intermediate TPDUs need no delivery callbacks. Replace the adapter after reset or power loss.

## Annex J reader commands on Linux

Escape payload `00` returns the ASCII reader version. To simulate direct PIN verification with `vesta serve`, supply `--reader-pin-file FILE`. Use an owner-only regular file with 4–8 disposable PIN digits and an optional trailing newline. The reader fills the eight-byte field of a UICC VERIFY APDU. Check the card's status word for the result.

Prepare the [public fixtures](../../docs/development/testing.md#run-all-tests-with-public-fixtures), set `VESTA_TEST_LAB` to the lab directory and run these commands from the repository root with Python 3.11+ and `cryptography` installed.

```sh
cargo build --locked -p vesta-cli
python3 crates/vesta-testkit/tools/check-ccid-pin.py --vesta target/debug/vesta --lab "$VESTA_TEST_LAB"
```

The loopback check verifies the PIN capability descriptor and TS.48 USIM PIN2 retries. Add `--pcsc` to check `FEATURE_VERIFY_PIN_DIRECT` through libccid and the system daemon. This requires pyscard and permission to attach the virtual USB device.
