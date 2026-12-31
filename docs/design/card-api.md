# Card interface

For a persistent card, the [host SDK](../../crates/vesta-host/README.md) supplies the backend, database recovery and physical session.

A card-kernel embedding supplies a `CardBackend` for host services and drives the card through power and APDU events. Single-port, MEP-B, MEP-A1 and MEP-A2 cards share the same APDU entry point. [Card implementation](../../crates/vesta-card/src/lib.rs)

| Event | Call | Result |
| --- | --- | --- |
| Power applied | `Card::power_on()` | Answer to reset (ATR) |
| Command | `Card::transmit_with(raw, backend)` | Response data followed by status bytes SW1 and SW2 |
| Power removed | `Card::power_off()` | End the card's power session |

Pass one complete command APDU per call. The CCID reader, the in-process Rust session and the CLI's vpcd adapter share `T0Transport`. vpcd passes complete T=1 APDUs directly to the host runtime. [CCID adapter](../../crates/vesta-ccid/README.md)

`Card::atr_for_reset(cold, with_lsi)` previews the selected port's ATR without changing power, channels or pending Profile switches. `cold` selects installed cold historical bytes when applicable; `with_lsi` advertises MANAGE LSI on a physical interface. Actual power-on and logical resets use the same ATR construction after applying their state changes. The vpcd adapter caches the activation ATR for presence polling and advertises only its configured contact protocol.

## Channels and reset

The basic channel is available after power-on. Reset clears supplemental channels, incomplete APDU fragments and unread responses. The ATR capability object `73 F6 21 57` advertises extended Lc/Le and card-assigned logical channels. The terminal can open channels 1–3 initially and 4–19 after announcing extended channel support. A channel retains its own selected file and application. Under MEP, the logical SE also forms part of the channel identity. [Port and reset handling](architecture.md#esim-ports-and-profile-assignment)

## Host services

Supply a backend for operations that use Profile credentials, host storage, network authentication, message delivery or security domain services. The card reassembles ES10 fragments before passing objects to the RSP backend. Reset and power-off end the backend's power-scoped sessions. [Backend interfaces](../../crates/vesta-card/src/backend.rs)

When persisting a switch, commit the Profile directory, pending REFRESH and previous operational ICCID together. Restore the installed Profiles before restoring the pending switch and powering on. Ordinary operational switches enqueue the disabled Profile's notification before the enabled Profile's. Switches involving a test Profile suppress both enable and disable notifications. Memory Reset applies the deleted Profile's notification subscription. [Restart coverage](../../crates/vesta-host/src/restart_tests/)

## Inspect terminal behavior

- Select a directory or application and read the FCP before choosing a binary, record or BER-TLV operation. The active Profile and application determine available services. PIN state and access rules determine which operations the terminal may perform.
- Supply TERMINAL PROFILE before exercising toolkit services. FETCH returns the pending proactive command and TERMINAL RESPONSE completes it. The active network application and its service table determine how the card handles an ENVELOPE.
- Exercise transport, logical channels, response chaining and power loss through the CCID integration tests. For the full download path, compare the ICCID in GetProfilesInfo with EF.ICCID, inspect the selected USIM and repeat the read after reopening the database. [Integration tests](../../crates/vesta-testkit/tests/) · [Linux interoperability](interoperability.md)

Run the card tests from the workspace root.

```sh
cargo test --locked -p vesta-card
cargo test --locked -p vesta-testkit --test ccid
```
