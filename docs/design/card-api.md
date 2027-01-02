# Card interface

The [host SDK](../../crates/vesta-host/README.md) manages a persistent card, its backend and the physical session. To embed `vesta-card` directly, supply a [`CardBackend`](../../crates/vesta-card/src/backend.rs) and drive the following events.

| Event | Call | Result |
| --- | --- | --- |
| Power on or warm reset | `Card::power_on()` | Reset all ports and return the answer to reset (ATR). The contact protocol starts at T=0. |
| Protocol negotiation | `Card::set_transport(transport)` | Apply the reader's selected protocol for subsequent commands. |
| Command | `Card::transmit_with(raw, backend)` | Return response data followed by SW1 and SW2. |
| Power off | `Card::power_off()` | End the physical session and clear transient state. |

For T=1, pass complete APDUs. For T=0, the [reader's `T0Transport`](../../crates/vesta-ccid/README.md) converts a complete command into the necessary card exchanges. Reset the adapter when the card resets or loses power.

## Channels and reset

The basic channel is available after power-on. A terminal can open channels 1–3 initially and 4–19 after announcing extended channel support. Each channel keeps its own selected file and application. Reset clears supplemental channels, incomplete command fragments and unread responses.

For [multiple ports](architecture.md#esim-ports-and-profile-assignment), call `power_on_with_lsi` on a physical interface supporting MANAGE LSI. Use `reset_port` for a warm reset of the selected logical secure element. To preview the ATR without applying pending switches or changing session state, use [`atr_for_reset(cold, with_lsi)`](../../crates/vesta-card/src/power.rs). A cold preview can include installed historical bytes.

## Host services

The backend supplies credentials, storage, network authentication, messaging and security domain services. The card reassembles ES10 fragments before passing objects to the RSP backend. Clear the backend's power-scoped sessions on reset and power-off.

- For a **direct OTA receipt**, pass the delivered response to [`direct_receipt_delivered`](../../crates/vesta-card/src/rfm/receipt.rs). When it returns true, call `finish_direct_receipt` in a new transaction. Call `interrupt_direct_receipt` if the transport abandons the response. See the [host adapter](../../crates/vesta-host/src/runtime/reader.rs).
- When **switching profiles**, commit the profile directory, port assignments, pending REFRESH and displaced operational ICCID together. Restore the installed profiles before restoring a pending switch and powering on.
- For **notifications**, an operational switch queues the disable event before the enable event. Switches involving a test profile suppress both notifications. Memory reset follows the deleted profile's notification subscription.

## Inspect terminal behavior

For file access, select a directory or application and read the file control parameters before choosing a binary, record or BER-TLV operation. Check the selected application's service table, PIN state and access rules.

For toolkit services, send TERMINAL PROFILE first. FETCH retrieves the pending proactive command and TERMINAL RESPONSE completes it. The active network application and its service table determine how the card handles an ENVELOPE.

From the workspace root, run the card and CCID tests. For an [end-to-end download](../download.md), compare the ICCID in GetProfilesInfo with EF.ICCID and repeat the read after reopening the database.

```sh
cargo test --locked -p vesta-card
cargo test --locked -p vesta-testkit --test ccid
```
