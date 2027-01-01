# Why Remote UIM uses a Unix socket for ES10

A modem can use a remote USIM for network service and still fail to open
the card's Profile management application (ISD-R). The two operations take
different paths. Remote UIM lets the **modem** send commands to the card.
An LPA using ordinary QMI UIM depends on the firmware routing its commands
back to that same card.

On an EM12-G A21, the modem acknowledged Remote UIM responses while a
management channel open returned both a QMI error (`SIM_FILE_NOT_FOUND`)
and a card status (`6985`). The trace could not establish which application
held ISD-R. In a separate run the management channel failed after a Profile
switch had already succeeded. Repeating the switch could have changed the
card a second time.

[`--uim-remote-unix-socket`](../reader.md#manage-profiles-over-a-unix-socket)
gives a local profile assistant (LPA) a direct ES10 path to the reader that
already owns the card. The modem keeps its normal Remote UIM connection.
The reader can see both streams, protect unfinished exchanges and report
when it is safe to manage the card. The QMI proxy handles ordinary QMI
traffic and needs no knowledge of the LPA.

```text
Modem ─── QMI Remote UIM ───┐
                            ├── Vesta CLI reader ── single-port card
LPA ───── Unix socket ──────┘
```

## Sharing one card

The [CLI reader loop](../../crates/vesta-cli/src/uim_remote.rs) schedules
both streams on one reader. This keeps device discovery, priority and
socket lifetimes in the CLI. The host and card continue to process normal
terminal APDUs.

**Why the modem has priority.** A QMI acknowledgement may cover only one
step of a T=0 exchange. After `61xx` the modem still needs GET RESPONSE.
An intervening command, even on a different logical channel, can discard
those bytes. The [reader tracks continuations](../../crates/vesta-cli/src/uim_remote/session/continuity.rs),
command chains, suspend/resume and proactive commands. It serves pending
modem traffic first and returns busy to local requests that would interrupt
an exchange.

**Why channels are temporary.** An LPA may wait for a network response or
user input between commands. Holding a card channel throughout that wait
would tie up a scarce resource. Three identifiers have separate roles.

| Identifier | Lifetime and purpose |
| --- | --- |
| QMI slot (`--slot`) | Selects the modem's Remote UIM slot for the reader process. |
| Virtual channel 1 | Belongs to one socket connection from Open to Close or invalidation. Holds partial commands and unread response bytes. |
| Card logical channel | The card assigns a free number for one ES10 segment. The CLI selects ISD-R, sends STORE DATA, collects all GET RESPONSE pages and closes the channel before polling again. |

The [temporary channel](../../crates/vesta-cli/src/uim_remote/local/isdr.rs)
can be unavailable even on an active card. The reader returns busy if
ISD-R is already selected or no channel is free. Socket GET RESPONSE reads
from the connection's buffer, so a slow LPA cannot leave a pending response
on the card.

**Why the socket owns ISD-R.** All logical channels on the port share
provisioning state. With the socket enabled, the
[modem command policy](../../crates/vesta-cli/src/uim_remote/session/management.rs)
returns `6985` for modem attempts to select ISD-R or send STORE DATA on a
restored ISD-R channel. The modem and LPA share terminal capabilities.
If TERMINAL CAPABILITY includes A9/83, the reader sets the three ES10 bits
in its first byte (`OR 0x07`) and preserves the remaining fields.

## Identifying the active card

A device path can be reused after a USB reset. A socket file can survive
a crashed process. Neither alone establishes which reader serves the card.

1. Before opening QMI, the [socket server](../../crates/vesta-cli/src/uim_remote/local.rs)
   locks `<rdev>-<slot>.lock` in `/run/vesta`. Readers use one fixed directory
   so a second reader cannot take a separate lock for the same device and
   slot. Clients look for sockets in that same directory. The server checks
   the device number and inode again before processing socket traffic.
2. A client locates candidate sockets using the device number and slot.
   Verify the directory, socket permissions and peer credentials. Use
   Describe to check the device path, number, slot, EID and any known
   active ICCID. Stop on conflicting replies or loss of a known reader.
   Falling back to ordinary QMI could address a different SIM.
3. The modem must acknowledge the first complete APDU response before
   Describe can report ready. A later modem exchange can still cause busy.
   Open binds the current activation token and active ICCID to the connection.
4. Reset, power loss, reconnect or an exclusive Profile change invalidates
   the token. Obtain a fresh description and verify the card again before
   opening a new channel.

The 20-second activation deadline starts at an accepted offer or an
interruption. Further power events during the wait do not extend it. If
activation stalls, Vesta waits for outstanding requests, withdraws the
card and reconnects on the same transport. Repeated short failures back
off from one to 30 seconds. A confirmed activation has no idle deadline.

## Socket protocol v1

The [server](../../crates/vesta-cli/src/uim_remote/local.rs) accepts up to
16 local streams from its effective UID or root. It creates
`<rdev>-<slot>-<nonce>.sock` in `/run/vesta`.
The device number uses 16 lowercase hexadecimal digits, the slot is decimal
and the random suffix uses 32 hexadecimal digits.

Each [frame](../../crates/vesta-cli/src/uim_remote/local/protocol.rs)
starts with a four-byte big-endian length counting all subsequent bytes.
The next two bytes are version `01` and the request opcode or response
result. Request lengths outside 2–263 close the connection. Send one
request at a time.

| Opcode | Request body | Success body |
| --- | --- | --- |
| 1 Describe | Empty | Slot (1 byte), ready (1), token (16), big-endian device number (8), EID (16, zero while unavailable), active ICCID (10, all FF if absent), UTF-8 device path |
| 2 Open | Current 16-byte token | Empty |
| 3 Exchange | One short STORE DATA or GET RESPONSE APDU, at most 261 bytes | Response data and SW1/SW2 |
| 4 Close | Empty | Empty. Releases the virtual channel even while the modem is busy. |
| 5 Capabilities | Empty | One byte. Bit 0 indicates a configured identity for online RSP. On an open channel the reader also checks the activation, ICCID and competing provisioning sessions. |

The [virtual channel](../../crates/vesta-cli/src/uim_remote/local/channel.rs)
accepts `81 E2 P1 P2 Lc Data Le`. Use `11` for intermediate blocks and
`91` for the final block. P2 starts at zero and increments per block.
The CLI assembles a segment before checking its ES10 command and passing
it to the card. Follow `61xx` with `81 C0 00 00 Le`. An Le of zero requests
256 bytes. The endpoint excludes arbitrary APDUs, RPM and SGP.22 Device
Change.

Result 0 means the socket request succeeded. Check the card status words
and ES10 result separately. For example, `00 00 00 04 01 00 69 85` is a
successful Exchange carrying a card rejection. Other results are 1 invalid
request, 2 stale activation, 3 busy, 4 unsupported and 5 failure or
uncertain outcome.

An open, current channel may idle for five minutes. Handshakes, partial
frames, blocked writes and stale channels expire after ten seconds
without progress.

## Online provisioning

Inventory, notification handling, SM-DS discovery and installation can
run while the modem uses the card. Check Capabilities on the open channel
before discovery or download. A successful GetEuiccChallenge (`BF2E`)
gives one connection control of the port's RSP session. Other connections
can read metadata during that session.

Both RSP editions accept `BF2E`, `BF38`, `BF21`, `BF36`, `BF41` and the
associated bound profile package segments. Only v3 accepts `BF45`. Package
headers can declare data arriving in later segments. The RSP decoder
checks their order and completeness. Each command runs in a
[host transaction](../../crates/vesta-host/src/runtime/transaction.rs)
that finishes before the next network request or user prompt.

Installation, successful cancellation, Close, disconnect, expiry or reset
releases the connection's ownership. The underlying
[RSP state](../../crates/vesta-host/src/rsp.rs) belongs to the port and
can survive a disconnect. A new connection must start with a fresh
challenge. It cannot continue a partial download.

The card commits the disabled Profile and signed receipt before returning
the installation result. After a lost reply, check the EID, Profile list
and pending notifications. If only receipt delivery failed, deliver the
pending receipt and remove it by sequence number (`BF30`) after confirmation.

## Why Profile changes interrupt service

Enabling, disabling, deleting or renaming a Profile (`BF31`, `BF32`,
`BF33` and `BF29`) can invalidate the modem's view of the card. The reader
therefore withdraws the card for [exclusive access](../../crates/vesta-cli/src/uim_remote/local/handoff.rs).
The request must fit in one short STORE DATA block. Enable and disable
require an ICCID and `refresh=false` because the reader controls reactivation.

1. Wait for the modem to acknowledge withdrawal. A new command, connect,
   reset or power-up during withdrawal aborts the change.
2. End the modem's T=0 session. Check that the caller is still connected
   and the device is unchanged. Power up in T=1 and recheck the active
   ICCID because power-up itself can commit a pending switch.
3. Issue the change once, verify a successful switch, power down and offer
   the card again. Disabling a test Profile can restore the previous
   operational Profile.

A card commit, modem activation and network registration can each succeed
or fail independently. After a timeout or disconnect, verify the state on
a fresh channel before deciding whether another write is needed.

See the [interoperability results](interoperability.md#recorded-results)
for modem observations and isolated provisioning tests. The
[public fixture instructions](../development/testing.md#run-all-tests-with-public-fixtures)
cover the credentials and data needed for the reader tests.
