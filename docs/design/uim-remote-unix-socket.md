# Remote UIM ES10 socket protocol

The [local ES10 socket](../reader.md#manage-profiles-over-a-unix-socket) lets a Local Profile Assistant (LPA) manage a single-port card while a Qualcomm modem uses the USIM. Both clients reach the same [Vesta reader](../../crates/vesta-cli/src/uim_remote.rs). The LPA connects directly to Vesta, so modem firmware does not need to route management commands.

## Identifying the active card

1. Look under `/run/vesta` for `<rdev>-<slot>-<nonce>.sock`. Use the control device's `st_rdev` as 16 lowercase hexadecimal digits, the decimal modem slot and a 32-digit hexadecimal nonce. The [server](../../crates/vesta-cli/src/uim_remote/local.rs) locks `<rdev>-<slot>.lock` before opening QMI.
2. Check the directory and socket ownership, permissions and peer credentials. The server accepts up to 16 connections from its effective UID or root.
3. Send **Describe**. Wait for `ready=1`, which requires the modem to acknowledge a complete APDU response. Match the device path, device number, slot, EID and any known active ICCID. Stop if replies conflict or a known reader disappears. Falling back to ordinary QMI can address a different SIM.
4. Send **Open** with the returned token. Vesta binds the connection to the current activation and active ICCID. After reset, power loss, reconnect or an exclusive profile change, close the stale channel and repeat identification before reopening.

## Socket protocol v1

Send one request at a time. Each [frame](../../crates/vesta-cli/src/uim_remote/local/protocol.rs) starts with a four-byte big-endian length counting all subsequent bytes. The next two bytes are version `01` and the request opcode or response result. The server closes the connection for request lengths outside 2–263 bytes.

| Opcode | Request body | Success body |
| --- | --- | --- |
| 1 Describe | Empty | Card description in the field order below |
| 2 Open | Current 16-byte token | Empty |
| 3 Exchange | One short STORE DATA or GET RESPONSE APDU, at most 261 bytes | Response data followed by SW1 and SW2 |
| 4 Close | Empty | Empty. Releases the virtual channel even when the modem is busy. |
| 5 Capabilities | Empty | One byte. Bit 0 indicates a configured download identity. |

The **Describe** response body has a 52-byte fixed part followed by the device path.

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 1 | Modem slot |
| 1 | 1 | Ready flag (`00` or `01`) |
| 2 | 16 | Activation token |
| 18 | 8 | Device number, big-endian |
| 26 | 16 | EID, all zeros while unavailable |
| 42 | 10 | Active ICCID, all `FF` if absent |
| 52 | Remaining | UTF-8 device path |

Result `0` means the socket request succeeded. Check the card status words and ES10 result separately. For example, `00 00 00 04 01 00 69 85` is a successful Exchange carrying the card rejection `6985`.

| Error result | Client action |
| --- | --- |
| 1 Invalid request | Check framing, channel state and APDU block order. |
| 2 Stale activation or session | Close the channel, verify the card again and start a fresh session. |
| 3 Busy | Wait for the modem or competing operation to finish before retrying a read. |
| 4 Unsupported | Check the requested command, RSP edition and download identity. |
| 5 Failure or uncertain outcome | Verify the current state before attempting another write. |

A current open channel can idle for five minutes. Handshakes, partial frames, blocked writes and stale channels expire after ten seconds without progress.

## Sharing one card

The [reader gives the modem priority](../../crates/vesta-cli/src/uim_remote/session/continuity.rs) until its T=0 exchange finishes. For example, after `61xx` the modem must collect its response before another command can run. Even a ready card can return busy when ISD-R is selected or all logical channels are in use.

Each socket connection has one [virtual channel](../../crates/vesta-cli/src/uim_remote/local/channel.rs), numbered 1. It holds partial commands and unread responses. For each complete segment, Vesta opens a [temporary card channel](../../crates/vesta-cli/src/uim_remote/local/isdr.rs), selects ISD-R, exchanges the command, collects the response and closes the channel. Socket paging reads the buffered result.

- Send STORE DATA as `81 E2 P1 P2 Lc Data Le`. Use P1 `11` for intermediate blocks and `91` for the final block. Start P2 at zero and increment it for each block. Each segment allows up to 256 blocks of 1–255 data bytes.
- Follow `61xx` with GET RESPONSE (`81 C0 00 00 Le`) until the response ends. An Le of zero requests 256 bytes. Finish paging before the next STORE DATA.
- The endpoint supports inventory, notifications, [online provisioning](#online-provisioning) and the [profile changes below](#why-profile-changes-interrupt-service). Arbitrary APDUs, RPM and SGP.22 Device Change are unsupported.

With the socket enabled, the [modem command policy](../../crates/vesta-cli/src/uim_remote/session/management.rs) returns `6985` if the modem selects ISD-R or sends STORE DATA on a restored ISD-R channel. For TERMINAL CAPABILITY with A9/83, Vesta sets the three ES10 bits in the first byte and preserves the other fields.

## Online provisioning

Check **Capabilities** on the open channel before SM-DS discovery or download. Vesta checks the activation, active ICCID and competing provisioning sessions. A successful GetEuiccChallenge (`BF2E`) reserves provisioning for this connection. Other clients can still read metadata.

Both RSP editions accept `BF2E`, `BF38`, `BF21`, `BF36`, `BF41` and bound profile package segments. Only v3 accepts `BF45`. Each command completes its [host transaction](../../crates/vesta-host/src/runtime/transaction.rs) before the next network request or user prompt.

Installation, successful cancellation, Close, disconnect, expiry or reset releases ownership. The port's [RSP state](../../crates/vesta-host/src/rsp.rs) can survive disconnect. A new connection must obtain a fresh challenge and cannot continue a partial download.

The card commits the disabled profile and signed receipt before returning the installation result. After a lost reply, check the EID, profile list and pending notifications. If only receipt delivery failed, deliver the pending receipt and remove it by sequence number (`BF30`) after confirmation.

## Why profile changes interrupt service

Enable (`BF31`), disable (`BF32`), delete (`BF33`) and rename (`BF29`) can invalidate the modem's view of the card. Each request must fit in one short STORE DATA block. Enable and disable require an ICCID and `refresh=false` because Vesta controls reactivation.

Vesta withdraws the card for [exclusive access](../../crates/vesta-cli/src/uim_remote/local/handoff.rs). A modem command, connection, reset or power-up during withdrawal aborts the change. After acknowledgement, Vesta ends the T=0 session, verifies the caller and device, then powers up in T=1. It rechecks the active ICCID because power-up can commit a pending switch.

Vesta issues the change once, verifies a successful switch, powers down and offers the card again. Disabling a test profile can restore the previous operational profile. A successful write does not guarantee modem activation or network registration. After a timeout or disconnect, verify the state on a fresh channel before deciding whether to retry.
