# Vesta APDU compatibility protocol v1

Some modems lose data or the final status word when they issue GET RESPONSE automatically. With [APDU compatibility enabled](../reader.md#long-responses-with-sigmo), Vesta's Linux Remote UIM reader completes the T=0 `61xx` chain locally. Sigmo's QMI reader verifies the result and returns the original response APDU, including its status word, to the LPA.

## Channel selection

When opening the standard ISD-R AID (`A0000005591010FFFFFFFF8900000100`), Sigmo first tries the private AID `F056455354412D495344522D514D4901`. Only an explicit application selection failure (`SIM_FILE_NOT_FOUND`) permits a retry with the standard AID. A transport error or failed negotiation aborts the open.

Vesta maps the private selection to ISD-R inside the reader. Only that logical channel uses the extension. Direct selection of the standard AID keeps ordinary APDU behavior. Each private channel has its own mode, request sequence and single cached response.

## Commands

All multibyte integers are unsigned and big-endian. Quoted strings are literal ASCII bytes. Sigmo sends short APDUs of the form `CLA E2 P1 P2 Lc Data 00`. The proprietary CLA is `81`–`83` for channels 1–3 and `C0`–`CF` for channels 4–19. The final `00` is Le and is absent from the T=0 input TPDU.

Control commands use P1 `7E`. The table gives P2 in hex and response data before the outer `9000`.

| P2 | Command | Data | Response data |
| --- | --- | --- | --- |
| `00` | HELLO | `"VST1"` and a random nonzero initial request ID (u32) | `"VST1" 03 20 00` |
| `01` | PROBE | `"VST1"` | Known 1024-byte frame |
| `02` | SET_MODE | `01` for pages or `02` for whole frames | Empty |
| `03` | READ | Request ID (u32), offset (u32) | One page starting at that byte offset |

HELLO starts in page mode. Its flags advertise mandatory pages (bit 0) and optional whole frames (bit 1). The last two bytes give the maximum whole frame size, 8192 bytes excluding the outer status.

To test whole frames, Sigmo validates a PROBE response with ID 0, total 976 and offset 0. The raw response contains 974 bytes with byte `i` equal to `i % 251` starting at zero, followed by `90 00`. PROBE leaves the mode and sequence unchanged. After probing, Sigmo sends SET_MODE with `02` on success or `01` on failure, including a probe timeout while the caller is still active. It requires `9000` before sending any business command. A page-only peer needs no probe or mode change.

Business commands retain the original STORE DATA encoding, with P1 `11` for intermediate blocks or `91` for the final block, P2 the block number and 1–255 data bytes. The first block uses the HELLO request ID. Each block consumes one ID, advancing modulo 2³². Control commands consume none.

## Frame format

| Byte offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | `"VST1"` |
| 4 | 4 | Request ID |
| 8 | 4 | Total raw response length, 2–65538 bytes including the original SW1 and SW2 |
| 12 | 4 | Offset in the raw response |
| 16 | N | Raw response bytes starting at the offset |
| 16 + N | 32 | SHA-256 of the original command without Le, the 16-byte header and the N bytes, concatenated in that order |
| 48 + N | Variable | Zero padding for long whole frames only |

The outer status follows the frame. READ pages use the original STORE DATA command in the digest. PROBE uses its own command. The digest detects corruption and provides no peer authentication.

- A page carries `min(208, total − offset)` raw bytes. Its frame fits in 256 bytes. Every READ requires outer `9000`. READ accepts any offset below the total, including zero.
- In whole-frame mode, the initial response carries all raw bytes at offset zero if `total + 48 ≤ 8192`. A frame longer than 256 bytes is padded to the next multiple of 256, with no extra block for an aligned length. Larger responses start with a regular page.
- Vesta sends outer `9000` except when the card signals a proactive command with `91xx`. In that case the initial STORE DATA response also carries that `91xx` so the modem can issue FETCH. Sigmo checks the notice against the inner status after assembling or recovering the response. READ never repeats the notice, even at offset zero.
- Sigmo also accepts outer `0000` for a whole frame longer than 256 bytes, including PROBE, only after validating the header, exact length, digest and padding. The original status inside the raw response determines the card result.

## Recovery

Sigmo checks the expected ID, total and offset on each page. A missing or corrupt initial response can be recovered with READ at offset zero, followed by READ at the next unconsumed byte until the response is complete. Vesta retains the latest response for up to 30 seconds, including responses sent as whole frames. A new business command replaces it. Successful reselection or closure discards the previous channel session. Before serving a cached response, Vesta checks that the channel still selects ISD-R. A completed Profile State Change or card termination invalidates the session, while a refused operation leaves the selection intact. A card reset or a port selection, reset or reconfiguration clears all private sessions. Failed selections and read-only port queries leave the cache intact.

Sigmo never resends STORE DATA to recover a response. If recovery fails or the deadline expires, it stops using that channel for business commands. Sigmo retires a pooled channel if a lease ends with an unfinished multi-block command or a lost response that could not be recovered. A reset or lost cache can leave the outcome unknown. The protocol provides no replay protection across sessions.

## Interoperability checks

Before the explicit page-mode confirmation and proactive status handling were added, a QDC507GLEFM21 modem running Remote UIM passed two runs with a public test Profile and the Sigmo QMI adapter. The lab build reserved ISD-R for the test client by rejecting direct standard selections. The normal build accepts both AIDs subject to the card's existing ISD-R channel exclusivity. A separate QMUX test closes the standard session and reuses its channel number for the private AID.

Both runs compared the raw data and status words of 27 synthetic BF2B responses from 21 to 8192 data bytes. The first run negotiated whole frames. In the second run, the client changed a byte of the probe response to exercise automatic fallback to pages.

| BF2B data bytes | Total SEND_APDU calls after a valid probe | Total SEND_APDU calls after a damaged probe |
| --- | --- | --- |
| 1364 | 1 | 7 |
| 4659 | 1 | 23 |
| 8192 | 40 | 40 |

The 8192-byte sample exceeds the whole-frame capacity of 8142 data bytes once the inner status and 48 bytes of framing are included. In both modes a separately damaged 1364-byte response was recovered with one STORE DATA and seven READs, starting at offset zero. The LPA decoded one Profile with a 900-byte icon field and 27 notification metadata entries. An invalid filter returned the original `6A80`. These checks covered reads and recovery only. They did not deliver notifications to a server or modify live Profiles.

A separate local test connected the Rust reader to the Go adapter over pipes with a simulated T=0 card. It checked 23 response data lengths from 0 to 65536 bytes, including 207 (a status split between pages), 769, 8142 and 8143. Each length was tested with inner status `9000`, `9114` and `6A80` under four conditions (normal negotiation, a damaged probe, a damaged first business frame and lost outer status on long frames). All 276 responses matched byte for byte with one STORE DATA per case. This exercise verified the encoding and recovery of proactive notices. Modem FETCH and live Profile refresh remain unverified.
