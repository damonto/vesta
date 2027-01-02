# eCAT sessions

Ordinary encapsulated CAT (eCAT) needs no endpoint configuration. To protect a session, bind one installed application and one client before power-on. While that profile is active, only the bound application can use the protected session. The card refuses plaintext fallback on that profile. Other profiles retain [ordinary eCAT](../../crates/vesta-card/src/cat/ecat.rs).

## Linux reader

Create a private `client.tsv` readable only by the service account. Write **one UTF-8 row with six tab-separated fields**, no header and at most 640 bytes.

| Field in order | Value |
| --- | --- |
| Mode | `encrypted` for confidentiality and integrity or `integrity` for authentication with visible contents |
| ICCID | 19 or 20 decimal digits in printed order |
| Application | Full AID of an installed application directory or applet, 5–16 bytes in hexadecimal |
| Terminal | Terminal identifier, 1–127 bytes in hexadecimal |
| Client | Nonempty UCS-2 name without control characters, at most 127 UTF-8 bytes |
| PSK | 64 hexadecimal digits for a fresh random 32-byte pre-shared key |

The decoded AID, terminal identifier and UTF-8 client name together must fit in 219 bytes. Provision the same fresh key on the client and in the file **for each server start**. The database retains neither the key nor its usage count. Remove the file when retiring the endpoint.

With the profile installed, start the [source build](../running.md#build-from-source) from the repository root.

```sh
target/debug/vesta serve vesta.redb --listen-address 127.0.0.1:3240 --ecat-endpoint client.tsv
```

The [CLI](../../crates/vesta-cli/src/cli/serve/ecat.rs) reads the file once after recovery. Invalid fields, a missing application or a suspended card prevent startup. Omitting `--ecat-endpoint` enables ordinary eCAT.

## Configure a protected endpoint

For a direct [card embedding](card-api.md), configure the [endpoint](../../crates/vesta-card/src/cat/ecat/secure.rs) before power-on. Pass the profile's `wire_iccid()`, application AID, terminal identifier, client name and PSK. Use `transmit_with` and supply secure randomness through `CardBackend::random_bytes`.

| Card API | Algorithm pair | Protection |
| --- | --- | --- |
| `Card::configure_ecat_encrypted` | `04 04` | AES-128 CBC and CMAC |
| `Card::configure_ecat_integrity` | `00 04` | AES-128 CMAC only |

Both modes truncate CMAC to eight bytes. Encrypted mode uses a zero initial chaining value and ISO 7816 padding (`80` followed by zeroes, including a full padding block for aligned inputs). The card verifies each MAC before decryption. The profile response MAC covers only the client identity TLV.

## Session lifecycle

1. Offer SET UP EVENT LIST and Secured Profile Container in TERMINAL PROFILE. Accept event `1B` and request the channel with the client name and no profile. The configured client receives identity `31`. An unknown name receives an empty identity.
2. Exchange three ENCAPSULATED SESSION CONTROL commands through FETCH and TERMINAL RESPONSE. Use UTF-8 for the Master SA label. CAT Text Strings accept packed GSM (`00`), unpacked GSM (`04`) or big-endian UCS-2 (`08`).
3. Send a protected profile first, with the CAT service list bit set in byte 32. The card returns the assigned identity and service list. Any other first command from the assigned client closes the association.
4. Start the command and envelope counters independently at one. A repeated counter or invalid MAC fails authentication. Close the association with a protected empty envelope type or a successful authenticated response to `Card::close_ecat_secure_channel`.

Each configuration allows 65,535 Master SA derivations, including failed handshakes that reach derivation. Each Master SA supports one connection and up to 4,194,303 exchanges across both directions. Replies reuse their request counter. At exhaustion, provision a fresh key.

Reset clears session keys, counters and client state. The PSK usage count survives power cycles of the same card object. Suspension is unavailable while the secured event is requested or active. Locking the applet or terminating its directory closes the channel. End the session before deleting the application. A committed deletion clears the binding, even if you later reinstall the same ICCID and AID.

## Verify both modes

Prepare the [public fixtures](../development/testing.md#run-all-tests-with-public-fixtures) and set `VESTA_TEST_LAB` to the lab directory. On Linux, use Python 3.11+ with assertions enabled and `cryptography` installed.

```sh
cargo build --locked -p vesta-cli
python3 crates/vesta-testkit/tools/check-secure-ecat.py --vesta target/debug/vesta --lab "$VESTA_TEST_LAB"
```

The [loopback client](../../crates/vesta-testkit/tools/check-secure-ecat.py) checks both modes over USB/IP, including rejection of previously sent messages after reopening and authenticated closure. The [card tests](../../crates/vesta-card/tests/secure_ecat.rs) cover endpoint isolation and deletion.

## References

[ETSI TS 102 484 §§5.1.4.5, 7, 11 and 12](https://www.etsi.org/deliver/etsi_ts/102400_102499/102484/11.02.00_60/ts_102484v110200p.pdf) defines the session lifecycle. [ETSI TS 102 223 §§8.98–102](https://www.etsi.org/deliver/etsi_ts/102200_102299/102223/17.07.00_60/ts_102223v170700p.pdf) specifies the message formats and MAC coverage.
