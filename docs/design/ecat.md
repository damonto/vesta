# eCAT sessions

An ordinary encapsulated CAT session needs no endpoint configuration. For a protected session, bind one application and client to a pre-shared key before power-on. Linux users can supply the binding to the [reader CLI](#linux-reader). Embedders can configure it through the card API below.

Both protected modes authenticate messages with an AES-128 CMAC truncated to eight bytes. Encrypted mode also protects the encapsulated TLVs with AES-128 CBC. The tested exchanges cover a subset of class x.

## Configure a protected endpoint

Add the Profile to the card and choose one [endpoint configuration](../../crates/vesta-card/src/cat/ecat/secure.rs) before power-on.

| Card API | Selected pair | Protection |
| --- | --- | --- |
| `Card::configure_ecat_encrypted` | `04 04` | AES-128 CBC and CMAC |
| `Card::configure_ecat_integrity` | `00 04` | CMAC only, with visible contents |

The encrypted endpoint requires both algorithms throughout negotiation. Both peers must agree in advance on ISO 7816 padding (`80` followed by zeroes through the next block boundary, including a full padding block for aligned inputs). TS 102 223 §8.99 leaves the padding to the method agreed with the client. Vesta uses the zero initial chaining value specified by [TS 102 225 §5.1.2](https://www.etsi.org/deliver/etsi_ts/102200_102299/102225/17.00.00_60/ts_102225v170000p.pdf). The card verifies the MAC before decrypting each incoming list. The Profile response MAC covers only the client identity TLV as specified in TS 102 223 §8.100.

Supply the Profile's `wire_iccid()`, the AID of an installed application directory or applet, the terminal identifier, a client name and a dedicated, randomly generated 32-byte pre-shared key. The embedding must use `transmit_with` and provide cryptographically secure randomness through [`CardBackend::random_bytes`](../../crates/vesta-card/src/backend.rs).

Choose a nonempty UCS-2 name without control characters. The Master SA template uses UTF-8 for `Terminal_appli_ID` (at most 127 bytes). For the CAT Text String, use packed GSM (`00`), unpacked GSM (`04`) or big-endian UCS-2 (`08`). The channel request and subsequent protected Profiles can use different encodings of the same name. For example, the name `@` is `04 00` in unpacked GSM, `08 00 40` in UCS-2 and `40` in the Master SA template. Allow room for the entire Profile in a short ENVELOPE.

Vesta stores one endpoint in memory. While its Profile is active, the card requests only the Secured Profile Container event for eCAT. A terminal offering only ordinary eCAT cannot register a plaintext session on this Profile. Other Profiles retain the [ordinary eCAT path](../../crates/vesta-card/src/cat/ecat.rs).

Only the bound application can subscribe to events, handle call control, publish menu items or issue applet commands on the protected session. FETCH returns `6985` if another applet tries to use this session or if an applet targets an unregistered client.

End the encapsulated session before deleting the bound application. During a session, GlobalPlatform rejects deletion of the applet or its package with `6985`, terminal DELETE FILE rejects deletion of the application directory with `6900`, and Java Card FileView denies the same operation. A committed deletion of the application or Profile clears the endpoint. Aborting a FileView deletion keeps the binding. Reinstalling the same ICCID and AID requires a new key configuration.

Locking the bound applet or terminating its application directory cancels an unfinished handshake, discards pending protected commands and closes any active secure channel. The card rejects a late TERMINAL RESPONSE to a discarded command. The card retains the client identity and refuses new setups while the application is unavailable. Unlocking the applet allows a fresh handshake. Ordinary eCAT stays disabled on the bound Profile.

## Linux reader

For a database with the target Profile already installed, run `target/debug/vesta serve vesta.redb --listen-address 127.0.0.1:3240 --ecat-endpoint client.tsv`. The [reader configuration](../../crates/vesta-host/src/cli/serve/ecat.rs) is independent of the RSP identity directory. It binds one endpoint after database recovery and before the reader starts listening. A malformed file, a missing application or a suspended card prevents the reader from starting.

Keep `client.tsv` private to the service account. Supply one UTF-8 row without a header. Separate the following six fields with tabs.

| Field | Value |
| --- | --- |
| Mode | `encrypted` for CBC and CMAC or `integrity` for CMAC alone |
| ICCID | 19 or 20 decimal digits in printed order |
| Application | Full AID in hexadecimal |
| Terminal | Terminal identifier in hexadecimal |
| Client | Client name as text |
| PSK | 64 hexadecimal digits representing a fresh random 32-byte key |

The file is read once. Provision the same fresh key on the client and in the file for each server invocation. The database stores neither the endpoint nor its key usage count. Starting without the option enables ordinary eCAT. Remove the file when retiring the endpoint.

To exercise both suites, build the host and prepare the [public fixtures](../development/testing.md#run-all-tests-with-public-fixtures). Set `VESTA_TEST_LAB` to the prepared lab directory. With Python assertions enabled and `cryptography` installed, run the [independent client](../../crates/vesta-testkit/tools/check-secure-ecat.py) from the repository root.

```sh
cargo build --locked -p vesta-host
python3 crates/vesta-testkit/tools/check-secure-ecat.py --vesta target/debug/vesta --lab "$VESTA_TEST_LAB"
```

The independent client passed both suites through the Linux host's loopback USB/IP CCID reader using the [SGP.23 regression build](sgp23-card-cases.md#sequence-reports). It enabled the TS.48 USIM, verified the protected Profile exchange and interrupted a live encrypted channel. After reopening the same database with fresh keys, it verified rejection of the old messages, fresh handshakes and authenticated closure. The client connected directly to the exported reader.

## Session lifecycle

1. Offer SET UP EVENT LIST and Secured Profile Container in TERMINAL PROFILE. After the terminal accepts event `1B`, request the channel with the client name and no profile. An unknown name receives an empty identity. The configured client receives identity `31`.
2. Exchange three ENCAPSULATED SESSION CONTROL commands through FETCH and TERMINAL RESPONSE. The card checks the strong proprietary PSK mechanism, both endpoint identities, the association identifiers and the terminal's proof.
3. Send a protected Profile as the first message. Set the CAT service list bit in byte 32. The card returns the assigned identity and service list. If the assigned client sends a different command first, including a plain Profile or a repeated setup request, the card closes the security association.
4. Start the command and envelope counters independently at one. Each authenticated reply repeats its request counter with the response indicator. An invalid MAC or repeated counter fails authentication. Closing the security association requires a protected empty envelope type or a successful authenticated response to `Card::close_ecat_secure_channel`. The client identity remains available for a fresh setup or a separate session end.

Vesta uses fixed counter limits for this proprietary key agreement. Configure a fresh PSK each time. The card derives at most 65,535 Master SAs per configuration, including derivations followed by a failed handshake. After the last derivation the card erases the PSK and refuses new setups without enabling plaintext fallback. Each Master SA supports one connection. The connection allows 4,194,303 exchanges in total across both directions. A response completes its request without consuming another exchange.

Reset clears session keys, connection counters and client state. The PSK usage count survives resets and power cycles of the same card object. Suspension is unavailable while the secured event is requested or active. Session keys are never written to a checkpoint.

The [APDU tests](../../crates/vesta-card/tests/secure_ecat.rs) use independent fixed vectors with deterministic test randomness. Run `cargo test --locked -p vesta-card --test secure_ecat` from the workspace root. The two application directory tests require the [public fixtures](../development/testing.md#run-all-tests-with-public-fixtures). With `VESTA_TEST_LAB` set, add `-- --include-ignored` to run those tests as well. The tests exercise the card API without a physical terminal.

## References

The lifecycle and key derivation follow [ETSI TS 102 484 §§5.1.4.5, 7, 11 and 12](https://www.etsi.org/deliver/etsi_ts/102400_102499/102484/11.02.00_60/ts_102484v110200p.pdf). For message formats and MAC coverage, see [ETSI TS 102 223 §§6.6.42–43, 6.8, 7.5.20, 7.9, 8.15 and 8.98–102](https://www.etsi.org/deliver/etsi_ts/102200_102299/102223/17.07.00_60/ts_102223v170700p.pdf). For SA templates, see [TS 102 221 §11.1.20](https://www.etsi.org/deliver/etsi_ts/102200_102299/102221/17.04.00_60/ts_102221v170400p.pdf) and the [CAT tag assignments](https://www.etsi.org/deliver/etsi_ts/101200_101299/101220/17.01.00_60/ts_101220v170100p.pdf).
