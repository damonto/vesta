# Linux virtual CCID reader

The host program exports a single, permanently inserted card over full-speed USB/IP at bus ID `1-1`. It accepts one imported client at a time. The lab reader uses the shared [pid.codes test identifier 1209:0001](https://pid.codes/1209/0001/) for private testing. Use an allocated identifier for distribution. The reader advertises T=0 and T=1 with short/extended APDU exchange.

On a Linux test host with a matching `vhci_hcd` kernel module, start Vesta with the database created by the host CLI.

```sh
vesta serve card.db --listen-address 127.0.0.1:3240
```

From another terminal, attach the device and inspect its descriptors.

```sh
sudo modprobe vhci_hcd
usbip list -r 127.0.0.1
sudo usbip attach -r 127.0.0.1 -b 1-1
lsusb -v -d 1209:0001
```

When the system CCID driver matches the test VID/PID, run `pcsc_scan -c` and the LPA normally. For distributions with an explicit reader allowlist, `tools/pcsc-client.py` prepares a private copy of the installed CCID driver's match table and starts an unprivileged pcscd for the duration of a client invocation. It uses Python 3.9 or later with Linux pidfds, bubblewrap, pcsc-lite with libudev, and libccid. The test user needs read/write access to the imported USB device; a per-device ACL can grant access for its lifetime. Substitute the actual bus and device numbers from lsusb. If the distribution's libccid bundle lives elsewhere, supply `--bundle /path/to/ifd-ccid.bundle` before the client name.

```sh
sudo setfacl -m u:"$(id -un)":rw /dev/bus/usb/BBB/DDD
python3 crates/vesta-ccid/tools/pcsc-client.py pcsc_scan -c
python3 crates/vesta-ccid/tools/pcsc-client.py lpac chip info
```

The helper uses a mode-0700 temporary directory, exposes only the test ID to its daemon, and sets `PCSCLITE_CSOCK_NAME` for the client. Run it as an ordinary user. The system driver must be free to claim the interface. The helper signals the daemon directly and waits for USB cleanup. When the test harness supplies the exact device node and reader discovery fails, it checks the device descriptor and uses libusb to reselect alternate setting zero before restarting discovery. This clears any CCID response left unread by the previous daemon. The client starts once discovery succeeds. At the end, inspect `usbip port`, then detach only Vesta's imported port with `sudo usbip detach -p PORT` and stop the exporter.

## LPA interoperability

The PC/SC driver in lpac revision `c2fcf5e` requests T=0 and reads data following a `61xx` status using GET RESPONSE on the ISD-R logical channel. For a read-only check run `lpac chip info` and `lpac profile list` through the same private daemon. A fresh card should report its provisioned EID and an empty profile list. The independent euicc-go client at revision `fb7f863` can read that same EID and list profiles and notifications.

From the Vesta workspace, with a checkout of euicc-go at that revision in the adjacent directory, build and run the included read-only client.

```sh
go -C ../euicc-go build -o "$PWD/target/euicc-go-reader" "$PWD/crates/vesta-ccid/tools/euicc-go-reader.go"
python3 crates/vesta-ccid/tools/pcsc-client.py target/euicc-go-reader
```

Bulk OUT (01), bulk IN (82) and interrupt IN (83) each maintain their own halt state. The host can use SET_FEATURE, GET_STATUS and CLEAR_FEATURE on a configured endpoint. A halted IN endpoint returns a stall for queued reads and retains data for the next successful transfer. SET_CONFIGURATION and SET_INTERFACE clear endpoint halts. [USB 2.0, Chapter 9](https://wcours.gel.ulaval.ca/GIF1001/docs/USB_20.pdf#page=284)

At power-on the reader parses the card's ATR before reporting the slot as active. It checks TS, the interface-byte groups, the length of the historical bytes and TCK when required. The selected protocol, convention, guard time, waiting integers and T=1 block parameters determine the initial CCID parameter response. For T=0 the ATR work waiting integer (TC2) defaults to 10 and must be nonzero when present. A T=1-only card does not use TC2. ResetParameters restores the ATR settings. SetParameters rejects a protocol the ICC did not offer and reports the first invalid field together with the current settings. A failed warm reset powers off the slot. At 4 MHz the default rate is 10,753 bit/s. The Vesta ATR offers Fi/Di 97. SetParameters can select 94 (62,500 bit/s), 95 (125,000 bit/s), 96 (250,000 bit/s) or 97 (500,000 bit/s) for either protocol. GET_DATA_RATES reports all five rates and the bulk rate query reports the active setting. [CCID 1.1 §§6.1.1, 6.1.7 and 6.2.3](https://www.usb.org/sites/default/files/DWG_Smart-Card_CCID_Rev110.pdf)

For a specific-mode card with unsupported initial parameters, the reader performs one warm reset at the same voltage when TA2 bit 8 permits a mode change. A second incompatible ATR ends activation. [Reader regression](src/lib.rs)

The T=15 global interface byte advertises voltage classes B and C and clock stop at either level. The host can stop or restart the powered slot with PC_to_RDR_IccClock. SlotStatus reports the current clock state, and card selections survive the stop and restart. [Reader regression](src/lib.rs)

Automatic activation starts at 1.8 V. If the card stays silent, the reader powers it off and tries 3 V, then 5 V. If the ATR requires a different voltage class, the reader powers the card back on at the lowest remaining advertised voltage and returns the ATR from that activation. A warm reset retains the active voltage. To select another voltage, power the slot off first. A cold activation requesting an unsupported card class fails with ICC_CLASS_NOT_SUPPORTED. For the Vesta eUICC, explicit 3 V and 1.8 V are valid. [CCID 1.1 §6.1.1](https://www.usb.org/sites/default/files/DWG_Smart-Card_CCID_Rev110.pdf) · [ETSI TS 102 221 §§6.2 and 6.9](https://www.etsi.org/deliver/etsi_ts/102200_102299/102221/17.04.00_60/ts_102221v170400p.pdf)

For T=0 case 1, the reader appends P3=00 to the four-byte header and returns the first status word. For short T=0 case 4, the reader sends the command body without Le and follows 61xx with GET RESPONSE up to the requested length. Case 3 returns the card status directly. For T=0 extended case 3 and 4 commands, the reader sends up to 255 command data bytes in one TPDU on the original logical channel. Longer command bodies use ENVELOPE fragments. Case 4 collects pending output with GET RESPONSE. It maps case 2E to a short read and collects pending data up to Le. PC_to_RDR_T0APDU selects the two transport classes. GET RESPONSE defaults to FF, which echoes the command class so that a case 4 response is collected on its originating logical channel. ENVELOPE defaults to 00. Power-off restores the defaults. The controlled-extended Linux order sends complete commands through PC/SC and checks 32,767 bytes in each direction. [CCID 1.1 §§6.1.10 and 7.3](https://www.usb.org/sites/default/files/DWG_Smart-Card_CCID_Rev110.pdf)

For a T=0 case 4 warning (62xx or 63xx) or application status (9xxx except 9000), the reader issues GET RESPONSE with Le=00 and retries a corrected length on 6Cxx. A successful retrieval returns the data with the original status. A failed retrieval reports the GET RESPONSE status. SEARCH RECORD with 6282 indicates no match and completes immediately. [ETSI TS 102 221 §§7.3.1.1.2, 7.3.1.1.4, 11.1.7.1 and Annex C.1.7](https://www.etsi.org/deliver/etsi_ts/102200_102299/102221/17.04.00_60/ts_102221v170400p.pdf)

When a T=0 case 4 ENVELOPE has no response data and a proactive command is pending, the card repeats the FETCH notice on the reader’s immediate GET RESPONSE. Another command consumes the opportunity to collect that response. The Linux USSD test checks the notice and subsequently fetches the proactive command. [TS 102 223 §6.3](https://www.etsi.org/deliver/etsi_ts/102200_102299/102223/17.07.00_60/ts_102223v170700p.pdf) · [PC/SC test](../vesta-testkit/tools/check-ussd-rfm.py)

For a long-running XfrBlock, the software ICC executes the APDU once on its card thread. The USB/IP receiver continues accepting host transfers. The reader sends intermediate DataBlocks with the original slot and sequence number, command status 2 and a waiting-time multiplier of two. The timer uses the active T=0 work waiting time or T=1 block waiting time. A host that reports zero in the T=0 waiting-integer field retains the positive contact timing from the ATR. [CCID 1.1 §§3.2.2 and 6.2.6](https://www.usb.org/sites/default/files/DWG_Smart-Card_CCID_Rev110.pdf)

ABORT and SET_INTERFACE retire an outstanding transfer. Reusing its CCID sequence number starts a distinct transfer. The card receives a delivery callback when the final bulk IN read successfully returns the response. A Linux USB/IP read marked URB_SHORT_NOT_OK reports EREMOTEIO and its actual data when short. If that read finishes an APDU response, the reader reports it as abandoned. Dropping a queued command cancels its execution. A card operation already in progress finishes in order, and the reader discards its retired response. [USB/IP session](src/usbip/session.rs)

### Annex J reader commands on Linux

Send manufacturer Escape payload `00` to read the Vesta reader version as ASCII. For a software PIN pad, pass `--reader-pin-file FILE` to `vesta serve`. Supply 4–8 disposable test PIN digits, optionally followed by a newline, in an owner-only regular file. The reader advertises CCID PIN verification when configured. Use it with a trusted test Profile and client.

PC_to_RDR_Secure supports the UICC VERIFY command with an eight-byte, FF-padded ASCII PIN field as in CCID 1.1 §8.1.5. The host submits the APDU template and the reader supplies the PIN locally. Check the returned card status word to determine the result.

The [USB/IP PIN test](../vesta-testkit/tools/check-ccid-pin.py) reads the USB descriptor with and without a PIN file and checks that a successful VERIFY restores the public TS.48 USIM's PIN2 retry counter. Run it with a [prepared fixture lab](../../README.md#run-all-tests-with-public-fixtures).

```sh
python3 crates/vesta-testkit/tools/check-ccid-pin.py --vesta target/debug/vesta --lab "$VESTA_TEST_LAB"
```

Add `--pcsc` to exercise the system pcscd and libccid through a temporary Linux VHCI attachment. The test selects the newly enumerated Vesta reader, requests its Part 10 features and verifies PIN2 using `FEATURE_VERIFY_PIN_DIRECT`. It requires pyscard and the local USB/IP attachment permissions used by the Linux integration tests.
