# Reader interoperability

The Linux download tests use an independent local profile assistant (LPA), pcsc-lite, libccid and the kernel `vhci_hcd` driver. For a first run, follow the [controlled download](#controlled-download). To check persistence with a second client, use the [cold reattachment harness](#repeat-installation-and-cold-reattachment).

## Recorded results

Each row describes a previous run. When repeating one, start with a fresh database and record the client versions, EID, ICCID, notification sequence numbers and Profile state before and after reopening.

| Scenario | Recorded result |
| --- | --- |
| Controlled osmo-smdpp | lpac downloaded and installed the BPP, delivered the installation result and enabled the Profile. After the host restarted and the reader reattached, euicc-go reported the same enabled ICCID. EF.ICCID, EF.AD and EF.ECC were readable. |
| Public sysmocom TS48v2_SAIP2.1_NoBERTLV | The directory and EF.ICCID both reported `89000123456789012358`. EF.AD contained `80000002` and EF.IMSI initially contained `080910101032540636`. Installation and enable notifications were delivered and removed. |
| Google SAIP2.1_NoBERTLV | InitiateAuthentication rejected the proposed Variant O NIST CI before receiving a Matching ID. The service returned `Failed / 8.8.2 / 3.1`. |
| Reader transport | The Linux stack negotiated T=0 and T=1. Recorded low-level probes covered endpoint halt and clear, CCID ABORT sequencing, slot status and subsequent transfer. |
| USB/IP CCID on macOS 27.3 | PC/SC listed the reader. Its 5 V power-on request failed with `ICC_CLASS_NOT_SUPPORTED` (`0xF5`). After reattaching an RSP v2 build advertising 3 V and 1.8 V (`bVoltageSupport = 0x06`), the tester confirmed card access with the same database. |
| vpcd on Linux (2026-12-29) | Upstream vpcd `3e28d7e`, pcsc-lite 2.5.5 and scriptor read EID `89049032123451234512345678901235` and an empty Profile directory over both T=0 and T=1. lpac 2.3.0's native PC/SC driver read the EID, eUICC information and empty directory over T=0; it requests only T=0. Reconnect, response delivery, pending switches and storage failure passed automated tests. Full download/enable over vpcd and cross-machine operation were not verified in this run. |
| [Remote UIM](../reader.md#offer-the-card-to-a-qualcomm-modem) on EM12-G A21 | The modem returned the expected ATR and EF.ICCID on slot 1 with both stock libqmi qmi-proxy 1.38.0 and a second compatible proxy. Before the move to temporary logical channels, one BF31 switched the active Profile and the LPA delivered two notifications. Ten LPA reads and 24 inventory queries confirmed the EID, 31 Profiles and one matching enabled ICCID. |
| [Temporary logical channels](uim-remote-unix-socket.md#sharing-one-card) on EM12-G | The reader restarted while the proxy and LPA stayed up. Three initial inventory requests returned HTTP 503 and two LPA checks encountered contention or uncertain ownership. Ten subsequent LPA reads succeeded. All 12 inventory queries then returned the expected EID and enabled ICCID in 0.89–2.94 seconds. The active USIM identity was readable. This run did not exercise AKA, a live download, a transfer or a Profile change. |
| [Online provisioning](uim-remote-unix-socket.md#online-provisioning) in isolation | With simulated QMUX and SM-DP+ peers, an independent LPA installed a disabled Profile over the socket on RSP v2 and v3. The checks covered the signed receipt, HTTP 204 delivery, BF30 removal and the reopened database. Public fixtures also exercised discovery, cancellation, disconnect and reset. |
| Receipt recovery in isolation | A simulated HTTP 503 left one signed receipt pending and the installed Profile disabled. Explicit delivery by sequence number received HTTP 204. The queue was empty after reopening the database. |
| Card-wide ARA-M on an empty card | Through USB/IP and PC/SC T=1, scriptor negotiated SEAC 1.1 and read the 55-byte OMAPI rule in five pages. The bytes matched the imported FF40 file and two DF20 reads returned the same refresh tag. [Reproduce this check](ara-m.md#configure-a-card-wide-omapi-policy) |

Native reader enumeration on Windows, physical SE validation and complete SGP.23 conformance remain unverified.

Additional clients connected directly to the Linux loopback USB/IP CCID reader. The SGP.23 runner exercised all four port modes on one host binary. The independent eCAT client verified encrypted and integrity-only sessions across database reopening on that same binary. [SGP.23 results](sgp23-card-cases.md#sequence-reports) · [eCAT client and procedure](ecat.md#linux-reader)

An independent EAP-SIM peer completed full authentication with the TS.48 USIM, verified the challenge response MAC, confirmed the protected success indication, and verified the derived keys after full authentication and fast re-authentication across a host restart. [EAP-SIM results](sim-coverage.md#eap-sim)

## Controlled download

Build the host as described in the [source build instructions](../running.md#build-from-source). Choose an unused lab path for fixture preparation and use the same path throughout the examples. Use pySim with its osmo-smdpp dependencies and a version supporting `--smdp-address`. Run the server in the lab directory so it can find `smdpp-data`.

```sh
lab=/tmp/vesta-lab
python3 crates/vesta-testkit/tools/prepare-lab.py "$lab"
(cd "$lab" && python /path/to/osmo-smdpp.py -H 127.0.0.1 -p 18443 --smdp-address 127.0.0.1:18443)
```

In another terminal, create a card and export the reader.

```sh
lab=/tmp/vesta-lab
target/debug/vesta init "$lab/vesta.redb" 89049032123451234512345678901235
target/debug/vesta serve "$lab/vesta.redb" --listen-address 127.0.0.1:3240 \
  --identity-dir "$lab/identity" --smdp-address 127.0.0.1:18443
```

Attach the exported reader, then run the following from the repository root. Set `lab` to the prepared lab directory in this terminal. The wrapper starts the client with an isolated PC/SC instance. [Linux reader setup](../reader.md)

```sh
python3 crates/vesta-ccid/tools/pcsc-client.py python3 crates/vesta-testkit/tools/lpac-https.py \
  --ca "$lab/smdpp-data/certs/DPtls/CERT_S_SM_DP_TLS_NIST.pem" \
  --server 127.0.0.1:18443 -- lpac profile download -s 127.0.0.1:18443 -m VESTA
```

Use the controlled-order checker for installation, delivery and cold-reopen checks. For a policy test, create a separate database with the TS.48 PPR2 RAT, install the controlled PPR2 order, reopen it and verify that deletion returns `disallowedByPolicy(3)`. Running the same order on a fresh card with an empty RAT should leave the directory empty and produce a signed `pprNotAllowed` installation result. [Order checker](../../crates/vesta-testkit/tools/check-controlled.py) · [PPR2 server](../../crates/vesta-testkit/tools/smdpp-ppr2.py)

## vpcd through PC/SC

Install and configure vpcd using the [reader guide](../reader.md#connect-through-vpcd). Prepare a fresh lab and start osmo-smdpp using the [controlled download procedure](#controlled-download). These commands use T=0 because lpac 2.3.0's native PC/SC driver requests only that protocol. With the vpcd PC/SC service running, create a separate database and start Vesta in another terminal:

```sh
lab=/tmp/vesta-lab
target/debug/vesta init "$lab/vpcd-t0.redb" 89049032123451234512345678901235
target/debug/vesta serve "$lab/vpcd-t0.redb" --vpcd 127.0.0.1:35963 --vpcd-protocol t0 \
  --identity-dir "$lab/identity" --smdp-address 127.0.0.1:18443
```

Run clients against that PC/SC instance. If using a private daemon, set `PCSCLITE_CSOCK_NAME` to its socket. Check EID and the empty directory, download the test order, and enable it:

```sh
pcsc_scan -r
lpac chip info
lpac profile list
python3 crates/vesta-testkit/tools/lpac-https.py \
  --ca "$lab/smdpp-data/certs/DPtls/CERT_S_SM_DP_TLS_NIST.pem" \
  --server 127.0.0.1:18443 -- lpac profile download -s 127.0.0.1:18443 -m VESTA
lpac profile enable 89000123456789012358
lpac profile list
```

Restart Vesta with the same database and confirm that the same ICCID remains enabled. Restart the isolated vpcd daemon and confirm Vesta reconnects and subsequent commands succeed. Validate T=1 with `--vpcd-protocol t1` and a client that requests T=1; `scriptor -u -p T=1` can check APDUs independently. Record driver/client versions, negotiated protocol, EID, ICCID and which layers ran. Test a remote reader separately before claiming cross-machine coverage.

## Public sysmocom order

The recorded order used a public SGP.26 Variant O test identity and the NIST server certificates from pySim. Set `PYSIM` to the local pySim source directory. Start with an unused database and identity destination.

```sh
lab=/tmp/vesta-lab
certs="$PYSIM/smdpp-data/certs"
cp -R "$lab/identity" "$lab/sysmocom-identity"
cp "$certs/DPauth/CERT_S_SM_DPauth_ECDSA_NIST.der" "$lab/sysmocom-identity/dpauth.der"
cp "$certs/DPpb/CERT_S_SM_DPpb_ECDSA_NIST.der" "$lab/sysmocom-identity/dppb.der"
target/debug/vesta init "$lab/public.redb" 89049032123451234512345678901235
target/debug/vesta serve "$lab/public.redb" --listen-address 127.0.0.1:3240 \
  --identity-dir "$lab/sysmocom-identity" --smdp-address smdpp.test.rsp.sysmocom.de
```

After attachment, set `lab` to the prepared lab directory in the client terminal and download with lpac. Read the notification list on this card to obtain the sequence numbers for delivery.

```sh
server=smdpp.test.rsp.sysmocom.de
pcsc() { python3 crates/vesta-ccid/tools/pcsc-client.py "$@"; }
lpa_https() { pcsc python3 crates/vesta-testkit/tools/lpac-https.py --ca "$lab/ci.pem" --server "$server" -- lpac "$@"; }
lpa_https profile download -s "$server" -m TS48v2_SAIP2.1_NoBERTLV
pcsc lpac notification list
```

Deliver the installation notification, enable the ICCID, then deliver the enable notification. Stop the host, serve the same database again and reattach the reader. Check the EID, enabled ICCID, empty notification list and file values with a second client. Public orders and the offline TS.48 package assign different ICCIDs. [TS.48 test Profiles](../standards.md#ts48-test-profiles)

## Repeat installation and cold reattachment

The Linux harness creates a private run directory, provisions a fresh database per order, attaches the exported reader, runs lpac, restarts the host and checks the same card with euicc-go. Run it as the test user with sudo access for USB/IP and per-device ACLs. The harness prints the directory containing the resulting databases. [Harness](../../crates/vesta-testkit/tools/check-linux.py)

To include the PPR2 policy order, start the test server wrapper from the prepared lab with a Python environment containing pySim. Run this command from the repository root in its own terminal.

```sh
repo="$PWD"
lab=/tmp/vesta-lab
(cd "$lab" && python "$repo/crates/vesta-testkit/tools/smdpp-ppr2.py" /path/to/osmo-smdpp.py)
```

In a second terminal, point the harness at the release binary, the prepared lab and the independent reader client. The public identity and CA below come from the sysmocom setup above.

```sh
cargo build --locked --release -p vesta-cli --features fixture-tools
lab=/tmp/vesta-lab
python3 crates/vesta-testkit/tools/check-linux.py \
  --vesta "$PWD/target/release/vesta" --lab "$lab" --lpac lpac \
  --euicc-go-reader "$PWD/target/euicc-go-reader" \
  --public-identity "$lab/sysmocom-identity" --public-ca "$lab/ci.pem" \
  --deny-ppr2 controlled-gp-state controlled-array-logic controlled-ppr2 sysmocom
```

Use the single order selector `local` for all controlled orders. Use distinct export ports for concurrent harness processes. To check notification delivery against server-side session closure, capture the wrapper's output and pass the file with `--peer-log`. Supply `--signing-identity` to validate the signing certificate as well. [Controlled order checks](../../crates/vesta-testkit/tools/check-controlled.py)

## SGP.22 v3.1 with the Go terminal

From the Vesta repository, build both binaries and prepare a fresh lab as described above. Use a Python environment with pySim and its osmo-smdpp server dependencies, and the Linux USB/IP and PC/SC setup used by check-linux.py. Set PYSIM to the absolute path of the pySim checkout. The recorded run used pySim revision `aa5048dd4e9370f1524099bf750d372ac9b601b5`.

```sh
cargo build --locked -p vesta-cli --no-default-features --features rsp-v3
(cd ../euicc-go && go build -o /tmp/euicc-v31 ./cmd/euicc)
python3 crates/vesta-testkit/tools/check-euicc-go-v3.py \
  --euicc /tmp/euicc-v31 --vesta target/debug/vesta \
  --identity "$lab/ov3-card/identity" --test-profile "$lab/smdpp-data/upp/VESTA.der"
PYTHONPATH="$PYSIM" python crates/vesta-testkit/tools/check-euicc-peer.py \
  --euicc /tmp/euicc-v31 --vesta target/debug/vesta --lab "$lab" --pysim "$PYSIM"
```

| Scenario | Checks |
| --- | --- |
| Card management | v3.1 card information, CI selection and rejection, configured addresses and reset across restart |
| Profile switching | SEP enable/disable, MEP-A1, A2 and B port assignment after cold reopen |
| Download | CLI consent, BPP installation and installation receipt delivery |
| Discovery and RPM | Signed cascaded discovery, RPM following a download, card-default and ICCID-specific polling, remote profile list and metadata update, card-signed result verified by the peer |
| Device change | Online polling, failed installation on the destination, recovery and cold reopen of the original card |
| Stored activation code | Source deletion, withheld code during failed notification delivery, retry after restart and successful destination installation |

The peer uses isolated test certificates and a temporary local CA and CRL. It routes the two test hostnames through a process-local CONNECT proxy.
