# Download and enable a test profile on Linux

Use a local SM-DP+ server to install the TS.48 `VESTA` order with lpac. The card starts empty. After installation, you will deliver the receipt, enable the profile and verify that it stays enabled across a restart.

Use the [v2.5 source build](running.md#build-from-source), Python 3.10 or later, pySim with the osmo-smdpp dependencies and support for `--smdp-address`, and lpac with PC/SC and the stdio HTTP driver. Choose [USB/IP](reader.md#attach-the-reader) or [vpcd](reader.md#connect-through-vpcd) and install its prerequisites. For USB/IP, make sure port 3240 is available.

## Prepare the card

In a terminal at the repository root, prepare a private directory with the test identity, server certificates and profile packages. The keys are public test credentials. Use them only in an isolated test environment.

```sh
lab="$(mktemp -d)/lab"
python3 crates/vesta-testkit/tools/prepare-lab.py "$lab"
target/debug/vesta init "$lab/vesta.redb" 89049032123451234512345678901235
printf 'lab=%s\n' "$lab"
```

Keep this terminal for lpac. Open two more terminals at the repository root and copy the printed `lab=...` assignment into each. Use the same directory for the whole procedure.

## Start the server

In the second terminal, replace `/path/to/osmo-smdpp.py` with the absolute path to the server script. Start it in the prepared directory so it can read `smdpp-data`. Leave it running.

```sh
(cd "$lab" && python3 /path/to/osmo-smdpp.py -H 127.0.0.1 -p 18443 --smdp-address 127.0.0.1:18443)
```

## Connect through USB/IP

For [vpcd](#connect-through-vpcd), skip this section. For USB/IP, start the exporter in the third terminal.

```sh
target/debug/vesta serve "$lab/vesta.redb" --listen-address 127.0.0.1:3240 \
  --identity-dir "$lab/identity" --smdp-address 127.0.0.1:18443
```

Back in the first terminal, [attach bus ID `1-1`](reader.md#attach-the-reader) and run `pcsc_scan -r`. If the system driver does not recognize the device, follow [Use a private driver match](reader.md#use-a-private-driver-match). Then [download the order](#download-the-order).

## Connect through vpcd

If you chose USB/IP, [continue to the download](#download-the-order). Otherwise start the [vpcd service](reader.md#connect-through-vpcd) before launching Vesta in the third terminal. Use T=0 for lpac 2.3.0.

```sh
target/debug/vesta serve "$lab/vesta.redb" --vpcd 127.0.0.1:35963 --vpcd-protocol t0 \
  --identity-dir "$lab/identity" --smdp-address 127.0.0.1:18443
```

In the first terminal, run `pcsc_scan -r` to confirm that PC/SC lists the virtual reader. If vpcd uses a private daemon, set `PCSCLITE_CSOCK_NAME` to its socket first.

## Download the order

Run the remaining commands in the first terminal. The helper directs lpac's HTTPS requests to the local server and verifies its certificate. If you used the private USB/IP driver match, set `private_ccid=1` before running the commands.

```sh
vesta_lpac() {
  set -- python3 crates/vesta-testkit/tools/lpac-https.py \
    --ca "$lab/smdpp-data/certs/DPtls/CERT_S_SM_DP_TLS_NIST.pem" \
    --server 127.0.0.1:18443 -- lpac "$@"
  if [ "${private_ccid:-0}" = 1 ]; then
    set -- python3 crates/vesta-ccid/tools/pcsc-client.py "$@"
  fi
  "$@"
}
vesta_lpac chip info
vesta_lpac profile list
```

Confirm the EID is `89049032123451234512345678901235` and the list is empty before continuing.

```sh
vesta_lpac profile download -s 127.0.0.1:18443 -m VESTA
vesta_lpac profile list
vesta_lpac notification list
```

Expect one **disabled** profile with ICCID `89000123456789012341`. Find the `install` notification for that ICCID and server. [Public orders](references/ts48/README.md) can use different ICCIDs.

## Deliver the receipt and enable the profile

Enter the installation notification's `seqNumber` when prompted. Confirm it disappears from the queue after delivery. If delivery fails, retry the pending notification once the server is available.

```sh
printf 'Installation sequence number: '
read -r sequence
vesta_lpac notification process -r "$sequence"
vesta_lpac notification list
```

Once the receipt has cleared, enable the profile and check its state.

```sh
vesta_lpac profile enable 89000123456789012341 0
vesta_lpac profile list
vesta_lpac notification list
```

The same ICCID should now be **enabled**. If an enable notification is pending, use `vesta_lpac notification process -r NUMBER` with its own sequence number.

## Verify persistence

For USB/IP, [detach the reader](reader.md#detach). Stop Vesta and repeat the same `serve` command without running `init`. Reattach USB/IP and renew any per-device permissions, or wait for the vpcd connection. Run `vesta_lpac profile list` again and check that the same ICCID is still enabled.
