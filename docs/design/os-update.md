# Linux simulator OS updates

The [local release manager](../../crates/vesta-host/tools/os-update.py) installs signed Linux executables and starts the selected release on the existing card database. It accepts only `rsp-v3` builds reporting SGP.22 `3.1.0` and database format `vesta.card.redb`. Plan for an interruption while the reader is stopped.

## Initialize the release store

Use Python 3.11+ and an independently trusted Vesta executable outside the candidate package. Obtain the manufacturer's P-256 public key in SPKI PEM format through a trusted channel. The release producer keeps the private key.

From the repository root, set the following paths for the operator account. Choose a new store path in a directory you control. The manager creates the store with mode `0700`. Use the same account and paths for subsequent updates.

```sh
manager="$PWD/crates/vesta-host/tools/os-update.py"
store=/path/to/new-store
verifier=/path/to/trusted/vesta
python3 "$manager" --verifier "$verifier" "$store" init /path/to/eum-public.pem
```

## Sign a release package

The release producer places the candidate executable in an empty package directory as `vesta`. From that directory, set `verifier` to a trusted executable and `candidate_db` to a test database created by the candidate. Replace the sample manufacturer (EUM) and firmware version. The version must contain three integers from 0 to 255 and increase with each release.

```sh
digest=$(sha256sum vesta | cut -d' ' -f1)
database_format=$(./vesta database-format "$candidate_db")
cat >release.json <<EOF_MANIFEST
{
  "product": "vesta-linux",
  "eum": "Example EUM",
  "firmwareVersion": [0, 1, 1],
  "rspVersion": "3.1.0",
  "databaseFormat": "$database_format",
  "serviceImpact": "unavailableDuringRestart",
  "rebootRequired": true,
  "sha256": "$digest"
}
EOF_MANIFEST
"$verifier" release-signature sign /path/to/eum-signing-key.pem <release.json >release.sig
```

Distribute `vesta`, `release.json` and `release.sig` together. Editing the manifest after signing invalidates the signature.

## Activate and verify the release

In the operator's shell, inspect the package and confirm the EUM, firmware version and service impact. Inspection verifies the signature and image digest.

```sh
python3 "$manager" --verifier "$verifier" "$store" inspect /path/to/package
```

Stop the managed reader to release its lock. Apply the package and verify that `status` returns the expected active manifest.

```sh
python3 "$manager" --verifier "$verifier" "$store" apply /path/to/package
python3 "$manager" --verifier "$verifier" "$store" status
```

The manager verifies the staged files again, checks the executable's RSP edition and creates a temporary card to confirm the database format. It rejects a changed EUM or a non-increasing version. Activation switches the active release and version floor atomically. If a command exits nonzero, check `status` before retrying.

Start the reader through the manager with your existing database, [identity](../configuration.md#download-identities) and reader options.

```sh
python3 "$manager" --verifier "$verifier" "$store" serve vesta.redb --listen-address 127.0.0.1:3240 \
    --identity-dir /path/to/identity --smdp-address localhost:18443
```

Managed service advertises `osUpdateSupport(19)` in EUICCInfo1 and EUICCInfo2. EUICCInfo2 also reports the signed firmware version. Launching `vesta serve` directly clears the capability and reports the default version.

The [loopback update test](../../crates/vesta-testkit/tools/check-os-update.py) checks activation, rejection of modified packages and older versions, and persistence of the default SM-DP+ address. Run it from the repository root with the [v3 source build](../running.md#build-from-source), pySim with RSP v3 support, `cryptography` and GNU `strip`.

```sh
python3 crates/vesta-testkit/tools/check-os-update.py --vesta target/rsp-v3/debug/vesta
```
