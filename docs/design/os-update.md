# Linux simulator OS updates

The local OS manager installs a signed Vesta executable into a private Linux release store. Each signed manifest identifies the EUM, the firmware and RSP versions after activation, the image digest, the card database format, the temporary service interruption and the required reader restart. These are the update information items in [SGP.21 §4.15](../references/gsma/SGP.21-v3.1.pdf#page=68) and [SGP.22 §2.4.13](../references/gsma/SGP.22-v3.1.md#2413-euicc-os-update). The EUM selects this local interface for the emulator.

Use Python 3.11 or newer and the OpenSSL CLI. Start with a new directory and a public update key obtained independently from the EUM. Keep the private signing key with the release producer. The operator owns the release store, its parent directory and the card database. The local operator and Linux account are trusted.

```sh
manager=crates/vesta-host/tools/os-update.py
python3 "$manager" /path/to/new-store init /path/to/eum-public.pem
```

The release producer places the Linux executable in a package directory under the name `vesta`. The following example creates the manifest for a previously built executable in the present directory. Supply the actual database format of the signed build, a monotonically increasing firmware version and the EUM identity.

```sh
digest=$(sha256sum vesta | cut -d' ' -f1)
cat >release.json <<EOF_MANIFEST
{"product":"vesta-linux","eum":"Example EUM","firmwareVersion":[0,1,1],"rspVersion":"3.1.0","databaseFormat":2008,"serviceImpact":"unavailableDuringRestart","rebootRequired":true,"sha256":"$digest"}
EOF_MANIFEST
openssl dgst -sha256 -sign /path/to/eum-signing-key.pem -out release.sig release.json
```

Inspect the verified release metadata, stop the managed reader, apply the release and start the new image on the existing card. `status` returns the active manifest. A failed operation exits nonzero.

```sh
python3 "$manager" /path/to/store inspect /path/to/package
python3 "$manager" /path/to/store apply /path/to/package
python3 "$manager" /path/to/store status
python3 "$manager" /path/to/store serve card.db --listen-address 127.0.0.1:3240 \
    --identity-dir /path/to/identity --smdp-address localhost:18443
```

Before publishing a candidate, the manager verifies the signed manifest and image digest in a private staging directory, runs the candidate against a throwaway database and checks the database format. Each subsequent release must have the same EUM and database format and a strictly higher version. An atomic rename selects the complete installed image and advances the version floor together. Older release directories stay available for inspection. A shared lock held throughout managed service excludes concurrent activation.

On managed startup the operator's launch tool verifies the active release and executes that binary. ES10b EUICCInfo1 and EUICCInfo2 then advertise `osUpdateSupport(19)`, and EUICCInfo2 reports the manifest's firmware version. Direct unmanaged service uses the default firmware version and clears the update bit. Card databases retain the Profile and issuer state across a compatible update.

To run the software acceptance check, use the [Linux test environment](interoperability.md) with pySim RSP v3, Python 3.11+, OpenSSL and GNU strip. The test uses a temporary release store and loopback USB/IP, checks two signed releases, changes the default SM-DP+ over ES10, and queries the firmware version, capability bit and persisted address after the update.

```sh
cargo build --locked -p vesta-host
python3 crates/vesta-testkit/tools/check-os-update.py --vesta target/debug/vesta
```
