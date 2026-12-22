# Access rules on Linux

Vesta exposes ARA-M for the enabled Profile. Open a logical channel and select `A00000015141434C00`. Disabling or switching the Profile ends the selection. Clients must select the application again after a switch.

## Install and inspect rules

The controlled ARA order installs a native ARA-M instance. The recorded Linux test fetched a 41-byte FF40 object through PC/SC in 12-byte pages. Two DF20 reads returned the same refresh tag. Run the controlled checker at installation, then restart the host on the same card database, reattach the reader and run the reopen phase.

```sh
python3 crates/vesta-testkit/tools/check-controlled.py --lpac /path/to/lpac --order controlled-ara install --ca /path/to/CERT_S_SM_DP_TLS_NIST.pem
python3 crates/vesta-testkit/tools/check-controlled.py --lpac /path/to/lpac --order controlled-ara reopen --euicc-go-reader /path/to/euicc-go-reader
```

To provision rules on an installed Profile, stop the host that owns the database and pass the target ICCID and binary FF40 object to the CLI.

```sh
target/debug/vesta ara-import card.db 89000123456789012341 crates/vesta-testkit/fixtures/ara-policy.ber
```

Importing identical rules preserves the refresh tag. Importing `FF4000` clears the rules and leaves the ARA-M instance selectable. Managed writes through CCID use an authenticated security domain session. Updating the rules invalidates old pagination state on another channel. In the recorded test, the stale page returned `6984` and a fresh selection after restart retrieved the committed rules. [ARA tests](../../crates/vesta-card/tests/ara.rs) · [Controlled-order runner](../../crates/vesta-testkit/tools/check-controlled.py)
