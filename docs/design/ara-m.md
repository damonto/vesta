# Access rules on Linux

Select the Access Rule Application Master (ARA-M) by AID `A00000015141434C00` on a logical channel. The rules a client reads depend on where the policy was installed.

| Policy source | Ports that expose the rules |
| --- | --- |
| Card-wide OMAPI override | Every port, including ports with no enabled Profile |
| ARA-M installed in a Profile | The port on which that Profile is enabled, when no override is configured |

A Profile can provide ARA-M through a native instance or a Java Card applet. Both use the same AID, so a Profile can have only one master. When an applet provides ARA-M, it handles the device APDUs and the host rejects an offline import of native Profile rules. A card-wide override takes precedence over either implementation.

For the standard ARA-M package, class and instance identifiers, an `EA` parameter directs installation to the supplied Toolkit CAP. Without `EA`, the installer uses the native implementation. During Profile installation the native instance accepts `C9 01 FF` only immediately before a personalisation sequence with valid STORE DATA. [Instance validation](../../crates/vesta-profile/src/application/installation.rs)

Select ARA-M again after switching Profiles. Disabling the selected Profile also ends the selection.

## Configure a card-wide OMAPI policy

Stop the host that owns the database before importing a binary FF40 object. This example creates an empty card and serves its rules over USB/IP.

```sh
target/debug/vesta init card.db 89049032123451234512345678901235
target/debug/vesta ara-card-import card.db crates/vesta-testkit/fixtures/ara-omapi-policy.ber
target/debug/vesta serve card.db --listen-address 127.0.0.1:3240
```

The [OMAPI example](../../crates/vesta-testkit/fixtures/ara-omapi-policy.ber) contains one rule. Its reference (E1) pairs the [Echo applet](java-card.md) AID `F0564553540101` (4F) with an illustrative 32-byte application signing certificate digest, `00 01 … 1F` (C1). Its access rule (E3) permits APDU access (D0 = 01). For an actual application, use the target applet's AID and the SHA-256 digest of the APK signing certificate. The device's access control enforcer reads the policy and checks access. The [carrier privilege example](../../crates/vesta-testkit/fixtures/ara-policy.ber) uses DB for Android carrier permissions. [Android OMAPI access rules](https://android.googlesource.com/platform/system/secure_element/+/refs/heads/android17-qpr2-release/omapi/README.md)

Attach the exported reader using the [Linux USB/IP instructions](../../crates/vesta-ccid/README.md). Run the following in another terminal. The checker negotiates SEAC 1.1, reads the FF40 object across multiple pages, compares it byte for byte with the file and checks that two DF20 refresh tags match.

```sh
python3 crates/vesta-testkit/tools/check-ara.py crates/vesta-testkit/fixtures/ara-omapi-policy.ber --page-size 12
```

Readers can also request a specific reference with FF50 and fetch subsequent pages with FF60. Card-wide rules are read-only over APDU. Reimporting identical rules preserves the refresh tag. Importing the three bytes `FF4000` publishes an empty card-wide policy on every port. To expose each port's Profile rules again, stop the host and run `vesta ara-card-import card.db --remove`. [GlobalPlatform SE Access Control v1.1, chapter 4](https://globalplatform.org/wp-content/uploads/2014/10/GPD_SE_Access_Control_v1.1.pdf) · [OMAPI v3.3, chapter 8](https://globalplatform.org/wp-content/uploads/2016/11/GPD_Open_Mobile_API_Spec_v3.3_PublicRelease.pdf)

Rust hosts can pass a validated `CardAraPolicy` to `Card::set_card_ara`. Replacing an existing card-wide policy keeps ARA-M selected. A reader partway through FF40 or FF50 receives `6984` on its next FF60 after negotiating SEAC 1.1, or `6985` in legacy mode. It can restart the query on the same channel. Adding or removing the override changes the selected application, so the reader must select ARA-M again.

## Install and inspect Profile rules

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
