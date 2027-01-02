# Access rules on Linux

Select the Access Rule Application Master (ARA-M) by AID `A00000015141434C00` on a logical channel. The device's access control service reads these rules and decides whether to allow access.

| Effective policy | Where it applies |
| --- | --- |
| Card-wide OMAPI override | Every port, including those without an enabled profile. Takes precedence over all profile rules. |
| Native or Java Card ARA-M in a profile | The port where that profile is enabled, when no override exists. Select ARA-M again after switching profiles. |

Run the examples from the repository root with the [default RSP v2 build](../running.md#build-from-source). **Stop the process using the database before any import or removal.** Both import commands take a binary `FF40` object. Reimporting identical rules preserves the refresh tag.

## Configure a card-wide OMAPI policy

For a new database, create the card and import the [example policy](../../crates/vesta-testkit/fixtures/ara-omapi-policy.ber). For an existing database, skip `init`.

```sh
target/debug/vesta init vesta.redb 89049032123451234512345678901235
target/debug/vesta ara-card-import vesta.redb crates/vesta-testkit/fixtures/ara-omapi-policy.ber
target/debug/vesta serve vesta.redb --listen-address 127.0.0.1:3240
```

The example allows APDU access to the [Echo applet](java-card.md#exercise-the-runtime) (`F0564553540101`) for an illustrative certificate digest (`00 01 … 1F`). For your application, use the target AID and the SHA-256 digest of the APK signing certificate. [Android OMAPI access rules](https://android.googlesource.com/platform/system/secure_element/+/refs/heads/android17-qpr2-release/omapi/README.md)

In another terminal, [attach the reader](../reader.md#attach-the-reader) and prepare the [private PC/SC driver](../reader.md#use-a-private-driver-match). Install `scriptor`, then run the checker.

```sh
python3 crates/vesta-testkit/tools/check-ara.py crates/vesta-testkit/fixtures/ara-omapi-policy.ber --page-size 12
```

Expect `ARA-M v1.1 verified via PC/SC`. The checker compares the complete paged policy with the file and verifies that two `DF20` reads return the same refresh tag.

An empty `FF 40 00` object keeps the override active with no rules. To expose profile policies again, stop Vesta and run `target/debug/vesta ara-card-import vesta.redb --remove`.

## Install and inspect Profile rules

Each profile can have one ARA-M. A Java Card implementation handles its own APDUs and prevents offline import of native rules. For a native policy, supply the installed profile's ICCID and the rule file. The [sample policy](../../crates/vesta-testkit/fixtures/ara-policy.ber) uses `DB` for Android carrier permissions.

```sh
target/debug/vesta ara-import vesta.redb 89000123456789012341 crates/vesta-testkit/fixtures/ara-policy.ber
```

With the target profile enabled and no card-wide override, restart the reader and run the checker above with `ara-policy.ber` as the expected file. Importing `FF 40 00` clears the profile rules and leaves the native ARA-M selectable. Managed writes over CCID require an authenticated security domain session. Card-wide rules are read-only over APDU.

## Read a policy across updates

Use `FF40` for all rules or `FF50` for one reference. Read subsequent pages with `FF60`. If a Rust host replaces the override through [`Card::set_card_ara`](../../crates/vesta-card/src/ara.rs), a pending `FF60` returns `6984` under SEAC 1.1 or `6985` in legacy mode. Restart the query on the same channel. Adding or removing an override requires selecting ARA-M again.

See [GlobalPlatform SE Access Control v1.1, chapter 4](https://globalplatform.org/wp-content/uploads/2014/10/GPD_SE_Access_Control_v1.1.pdf) and the [ARA tests](../../crates/vesta-card/tests/ara.rs).
