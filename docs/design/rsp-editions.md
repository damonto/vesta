# SGP.22 editions

Choose [one edition per build](../running.md#build-from-source). Use the default `rsp-v2` for legacy peers and Variant O credentials. Choose `rsp-v3` for v3-only signing credentials, multiple enabled profiles (MEP), signed discovery, remote profile management (RPM) or device change.

| Card interface | `rsp-v2` (SGP.22 v2.5) | `rsp-v3` (SGP.22 v3.1) |
| --- | --- | --- |
| GetEUICCInfo1 (`BF20`) | SVN 2.5.0 and CI lists, tags `82 A9 AA`. | Lowest SVN 2.1.0 and highest SVN 3.1.0. Adds `B1` for a v3 signer when present, then `88 93`. |
| GetEUICCInfo2 (`BF22`) | V2 capabilities in tag `88` and certification data when the platform has a DLOA. | Extended capabilities, required certification data (`AC`), LPA mode and optional EUM information. |
| Configured addresses | One Root SM-DS and an optional default SM-DP+. SetDefaultDpAddress takes an address alone. | Additional discovery roots, allowed CI identifier and verification authority names. |
| Server authentication | Variant O signing and common authentication context. Stand-alone LoadCRL support is disabled. | Legacy and v3 credentials, additional certificates, CRL stapling and operation-specific contexts. |
| PrepareDownload and CancelSession | Legacy signed data and cancellation reasons 0–5 or 127. | RPM-pending indication and additional cancellation reasons. |
| StoreMetadata | Standard profile fields, policy rules and service-specific data. Retains `BF22` and validates but discards `BF23`. | Adds RPM, LPA Proxy, enterprise, device change, service description and size estimate. An unknown complete metadata TLV returns reason 26. |
| UpdateMetadata | A zero-length update deletes the provider name, profile name, icon pair or service-specific data. | A tag list requests deletion. Empty names remain present. Deleting either name returns `deleteNotAllowed`. |
| Notifications | Install, enable, disable and delete events. | Additional events and RPM results. |
| Switching and reset | One enabled profile. Reset can delete operational and field-loaded test profiles and restore the default SM-DP+. | MEP switching and additional reset options for preloaded test and provisioning profiles. |
| Signed discovery, RPM, device change and recovery | `BF44`, `BF45`, `BF4B`, `BF4D`, `BF60` and `BF62` return `6A88`. | Supports the corresponding ES10b operations. |

## Compatibility limits

The v2 build retains v2.1 validation and admission rules alongside v2.5 metadata and information fields. It checks the TAC, v2.1 release fields and optional IMEI in DeviceInfo. Later extensions, including 5G release and NAI capability fields, pass through as opaque DER.

Both editions share the reader, storage format and [profile interpreter](profile-download.md#capability-negotiation-and-installation-policy). Both accept legacy packages without the MNO-SD specified by §2.4.5. A shared format does not guarantee that both binaries can open a given card. Check the [factory settings](../configuration.md) before switching editions.

See [SGP.22 v2.5 §§4–5 and Annex H](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/05/SGP.22-v2.5.pdf), [SGP.22 v3.1 §§4–5 and Annexes H, M and N](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2023/12/SGP.22-v3.1.pdf) and the [interoperability results](interoperability.md).
