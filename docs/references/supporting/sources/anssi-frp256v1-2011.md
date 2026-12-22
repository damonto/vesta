# FRP256v1 published parameters

SGP.22 v3.1 reference 20 identifies notice 30 in the French Official Journal, issue 0241 of 16 October 2011, page 17533 (NOR `PRMD1123151V`). The object identifier is `1.2.250.1.223.101.256.1`. The integers below use the hexadecimal representation in the notice. [Official notice](https://www.legifrance.gouv.fr/jorf/id/JORFTEXT000024668816)

| Field | Value |
| --- | --- |
| Field prime p | `F1FD178C0B3AD58F10126DE8CE42435B3961ADBCABC8CA6DE8FCF353D86E9C03` |
| Coefficient A | `F1FD178C0B3AD58F10126DE8CE42435B3961ADBCABC8CA6DE8FCF353D86E9C00` |
| Coefficient B | `EE353FCA5428A9300D4ABA754A44C00FDFEC0C9AE4B1A1803075ED967B7BB73F` |
| Base point x | `B6B3D4C356C139EB31183D4749D423958C27D2DCAF98B70164C97A2DD98F5CFF` |
| Base point y | `6142E0F7C8B204911F9271F0F3ECEF8C2701C307E8E4C9E183115A1554062CFB` |
| Base point order q | `F1FD178C0B3AD58F10126DE8CE42435B53DC67E140D2BF941FFDD459C6D655E1` |
| Cofactor | `1` |

The notice gives SHA-256 `6296E4F1CD5BDA7A331657324D63F2C6D20A5E24211D444F27268A4CC914359D` and SHA-1 `9D504AFF2141BD80BD1EE86BE8038CD5E6864C16` for the ANSSI parameter file. The review reproduced the 227-byte ANSI X9.62 explicit-parameter DER encoding and obtained both published digests. [ANSSI publication](https://cyber.gouv.fr/nous-connaitre/publications/publications-scientifiques/publication-dun-param%C3%A9trage-de-courbe-elliptique-visant-des-applications-de-passeport-%C3%A9lectronique-et-de-ladministration-%C3%A9lectronique-fran%C3%A7aise/)
