TM

## GlobalPlatform Card

# Security Upgrade for Card Content Management

## Card Specification v 2.2 – Amendment E

### Version 1.0

### Public Release

#### November 2011 Document Reference: GPC_SPE_042

Copyright  2011 GlobalPlatform Inc. All Rights Reserved. Recipients of this document are invited to submit, with their comments, notification of any relevant patent rights or other intellectual property rights of which they may be aware which might be infringed by the implementation of the specification set forth in this document, and to provide supporting documentation. The technology provided or described herein is subject to updates, revisions, and extensions by GlobalPlatform. Use of this information is governed by the GlobalPlatform license agreement and any use inconsistent with that agreement is strictly prohibited. GlobalPlatform is a Trademark of GlobalPlatform, Inc.

<u>Security Upgrade for Card Content Management – Public Release v1.0</u>

### This page intentionally left blank.

Copyright  2011 GlobalPlatform Inc. All Rights Reserved. The technology provided or described herein is subject to updates, revisions, and extensions by GlobalPlatform. Use of this information is governed by the GlobalPlatform license agreement and any use inconsistent with that agreement is strictly prohibited.

<u>Security Upgrade for Card Content Management – Public Release v1.0 3/35</u>

# Contents

**1 Introduction............................................................................................................................ 6**

1.1 Audience...............................................................................................................................................6
1.2 IPR Disclaimer.......................................................................................................................................6
1.3 Normative References ..........................................................................................................................6
1.4 Terminology and Definitions..................................................................................................................7
1.5 Abbreviations and Notations.................................................................................................................7
1.6 Revision History....................................................................................................................................9
**2 Use Cases and Requirements............................................................................................. 10**
**3 Specification Amendments.................................................................................................. 11**

3.1 ECC Algorithms...................................................................................................................................11
3.1.1 Domain Parameters and Key Length...........................................................................................11
3.1.2 ECC Key Type..............................................................................................................................11
3.1.3 ECDSA.........................................................................................................................................12
3.1.4 ECKA............................................................................................................................................12
3.1.5 Key Derivation..............................................................................................................................12
3.2 RSA Algorithms (Variant 2).................................................................................................................13
3.2.1 Key Length...................................................................................................................................13
3.2.2 Signature Schemes......................................................................................................................13
3.2.3 Encryption Schemes....................................................................................................................13
**4 Card Content Management Usage ...................................................................................... 14**

4.1 ECC based DAPs, Tokens, and Receipts...........................................................................................14
4.2 RSA based DAPs, Tokens, and Receipts (Variant 2).........................................................................14
4.3 Encrypted Load File with optional ICV................................................................................................15
4.4 Load File Data Block Hash..................................................................................................................16
4.5 Pre-loaded ECC Curve Parameters....................................................................................................17
4.6 PUT KEY (ECC Key)...........................................................................................................................18
4.7 STORE DATA (ECC Key)...................................................................................................................20
4.7.1 DGIs for the ECC Curve Parameters...........................................................................................21
4.7.2 DGIs for the ECC Public Key.......................................................................................................22
4.7.3 DGIs for the ECC Private Key......................................................................................................23
4.8 Confidential Setup of Secure Channel Keys using ECKA..................................................................24
4.9 Long Parameter and Command and Response Data Fields..............................................................28
4.9.1 Command Chaining .....................................................................................................................28
4.9.2 Response Chaining......................................................................................................................28
4.9.3 Token Calculation for Chained Command Data Fields................................................................29
4.9.4 Long Parameter Fields.................................................................................................................29
**5 Confidential Setup of Secure Channel Keys using ECKA-EG........................................... 30**
**6 Indication of Card and CASD Capabilities.......................................................................... 32**

6.1 Card Capabilities.................................................................................................................................32
6.2 CASD Capabilities...............................................................................................................................35

<u>4/35 Security Upgrade for Card Content Management – Public Release v1.0</u>

# Figures

Figure 5-1: Scenario #3, Using ECKA-EG Scheme........................................................................................31

# Tables

Table 1-1: Normative References......................................................................................................................6

Table 1-2: Abbreviations....................................................................................................................................7

Table 1-3: Revision History ...............................................................................................................................9

Table 3-1: ECC Key Length and Recommended Curves................................................................................11

Table 3-2: Key Type Coding............................................................................................................................11

Table 3-3: Hash Algorithms for ECDSA ..........................................................................................................12

Table 4-1: New Load File Data Block..............................................................................................................15

Table 4-2: Hash Selection for LFDBH.............................................................................................................16

Table 4-3: Key Parameter Reference Values..................................................................................................17

Table 4-4: Key Data Field – Basic...................................................................................................................18

Table 4-5: Loading of ECC Curve Parameters................................................................................................19

Table 4-6: Loading of ECC Key with Parameter Reference............................................................................19

Table 4-7: Loading of ECC Key with Own Parameters...................................................................................19

Table 4-8: DGI for Key Information Data.........................................................................................................20

Table 4-9: Data Content for DGI '00B9' – ECC Curve Parameters.................................................................21

Table 4-10: Data Grouping Identifiers for ECC Curve Parameters.................................................................22

Table 4-11: Data Content for DGI '00B9' – ECC Public Key...........................................................................22

Table 4-12: Data Grouping Identifier for ECC Public Key...............................................................................22

Table 4-13: Data Content for DGI '00B9' – ECC Private Key..........................................................................23

Table 4-14: Data Grouping Identifier for ECC Private Key..............................................................................23

Table 4-15: Data Grouping Identifier for Setup of Keyset...............................................................................25

Table 4-16: Data Grouping Identifier for ECC AP Ephemeral Public Key.......................................................25

Table 4-17: Parameters for Scenario #3.........................................................................................................25

Table 4-18: Length of the Derivation Random ................................................................................................26

Table 4-19: KeyData Assignment in case of one base key.............................................................................27

Table 4-20: KeyData Assignment in case of a full keyset...............................................................................27

Table 4-21: Input Data for Receipt Calculation ...............................................................................................27

Table 4-22: Response Data for Scenario #3...................................................................................................27

<u>Security Upgrade for Card Content Management – Public Release v1.0 5/35</u>

Table 6-1: Card Capabilities............................................................................................................................32

Table 6-2: SCP Information.............................................................................................................................32

Table 6-3: Supported Keys for SCP03............................................................................................................33

Table 6-4: Cipher Suites for LFDB Encryption................................................................................................33

Table 6-5: Cipher Suites for Signatures – Byte 1............................................................................................34

Table 6-6: Cipher Suites for Signatures – Byte 2............................................................................................34

Table 6-7: CASD Capabilities..........................................................................................................................35

Table 6-8: Scenarios Supported for Confidential Setup of SD keys – Byte 1.................................................35

Table 6-9: Scenarios Supported for Confidential Setup of SD keys – Byte 2.................................................35

## 1 Introduction

The security in the Card Specification [GPCS] and amendments A, B, C, and D is based on several cryptographic primitives (e.g. TDEA, RSA, AES…). The purpose of this amendment is to expand those specifications to include new cryptographic schemes based on Elliptic Curve Cryptography (ECC) and upgraded cryptographic schemes for RSA. Configurations will define the selection of cipher suites that are mandatory or optional for cards in a specific market segment.

#### 1.1 Audience

This amendment is intended primarily for card manufacturers and application developers developing GlobalPlatform card implementations. It is assumed that the reader is familiar with smart cards and smart card production, and in particular familiar with the GlobalPlatform Card Specification [GPCS].

#### 1.2 IPR Disclaimer

GlobalPlatform draws attention to the fact that claims that compliance with this specification may involve the use of a patent or other intellectual property right (collectively, “IPR”) concerning this specification may be published at <u>[https://www.globalplatform.org/specificationsipdisclaimers.asp](https://www.globalplatform.org/specificationsipdisclaimers.asp)</u>. GlobalPlatform takes no position concerning the evidence, validity, and scope of these IPR claims.

#### 1.3 Normative References

**Table 1-1: Normative References**

|Standard / Specification|Description|Ref|
|---|---|---|
|GlobalPlatform Card Specification v 2.2.1|Card Specification from GlobalPlatform|[GPCS]|
|GlobalPlatform Card|Amendment A to Card Specification from GlobalPlatform:|[AmdA]|
|Specification v 2.2 –|Confidential Card Content Management||
|Amendment A|||
|Version 1.0.1|||
|GlobalPlatform Card|Amendment D to Card Specification from GlobalPlatform:|[AmdD]|
|Specification v 2.2 –|Secure Channel Protocol 03||
|Amendment D|||
|Version 1.1|||
|NIST SP 800-56A|Recommendation for Pair-Wise Key Establishment Schemes|[800-56A]|
|Revision 1|Using Discrete Logarithm Cryptography, March 2007||
|NIST SP 800-57 Part 1 revised2|Recommendation for Key Management – Part 1: General (Revised), March 2007|[800-57]|
|NIST SP 800-90 revised|Recommendation for Random Number Generation Using Deterministic Random Bit Generators, March 2007|[800-90]|
|ISO/IEC 7816-4:2005|Identification cards – Integrated circuit cards – Part 4:|[7816-4]|

##### Organization, security and commands for interchange

|Security Upgrade for Card Content Management – Public Release v1.0||7/35|
|---|---|---|
|Standard / Specification|Description|Ref|
|ISO/IEC 14888-3:2006|Information technology – Security techniques – Digital signatures with appendix – Part 3: Discrete logarithm based mechanisms|[14888]|
|ANSI X9.62-2005|Public Key Cryptography for the Financial Services Industry, The Elliptic Curve Digital Signature Algorithm (ECDSA)|[X9.62]|
|FIPS PUB 186-3|Digital Signature Standard (DSS)|[186]|
|BSI TR-02102, Version 1.0|BSI Technische Richtlinie TR-02102: Kryptographische Verfahren: Empfehlungen und Schlüssellängen|[TR02102]|
|BSI TR-03111,|BSI Technical Guideline TR-03111: Elliptic Curve|[TR03111]|
|Version 1.11|Cryptography||
|RFC 5639|Elliptic Curve Cryptography (ECC) Brainpool Standard Curves and Curve Generation|[5639]|
|PKCS #1|PKCS #1 v2.1: RSA Cryptography Standard, RSA|[PKCS1]|

##### Laboratories, June 14, 2002.

#### 1.4 Terminology and Definitions

Technical terms used in this amendment are defined in the Card Specification [GPCS].

#### 1.5 Abbreviations and Notations

**Table 1-2: Abbreviations**

|Abbreviation|Meaning|
|---|---|
|AES|Advanced Encryption Standard|
|AID|Application IDentifier|
|AP|Application Provider|
|APDU|Application Protocol Data Unit|
|APSD|Application Provider Security Domain|
|BSI|Bundesamt für Sicherheit in der Informationstechnik|
|CASD|Controlling Authority Security Domain|
|CBC|Cipher Block Chaining|
|CERT.CASD.ECKA|Certificate of the CASD|
|CMAC|Cipher-based MAC|
|CRT|Control Reference Template|
|CT|CRT for Confidentiality|
|DAP|Data Authentication Pattern|
|DEK|Data Encryption Key|
|DGI|Data Grouping Identifier|

|8/35|Security Upgrade for Card Content Management – Public Release v1.0|
|---|---|
|Abbreviation|Meaning|
|DR|Derivation Random|
|DSS|Digital Signature Standard|
|ECC|Elliptic Curve Cryptography|
|ECDSA|Elliptic Curve Digital Signature Algorithm|
|ECKA|Elliptic Curve Key Agreement Algorithm|
|ECKA-EG|ElGamal ECKA|
|ePK.AP.ECKA|ephemeral Public Key of the AP|
|eSK.AP.ECKA|ephemeral Private Key of the AP|
|FIPS|Federal Information Processing Standard|
|GF(p)|Galois Field or Finite Field with p elements – p being a prime|
|ICV|Initial Chaining Vector|
|KAT|CRT for Key Agreement|
|KIc|SCP80 Ciphering key|
|KID|SCP80 authentication key|
|LFDB|Load File Data Block|
|LFDBH|Load File Data Block Hash|
|LPO|Link Platform Operator|
|MAC|Message Authentication Code|
|MGF|Mask Generation Function|
|NIST|National Institute of Standards and Technology|
|OAEP|Optimal Asymmetric Encryption Padding|
|OTA|Over The Air|
|PK.CASD.ECKA|Public Key of the CASD|
|PKCS|Public Key Cryptography Standards|
|PSS|Probabilistic Signature Scheme|
|RFU|Reserved for Future Use|
|RSA|Rivest / Shamir / Adleman asymmetric algorithm|
|RSAES|RSA Encryption Scheme|
|RSASSA|RSA Signature Scheme with Appendix|
|S-ENC|Secure channel key for Encryption|
|S-MAC|Secure channel key for MACing|
|SCP|Secure Channel Protocol|
|SD|Security Domain|
|SHA-1|Secure Hash Algorithm 1 (digest size 160 bits)|

9/35

|Security Upgrade for Card Content Management – Public Release v1.0||
|---|---|
|Abbreviation|Meaning|
|SHA-xxx|Secure Hash Algorithm with digest size xxx bits|
|ShS|Shared Secret|
|SK.CASD.ECKA|Private Key of the CASD|
|TLS|Transport Layer Security|
|TLV|Data structure containing of Tag, Length Value fields|
|TDEA|Triple DEA (Data Encryption Algorithm)|

#### 1.6 Revision History

**Table 1-3: Revision History**

##### Date Version Description

<u>November 2011</u> 1.0 Initial release.

## 2 Use Cases and Requirements

Asymmetric Cryptography in Card Specification [GPCS] is based on RSA with SHA-1 for hashing and the padding scheme from PKCS #1 v1.5. Neither SHA-1 nor the padding scheme is recommended any longer by security organizations like NIST or BSI (see [800-57] or [TR02102]). The purpose of this document is to provide alternative asymmetric security options in line with current recommendations. To enable compact data structures, ECC is specified for public key cryptography. Enhanced security mechanisms are provided for:

- Tokens and receipts, which are used in Delegated Management;
- DAPs, which are used for the protection of load files;
- and the Confidential Setup of Secure Channel Keys.
To distinguish the RSA based security mechanisms specified in this document from the mechanisms specified in Card Specification [GPCS], the mechanisms in this document are referenced as "Variant 2 mechanisms”.

<u>Security Upgrade for Card Content Management – Public Release v1.0 11/35</u>

## 3 Specification Amendments

#### 3.1 ECC Algorithms

##### 3.1.1 Domain Parameters and Key Length

Elliptic Curve Cryptography over prime fields GF(p) shall be used for the purpose of this amendment. Standardized Domain Parameters are recommended to be used. Such Parameters can be found in:

- Digital Signature Standard (DSS) [186], recommended by NIST, or
- Elliptic Curve Cryptography (ECC) Brainpool Standard Curves and Curve Generation [5639], recommended by BSI.
The following table lists recommended curves for different ECC key lengths.

**Table 3-1: ECC Key Length and Recommended Curves**

##### Curve specified Curve specified

##### ECC key length in [186] in [5639]

||in [186]|in [5639]|
|---|---|---|
|256|P-256|brainpoolP256r1 brainpoolP256t1|
|384|P-384|brainpoolP384r1 brainpoolP384t1|
|512|-|brainpoolP512r1 brainpoolP512t1|
|521|P-521|-|

##### 3.1.2 ECC Key Type

Table 11-16 of the GlobalPlatform Card Specification [GPCS] shall be extended with the following entries:

**Table 3-2: Key Type Coding**

|Value|Meaning|
|---|---|
|'B0'|ECC public key|
|'B1'|ECC private key|
|'B2'|ECC field parameter P (field specification)|
|'B3'|ECC field parameter A (first coefficient)|
|'B4'|ECC field parameter B (second coefficient)|
|'B5'|ECC field parameter G (generator)|
|'B6'|ECC field parameter N (order of generator)|
|'B7'|ECC field parameter k (cofactor of order of generator)|
|'F0'|Key parameter reference|

##### 3.1.3 ECDSA

ECDSA (sometimes named EC-DSA) is specified in ANSI X9.62 [X9.62] standard. From an input message M, ECDSA produces a signature (r,s). ECDSA requires a hash function. Unless defined otherwise, the security strength of the hash function used shall meet or exceed the security strength associated with the order of the key according to FIPS 186-3.

Table 3-3 lists the Hash algorithms that shall be used depending on specific ECC key lengths.

**Table 3-3: Hash Algorithms for ECDSA**

|ECC key length (in bits)|Hash algorithm|
|---|---|
|256-383|SHA-256|
|384-511|SHA-384|
|512+|SHA-512|

The signature shall be coded in plain format as specified in [TR03111], i.e. it is the concatenation of the byte string representation of r and s. Thus the signature will have a fixed length of twice the order length. The ECDSA signature algorithm requires a random value as input. To protect against attacks, a high quality random number generator is required for the entity generating the signature. Recommendations for appropriate random number generators are given in [TR02102] and [800-90].

##### 3.1.4 ECKA

An Elliptic Curve Key Agreement Algorithm (ECKA) is used in this specification for the confidential setup of a new keyset in an SD. A description of such schemes can be found e.g. in [TR03111]. ECKA used in this specification shall follow the definition for the ElGamal Key Agreement ECKA-EG in [TR03111], which uses one static and one ephemeral key pair. This scheme is equivalent to the scheme named "One_pass Diffie-Hellmann, C(1, 1, ECC CDH)" in [800-56A]. The recommendation in [800-56A] should be taken into account in an implementation. The static or ephemeral public key shall be coded in plain format as specified for signatures in [TR03111],

i.e. it is the concatenation of the byte string representation of r and s. Thus the keys will have a fixed length of twice the order length.
##### 3.1.5 Key Derivation

The shared secret ShS generated by ECKA-EG is not used directly as a key for cryptographic operations, but as an input to a key derivation process. A key for calculating a receipt and the keyset or the base key of a security domain are derived from an initial secret as defined in [TR03111] for the "X9.63 Key Derivation Function". On request, this key derivation may include additional entropy (a random number DR) generated on the card, which then becomes part of the "SharedInfo” of the key derivation algorithm.

<u>Security Upgrade for Card Content Management – Public Release v1.0 13/35</u>

#### 3.2 RSA Algorithms (Variant 2)

GlobalPlatform Card Specification [GPCS] already contains cryptographic schemes based on RSA. This specification defines new schemes for RSA keys using different signing, encryption and padding schemes.

##### 3.2.1 Key Length

The new schemes defined in this specification shall be used with RSA keys longer than 1024 bits. It is recommended that the key length is an integer multiple of 32. The RSA keys follow the Key Type Codes specified in table 11-16 of the GlobalPlatform Card Specification [GPCS].

##### 3.2.2 Signature Schemes

The following signature scheme shall be used for RSA signatures:

- RSASSA-PSS as defined in PKCS#1 [PKCS1].
The following RSASSA-PSS scheme parameters shall be used for hash algorithm, mask generation function, salt length and trailer field:

- Hash algorithm: SHA-256.
- MGF1 as defined in [PKCS1] shall be used as mask generation function and the underlying hash function shall be SHA-256.
- PKCS#1 default salt length shall be the octet length of the hash value.
- PKCS#1 defined 'BC' shall be used as trailer field.
##### 3.2.3 Encryption Schemes

The following RSA encryption scheme shall be used:

- RSAES-OAEP as defined in PKCS#1 [PKCS1].
The following RSA-OAEP scheme parameters shall be used for hash algorithm, mask generation function and (optional) label:

- Hash algorithm: SHA-256.
- MGF1 as defined in [PKCS1] shall be used as mask generation function and the underlying hash function shall be SHA-256.
- An empty label parameter shall be used.

## 4 Card Content Management Usage

This section defines the provisions if ECC schemes or RSA Variant 2 schemes are used for card content management activities.

#### 4.1 ECC based DAPs, Tokens, and Receipts

If a Load File Data Block Signature (DAP) is generated with an ECC key, the ECDSA signature scheme defined in section 3.1.3 shall be used in the Signature Calculation operation specified in Appendix C.3 of Card Specification [GPCS]. ECC based tokens shall be generated using the ECDSA signature scheme defined in section 3.1.3. The data elements included in the respective token as specified in Card Specification [GPCS] shall be used as input message M. The signature shall constitute the token to be included in the Command Data Field. ECC based receipts shall be generated using the ECDSA signature scheme defined in section 3.1.3. The data elements included in the respective receipt as specified in Card Specification [GPCS] shall be used as input message M. The signature shall constitute the receipt to be included in the Response Data Field.

#### 4.2 RSA based DAPs, Tokens, and Receipts (Variant 2)

For RSA Variant 2 signatures for DAPs, Tokens and Receipts, the signatures defined in Annex "B.3 Public Key Cryptography Scheme 1 (PKCS#1)" of Card Specification [GPCS] shall be replaced by the signatures defined in section 3.2.2 of this amendment.

<u>Security Upgrade for Card Content Management – Public Release v1.0 15/35</u>

#### 4.3 Encrypted Load File with optional ICV

The Table 11-58 of the GlobalPlatform Card Specification [GPCS] is replaced by the table below in order to introduce encrypted Load Files with optional ICVs:

**Table 4-1: New Load File Data Block**

|Tag||Length|Name|Presence|
|---|---|---|---|---|
|'E2'||1-n|DAP Block|Conditional|
||'4F'|5-16|Security Domain AID|Conditional|
|: :|'C3'|1-n : :|Load File Data Block Signature : :|Conditional|
|'E2'||1-n|DAP Block|Conditional|
||'4F'|5-16|Security Domain AID|Conditional|
||'C3'|1-n|Load File Data Block Signature|Conditional|
|'C4'||1-n|Load File Data Block|Conditional|
|'D3'||8 or 16|ICV|Optional|
|'D4'||1-n|Encrypted Load File Data Block|Conditional|

The decryption of the Encrypted Load File Data block is performed by the Security Domain that is to be associated with the load file. The encryption mechanism for the Encrypted Load File Data Block will be based on:

- Encryption algorithm corresponding to the key type coding of encryption key (i.e. DES or AES, see section 11.1.8 of Card Specification [GPCS] - Key Type Coding).
- The load file shall be padded according to Annex B.4 of Card Specification [GPCS].
- CBC encryption shall be used. If tag 'D3' is missing, a zero ICV shall be used. Else the ICV given in tag 'D3' shall be used which should be a random value. The length shall be the block size of the encryption algorithm.

#### 4.4 Load File Data Block Hash

The Load File Data Block Hash is used to protect the integrity of the Load File. On any particular card implementation, a unique hash algorithm shall be selected and used to generate the Load File Data Block Hash (LFDBH). Several mechanisms require the presence of a LFDBH: DAPs, load file data block encryption or the presence of a Load Token. For each mechanism, acceptable hash algorithms for the LFDBH are defined in the table below depending on the cryptographic strength of the mechanism. The hash algorithm used for generating the LFDBH shall fulfill the requirements from all mechanisms used on the card.

**Table 4-2: Hash Selection for LFDBH**

|Hash algorithm used by|Algorithm for load file data block|Acceptable hash algorithm(s) for|
|---|---|---|
|DAP or Load Token|encryption|LFDBH|
|SHA-1|Triple DES with 16 byte key|SHA-1 or SHA-256 or SHA-384 or SHA-512|
|SHA-256|AES-128|SHA-256 or SHA-384 or SHA-512|
|SHA-384|AES-192|SHA-384 or SHA-512|
|SHA-512|AES-256|SHA-512|

<u>Security Upgrade for Card Content Management – Public Release v1.0 17/35</u>

#### 4.5 Pre-loaded ECC Curve Parameters

A card may have one or multiple sets of ECC curve parameters loaded prior to its issuance. When loading a public or private key, it can be linked to such a parameter set via a key parameter reference. Fixed values for these references are defined for standardized curves and a range of proprietary values is also reserved. These key parameter references are named "global" can be referenced from any Security Domain in the card. ECC curve parameters can also be loaded into a Security Domain. These parameters are named "local" and can then be referenced by a key that is loaded into the SD itself or into any SD within its subtree. Curve parameter references are coded on 1 or 2 bytes, b8 of the first byte indicates a coding on 2 bytes.

**Table 4-3: Key Parameter Reference Values**

|Curve||Key Parameter|
|---|---|---|
|||Reference Value|
|P-256|as specified|'00'|
|P-384|in [186]|'01'|
|P-521||'02'|
|brainpoolP256r1|as specified|'03'|
|brainpoolP256t1|in [5639]|'04'|
|brainpoolP384r1||'05'|
|brainpoolP384t1||'06'|
|brainpoolP512r1||'07'|
|brainpoolP512t1||'08'|
|RFU||'09' to '3F' and '80 00' to 'BF FF'|
|Reserved for proprietary global key parameter||'40' to '5F' and|
|references||'C0 00' to 'DF FF'|
|Reserved for local key parameter references||'60' to '7F' and|

##### 'E0 00' to 'FF FF'

#### 4.6 PUT KEY (ECC Key)

To allow multiple key components to be included in one PUT KEY command, Table 11-68 of the GlobalPlatform Card Specification [GPCS] shall be replaced by the following table:

**Table 4-4: Key Data Field – Basic**

|Name|Length|Value|Presence|
|---|---|---|---|
|Key type of the first or only key component|1|'00' - 'FE' - see section 11.1.8 of [GPCS] – Key Type Coding|Mandatory|
|Length of first or only key component|1-3|'01' - '80', or '81 80' - '81 FF', or '82 01 00' - '82 FF FF'|Mandatory|
|Key or first key component data value …|1-n …|'xxxx...' …|Mandatory|
|Key type of the last key component, if more than one|1|'00' - 'FE' - see section 11.1.8 of [GPCS] – Key Type Coding|Conditional|
|Length of last key component|1-3|'01' - '80', or '81 80' - '81 FF', or '82 01 00' - '82 FF FF'|Conditional|
|Last key component data value|1-n|'xxxx...'|Conditional|
|Length of key check value|1|'00' - '7F'|Mandatory|
|Key check value|0-n|'xxxx...'|Conditional|

*Note: As standardized key types are coded with values greater than '7F', the length field for the key*

*check value can unambiguously be detected for such keys.* If the key (component) data value is not encrypted, it shall contain the key (component) as it is. If the key (component) data value is encrypted, it shall contain the padded and encrypted key (component) with a preceding length field as defined in Amendment D [AmdD] for "PUT KEY Command (AES Key-DEK)". This allows loading of encrypted keys of any length. All ECC keys or field parameters to be loaded shall be contained in one key data field of the PUT KEY command. The command itself may be chained, see section 4.9. No key check mechanism for ECC keys is defined, i.e. the length of the key check value shall be '00'.

<u>Security Upgrade for Card Content Management – Public Release v1.0 19/35</u>

For loading of local ECC curve parameters into a security domain, PUT KEY shall contain the following key components:

**Table 4-5: Loading of ECC Curve Parameters**

|Key Type|Key Component|Presence|Data Content Encrypted|
|---|---|---|---|
|'F0'|Key parameter reference|Mandatory|No|
|'B2'|ECC field parameter P (field specification)|Mandatory|No|
|'B3'|ECC field parameter A (first coefficient)|Mandatory|No|
|'B4'|ECC field parameter B (second coefficient)|Mandatory|No|
|'B5'|ECC field parameter G (generator)|Mandatory|No|
|'B6'|ECC field parameter N (order of generator)|Mandatory|No|
|'B7'|ECC field parameter k (cofactor of order of generator)|Optional|No|

For loading of a public or a private ECC key that reference global or local ECC curve parameters, PUT KEY shall contain the following key components:

**Table 4-6: Loading of ECC Key with Parameter Reference**

|Key Type|Key Component|Presence|Data Content Encrypted|
|---|---|---|---|
|'B0' or 'B1'|ECC public or private key|Mandatory|No for public / yes for private key|
|'F0'|Key parameter reference|Mandatory|No|

For loading of a public or a private ECC with its own ECC curve parameters, PUT KEY shall contain the following key components:

**Table 4-7: Loading of ECC Key with Own Parameters**

|Key Type|Key Component|Presence|Data Content Encrypted|
|---|---|---|---|
|'B0' or 'B1'|ECC public or private key|Mandatory|No for public / yes for private key|
|'B2'|ECC field parameter P (field specification)|Mandatory|No|
|'B3'|ECC field parameter A (first coefficient)|Mandatory|No|
|'B4'|ECC field parameter B (second coefficient)|Mandatory|No|
|'B5'|ECC field parameter G (generator)|Mandatory|No|
|'B6'|ECC field parameter N (order of generator)|Mandatory|No|
|'B7'|ECC field parameter k (cofactor of order of|Optional|No|

generator)

#### 4.7 STORE DATA (ECC Key)

The STORE DATA command shall be coded as a Case 3 command. Each DGI described in the following sections shall be sent in a single STORE DATA command, i.e. a DGI shall not be split over multiple APDUs. A Key Control Reference Template is used to describe curve parameters and keys sent to a Security Domain. The DGI for the Key Control Reference Template is defined as follows:

**Table 4-8: DGI for Key Information Data**

##### <u>DGI Length Data Content Data Content Encrypted</u>

'00B9' Var Key Information Data No

DGI '00B9' shall be followed by DGIs providing the values of ECC curve parameters [TR03111] or keys. Their data format shall be:

1) Uncompressed encoding as specified in section 3.1.1 of [TR03111], with most significant byte coming first;
2) Fixed length related to the byte length of the key, zero-padding added before the most significant bit as needed. This does not apply to the cofactor of order of generator, which shall be encoded with the smallest number of bytes. Note that a 521 bit key would be encoded on 66 bytes.
3) For all encrypted data grouping content defined in this section, padding shall be done as follows: If the length of the sensitive data is not an integer multiple of the block length of the encryption algorithm used by the DEK key (e.g. 8 bytes for DES encryption, 16 bytes for AES encryption), padding of arbitrary bytes shall be appended prior to encryption to fill the last block.
4) The encryption and decryption of the DGI's contents shall be performed using the Data Encryption Key (DEK) and the algorithm supported by the Secure Channel Protocol for sensitive data encryption/decryption.

<u>Security Upgrade for Card Content Management – Public Release v1.0 21/35</u>

##### 4.7.1 DGIs for the ECC Curve Parameters

The data content of DGI '00B9' (Key Control Reference Template) for ECC curve parameters is defined in the following table:

**Table 4-9: Data Content for DGI '00B9' – ECC Curve Parameters**

|Tag|Length|Description|Presence|
|---|---|---|---|
|'B9'|Var|CRT tag (CT)|Conditional|
|'80'|'01'|Key Type = 'F0' – Key parameter reference|Conditional|
|'85'|'01' or '02'|Key parameter reference value (local reference, value range see Table 4-3)|Conditional|
|'B9'|Var|CRT tag (CT)|Mandatory|
|'80'|'01'|Key Type = 'B2' – P (field specification)|Mandatory|
|'81'|'01'|Curve parameter length, in bytes (unsigned integer value)|Mandatory|
|'B9'|Var|CRT tag (CT)|Mandatory|
|'80'|'01'|Key Type = 'B3' – A (first coefficient)|Mandatory|
|'81'|'01'|Curve parameter length, in bytes (unsigned integer value)|Mandatory|
|'B9'|Var|CRT tag (CT)|Mandatory|
|'80'|'01'|Key Type = 'B4' – B (second coefficient)|Mandatory|
|'81'|'01'|Curve parameter length, in bytes (unsigned integer value)|Mandatory|
|'B9'|Var|CRT tag (CT)|Mandatory|
|'80'|'01'|Key Type = 'B5' – G (generator)|Mandatory|
|'81'|'01'|Curve parameter length, in bytes (unsigned integer value)|Mandatory|
|'B9'|Var|CRT tag (CT)|Mandatory|
|'80'|'01'|Key Type = 'B6' – N (order of generator)|Mandatory|
|'81'|'01'|Curve parameter length, in bytes (unsigned integer value)|Mandatory|
|'B9'|Var|CRT tag (CT)|Optional|
|'80'|'01'|Key Type = 'B7' – k (cofactor of order of generator)|Optional|
|'81'|'01'|Curve parameter length, in bytes (unsigned integer value)|Optional|

When loading ECC curve parameters that are intended to be referenced, the CRT with the Key Parameter Reference shall be present. When loading ECC curve parameters that are directly related to one key only (see below), the CRT with the Key Parameter Reference shall be absent.

The following DGIs are used to populate the ECC curve parameters and shall immediately follow DGI '00B9':

**Table 4-10: Data Grouping Identifiers for ECC Curve Parameters**

|DGI|Length|Data Content||Presence|Data Content Encrypted|
|---|---|---|---|---|---|
|'0030'|Variable|P (field specification)||Mandatory|No|
|'0031'|Variable|A (first coefficient)||Mandatory|No|
|'0032'|Variable|B (second coefficient)||Mandatory|No|
|'0033'|Variable|G (generator)||Mandatory|No|
|'0034'|Variable|N (order of generator)||Mandatory|No|
|'0035'|Variable|k (cofactor of order of||Optional|No|

##### generator); default value '01'

##### 4.7.2 DGIs for the ECC Public Key

The data content of DGI '00B9' (Key Control Reference Template) for an ECC Public Key is defined in the following table:

**Table 4-11: Data Content for DGI '00B9' – ECC Public Key**

|Tag|Length||Data Element|||Presence|
|---|---|---|---|---|---|---|
|'B9'|Variable||CRT tag (CT)|||Mandatory|
|'95'|'01'||Key Usage Qualifier values according to section 11.1.9 of GPCS [GPCS]|||Mandatory|
|'80'|'01'||Key Type = 'B0' – ECC public key|||Mandatory|
|'81'|'01' or '02'||Key Length in bytes (unsigned integer value)|||Mandatory|
|'82'|'01'||Key Identifier|||Mandatory|
|'83'|'01'||Key Version Number|||Mandatory|
|'B9'|Var||CRT tag (CT)|||Conditional|
|'80'|'01'||Key Type = 'F0' – Key parameter reference|||Conditional|
|'85' The following Data Grouping Identifier is used to populate an ECC Public Key:|'01' or '02'|Table 4-12:|Key Parameter Reference Value|Data Grouping Identifier for ECC Public Key||Conditional|
|DGI|DGI Length|||Data Content|Data Content Encrypted||
|'0036'|Variable|||Q (public key)|No||

When loading a key that shall use ECC curve parameters already present on the card, the CRT with the Key Parameter Reference shall be present. In case of a local reference, the curve parameters with the given reference found in the SD, or if missing there, found in the closest ascendant SD shall be used. If the CRT with the Key Parameter Reference is absent, DGI '0036' shall be followed by the DGIs for curve parameters as defined in section 4.7.1. The CRT with the Key Parameter Reference shall also be absent within DGI '00B9' of the Curve Parameters.

<u>Security Upgrade for Card Content Management – Public Release v1.0 23/35</u>

##### 4.7.3 DGIs for the ECC Private Key

The data content of DGI '00B9' (Key Control Reference Template) for an ECC Private Key is defined in the following table:

**Table 4-13: Data Content for DGI '00B9' – ECC Private Key**

|Tag|Length|Data Element|Presence|
|---|---|---|---|
|'B9'|Variable|CRT tag (CT)|Mandatory|
|'95'|'01'|Key Usage Qualifier values according to section 11.1.9 of GPCS [GPCS]|Mandatory|
|'80'|'01'|Key Type = 'B1' – ECC private key|Mandatory|
|'81'|'01' or '02'|Key Length in bytes (unsigned integer value)|Mandatory|
|'82'|'01'|Key Identifier|Mandatory|
|'83'|'01'|Key Version Number|Mandatory|
|'B9'|Var|CRT tag (CT)|Conditional|
|'80'|'01'|Key Type = 'F0' – Key parameter reference|Conditional|
|'85'|'01' or '02'|Key Parameter Reference Value|Conditional|

The following Data Grouping Identifier is used to populate an ECC Private Key:

**Table 4-14: Data Grouping Identifier for ECC Private Key**

##### DGI DGI Length <u>Data Content Data Content Encrypted</u>

'8137' Variable d (private key) Yes

When loading a key that shall use ECC curve parameters already present on the card, the CRT with the Key Parameter Reference shall be present. In case of a local reference, the curve parameters with the given reference found in the SD, or if missing there, found in the closest ascendant SD shall be used. If the CRT with the Key Parameter Reference is absent, DGI '8137' shall be followed by the DGIs for curve parameters as defined in section 4.7.1. The CRT with the Key Parameter Reference shall also be absent within DGI '00B9' of the Curve Parameters.

#### 4.8 Confidential Setup of Secure Channel Keys using ECKA

In addition to scenarios #1, #2.A and #2.B which are based on the mechanisms of [AmdA], this section defines a new scenario based on ECKA, which is named "Scenario #3" (see also section 6.2). Prerequisite: The CASD is personalized with a secret key SK.CASD.ECKA to be used for ECKA-EG (as specified in BSI Technical Guideline TR-03111 [TR03111]) and the corresponding certificate CERT.CASD.ECKA. Using a static key pair in the CASD allows the response from the card to be authenticated. The AP uses an ephemeral key pair. The STORE DATA command to setup the keyset can either be sent directly to the APSD or can be sent to the associated SD when preceded by an INSTALL [for personalization]. A secure channel with at least MAC protection is required for the commands. Parameters in the command control:

- if an additional derivation random DR is generated and used in the key derivation process, and
- if all other keysets are deleted.
Thus this mechanism allows the following:

- Confidential setup of an initial keyset in an APSD via the associated SD.
- Confidential setup of an additional keyset by the APSD itself.
- Confidential replacement of existing keysets.
The AP generates an ephemeral key pair (i.e. a key pair used only for one action and deleted thereafter) eSK.AP.ECKA and ePK.AP.ECKA. The public key is provided to the card in the STORE DATA command. To setup a keyset, the following data content shall be included in the DGI '00A6' of the STORE DATA command:

<u>Security Upgrade for Card Content Management – Public Release v1.0 25/35</u>

**Table 4-15: Data Grouping Identifier for Setup of Keyset**

|Tag|Length|Data Element|Presence|
|---|---|---|---|
|'A6'|Variable|CRT tag (KAT)|Mandatory|
|'90'|2|Scenario identifier and parameters|Mandatory|
|'95'|'01'|Key Usage Qualifier|Mandatory|

'5C' (1 secure channel base key) or '10' (3 secure channel keys) (see GPCS [GPCS] Table 11-17)

|'96'|'01'|Key Access according to GPCS [GPCS] Table 11-18|Optional|
|---|---|---|---|
|'80'|'01'|Key Type according to GPCS [GPCS] Table 11-16|Mandatory|
|'81'|'01'|Key Length (in bytes)|Mandatory|
|'82'|'01'|Key Identifier = '00' - '7F'|Optional|
|'83'|'01'|Key Version Number = '01' - '7F'|Optional|
|'91'|'00', '02', '05' or '08'|Initial value of sequence counter|Optional|
|'45'|1-n|Security Domain Image Number (SDIN)|Optional|
|'84'|1-n|HostID (shall only be present if scenario parameter b3|Conditional|

is set)

DGI '7F49' is used to send the ephemeral public key of the AP to the card. It shall follow DGI '00A6'.

**Table 4-16: Data Grouping Identifier for ECC AP Ephemeral Public Key**

##### DGI <u>Length Description</u>

'7F49' Var. ePK.AP.ECKA

The scenario identifier shall be set to '03'. The scenario parameters are defined as follows:

**Table 4-17: Parameters for Scenario #3**

|8 b|7 b|6 b|5 b|4 b|3 b|2 b|1 b|
|---|---|---|---|---|---|---|---|
|-|-|-|-|-|-|-|1|
|-|-|-|-|-|-|1|-|
|-|-|-|-|-|1|-|-|
|x|x|x|x|x|-|-|-|

##### Description

Do not delete existing keys Include DR in key derivation process Include Host and Card ID in key derivation process RFU (0)

If the indicated keyset already exists, it shall be replaced; else a new keyset shall be created. If the bit for "Do not delete existing keys" is set, all other keys in the SD shall remain unchanged. Else all keys in the SD except the newly generated keyset shall be deleted. The card shall verify the values provided for scheme identifier, scheme parameters, key identifier and key type. It shall use ePK.AP.ECKA and SK.CASD.ECKA to generate the shared secret ShS according to section 3.1.4.

If a derivation random is requested, it shall generate DR. The length of DR shall be as follows:

**Table 4-18: Length of the Derivation Random**

|ECC key length in bits|Length of DR in bytes|
|---|---|
|256-383|16|
|384-511|24|
|512+|32|

The card shall derive the secure channel keys from ShS and DR (if requested) according to section 3.1.5 and store them in the indicated location. The concatenation of the following value shall be used for *SharedInfo*:

- key usage qualifier (1 byte)
- key type (1 byte)
- key length (1 byte)
- if requested: DR (16, 24 or 32 bytes)
- if Host and Card ID are requested: HostID-LV, IIN-LV and CIN-LV
*Note: The presence of unique host (off card entity) and card identifiers is required in NIST SP 800-56A*
 *[800-56A].*
HostID-LV is the length and the value field of the HostID given in the command data. IIN-LV is the length and the value field of the Issuer Identification Number (see Card Specification [GPCS]). CIN-LV is the length and the value field of the Card Image Number (see Card Specification [GPCS]). SHA-256 shall be used for the key derivation to calculate *KeyData* of sufficient length, which is then assigned to keys as defined below.

*Note: SHA-256 is considered strong enough even for AES-256 keys, and the output size aligns nicely*

*with most key lengths.* In addition to the key(s) required for secure channel usage, a receipt key is used to calculate the receipt to be included in the response to the STORE DATA command. The length of the receipt key shall be the same as for the secure channel key(s).

<u>Security Upgrade for Card Content Management – Public Release v1.0 27/35</u>

*KeyData* shall be assigned to the keys as follows (L is the key length):

**Table 4-19: KeyData Assignment in case of one base key**

|KeyData|Key|
|---|---|
|1 to L|receipt key|
|L+1 to 2L Table 4-20: KeyData Assignment in case of a full keyset|secure channel base key|
|KeyData|Key|
|1 to L|receipt key|
|L+1 to 2L|S-ENC / KIc|
|2L+1 to 3L|S-MAC / KID|
|3L+1 to 4L|DEK|

If requested, the card shall delete all other keys in the APSD. It shall generate a receipt by calculating a MAC across the following data, using the receipt key and the MAC algorithm associated to the secure channel MAC key of the created keyset. The receipt key shall be deleted after calculating the receipt.

**Table 4-21: Input Data for Receipt Calculation**

|Tag|Length|Data Element|Presence|
|---|---|---|---|
|'A6'|Variable|CRT TLV with all sub TLVs as provided in the STORE DATA command|Mandatory|
|'85' The STORE DATA response shall contain the following data:|Variable|DR Table 4-22:|Conditional|
|Tag|Length|Data Element|Presence|
|'85'|Variable|DR|Conditional|
|'86'|Variable|receipt|Mandatory|

##### Response Data for Scenario #3

#### 4.9 Long Parameter and Command and Response Data Fields

Because certificates, digital signatures and some data fields can be long, command and response chaining may be required.

##### 4.9.1 Command Chaining

GlobalPlatform Card Specification [GPCS] already defines suitable mechanisms for the chaining of command data fields for the DELETE, INSTALL and PUT KEY commands, using the P1 parameter. The following precisions to Card Specification [GPCS] shall apply for command chaining for these commands.

- All the commands of the sequence shall directly follow each other and have the same command header, except for Lc and the chaining information in P1. If this is not the case, a response of '6985' shall be returned and the chaining session shall be aborted.
- P1.b8 indicates if the command is expected to be followed by the next command of the chain or if the command is the last of a sequence of chained commands.
- The overall length supported with chaining is implementation dependent. If chaining is not supported or if the chaining limit has been reached, then a response of '6A86' shall be returned.
- The data fields of the sequence of commands shall be concatenated on the card to form a full set of data that may be consistently analyzed and processed. At any moment during the reception of the sequence of commands, an appropriate error code may be returned if an error is detected in the data field of a command, in which case the chaining session shall be aborted. However, an implementation is not required to check or process data before the entire sequence of commands has been received.
- For all commands of the sequence except for the last one, a response of '9000' with no additional response data shall be returned if no error has been detected, The regular response shall only be returned upon reception of the last command of the sequence.
- Security shall be applied to the command data before segmenting it into several commands. If a command includes a checksum (e.g. C-MAC) and the command data without the checksum exceeds 255 bytes, the calculation of the checksum shall be performed across the non-segmented command which is defined as follows: o Reference control parameters P1 and P2 shall be set as for the last command of the sequence of chained commands. o "Length of the following data fields" shall indicate the length of the data following. It shall be coded on 3 bytes with values from '00 01 00' to '00 FF FF'. o This shall be followed by the concatenation of the data fields of all commands of the chained sequence.
##### 4.9.2 Response Chaining

For any command where the response exceeds 256 bytes, the chaining mechanism defined in ISO/IEC 7816-4 [7816-4], using the '61xx' status word and multiple GET RESPONSE commands, should be used. Security is applied to the whole response data before it is sent by the card in separate GET RESPONSE commands.

<u>Security Upgrade for Card Content Management – Public Release v1.0 29/35</u>

##### 4.9.3 Token Calculation for Chained Command Data Fields

Token calculation is specified in Card Specification [GPCS] for command data up to 255 bytes prior to the token being added. If a command includes a token and the command data without the token exceeds 255 bytes, the token shall be computed across the non-segmented command which is defined as follows:

- Reference control parameters P1 and P2 shall be set as for the last command of the sequence of chained commands.
- "Length of the following data fields" shall indicate the length of the data following prior to the token being added. It shall be coded on 3 bytes with values from '00 01 00' to '00 FF FF'.
- This shall be followed by the concatenation of the data fields of all commands of the chained sequence.
##### 4.9.4 Long Parameter Fields

Section 11.1.5 of Card Specification [GPCS] mentions that length fields for messages and data objects can be coded on up to 3 bytes, i.e. the following length values are permitted: '00' to '7F', '81 80' to '81 FF' and '82 01 00' to '82 FF FF'. (Only where explicitly indicated, '80' is also a valid coding.) However, many length fields in tables given in section 11 are limited to 1 or 2 bytes, effectively limiting the value part of the message or object to 127 or 255 bytes. Wherever it is required, e.g. for install parameters longer than 255 bytes, an implementation may support longer data objects and thus longer length fields than those given in section 11 of Card Specification [GPCS]. The same applies for the length fields of the data used in token and receipt calculations in sections

C.4 and C.5 of Card Specification [GPCS].

## 5 Confidential Setup of Secure Channel Keys using ECKA-EG

Enabled by the presence and the capabilities of the CASD, one of the following scenarios may be used to confidentially personalize a set of Secure Channel Keys of a Security Domain using ECKA-EG. In the scenario ECKA-EG is used immediately after creation of a new SD. However, ECKA-EG may be applied at any time during the lifetime of a SD, e.g. to replace a temporary keyset that was loaded after SD creation or to renew a keyset at a later point in time. This diagram also shows how a Link Platform Operator (LPO) that may not be trusted by the Application Provider is involved in this scenario.

<u>Security Upgrade for Card Content Management – Public Release v1.0 31/35</u>

**Figure 5-1: Scenario #3, Using ECKA-EG Scheme**

##### Off-Card LPO Card

*Optional step: (SELECT CASD)* *Not required when OTA link is used.* *(SELECT Response)* GET DATA ['7F21'] Retrieve CA certificate store. CA certificate store is returned. [certificates]

- Forward response to Application Provider.
- Application Provider verifies CERT.CASD.ECKA and recovers PK.CASD.ECKA. *Optional step: (SELECT SD)* *Not required when OTA link is used.*
*(SELECT Response)* Secure Channel Setup Establish a secure channel. A secure channel is established. *(done)*

INSTALL [for install] APSD Create a new Supplementary Security Domain for A new Supplementary Security Domain is created. the Application Provider. INSTALL Response INSTALL [for personalization] APSD Personalize the Supplementary Security A new personalization session is started. Domain on behalf of the Application Provider. INSTALL Response

- Send tmp keyset.
- Forward tmp key set to STORE DATA [tmp keyset] Application Provider Store a temporary keyset in the APSD.
*(SELECT APSD)* *Optional steps* *(SELECT Response)*

- Application Provider opens a Secure Channel Secure Channel Setup using tmp keyset with A secure channel is established. minimum secrutiy level *(done)* of C-MAC.
- Application Provider generates ephemeral key pair (eSK.AP.ECKA, ePK.AP.ECKA).
- Send ePK.AP.ECKA to APSD using the STORE DATA [ePK.AP.ECKA] previously opened Secure Channel.- APSD forwards ePK.AP.ECKA to CASD
- CASD calculates ShS from ePK.AP.ECKA and SK.CASD.ECKA.
- Optional: APSD generates DR
- APSD derives keyset from ShS (and DR)
- APSD calculates receipt.
STORE DATA Response receipt, DR (conditional)

- Application Provider receives response data.
- AP calculates ShS from eSK.AP.ECKA and PK.CASD.ECKA.
- AP derives keyset from ShS (and DR)
- AP verifies receipt.

## 6 Indication of Card and CASD Capabilities

#### 6.1 Card Capabilities

A card may indicate its support of cipher suites in the Card Capability Information as follows:

**Table 6-1: Card Capabilities**

|Tag|Length|Data / Description|Presence|
|---|---|---|---|
|'67'|var|Card Capability Information|Mandatory|
|'A0'|var|SCP information for first SCP||
|'A0'|var|SCP information for second SCP||
|…||…||
|'81'|3|Privileges that can be assigned to an SSD||
|'82'|3|Privileges that can be assigned to any application||
|'83'|1|LFDBH algorithm||
|'84'|var|Cipher suites for LFDB encryption||
|'85'|var|Cipher suites supported for tokens|Conditional|
|'86'|var|Cipher suites supported for receipts|Conditional|
|'87'|var|Cipher suites supported for DAPs|Conditional|
|'88'|var|Key Parameter Reference List|Conditional|

Structure of SCP information TLV:

**Table 6-2: SCP Information**

|Tag|Length|Data / Description|Presence|
|---|---|---|---|
|'A0'|var|SCP information||
|'80'|1|SCP type ('02', '03', '80', '81')|Mandatory|
|'81'|var|List of supported options for that protocol (e.g. '15 55' for SCP02)|Mandatory|
|'82'|var|Supported keys (for SCP03 only)|Conditional|
|'83'|1|Supported TLS cipher suites (for SCP81 only)|Conditional|
||1|Maximum length of TLS secret in bytes (unsigned integer) (for|Conditional|

'84' SCP81 only)

<u>Security Upgrade for Card Content Management – Public Release v1.0 33/35</u>

Coding of supported keys for SCP03:

**Table 6-3: Supported Keys for SCP03**

|b8|b7|b6|b5|b4|b3|b2|b1|Description|
|---|---|---|---|---|---|---|---|---|
|-|-|-|-|-|-|-|1|AES-128|
|-|-|-|-|-|-|1|-|AES-192|
|-|-|-|-|-|1|-|-|AES-256|
|x|x|x|x|x|-|-|-|RFU (0)|

Additional bytes may be appended in the future.

##### Coding of LFDBH algorithm:

|'01'|SHA-1|
|---|---|
|'02'|SHA-256|
|'03'|SHA-384|
|'04'|SHA-512|

Coding of cipher suites for LFDB encryption:

**Table 6-4: Cipher Suites for LFDB Encryption**

|8 b|7 b|6 b|5 b|4 b|3 b|2 b|1 b|
|---|---|---|---|---|---|---|---|
|-|-|-|-|-|-|-|1|
|-|-|-|-|-|-|1|-|
|-|-|-|-|-|1|-|-|
|-|-|-|-|1|-|-|-|
|1|-|-|-|-|-|-|-|
|-|x|x|x|-|-|-|-|

##### Description

Triple DES with 16 byte key length AES-128 AES-192 AES-256 ICV supported for LFDB encryption RFU (0)

Additional bytes may be appended in the future.

Coding of cipher suites for signatures used for tokens, receipts and DAPs: Byte 1:

**Table 6-5: Cipher Suites for Signatures – Byte 1**

|8 b|7 b|6 b|5 b|4 b|3 b|2 b|1 b|Description|
|---|---|---|---|---|---|---|---|---|
|-|-|-|-|-|-|-|1|RSA-1024 / RSASSA-PKCS-v1_5 / SHA-1 (as defined in [GPCS])|
|-|-|-|-|-|-|1|-|RSA >1024 / RSASSA-PSS / SHA-256 (as defined in this document)|
|-|-|-|-|-|1|-|-|16 byte key / Single DES plus Final Triple DES MAC (as defined in [GPCS])|
|-|-|-|-|1|-|-|-|CMAC using AES-128 (as defined in [AmdD])|
|-|-|-|1|-|-|-|-|CMAC using AES-192 (as defined in [AmdD])|
|-|-|1|-|-|-|-|-|CMAC using AES-256 (as defined in [AmdD])|
|-|1|-|-|-|-|-|-|ECDSA using ECC-256 and SHA-256 (as defined in this document)|
|1|-|-|-|-|-|-|-|ECDSA using ECC-384 and SHA-384 (as defined in this document)|

Byte 2:

**Table 6-6: Cipher Suites for Signatures – Byte 2**

|8 b|7 b|6 b|5 b|4 b|3 b|2 b|1 b|Description|
|---|---|---|---|---|---|---|---|---|
|-|-|-|-|-|-|-|1|ECDSA using ECC-512 and SHA-512 (as defined in this document)|
|-|-|-|-|-|-|1|-|ECDSA using ECC-521 and SHA-512 (as defined in this document)|
|x|x|x|x|x|x|-|-|RFU (0)|

Byte 2 may be missing if its content is zero. Additional bytes may be appended in the future.

Coding of Key Parameter Reference List: Sequence of all global Key Parameter References for the sets of ECC curve parameters that are available on the card.

<u>Security Upgrade for Card Content Management – Public Release v1.0 35/35</u>

#### 6.2CASD Capabilities

A CASD may indicate its support of scenarios for the confidential setup of key sets as follows:

**Table 6-7: CASD Capabilities**

|Tag|Length|Data / Description|Presence|
|---|---|---|---|
|'67'|var|CASD Capability Information|Mandatory|
|'88'|var|Scenarios supported for confidential setup of SD keys|Conditional|

Coding of scenarios supported for confidential setup of SD keys:

**Table 6-8: Scenarios Supported for Confidential Setup of SD keys – Byte 1**

|8 b|7 b|6 b|5 b|4 b|3 b|2 b|1 b|
|---|---|---|---|---|---|---|---|
|-|-|-|-|-|-|-|1|
|-|-|-|-|-|-|1|-|
|-|-|-|-|-|1|-|-|
|-|-|-||1|-|-|-|
|-|-||1|-|-|-|-|
|-||1|-|-|-|-|-|
|-|1|-|-|-|-|-|-|
|x|-|-|-|-|-|-|-|

##### Description

Scenario #1 according to [AmdA] Scenario #2.A using RSA1024 according to [AmdA] Scenario #2.B using RSA1024 according to [AmdA] <u>Scenario #3 using ECC-256 (as defined in this document)</u> <u>Scenario #3 using ECC-384 (as defined in this document)</u> <u>Scenario #3 using ECC-512 (as defined in this document)</u> <u>Scenario #3 using ECC-521 (as defined in this document)</u> RFU (0)

**Table 6-9: Scenarios Supported for Confidential Setup of SD keys – Byte 2**

|8 b|7 b|6 b|5 b|4 b|3 b|2 b|1 b|
|---|---|---|---|---|---|---|---|
|-|-|-|-|-|-|-|x|
|-|-|-|-|-|-|-|0|
|-|-|-|-|-|-|-|1|
|x|x|x|x|x|x|x|-|

##### Description

This bit is only relevant if B1.b1 is set to 1; else it shall be set to 0 Scenario #1 using Triple DES with 16 byte key length according to [AmdA] Scenario #1 using RSA1024 according to [AmdA] RFU (0)

Additional bytes may be appended in the future.
