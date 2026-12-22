# Supporting specifications

These references follow a terminal operation from CCID power-on to Profile installation and access to the enabled network application. The publisher links identify the editions used in the source review. Use the original figures and tables to check byte layouts and capability conditions. [GSMA baseline](../gsma/README.md) · [SGP.22 normative references](sgp22-normative-references.md)

## Protocol and implementation baselines

Start with USB CCID 1.1 for reader descriptors and message framing. Follow the APDU through ETSI TS 102 221 for channel and file access, SGP.22 for RSP and the TCA Profile Package specification for installation. Java Card Classic 3.0.5 is the API and VM baseline for SGP.22 Table 2. Check the declared export version separately from the publication date of its annex.

- [T-REC-X.680](https://www.itu.int/rec/T-REC-X.680/en)
- [T-REC-X.690](https://www.itu.int/rec/T-REC-X.690/en)
- [3GPP TS 23.003 v17.11.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.003/23003-hb0.zip)
- [3GPP TS 29.002 v17.4.0](https://www.3gpp.org/ftp/Specs/archive/29_series/29.002/29002-h40.zip)
- [S.R0048-A_v4.0_050630.pdf](https://www.3gpp2.org/Public_html/Specs/S.R0048-A_v4.0_050630.pdf)
- [Oracle 3.0.5 API](https://docs.oracle.com/cd/E59935_01/api/overview-summary.html)
- [Oracle RE](https://docs.oracle.com/cd/E59935_01/JCCRE.pdf)
- [Oracle VM](https://docs.oracle.com/cd/E59935_01/JCVMS.pdf)
- [Oracle AID](https://docs.oracle.com/cd/E59935_01/api/javacard/framework/AID.html)
- [Oracle BCDUtil](https://docs.oracle.com/cd/E59935_01/api/javacardx/framework/math/BCDUtil.html)
- [Throwable](https://docs.oracle.com/cd/E59935_01/api/java/lang/Throwable.html)
- [Exception](https://docs.oracle.com/cd/E59935_01/api/java/lang/Exception.html)
- [RuntimeException](https://docs.oracle.com/cd/E59935_01/api/java/lang/RuntimeException.html)
- [Oracle CardException](https://docs.oracle.com/cd/E59935_01/api/javacard/framework/CardException.html)
- [Oracle CardRuntimeException](https://docs.oracle.com/cd/E59935_01/api/javacard/framework/CardRuntimeException.html)
- [3GPP TS 31.130 v9.4.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.130/31130-940.zip)
- [ETSI TS 131 130 v9.4.0 annexes](https://www.etsi.org/deliver/etsi_ts/131100_131199/131130/09.04.00_60/ts_131130v090400p0.zip)
- [3GPP TS 31.130 v10.4.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.130/31130-a40.zip)
- [ETSI TS 131 130 v13.3.0 annexes](https://www.etsi.org/deliver/etsi_ts/131100_131199/131130/13.03.00_60/ts_131130v130300p0.zip)
- [CT6#64 CR 0062](https://www.3gpp.org/ftp/tsg_ct/WG6_Smartcard_Ex-T3/CT6-64/Docs/C6-120272.zip)
- [CT6#64 CR 0061](https://www.3gpp.org/ftp/tsg_ct/WG6_Smartcard_Ex-T3/CT6-64/Docs/C6-120274.zip)
- [ETSI TS 131 130 v12.0.0 annexes](https://www.etsi.org/deliver/etsi_ts/131100_131199/131130/12.00.00_60/ts_131130v120000p0.zip)
- [ETSI TS 131 130 v17.3.0 annexes](https://www.etsi.org/deliver/etsi_ts/131100_131199/131130/17.03.00_60/ts_131130v170300p0.zip)
- [ETSI TS 102 671 v17.0.0](https://www.etsi.org/deliver/etsi_ts/102600_102699/102671/17.00.00_60/ts_102671v170000p.pdf)
- [Java Card 3.1 Virtual Machine Specification](https://docs.oracle.com/en/java/javacard/3.1/jc-vm-spec/F12650_05.pdf)
- [Oracle ArrayLogic](https://docs.oracle.com/en/java/javacard/3.1/jc_api_srvc/api_classic/javacardx/framework/util/ArrayLogic.html)
- [Java Card 3.1 Runtime Environment Specification](https://docs.oracle.com/javacard/3.1/related-docs/JCCRE/JCCRE.pdf)
- [Oracle API](https://docs.oracle.com/en/java/javacard/3.1/jc_api_srvc/api_classic/index.html)
- [USB Device Class Specification for CCID 1.1](https://www.usb.org/sites/default/files/DWG_Smart-Card_CCID_Rev110.pdf)
- [ETSI TS 102 221 v17.4.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102221/17.04.00_60/ts_102221v170400p.pdf)
- [ETSI TS 102 222 v17.1.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102222/17.01.00_60/ts_102222v170100p.pdf)
- [ETSI TS 102 223 v17.7.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102223/17.07.00_60/ts_102223v170700p.pdf)
- [3GPP TS 23.040 v17.3.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.040/23040-h30.zip)
- [3GPP TS 23.038 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.038/23038-h00.zip)
- [3GPP TS 23.041 v17.7.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.041/23041-h70.zip)
- [3GPP TS 24.008 v17.9.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.008/24008-h90.zip)
- [3GPP TS 31.102 v17.18.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.102/31102-hi0.zip)
- [ETSI TS 131 102 v17.18.0](https://www.etsi.org/deliver/etsi_ts/131100_131199/131102/17.18.00_60/ts_131102v171800p.pdf)
- [ETSI TS 102 226 v17.2.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102226/17.02.00_60/ts_102226v170200p.pdf)
- [ETSI TS 102 241 v9.2.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102241/09.02.00_60/ts_102241v090200p.pdf)
- [ETSI TS 102 241 v9.2.0 annexes](https://www.etsi.org/deliver/etsi_ts/102200_102299/102241/09.02.00_60/ts_102241v090200p0.zip)
- [SIMalliance eUICC Profile Package Interoperable Format Technical Specification v2.3.1 and ASN Module](https://trustedconnectivityalliance.org/wp-content/uploads/2020/06/SIMalliance-eUICC-Profile-Package-Interoperable-Format-Technical-Specification-v2.3.1-and-ASN-Module.zip)
- [eUICC Profile Package v3.2](https://trustedconnectivityalliance.org/wp-content/uploads/2021/07/eUICC-Profile-Package-v3.2.zip)
- [eUICC-Technical-Specification-v3.3.1.zip](https://trustedconnectivityalliance.org/wp-content/uploads/2023/04/eUICC-Technical-Specification-v3.3.1.zip)
- [eUICC Interop Profile Test Specification v3.3.1.2](https://trustedconnectivityalliance.org/wp-content/uploads/2025/01/eUICC-Interop-Profile-Test-Specification-v3.3.1.2.zip)

## Classic SIM and USAT

Use TS 51.011 for the classic SIM command set and files, TS 51.014 for SIM Application Toolkit and TS 43.019 for the Java API. Match each release to the Profile and the services advertised in EF.SST.

- [3GPP TS 51.011 v4.15.0](https://www.3gpp.org/ftp/Specs/archive/51_series/51.011/51011-4f0.zip)
- [3GPP TS 31.101 v4.2.1](https://www.3gpp.org/ftp/Specs/archive/31_series/31.101/31101-421.zip)
- [3GPP TS 51.014 v4.5.0](https://www.3gpp.org/ftp/Specs/archive/51_series/51.014/51014-450.zip)
- [3GPP TS 43.019 v6.0.0](https://www.3gpp.org/ftp/Specs/archive/43_series/43.019/43019-600.zip)
- [3GPP TS 31.111 v17.14.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.111/31111-he0.zip)
- [ETSI TS 102 221 v4.16.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102221/04.16.00_60/ts_102221v041600p.pdf)
- [3GPP TS 31.103 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.103/31103-h00.zip)

## Advice of charge

Use the application service definitions alongside the file definitions for accumulated call meters and charging parameters.

- [3GPP TS 22.024 v4.0.0](https://www.3gpp.org/ftp/Specs/archive/22_series/22.024/22024-400.zip)
- [3GPP TS 22.086 v4.0.0](https://www.3gpp.org/ftp/Specs/archive/22_series/22.086/22086-400.zip)

## Toolkit, file access and CSIM

Check the relevant Toolkit application, file access domain, terminal capabilities and service table before selecting a case. The CSIM references distinguish OTASP, provisioning and application-level behavior.

- [ETSI TS 102 223 v4.13.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102223/04.13.00_60/ts_102223v041300p.pdf)
- [3GPP TS 31.116 v18.0.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.116/31116-i00.zip)
- [ARIB_STD-T64-C.S0065-Cv1.0.pdf](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-C.S0065-Cv1.0.pdf)
- [ARIB_STD-T64-C.S0035-Bv2.0.pdf](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-C.S0035-Bv2.0.pdf)
- [ARIB_STD-T64-C.S0016-Dv2.0.pdf](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification/ARIB_STD-T64-C.S0016-Dv2.0.pdf)
- [ARIB_STD-T64-C.S0023-Cv2.0.pdf](https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_30/Specification/ARIB_STD-T64-C.S0023-Cv2.0.pdf)
- [ARIB_STD-T64-C.S0023-Dv2.0.pdf](https://www.arib.or.jp/english/html/overview/doc/Specification/ARIB_STD-T64-C.S0023-Dv2.0.pdf)

## Edition selection

Compare the release required by a normative reference with any later release used to exercise an optional feature. Record both when they differ.

- [102221](https://www.etsi.org/deliver/etsi_ts/102200_102299/102221/)
- [102223](https://www.etsi.org/deliver/etsi_ts/102200_102299/102223/)
- [131102](https://www.etsi.org/deliver/etsi_ts/131100_131199/131102/)
- [Annex K，K.1](https://www.gsma.com/solutions-and-impact/technologies/esim/wp-content/uploads/2025/01/SGP.23-1-v3.1.3_Annex-K-2025_03_21.pdf)
- [technology-library-sim-specifications](https://trustedconnectivityalliance.org/technology-library-sim-specifications/)

## GlobalPlatform security domains and card content management

Use the cited Card Specification and amendment editions for the registry, application lifecycle, security domain privileges and secure messaging. [Version index](globalplatform/README.md)

- [card-specification](https://globalplatform.org/specs-library/card-specification/)
- [specs-library](https://globalplatform.org/specs-library/)
- [UICC Configuration v2.0](https://globalplatform.org/specs-library/uicc-configuration-v2/)
- [3GPP TS 22.011 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/22_series/22.011/22011-h00.zip)
- [3GPP TS 24.117 v17.1.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.117/24117-h10.zip)
- [3GPP TS 24.167 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.167/24167-h00.zip)
- [3GPP TS 24.175 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.175/24175-h00.zip)
- [3GPP TS 23.122 v17.10.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.122/23122-ha0.zip)
- [3GPP TS 24.385 v17.2.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.385/24385-h20.zip)
- [3GPP TS 24.386 v17.3.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.386/24386-h30.zip)
- [3GPP TS 24.587 v17.8.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.587/24587-h80.zip)
- [3GPP TS 24.588 v17.2.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.588/24588-h20.zip)
- [3GPP TS 24.417 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.417/24417-h00.zip)
- [3GPP TS 24.424 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.424/24424-h00.zip)
- [3GPP TS 24.483 v17.8.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.483/24483-h80.zip)
- [3GPP TS 24.484 v17.13.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.484/24484-hd0.zip)
- [OMA-SUP-DTD_DM_DDF-V1_2-20070209-A.dtd](https://www.openmobilealliance.org/release/DM/V1_2_1-20080617-A/OMA-SUP-DTD_DM_DDF-V1_2-20070209-A.dtd)
- [OMA-TS-DM_TNDS-V1_2-20070209-A.pdf](https://www.openmobilealliance.org/release/DM/V1_2_1-20080617-A/OMA-TS-DM_TNDS-V1_2-20070209-A.pdf)
- [3GPP TS 24.501 v17.18.1](https://www.3gpp.org/ftp/Specs/archive/24_series/24.501/24501-hi1.zip)
- [3GPP TS 33.102 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/33_series/33.102/33102-h00.zip)
- [3GPP TS 33.187 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/33_series/33.187/33187-h00.zip)
- [RFC 7542](https://www.rfc-editor.org/rfc/rfc7542.txt)
- [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.txt)
- [3GPP TS 24.526 v17.8.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.526/24526-h80.zip)
- [3GPP TS 23.032 v17.2.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.032/23032-h20.zip)
- [3GPP TS 24.554 v17.10.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.554/24554-ha0.zip)
- [3GPP TS 24.555 v17.7.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.555/24555-h70.zip)
- [3GPP TS 38.331 v17.10.0](https://www.3gpp.org/ftp/Specs/archive/38_series/38.331/38331-ha0.zip)
- [3GPP TS 24.607 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.607/24607-h00.zip)
- [3GPP TS 24.341 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.341/24341-h00.zip)
- [3GPP TS 24.229 v17.19.0](https://www.3gpp.org/ftp/Specs/archive/24_series/24.229/24229-hj0.zip)
- [3GPP TS 22.022 v4.1.0](https://www.3gpp.org/ftp/Specs/archive/22_series/22.022/22022-410.zip)
- [3GPP TS 22.101 v17.6.0](https://www.3gpp.org/ftp/Specs/archive/22_series/22.101/22101-h60.zip)
- [3GPP TS 22.101 v4.10.0](https://www.3gpp.org/ftp/Specs/archive/22_series/22.101/22101-4a0.zip)
- [3GPP TS 22.067 v4.1.0](https://www.3gpp.org/ftp/Specs/archive/22_series/22.067/22067-410.zip)
- [3GPP TS 23.060 v4.11.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.060/23060-4b0.zip)
- [3GPP TS 23.073 v4.0.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.073/23073-400.zip)
- [3GPP TS 23.057 v4.5.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.057/23057-450.zip)
- [3GPP TS 23.122 v4.4.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.122/23122-440.zip)
- [3GPP TS 23.140 v4.10.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.140/23140-4a0.zip)
- [3GPP TS 23.097 v4.0.0](https://www.3gpp.org/ftp/Specs/archive/23_series/23.097/23097-400.zip)
- [RFC 7616](https://www.rfc-editor.org/rfc/rfc7616.txt)
- [RFC 2617](https://www.rfc-editor.org/rfc/rfc2617.txt)
- [3GPP TS 33.203 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/33_series/33.203/33203-h00.zip)
- [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.txt)
- [RFC 3629](https://www.rfc-editor.org/rfc/rfc3629.txt)
- [ETSI TS 101 220 v17.1.0](https://www.etsi.org/deliver/etsi_ts/101200_101299/101220/17.01.00_60/ts_101220v170100p.pdf)

## RFCs cited by SGP.22 v3.1

The reference numbers and RFC editions used by SGP.22 appear in the [normative reference inventory](sgp22-normative-references.md).

- [RFC 5246](https://www.rfc-editor.org/rfc/rfc5246.txt)
- [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.txt)
- [RFC 5639](https://www.rfc-editor.org/rfc/rfc5639.txt)
- [RFC 793](https://www.rfc-editor.org/rfc/rfc793.txt)
- [RFC 5758](https://www.rfc-editor.org/rfc/rfc5758.txt)
- [RFC 5759](https://www.rfc-editor.org/rfc/rfc5759.txt)
- [RFC 5480](https://www.rfc-editor.org/rfc/rfc5480.txt)
- [RFC 4519](https://www.rfc-editor.org/rfc/rfc4519.txt)
- [RFC 768](https://www.rfc-editor.org/rfc/rfc768.txt)
- [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.txt)
- [RFC 2986](https://www.rfc-editor.org/rfc/rfc2986.txt)
- [RFC 5289](https://www.rfc-editor.org/rfc/rfc5289.txt)
- [RFC 4279](https://www.rfc-editor.org/rfc/rfc4279.txt)
- [RFC 6066](https://www.rfc-editor.org/rfc/rfc6066.txt)
- [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.txt)
- [RFC 8422](https://www.rfc-editor.org/rfc/rfc8422.txt)
- [RFC 7027](https://www.rfc-editor.org/rfc/rfc7027.txt)
- [RFC 2818](https://www.rfc-editor.org/rfc/rfc2818.txt)
- [RFC 7159](https://www.rfc-editor.org/rfc/rfc7159.txt)
- [RFC 5646](https://www.rfc-editor.org/rfc/rfc5646.txt)
- [RFC 4648](https://www.rfc-editor.org/rfc/rfc4648.txt)
- [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986.txt)
- [RFC 1341](https://www.rfc-editor.org/rfc/rfc1341.txt)
- [RFC 3490](https://www.rfc-editor.org/rfc/rfc3490.txt)
- [RFC 7230](https://www.rfc-editor.org/rfc/rfc7230.txt)
- [RFC 7231](https://www.rfc-editor.org/rfc/rfc7231.txt)
- [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.txt)
- [RFC 7905](https://www.rfc-editor.org/rfc/rfc7905.txt)
- [RFC 8998](https://www.rfc-editor.org/rfc/rfc8998.txt)

## Card-side conformance tests

TS 51.017 covers the classic SIM. TS 102 230-2 covers the physical, electrical and logical UICC interface. For USIM, follow TS 31.122 across editions to the specified test procedure and apply the release and capabilities of the application under test.

- [3GPP TS 51.017 v4.2.0](https://www.3gpp.org/ftp/Specs/archive/51_series/51.017/51017-420.zip)
- [3GPP TS 31.101 v17.0.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.101/31101-h00.zip)
- [3GPP TS 31.101 v17.1.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.101/31101-h10.zip)
- [3GPP TS 31.122 v17.4.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.122/31122-h40.zip)
- [ETSI TS 102 230-2 v17.3.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/10223002/17.03.00_60/ts_10223002v170300p.pdf)
- [3GPP TS 31.122 v18.7.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.122/31122-i70.zip)
- [3GPP TS 31.122 v19.0.0](https://www.3gpp.org/ftp/Specs/archive/31_series/31.122/31122-j00.zip)
- [stepping-stones-for-java-card-applet-developers](https://trustedconnectivityalliance.org/technology_library/stepping-stones-for-java-card-applet-developers/)

## Secured packets and remote application management

TS 102 225 covers secured packets, the security parameter indicator and counters. TS 102 226 covers remote management. TS 102 127 specifies the CAT-TP bearer. Record the editions on each side of a cross-release test.

- [ETSI TS 102 225 v17.0.0](https://www.etsi.org/deliver/etsi_ts/102200_102299/102225/17.00.00_60/ts_102225v170000p.pdf)
- [102127](https://www.etsi.org/deliver/etsi_ts/102100_102199/102127/)
