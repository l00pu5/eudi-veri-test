# Attestation Rulebook for German Mobile Driving Licence

## Document information

| Field                            | Value                |
| -------------------------------- | -------------------- |
| Attestation type                 | EAA                  |
| Rulebook version                 | 0.0.6                |
| Status                           | DRAFT                |
| Publication date                 | 2026-12-02           |
| Schema Provider / Rulebook owner | Kraftfahrt-Bundesamt |
| Legal category                   | EAA                  |
| Supported formats                | mdoc                 |
| Feedback and issue reporting     | TBD                  |

### Authors

- Current authors: Bundesdruckerei

## Quick decisions

| Question                                                    | Decision                                                                   |
| ----------------------------------------------------------- | -------------------------------------------------------------------------- |
| Who is eligible to receive the attestation?                 | Natural persons holding a valid German driving licence                     |
| Who may issue it?                                           | Kraftfahrt-Bundesamt (KBA)                                                 |
| Is issuer admission open to new applicants?                 | NO                                                                         |
| How is the User authenticated for issuance?                 | PID presentation (assurance level: high)                                   |
| What source proves the attributes?                          | Zentrales Fahrerlaubnisregister (ZFER) of the KBA                          |
| Is the attestation device/key-bound?                        | SHALL; key in wallet-local secure storage                                  |
| Is it bound to another attestation?                         | PID                                                                        |
| Maximum validity period                                     | 12 months                                                                  |
| Is it revocable?                                            | YES; by the issuing authority, via OAuth Token Status List                 |
| Maximum time from a revocation decision to published status | 24 hours                                                                   |
| Can the User request revocation?                            | NO                                                                         |
| Supported presentation environments                         | PROXIMITY / ONLINE                                                         |
| Must a Relying Party also request a PID?                    | CONDITIONAL; only if the Relying Party needs identification beyond the mDL |

## 1. Introduction

This Rulebook builds upon the mDL Rulebook described in the [ARF Annex 3.02](https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog/blob/main/rulebooks/mdl/mdl-rulebook.md), with the following differences:

The mDL credential is implemented as defined by ISO/IEC 18013-5, 2nd ed. (not yet released), using the OAuth Token Status List (draft 21) for revocation of an mDL.

A domestic namespace, `org.iso.18013.5.1.DE`, is used for national driving privileges (for example categories `L` and `T`) and other German extensions that are not covered by ISO/IEC 18013-5.

Difference from the base mDL Rulebook: `birth_place` is mandatory in this Rulebook, whereas it is optional in ISO/IEC 18013-5.

## 2. Attestation attributes and metadata

This rulebook supports the **mdoc** format (ISO/IEC 18013-5) only. SD-JWT VC is not supported. This chapter defines semantics and policy.

### 2.1 Design principles

- The attestation carries the data of the German driving licence as held in the Zentrales Fahrerlaubnisregister (ZFER). Attributes follow ISO/IEC 18013-5 names and semantics; German extensions are placed in the separate namespace `org.iso.18013.5.1.DE`.
- **Portrait is a silhouette, not a photograph of the holder.** At product launch, the `portrait` element SHALL contain a generic, identical-for-all-holders silhouette image. It SHALL NOT contain a biometric image of the holder. Relying Parties SHALL NOT use it for visual identification or face matching and SHALL NOT treat it as evidence of the holder's identity. If identification is needed, the Relying Party requests a PID (see Quick decisions). The element `portrait_present` in namespace `org.iso.18013.5.1.DE` SHALL be `false` while the `portrait` element contains the silhouette, so Relying Parties can determine this without inspecting the image. A future rulebook version MAY replace the silhouette with a real portrait, in which case `portrait_present` would be `true`; this would be a new rulebook version.

### 2.2 Mandatory attributes

Namespace `org.iso.18013.5.1`:

| Data identifier          | Definition                                                             | Data type                 | Cardinality | Source of value                       | Allowed values / validation                      | Example                        |
| ------------------------ | ---------------------------------------------------------------------- | ------------------------- | ----------- | ------------------------------------- | ------------------------------------------------ | ------------------------------ |
| `family_name`            | Family name of the holder                                              | `tstr`                    | 1           | ZFER                                  | Non-empty string                                 | `Mustermann`                   |
| `given_name`             | Given name(s) of the holder                                            | `tstr`                    | 1           | ZFER                                  | Non-empty string                                 | `Erika`                        |
| `birth_date`             | Date of birth of the holder                                            | `full-date`               | 1           | ZFER                                  | `YYYY-MM-DD`                                     | `1964-08-12`                   |
| `birth_place`            | Place of birth of the holder                                           | `tstr`                    | 1           | ZFER                                  | Non-empty string                                 | `Berlin`                       |
| `issue_date`             | Date of issue of the physical driving licence                          | `full-date`               | 1           | ZFER                                  | `YYYY-MM-DD`                                     | `2022-02-06`                   |
| `expiry_date`            | Date of expiry of the driving licence                                  | `full-date`               | 1           | ZFER                                  | `YYYY-MM-DD`; later than `issue_date`            | `2037-02-05`                   |
| `issuing_country`        | Issuing country (alpha-2 code)                                         | `tstr`                    | 1           | Fixed by the issuer                   | `^[A-Z]{2}$`; always `DE`                        | `DE`                           |
| `issuing_authority`      | Authority that issued the physical driving licence                     | `tstr`                    | 1           | ZFER                                  | Non-empty string                                 | `FE-Beh. Stadt Köln-Ehrenfeld` |
| `document_number`        | Licence number of the driving licence                                  | `tstr`                    | 1           | ZFER                                  | Non-empty string                                 | `RYZ18123DX2`                  |
| `portrait`               | **Generic silhouette image. Not a photograph of the holder** (see 2.1) | `bstr` (JPEG)             | 1           | Fixed by the issuer                   | The standard silhouette image defined by the KBA | `[SILHOUETTE IMAGE]`           |
| `driving_privileges`     | Vehicle categories the holder is entitled to drive                     | `array` of privilege maps | 1..n        | ZFER                                  | See 2.2.1                                        | see 2.2.1                      |
| `un_distinguishing_sign` | UN distinguishing sign of the issuing country                          | `tstr`                    | 1           | Fixed by the issuer                   | Always `D`                                       | `D`                            |
| `age_over_14`            | Holder is at least 14 years old (see 2.8)                              | `bool`                    | 1           | Derived from `birth_date` at issuance | `true` or `false`                                | `true`                         |
| `age_over_16`            | Holder is at least 16 years old (see 2.8)                              | `bool`                    | 1           | Derived from `birth_date` at issuance | `true` or `false`                                | `true`                         |
| `age_over_18`            | Holder is at least 18 years old (see 2.8)                              | `bool`                    | 1           | Derived from `birth_date` at issuance | `true` or `false`                                | `true`                         |
| `age_over_21`            | Holder is at least 21 years old (see 2.8)                              | `bool`                    | 1           | Derived from `birth_date` at issuance | `true` or `false`                                | `true`                         |

Namespace `org.iso.18013.5.1.DE`:

| Data identifier     | Definition                                                                                                            | Data type | Cardinality | Source of value       | Allowed values / validation | Example                |
| ------------------- | --------------------------------------------------------------------------------------------------------------------- | --------- | ----------- | --------------------- | --------------------------- | ---------------------- |
| `digital_issuer`    | Technical issuing authority for the digital driving licence                                                           | `tstr`    | 1           | Fixed by the issuer   | Always `KBA`                | `KBA`                  |
| `digital_issuedate` | Date and time at which the digital mobile driving licence was issued                                                  | `tdate`   | 1           | Generated at issuance | RFC 3339 date-time, UTC     | `2026-07-20T13:34:56Z` |
| `portrait_present`  | `true` if the portrait of the holder is contained in the `portrait` claim, `false` if a silhouette is present instead | `bool`    | 1           | Generated at issuance | `true` or `false`           | `false`                |

#### 2.2.1 Driving privilege structure

Each entry of `driving_privileges` is a map with:

| Field                   | Data type                   | Cardinality | Definition                                       | Example      |
| ----------------------- | --------------------------- | ----------- | ------------------------------------------------ | ------------ |
| `vehicle_category_code` | `tstr`                      | 1           | Vehicle category                                 | `B`          |
| `issue_date`            | `full-date`                 | 0..1        | Date from which the category is held             | `2004-11-09` |
| `expiry_date`           | `full-date`                 | 0..1        | Date on which the entitlement for it expires     | `2017-02-02` |
| `codes`                 | `array` of `{ code: tstr }` | 0..n        | Restrictions or conditions (EU harmonised codes) | `05.06`      |

The element `driving_privileges` in `org.iso.18013.5.1` carries the categories harmonised under ISO/IEC 18013-5. The element `driving_privileges` in `org.iso.18013.5.1.DE` carries national categories not covered there (for example `L` and `T`) and is optional (see 2.3).

### 2.3 Optional attributes

Namespace `org.iso.18013.5.1.DE`:

| Data identifier      | Definition                                                  | Data type                 | Cardinality | Source of value | Allowed values / validation | Example   |
| -------------------- | ----------------------------------------------------------- | ------------------------- | ----------- | --------------- | --------------------------- | --------- |
| `driving_privileges` | National vehicle categories the holder is entitled to drive | `array` of privilege maps | 0..n        | ZFER            | See 2.2.1                   | see 2.2.1 |

The element is omitted if the holder has no national categories.

### 2.4 Conditional attributes

Not applicable.

### 2.5 Mandatory metadata

Not applicable.

### 2.6 Optional metadata

Not applicable.

### 2.7 Conditional metadata

Not applicable.

### 2.8 Derived attributes and predicates

| Data identifier | Derivation rule                                                         | Reference time                         | Source data  | Recalculation / expiry rule                                                            |
| --------------- | ----------------------------------------------------------------------- | -------------------------------------- | ------------ | -------------------------------------------------------------------------------------- |
| `age_over_14`   | `true` if the holder has completed at least 14 years, otherwise `false` | Time of issuance (`digital_issuedate`) | `birth_date` | Fixed at issuance; not recalculated. Re-issuance is needed to reflect a later birthday |
| `age_over_16`   | as above, 16 years                                                      | as above                               | `birth_date` | as above                                                                               |
| `age_over_18`   | as above, 18 years                                                      | as above                               | `birth_date` | as above                                                                               |
| `age_over_21`   | as above, 21 years                                                      | as above                               | `birth_date` | as above                                                                               |

All four predicates are in namespace `org.iso.18013.5.1` (see 2.2), have data type `bool` and cardinality 1. Because the values are fixed at issuance, a holder who becomes older than a threshold during the validity period can still carry `false` for that threshold.

## 3. Trust model and PKI

### 3.1 Trust-anchor distribution

The PKI used to sign the documents and status lists is based on the common IACA root certificate in accordance with ISO/IEC 18013-5, 2nd ed.

### 3.2 PKI hierarchy

```plantuml
@startwbs pki
title ISO/IEC 18013-5 PKI for the German mDL
*:=== IACA root
Kraftfahrt-Bundesamt Zentrale Register Root CA 1 2026
(ISO/IEC 18013-5:2021)
----
==== Keys and algorithms
Public key: EC secp521r1 (1.3.132.0.34)
Signature: ecdsa-with-SHA512 (1.2.840.10045.4.3.4)
----
==== Validity
Validity: 5 years
----
==== Extensions
<b>Basic Constraints</b> (critical)
 CA: true
 Path length constraint: 0
<b>Key Usage</b> (critical)
 keyCertSign, cRLSign
;
**:=== Document Signer mDL
Signs the mDL (MSO)
(ISO/IEC 18013-5:2021)
----
==== Keys and algorithms
Public key: EC secp521r1 (1.3.132.0.34)
Signature: ecdsa-with-SHA512 (1.2.840.10045.4.3.4)
----
==== Validity
Validity: 15 months
Usage period: 3 months
----
==== Extensions
<b>Key Usage</b> (critical)
 digitalSignature
<b>Extended Key Usage</b> (critical)
 1.0.18013.5.1.2
;
**:=== Status List Signer mDL
Signs the Token Status List
(ISO/IEC 18013-5, 2nd ed.)
----
==== Keys and algorithms
Public key: EC secp521r1 (1.3.132.0.34)
Signature: ecdsa-with-SHA512 (1.2.840.10045.4.3.4)
----
==== Validity
Validity: 1 year
----
==== Extensions
<b>Key Usage</b> (critical)
 digitalSignature
<b>Extended Key Usage</b> (critical)
 1.3.6.1.5.5.7.3.45
;
@endwbs
```

| Certificate            | Issued by   | Purpose                                                                 | Key usage / EKU                                | Maximum validity |
| ---------------------- | ----------- | ----------------------------------------------------------------------- | ---------------------------------------------- | ---------------- |
| IACA root              | self-signed | Trust anchor; signs Document Signer and Status List Signer certificates | CA:true, pathLen 0; Certificate Sign, CRL Sign | 5 years          |
| Document Signer mDL    | IACA root   | Signs the mDL (MSO)                                                     | EKU 1.0.18013.5.1.2 (critical)                 | 15 months          |
| Status List Signer mDL | IACA root   | Signs the Token Status List                                             | EKU 1.3.6.1.5.5.7.3.45 (critical)              | 1 year           |

Document Signer certificates are rotated every 3 months: each certificate is used for signing for 3 months only, then the next certificate takes over. The certificate validity of 15 months covers the 3-month usage period plus the maximum attestation validity of 12 months, so every mDL is signed within the validity of its Document Signer certificate.

Algorithms: ECDSA on curve secp521r1 with SHA-512 for the IACA root, Document Signer and Status List Signer.

### 3.3 IACA root certificate

| Field               | Value                                                                                           |
| ------------------- | ----------------------------------------------------------------------------------------------- |
| Subject / Issuer    | C=DE, O=Kraftfahrt-Bundesamt, CN=Kraftfahrt-Bundesamt Zentrale Register Root CA 1 2026          |
| Serial number       | 6E39BA3FCEC9B617ABF84FDFF632EAB6                                                                |
| Valid from / to     | 2026-09-24 08:45:09 UTC / 2031-09-24 08:44:59 UTC                                               |
| Public key          | EC, secp521r1                                                                                   |
| Signature algorithm | ecdsa-with-SHA512                                                                               |
| SHA-256 fingerprint | D5:C9:F8:63:48:BE:06:15:2B:1B:71:CF:82:0A:95:C2:9A:05:0A:C7:09:69:82:95:49:6B:1A:91:FC:E0:A4:BB |
| CRL distribution    | http://crl.d-trust.net/crl/kraftfahrt-bundesamt_zentrale_register_root_ca_1_2026.crl            |

Certificate file: [Kraftfahrt-Bundesamt_Zentrale_Register_Root_CA_1_2026.pem](../pki/Kraftfahrt-Bundesamt_Zentrale_Register_Root_CA_1_2026.pem)

PEM encoding:

```pem
-----BEGIN CERTIFICATE-----
MIIDQTCCAqOgAwIBAgIQbjm6P87Jther+E/f9jLqtjAKBggqhkjOPQQDBDBsMQsw
CQYDVQQGEwJERTEdMBsGA1UEChMUS3JhZnRmYWhydC1CdW5kZXNhbXQxPjA8BgNV
BAMTNUtyYWZ0ZmFocnQtQnVuZGVzYW10IFplbnRyYWxlIFJlZ2lzdGVyIFJvb3Qg
Q0EgMSAyMDI2MB4XDTI2MDkyNDA4NDUwOVoXDTMxMDkyNDA4NDQ1OVowbDELMAkG
A1UEBhMCREUxHTAbBgNVBAoTFEtyYWZ0ZmFocnQtQnVuZGVzYW10MT4wPAYDVQQD
EzVLcmFmdGZhaHJ0LUJ1bmRlc2FtdCBaZW50cmFsZSBSZWdpc3RlciBSb290IENB
IDEgMjAyNjCBmzAQBgcqhkjOPQIBBgUrgQQAIwOBhgAEAHYI6K06P7xCijEJ70vC
uzQmXr0db4QGVZXDaQRwTWp33E6JI370HR7dTS/d31QVxHjQZwZtRrR+BGBoUUy1
in/iAPwla8gd3eDuzQiV5WuwdvFaY8wr5ZAN3xMVFAyVr7qHVzBT+5erAJ0kj7j+
GhS41E2pxNZiXoxvnVj/2YowZMWuo4HjMIHgMBIGA1UdEwEB/wQIMAYBAf8CAQAw
GQYDVR0SBBIwEIYOaHR0cHM6Ly9rYmEuZGUwHQYDVR0OBBYEFBxRWAkUbIPvDUKE
yxMcZyhFmUimMBkGA1UdEQQSMBCGDmh0dHBzOi8va2JhLmRlMA4GA1UdDwEB/wQE
AwIBBjBlBgNVHR8EXjBcMFqgWKBWhlRodHRwOi8vY3JsLmQtdHJ1c3QubmV0L2Ny
bC9rcmFmdGZhaHJ0LWJ1bmRlc2FtdF96ZW50cmFsZV9yZWdpc3Rlcl9yb290X2Nh
XzFfMjAyNi5jcmwwCgYIKoZIzj0EAwQDgYsAMIGHAkIBewGRO5fgbit3QOmHbfS8
a5qOv1AKcYBLqpVKMHoeJNjShB2JUkU1B7iVgwH41Fepo/mODgU4bel+wej4f6ix
ltYCQSN/QArkE4DdlTXt37jP0/sGTQvzaQYj9vRE33Ai7XGpuEen0waVDZUebwma
p99E/JKsg3e/2+eQCCid2fIvKpQt
-----END CERTIFICATE-----
```
