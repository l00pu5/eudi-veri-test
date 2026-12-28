# DCQL Credential and Claim Filtering Guide

How to select credentials and claims in an OpenID4VP presentation request with `claims`, `values`, `claim_sets` and `credential_sets`: how these mechanisms work together, where they are misunderstood, what they cannot do, and what wallets really make of them.

- **Normative basis:** OpenID for Verifiable Presentations 1.0 (Final), section 6 "Digital Credentials Query Language". HAIP 1.0 applies on top of it. Clarifications come from the editor's drafts of "1.0 incorporating errata set 1" and of 1.1 (repository state of 21 December 2026). Section 19 lists the differences.
- **Examples:** German PID (SD-JWT VC `urn:eudi:pid:de:1`, mdoc `eu.europa.ec.eudi.pid.1`). Types under `https://example.com/…` are fictional.
- **Attribute data:** German PID Rulebook 1.0.1 and German mDL Attestation Rulebook 0.0.6 (draft), see section 15.
- **Status:** 27 December 2026.

How to read this guide:

| Marker | Meaning |
|---|---|
| **MUST / SHOULD / MAY** | Requirement taken from the specification |
| **Recommendation** | Practical advice. Not a requirement |
| **Not defined** | The specification does not settle this. Wallets may behave differently, so test it |
| **Errata draft** | Stated in the editor's drafts (1.0 errata set 1 and 1.1), but not in 1.0 Final. Not normative yet |
| **Observed** | Read in the published source code of a wallet. A snapshot, not a promise (section 14) |

---

## Find your answer

| Your question | Section |
|---|---|
| How do I write "A or B", "A and B", "A if available"? | [9.1](#91-from-a-requirement-to-dcql) |
| Is there a ready-made query for my case? | [12](#12-worked-examples) |
| Why does nothing come back? | [2.1](#21-a-worked-trace), [11.4](#114-misconceptions-before-and-after), [13.2](#132-errors-and-silence) |
| `claim_sets` or `credential_sets`? | [1](#1-the-mental-model), [9](#9-which-mechanism-to-use-and-when-not-to) |
| How do I offer the user a real choice? | [8.3](#83-optional-data-three-techniques) |
| What happens in this strange special case? | [17](#17-edge-case-catalogue) |
| Can DCQL do this at all? | [18](#18-what-dcql-cannot-express) |
| What is the claim called in the PID or mDL? | [15](#15-attribute-cheat-sheet-german-pid-and-mdl) |
| What do the German wallet apps really do? | [14](#14-german-ecosystem-notes-and-wallet-support) |
| How do I check the response? | [13](#13-validating-the-response) |
| How do I check my queries automatically? | [20](#20-checking-queries-automatically) |
| 1.0, errata, 1.1: what is different? | [19](#19-versions-of-the-specification) |

---

## Contents

1. [The mental model](#1-the-mental-model)
2. [How a wallet evaluates a query](#2-how-a-wallet-evaluates-a-query)
3. [Filtering credentials: the Credential Query](#3-filtering-credentials-the-credential-query)
4. [Selecting claims: `claims` and paths](#4-selecting-claims-claims-and-paths)
5. [Claim alternatives: `claim_sets`](#5-claim-alternatives-claim_sets)
6. [Filtering by content: `values`](#6-filtering-by-content-values)
7. [Credential combinations: `credential_sets`](#7-credential-combinations-credential_sets)
8. [How `claim_sets` and `credential_sets` interact](#8-how-claim_sets-and-credential_sets-interact)
9. [Which mechanism to use, and when not to](#9-which-mechanism-to-use-and-when-not-to)
10. [Overlaps and recommendations](#10-overlaps-and-recommendations)
11. [Pitfalls and misconceptions](#11-pitfalls-and-misconceptions)
12. [Worked examples](#12-worked-examples)
13. [Validating the response](#13-validating-the-response)
14. [German ecosystem notes and wallet support](#14-german-ecosystem-notes-and-wallet-support)
15. [Attribute cheat sheet: German PID and mDL](#15-attribute-cheat-sheet-german-pid-and-mdl)
16. [DCQL cheat sheet](#16-dcql-cheat-sheet)
17. [Edge case catalogue](#17-edge-case-catalogue)
18. [What DCQL cannot express](#18-what-dcql-cannot-express)
19. [Versions of the specification](#19-versions-of-the-specification)
20. [Checking queries automatically](#20-checking-queries-automatically)
21. [Glossary](#21-glossary)

---

## 1. The mental model

DCQL filters on two levels. Keeping them apart prevents most mistakes.

```
dcql_query
├── credentials[]              LEVEL 1: "What could I accept?"
│   └── Credential Query       one kind of credential in one format
│       ├── format, meta, trusted_authorities     which credentials qualify
│       ├── claims[]                              which claims to disclose
│       │   └── values[]                          which content qualifies
│       └── claim_sets[][]                        alternative claim combinations
│
└── credential_sets[]          LEVEL 2: "Which of these do I need together?"
    ├── options[][]            alternative combinations of Credential Query ids
    └── required               mandatory or optional
```

| Question | Mechanism | Scope |
|---|---|---|
| Which type of credential? | `format`, `meta` | one Credential Query |
| From which issuers? | `trusted_authorities` | one Credential Query |
| Which data do I want? | `claims` | one credential |
| If that data is not there, what else would do? | `claim_sets` | inside **one** credential |
| Only if the data has this content | `values` | one claim |
| Which credentials together, or instead of each other? | `credential_sets` | **across** Credential Queries |
| May the user hold several matching ones? | `multiple` | one Credential Query |

Two sentences to remember:

> **`claim_sets` chooses between claims. `credential_sets` chooses between credentials.**
>
> **Neither can do the other's job.** A `claim_sets` option cannot reach into a second credential, and a `credential_sets` option cannot pick claims.

A third point is easy to miss: **`claims` is also a credential filter.** A wallet that cannot deliver the requested claims of a credential MUST NOT return that credential at all.

### 1.1 The same thing at a counter

Imagine a clerk who may only say one sentence and then has to accept or refuse what is put on the counter.

| The clerk says | In DCQL |
|---|---|
| "I accept an identity card or a passport." | two Credential Queries, one `credential_sets` entry with two options |
| "On the identity card, show me the line 'over 18'. If there is none, show me the date of birth." | `claim_sets` inside the identity card query |
| "I also need your driving licence." | one more query. Without `credential_sets` everything is needed anyway |
| "If you like, show me your customer card too." | a set with `required: false` |
| "Only a customer card of *our* shop is of use." | `values` on the shop id, or `trusted_authorities` |
| "Show me whatever you have." | not possible |

The picture breaks at one point, and that point matters: a clerk sees *why* somebody leaves. A verifier does not. "Has no card", "has the wrong card" and "does not want to" look the same.

### 1.2 Who decides what

| Decision | Verifier | Wallet | User |
|---|---|---|---|
| Which credentials would be acceptable | writes the query | | |
| Which claims are sent | lists the options in order | SHOULD take the first option it can satisfy | agrees or declines |
| Which credential option is used | lists the options, without a ranking | may preselect | typically chooses |
| Whether an optional set is answered | marks it as optional | may offer it | may decline it |
| Whether `values` is followed | asks for it | best effort | can overrule it |
| Whether the answer is good enough | **always checks it itself** | | |

---

## 2. How a wallet evaluates a query

The following pseudocode condenses the selection rules of sections 6.4.1 and 6.4.2.

```text
for each Credential Query Q:
    candidates(Q) = held credentials where
        format matches AND meta matches AND holder binding requirement is met
        (and SHOULD match trusted_authorities)

    for each candidate C:
        if Q has no claims:
            disclose only the mandatory parts of C
        else if Q has no claim_sets:
            every claim in Q.claims must be deliverable, otherwise drop C
        else:
            use the first claim_sets option (SHOULD) whose claims are all deliverable
            if there is none, drop C

    Q is "satisfiable" if at least one candidate is left

    # a claim is "deliverable" if its path selects something in C
    # and, when "values" is present, type and value match

if there is no credential_sets:
    every Q in credentials must be satisfiable, otherwise return nothing
else:
    every set with required != false needs at least one option
    in which ALL ids are satisfiable, otherwise return nothing
    sets with required == false are answered only if possible and the user agrees

the user consents; only what was selected is disclosed
```

Key consequences:

- **All or nothing.** If anything non-optional cannot be delivered, the wallet MUST NOT return any credential. There is no partial success.
- **Disclosure is bounded.** A wallet MUST NOT send selectively disclosable claims that were not selected (**Errata draft:** the exception is claims needed for `transaction_data`).
- **Evaluation is per credential.** `claim_sets` and `values` are resolved against one credential. Claims are never collected from several credentials.
- **No match is not a special response.** The specification lists "no matching credential" and "user declined" under the same error code, `access_denied`. A wallet may also just abort. Do not build logic that depends on telling them apart.

### 2.1 A worked trace

The query is the one from section 12.6: PID, plus student card **or** enrolment, plus optional memberships. The student card must have `valid_for_term = "WS2026"`.

The wallet holds a PID, a student card for `SS2026`, an enrolment certificate and one membership.

**Step 1: every query on its own**

| Query | Candidate | Claims | Satisfiable? |
|---|---|---|---|
| `pid` | PID | all three exist | yes |
| `student_card` | student card | `valid_for_term` is `SS2026`. Wrong value, so the claim counts as missing | **no** |
| `enrolment` | enrolment certificate | both exist | yes |
| `membership` | membership | both exist | yes |

**Step 2: the sets**

| Set | Options | Result |
|---|---|---|
| 1, required | `[pid]` ✓ | `pid` |
| 2, required | `[student_card]` ✗, `[enrolment]` ✓ | `enrolment` |
| 3, optional | `[membership]` ✓ | only if the wallet offers it and the user agrees |

**Possible answers:** `pid` + `enrolment`, or `pid` + `enrolment` + `membership`.

**Now take the enrolment certificate away.** Set 2 has no option left. The answer is nothing at all, although the PID was perfectly fine. The verifier does not even learn that a PID exists.

### 2.2 Three possible endings

| What arrives | What it means |
|---|---|
| a `vp_token` | the wallet claims to have satisfied the query. You still check it (section 13) |
| an error response | most often `access_denied`, which has several possible reasons (section 13.2) |
| nothing | the user closed the app, the wallet cancelled, or the network failed. **Plan a timeout of your own** |

---

## 3. Filtering credentials: the Credential Query

```json
{
  "id": "pid",
  "format": "dc+sd-jwt",
  "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
  "trusted_authorities": [ { "type": "aki", "values": ["s9tIpPmhxdiuNkHMEWNpYim8S8Y"] } ],
  "multiple": false,
  "require_cryptographic_holder_binding": true,
  "claims": [ { "path": ["given_name"] } ]
}
```

| Member | Required | Notes |
|---|---|---|
| `id` | yes | `[A-Za-z0-9_-]+`, unique in the request. It becomes the key in `vp_token` |
| `format` | yes | Exactly one format. HAIP uses `dc+sd-jwt` and `mso_mdoc` |
| `meta` | yes | SD-JWT VC: `vct_values` (array, required). mdoc: `doctype_value` (**one string**, required) |
| `trusted_authorities` | no | `aki`, `etsi_tl` or `openid_federation`. Entries and values are alternatives. Wallets SHOULD honour it. HAIP requires support for `aki` |
| `multiple` | no | Default `false` |
| `require_cryptographic_holder_binding` | no | Default `true` |
| `claims`, `claim_sets` | no | See sections 4 to 6 |

Notes:

- **`vct_values` is an OR list.** A credential matches if its `vct` is listed. What else can match depends on the version of the specification (section 3.1).
- **`trusted_authorities` is a data minimisation aid, not a security control.** The verifier MUST check issuer trust itself.
- **`multiple: true`** means "I accept more than one credential for this query". It does not mean "I need several", and it does not guarantee that you get more than one.
- **Several queries may target the same credential.** This is allowed and useful (section 8.3), with side effects.

### 3.1 Type matching in detail

| Version | A credential matches `vct_values` if … |
|---|---|
| 1.0 Final | its `vct` is listed. The wallet MAY also return types that inherit from a listed type |
| **Errata draft** | one of these is true (RECOMMENDED evaluation): its `vct` is listed, its `aka_vcts` claim contains a listed value, or the wallet knows from other sources that the type counts as a match |

`aka_vcts` ("also known as") is a claim in which the issuer names further types of the credential. It comes from newer drafts of SD-JWT VC. The errata draft itself warns about the third route: verifiers check `vct` and `aka_vcts`, so a credential that matched only by outside knowledge may be rejected by you.

For mdoc, `doctype_value` has to equal the document type. There is no inheritance.

| Credential | `vct_values` | Wallet compares `vct` only | Wallet also uses `aka_vcts` |
|---|---|---|---|
| `urn:eudi:pid:de:1` | `["urn:eudi:pid:de:1"]` | match | match |
| `urn:eudi:pid:de:1`, no `aka_vcts` | `["urn:eudi:pid:1"]` | **no** | **no** |
| `urn:eudi:pid:de:1` with `aka_vcts: ["urn:eudi:pid:1"]` | `["urn:eudi:pid:1"]` | **no** | match |
| the same | `["urn:eudi:pid:1", "urn:eudi:pid:de:1"]` | match | match |

The German PID rulebook does not mention `aka_vcts`. **Observed:** the wallets listed in section 14 compare `vct` exactly.

**Recommendation:** list every concrete type you accept. Do not rely on a generic parent type.

Two smaller traps:

- **The value is the type identifier, not the address of its metadata.** `vct_values` must contain the string that stands in the credential's `vct`. Filling in the URL where the type metadata is published is a [bug that has happened in practice](https://github.com/SUNET/vc/pull/307).
- **`"meta": {}` is not a wildcard.** The general rule says that an empty object sets no constraints, but the format sections make `vct_values` and `doctype_value` REQUIRED. Always fill it.

### 3.2 `trusted_authorities` in practice

| `type` | The value is | Watch out for |
|---|---|---|
| `aki` | the key identifier of an authority key identifier in the credential's certificate chain, base64url | not the certificate fingerprint, not hexadecimal with colons |
| `etsi_tl` | the identifier of a trusted list | the wallet may have to resolve lists |
| `openid_federation` | an entity identifier, usually of a trust anchor | needs a federation |

- All entries and all their values are alternatives (OR).
- When the issuer changes its CA, the `aki` value changes. Plan for a phase in which you list both.
- A very narrow issuer filter tells you something even without data: whoever can answer has a credential from exactly this authority.
- **Observed:** the source code of the German wallet apps contains no evaluation of `trusted_authorities` (section 14). Your own trust check is not just mandatory on paper, it may be the only one.

### 3.3 Holder binding

`require_cryptographic_holder_binding` defaults to `true`. An SD-JWT VC without a `cnf` claim can then not be returned at all.

Setting it to `false` is meant for credentials such as tickets or diplomas. Then:

- you accept that the credential may have been copied or replayed,
- the request MUST carry a fresh, random `state` with at least 128 bits, because no `nonce` comes back. (This does not apply to the Digital Credentials API, which binds the response in another way),
- `transaction_data` is not possible with that credential.

For the PID, never set it to `false`. The German verifier guidelines (V-10) demand a bound key and allow no fallback.

### 3.4 `multiple` in practice

- Each returned credential satisfies the query **on its own**. Two entries of the same array may therefore have used different `claim_sets` options and contain different claims.
- There is no minimum, no maximum and no way to demand "all of them".
- With `multiple: false` and several matching credentials, exactly one is returned. **Not defined:** who chooses. **Observed:** some wallets take the first match without asking.
- **Not defined:** whether two copies from one batch issuance count as two credentials. Remove duplicates by content.

---

## 4. Selecting claims: `claims` and paths

### 4.1 The three cases

| `claims` | `claim_sets` | What is requested |
|---|---|---|
| absent | absent | **No** selectively disclosable claims, only what is mandatory. (For a format without selective disclosure this means the full credential) |
| present | absent | **All** listed claims |
| present | present | **One** of the listed combinations |
| absent | present | Invalid (MUST NOT) |

> **Absent `claims` does not mean "give me everything".** With an SD-JWT PID you receive the always-visible part (for example `vct`, `cnf`, validity) and no name, no birth date. To get everything, list everything.

There is no wildcard for "all claims". There is also **no optional flag on a claim**. See section 5.3 for how to express "nice to have".

### 4.2 Claims path pointers

A `path` is a non-empty array of strings, `null` and non-negative integers.

**SD-JWT VC (JSON)**

| Path | Selects |
|---|---|
| `["given_name"]` | a top-level claim |
| `["address", "locality"]` | a nested property |
| `["age_equal_or_over", "18"]` | the key `"18"` inside an object. It is a **string**, not the number 18 |
| `["nationalities"]` | the whole array |
| `["nationalities", null]` | every element of the array |
| `["nationalities", 0]` | the first element |

A string applied to a non-object, or `null`/an index applied to a non-array, is a processing error. An empty result is an error too. In both cases the claim cannot be delivered.

**ISO mdoc**

A path has **exactly two strings**: namespace and data element identifier. There is no `null`, no index and no nesting.

```json
{ "path": ["eu.europa.ec.eudi.pid.1", "given_name"] }
```

mdoc claims queries may additionally carry `intent_to_retain` (boolean).

### 4.3 The same data has different names in the two formats

| Meaning | SD-JWT VC path | mdoc path (`…pid.1` / `…pid.de.1`) |
|---|---|---|
| Birth date | `["birthdate"]` | `["eu.europa.ec.eudi.pid.1","birth_date"]` |
| Age over 18 | `["age_equal_or_over","18"]` | `["eu.europa.ec.eudi.pid.de.1","age_over_18"]` |
| Nationality | `["nationalities"]` | `["eu.europa.ec.eudi.pid.1","nationality"]` |
| City | `["address","locality"]` | `["eu.europa.ec.eudi.pid.1","resident_city"]` |
| Street | `["address","street_address"]` | `["eu.europa.ec.eudi.pid.1","resident_street"]` |
| Birth name | `["birth_name"]` | `["eu.europa.ec.eudi.pid.de.1","birth_name"]` |

The German extensions live in their own mdoc namespace. A frequent error is asking for `age_over_18` or `birth_name` in `eu.europa.ec.eudi.pid.1`.

### 4.4 Special case: substitute data elements in mdoc

**Errata draft:** 1.0 Final does not contain this rule. By its text, a missing data element is simply an error. The editor's drafts say that wallets SHOULD apply such a rule if the document type has one.

A document type may allow a wallet to return a different data element than the one requested. The known case is the **mDL** (ISO 18013-5 section 7.2.5): if the requested `age_over_NN` is missing, another `age_over_NN` element may be returned.

- The substitute counts as the requested claim for `claims`, `claim_sets` and `values`.
- The response carries the substitute **under its own identifier**.
- Verifiers SHOULD be prepared to see an identifier they did not ask for.

Do not assume this rule exists for other document types, such as the PID. Do not assume either that a wallet applies it: in the source code that was read, nothing like it was found for OpenID4VP requests (section 14).

### 4.5 Worked path examples

The credential is Erika Mustermann's SD-JWT PID from the rulebook:

```json
{
  "given_name": "ERIKA",
  "nationalities": ["DE"],
  "place_of_birth": { "locality": "BERLIN" },
  "address": { "country": "DE", "locality": "KÖLN", "postal_code": "51147" },
  "age_equal_or_over": { "18": true, "65": false },
  "title": ""
}
```

| Path | Result | Why |
|---|---|---|
| `["address"]` | the whole object | a parent selects everything below it |
| `["address", "postal_code"]` | `"51147"` | |
| `["address", null]` | error | `null` works on arrays only |
| `["nationalities"]` | `["DE"]` | the array itself |
| `["nationalities", null]` | `"DE"` | every element |
| `["nationalities", 1]` | error | there is no second element, so the selection is empty |
| `["nationalities", "DE"]` | error | a string is a key, not a search |
| `["age_equal_or_over", "18"]` | `true` | |
| `["age_equal_or_over", 18]` | error | a number is an array position |
| `["age_equal_or_over.18"]` | error | dots are not separators. The rulebook writes `age_equal_or_over.18`, the path does not |
| `["age_equal_or_over", "65"]` | `false` | `false` is a value. The claim exists |
| `["title"]` | `""` | empty is not absent |
| `["academic_title"]` | error | the claim does not exist under this name |

"Error" always has the same effect: the claim cannot be delivered.

### 4.6 Nested data: what you ask for and what you see

**A nested claim can bring its surroundings along.** To show a claim inside a selectively disclosable object, the wallet must also disclose the parent. Whatever the issuer placed in that parent without a disclosure of its own comes with it (**Errata draft**, following the SD-JWT rules). Asking for `["address", "locality"]` can therefore return more of the address, depending on how the issuer built the credential. Ignore the surplus.

**Observed:** the EU reference library for Android goes the other way. It treats such a credential as not matching if disclosing the claim would also reveal unrequested ones.

**An array position is a position in the wallet, not in your result.** Suppose a credential contains `["DE", "FR"]` and you ask for `["nationalities", 1]`. After SD-JWT processing, undisclosed elements are removed. You see `["FR"]`, and it stands at position **0**. Applying your own request path to the processed result fails.

**Recommendation:** ask for the whole array or use `null`. Use a position only if its meaning is documented.

**Decoys are not data.** The PID rulebook allows decoy digests in arrays. They disappear during processing. Never draw conclusions from the number of digests.

### 4.7 The same claim twice in one query

1.0 Final says that verifiers MUST NOT point to the same claim more than once in a query, and that wallets SHOULD ignore such duplicates. The **Errata draft** removes this rule without a replacement.

This affects a construction that looks natural, namely one claim with `values` and the same path again without:

```json
"claims": [
  { "id": "nat_de",  "path": ["nationalities", null], "values": ["DE"] },
  { "id": "nat_any", "path": ["nationalities", null] }
]
```

**Recommendation:** avoid it. Use two Credential Queries instead (section 12.7).

---

## 5. Claim alternatives: `claim_sets`

### 5.1 Syntax and rules

```json
{
  "claims": [
    { "id": "over18",    "path": ["age_equal_or_over", "18"] },
    { "id": "birthdate", "path": ["birthdate"] }
  ],
  "claim_sets": [
    ["over18"],
    ["birthdate"]
  ]
}
```

- Every claim MUST have an `id` as soon as `claim_sets` is present. Ids are unique within that `claims` array.
- The outer array is **OR**, each inner array is **AND**.
- **Order is preference.** The first option is the most wanted one. The wallet SHOULD return the first option it can satisfy.
- A wallet MAY deviate from your order, for example for usability reasons or if your order does not minimise disclosure. **Your backend must accept every option you listed.**
- `claim_sets` is **not** a menu for the user. Do not expect a selection screen.
- Verifiers SHOULD put the option that discloses least first.
- A claim that appears in `claims` but in no option is never requested.
- If no option can be satisfied, the wallet MUST NOT return any claims, and therefore not the credential.

### 5.2 The response does not say which option was used

There is no field naming the chosen option. Work it out from the disclosed claims: walk your `claim_sets` in order and take the first option whose claims are all present.

### 5.3 Patterns

**Fallback (preferred form, then a substitute)**

```json
"claim_sets": [ ["over18"], ["birthdate"] ]
```

**"Core plus nice to have"**

```json
"claim_sets": [ ["given", "family", "title"], ["given", "family"] ]
```

The wallet SHOULD use the first option if the credential has a title claim. (For the German PID, read section 15.4 first: an unpopulated title can be an empty string and therefore still "exists".) The user cannot say "give the name but not the title". For a user choice, see section 8.3.

This ordering puts **more** data first, which runs against the least-disclosure advice. Use it only if you really need the extra claim whenever it exists.

**Two independent nice-to-have claims** need all four combinations, ordered by preference:

```json
"claim_sets": [
  ["name", "title", "alias"],
  ["name", "title"],
  ["name", "alias"],
  ["name"]
]
```

With *n* independent optional claims you need up to 2ⁿ options. **Recommendation:** beyond two, reconsider what you really need.

**"At least one of these"**

```json
"claim_sets": [ ["name", "postal_code"], ["name", "locality"] ]
```

You get the first one available, not every one the credential has.

**"Either this single value or these several together"** (example from the specification)

```json
"claim_sets": [ ["family_name", "locality", "region", "dob"], ["family_name", "postal_code", "dob"] ]
```

### 5.4 When `claim_sets` does not help

- Alternatives live in **different credentials** (PID or driving licence): use `credential_sets`.
- Alternatives are **different formats** (SD-JWT or mdoc): use two Credential Queries and `credential_sets`. A query has one format.
- You want **everything that happens to exist**: `claim_sets` returns one combination, not "as much as possible".

### 5.5 Dead options

An option that contains everything an earlier option contains is never reached. Whenever it could be satisfied, the earlier one already was.

| `claim_sets` | Problem |
|---|---|
| `[["name"], ["name", "title"]]` | the second option is dead. You will never see a title |
| `[["name", "title"], ["name"]]` | fine: first more, then less |
| `[["over18"], ["birthdate"]]` | fine: neither contains the other |
| `[["zip"], ["city"], ["zip", "city"]]` | the third option is dead |

The rule is easy to test automatically: option *j* is dead if some option *i* before it is a subset of *j*. (A wallet MAY deviate from the order, so a dead option can still turn up. Do not rely on that.)

### 5.6 Trust the JSON, not the prose around it

The specification has an example that asks for a postal code "or, if that is not available", for locality and region. The JSON that belongs to it lists locality and region **first**. A wallet that follows the order returns locality and region whenever they exist.

The lesson applies to your own documentation as well: write the preference down once, and test it.

---

## 6. Filtering by content: `values`

### 6.1 Semantics

```json
{ "path": ["address", "postal_code"], "values": ["50667", "50668"] }
```

- `values` is a non-empty array of **strings, integers or booleans**.
- The wallet SHOULD return the claim only if **type and value** match **exactly** at least one element.
- A claim that does not match is treated **as if it did not exist**.

The last point explains everything else:

| Where the claim is used | Effect of a mismatch |
|---|---|
| `claims` without `claim_sets` | the credential is not returned |
| one `claim_sets` option | the wallet moves to the next option |
| all `claim_sets` options | the credential is not returned |
| only queries of one `credential_sets` option | the wallet needs another option |
| only queries of an optional set | the optional part is left out |

### 6.2 Combining values

| Logic | Expression |
|---|---|
| A = x **OR** A = y | `"values": ["x", "y"]` |
| A = x **AND** B = y | two claims with `values` in the same option (or no `claim_sets`) |
| A = x **OR** B = y | `claim_sets: [["a"], ["b"]]`, each claim with its own `values` |
| NOT, ranges, `>=`, prefixes, wildcards, regular expressions, ignoring case | **not possible** |

### 6.3 Type rules

| Claim in the credential | `values` | Match? |
|---|---|---|
| `true` | `[true]` | yes |
| `true` | `["true"]` | **no** (string is not boolean) |
| `18` | `["18"]` | **no** |
| `"Erika"` | `["ERIKA"]` | **no** (exact match, case matters. German PID strings are upper case, the mDL rulebook examples are mixed case, see section 15) |
| `"1964-08-12"` | `["1964-08-12"]` | yes, but only the exact day. No date comparison |
| `["DE","AT"]` with path `["nationalities"]` | `["DE"]` | **no** (the selected element is an array) |
| `["DE","AT"]` with path `["nationalities", null]` | `["DE"]` | yes (see note) |

**Not defined:** if a path with `null` selects several elements, the specification asks for a match on "the claim" without saying whether one matching element is enough, or which elements are then disclosed. Treat the array result as unfiltered and check it yourself. Section 6.9 describes what existing libraries do.

**mdoc:** CBOR values are converted to JSON (RFC 8949 section 6.1) before matching. Where that conversion is not clearly defined, the behaviour is out of scope. Test dates and binary data. Because an mdoc path cannot reach into an array or map, value matching on `nationality` (an array) or `place_of_birth` (a map) should, by a strict reading, never match.

### 6.4 `values` is not a security check

Value matching is best effort. It can be impossible, for example when the wallet cannot read the value before consent. Wallet and user decide whether to follow it.

**Verifiers MUST NOT rely on `values` for security.** Always re-check type and value of the disclosed claim.

### 6.5 `values` and privacy

- A response to a value-matched request **reveals the value**: you learn that it is one of your list.
- Wallets are required to take precautions against probing, so that a verifier cannot tell "value did not match" from "user said no". You therefore **cannot count on `values` to learn that something is false**.
- Do not use narrow `values` lists to guess data. That is exactly the behaviour wallets are told to defend against.

### 6.6 The fallback leak: `values` + `claim_sets`

This combination looks sensible and does the opposite of data minimisation:

```json
{
  "claims": [
    { "id": "over18",    "path": ["age_equal_or_over", "18"], "values": [true] },
    { "id": "birthdate", "path": ["birthdate"] }
  ],
  "claim_sets": [ ["over18"], ["birthdate"] ]
}
```

For a person **under 18**, `over18` is `false`, so it counts as non-existent. The wallet moves on to the next option and discloses the **full birth date of a minor**, a person you were going to reject anyway.

**Recommendation:** never give a preferred option a `values` constraint if a later option discloses more about the same fact. Either

- drop `values` and evaluate the boolean yourself (the fallback then applies only when the claim is really missing), or
- keep `values` and drop the fallback.

### 6.7 To filter a credential, constrain every option

`values` belongs to a claim, not to the Credential Query. It only applies when that claim is part of the option being tried.

```json
"claims": [
  { "id": "src",    "path": ["source_document_type"], "values": ["ID"] },
  { "id": "over18", "path": ["age_equal_or_over", "18"] },
  { "id": "bd",   "path": ["birthdate"] }
],
"claim_sets": [ ["src", "over18"], ["src", "bd"] ]
```

If `src` were missing from the second option, a PID derived from any other document type would still be accepted through that option. Note also that **you cannot filter on a claim without receiving it**: the filter claim is requested and disclosed like any other.

### 6.8 When to use `values`

| Good use | Why |
|---|---|
| Picking the right instance among several credentials of one type (tenant id, account number, membership programme) | saves the user a wrong choice |
| Avoiding disclosure that would be useless anyway (only postal codes you serve) | the user is not asked to share for nothing |
| Branching between alternatives that need different data (section 12.7) | the wallet can skip a branch that does not apply |

| Poor use | Better |
|---|---|
| Enforcing a business rule | check the disclosed value in the backend |
| Telling the user *why* they were rejected | request the claim without `values`, then explain |
| Issuer restriction | `trusted_authorities` first. `values` on `iss` is possible but less reliable |
| Credential type restriction | `vct_values` or `doctype_value` |
| Guessing or probing data | not at all |

### 6.9 `null` paths and `values` in practice

Section 6.3 calls the combination not defined. **Observed:** the wallet libraries that were read (section 14) all treat **one matching element as enough**. The path still selects every element, so expect to receive the whole array and look for your value in it.

### 6.10 Strings that look equal and are not

| Pitfall | Example | Remedy |
|---|---|---|
| Case | `"Köln"` and `"KÖLN"` | use the spelling of the issuer. PID: upper case |
| Transliteration | `"KOELN"` and `"KÖLN"` | the PID keeps umlauts |
| Unicode form | `Ö` as one character, or as `O` plus a combining mark | send the composed form (NFC). The specification says nothing about normalisation |
| Number or text | `50667` and `"50667"` | postal codes are strings |
| Date format | `"12.08.1964"` and `"1964-08-12"` | ISO 8601, exact day only |
| Empty | `""` | you can match `[""]`, but you cannot say "not empty" |

**mdoc dates:** the conversion advice (RFC 8949 section 6.1) ignores the tag and keeps its content, so a tagged `full-date` becomes the text `"1964-08-12"`. This is advice, not a requirement. Test it.

---

## 7. Credential combinations: `credential_sets`

### 7.1 Syntax and rules

```json
"credential_sets": [
  { "options": [ ["pid_sdjwt"], ["pid_mdoc"] ] },
  { "options": [ ["loyalty"] ], "required": false }
]
```

| Element | Meaning |
|---|---|
| each entry of `credential_sets` | one need of the verifier. All required entries are combined with **AND** |
| `options` | alternatives: **OR** |
| ids inside one option | all together: **AND** |
| `required` | default **`true`** |

- **Without `credential_sets`, every Credential Query is mandatory.**
- **With `credential_sets`, a query that no set references is not requested.**
- `options` is always an **array of arrays**, also for a single credential: `[["pid"]]`.
- There is no `purpose` member in OpenID4VP 1.0 Final. It existed in drafts and is now ignored like any unknown member. Say why you ask through your registration data and your own user interface.

### 7.2 The order of `options` is not a preference

For `claim_sets` the specification states that the order expresses the verifier's preference. **It makes no such statement for `credential_sets.options`.** The wallet is typically expected to let the user choose when several options can be satisfied.

**Recommendation:** list your favourite first, as many wallets will probably show it first, but treat every option as equally acceptable. **Observed:** the German wallet apps take the first option they can satisfy, without asking. If one option is not acceptable when another is available, DCQL cannot express that.

### 7.3 Optional sets

- The wallet may answer them, and the user may decline them.
- A missing optional credential produces **no key** in `vp_token`.
- An option is only complete with all its ids. Half an option does not satisfy a set.
- **Recommendation:** have at least one required set. A `vp_token` MUST NOT be empty (stated explicitly in the **Errata draft**), so a request consisting only of optional sets ends in an error response when the user declines everything.

### 7.4 Patterns

| Need | `credential_sets` |
|---|---|
| A or B | `[{"options": [["a"], ["b"]]}]` |
| A and B | omit `credential_sets`, or `[{"options": [["a","b"]]}]` |
| A, or else B together with C | `[{"options": [["a"], ["b","c"]]}]` |
| (A or B) and (C or D) | `[{"options": [["a"],["b"]]}, {"options": [["c"],["d"]]}]` |
| A, plus C if the user likes | `[{"options": [["a"]]}, {"options": [["c"]], "required": false}]` |
| Any subset of C and D, optional | two separate optional sets |
| C and D only as a pair, optional | `{"options": [["c","d"]], "required": false}` |

Note the difference between the two "(A or B) and (C or D)" styles: two sets let the choices be **independent**. One set with `[["a","c"], ["b","d"]]` forces them to **match up**.

### 7.5 Sets that overlap

A query id may appear in several options and in several sets. The specification does not forbid it. In the response each id appears **once**.

```json
"credential_sets": [
  { "options": [["a"], ["b"]] },
  { "options": [["a"], ["c"]] }
]
```

Here `a` alone satisfies both sets. So does `b` with `c`. `a` with `c` is a valid answer too, although `c` was not necessary. **Not defined:** whether the wallet has to prefer the smallest combination.

- **There is no "exactly one".** An option says what is sufficient, not what is forbidden in addition. Decide what your backend does if both alternatives arrive.
- **`[["a"], ["a","b"]]` does not mean "preferably with b".** `a` is sufficient, and options have no ranking. For "a, and b if possible", use an optional set.
- **Two sets cannot refer to each other.** "C only if B was chosen" has to be written into one set: `[["a"], ["b","c"]]`.

---

## 8. How `claim_sets` and `credential_sets` interact

### 8.1 Order of effect

1. `claim_sets` and `values` are resolved **inside** each Credential Query, against one credential.
2. The result is binary: the query is satisfiable, or it is not.
3. `credential_sets` then combines satisfiable queries.

So a failing `claim_sets` (or `values`) does not abort the request by itself. It removes one query, and `credential_sets` may still have another option.

```
claim_sets fails for query A
        ↓
query A is unsatisfiable
        ↓
is A needed?  no credential_sets      → whole request fails
              other option without A  → that option is used
              only in an optional set → set is skipped
              no other option         → whole request fails
```

### 8.2 `claim_sets` preference does not cross queries

```json
"credentials": [
  { "id": "pid", "claims": "…", "claim_sets": [["over18"], ["birthdate"]] },
  { "id": "mdl", "claims": "age_over_18" }
],
"credential_sets": [ { "options": [ ["pid"], ["mdl"] ] } ]
```

Suppose the PID has only the birth date and the mDL has `age_over_18`. You might hope the wallet prefers the mDL because it reveals less. Nothing requires that: `pid` is satisfiable through its second option, so both credential options are valid.

`claim_sets` ranks claim combinations of **one** query. It does not rank credentials.

**If you must not receive the birth date whenever another source can prove the age**, remove the fallback from the PID query. You then lose PIDs that only have a birth date. DCQL has no "global preference".

**Not defined:** if several held credentials match the same query and only some of them satisfy the preferred option, the specification does not say whether the wallet must prefer those.

### 8.3 Optional data: three techniques

**Variant A: `claim_sets`**

```json
"claim_sets": [ ["name", "address"], ["name"] ]
```

**Variant B: a second query for the same credential type plus an optional set**

```json
"credentials": [
  { "id": "pid_name",    "…": "…", "claims": "name" },
  { "id": "pid_address", "…": "…", "claims": "address" }
],
"credential_sets": [
  { "options": [["pid_name"]] },
  { "options": [["pid_address"]], "required": false }
]
```

(Complete version in section 12.4.)

| | Variant A: `claim_sets` | Variant B: optional set |
|---|---|---|
| Who decides | wallet (takes the first satisfiable option) | **user** (may decline) |
| Address is sent when | the credential has it | the credential has it **and** the user agrees |
| Response | one presentation | one or two presentations |
| Same credential guaranteed | yes | **no**. The wallet may use two different PIDs or batch instances |
| Verifier effort | low | must link and compare the two |
| Registration / consent screen | simpler | two entries |

**Recommendation:** use variant A when the extra data is merely convenient and uncontroversial. Use variant B when it must be the user's free choice (typical for marketing data), and then request something in both queries that lets you check they belong to the same person, for example the name. Repeating it tells the verifier nothing new.

**Observed:** the German wallet apps currently do not show optional sets to the user (section 14). With them, variant B behaves as if the optional part had not been requested.

**Variant C: ask first, then request**

Put the question on your own page ("Fill in my address from the wallet too?") and send the query that fits the answer: name only, or name and address as plain `claims`.

- It works with every wallet, because it needs neither `claim_sets` nor `credential_sets`.
- The user decides, and knows why you ask.
- The answer is one presentation, so nothing has to be linked.
- The price is one more question on your page, and two queries to maintain.

**Recommendation:** variant C is the most robust way to a real choice. Prefer it to variant B as long as you depend on wallets that ignore optional sets.

### 8.4 The general shape: `credential_sets` over queries with `claim_sets`

A common real-world structure:

- one query per format or credential type, each with its **own** `claims` and `claim_sets`,
- one required set listing those queries as alternatives,
- further sets for additional or optional credentials.

Claim ids are local, so both queries can use the id `over18` although the paths differ. Section 12.3 shows this.

---

## 9. Which mechanism to use, and when not to

```
Is the alternative inside the same credential (same format, same type)?
├── yes ─ different claims would do          → claim_sets
│         same claim, several allowed values → values [..]
└── no ── different format                   → two queries + credential_sets
          different type, same claim paths   → one query, several vct_values
          different type, different paths    → two queries + credential_sets

Do you need several credentials together?    → several queries (no credential_sets needed)
Is one of them optional?                     → credential_sets with required: false
Several of the same kind (all memberships)?  → multiple: true
```

| Mechanism | Use it for | Do **not** use it for |
|---|---|---|
| `claims` alone | everything listed is needed | claims some users will not have |
| `claim_sets` | fallbacks, "least disclosure first", tolerating missing claims | user choice, alternatives across credentials or formats, a single option without a reason |
| `values` | picking among credentials, avoiding pointless disclosure | security, comparisons, probing, together with a more revealing fallback |
| `credential_sets` | OR between queries, AND bundles, optional credentials | claim alternatives inside one credential, preference ranking, restating "all are required" |
| `multiple` | "all my matching credentials are welcome" | "I need two different credentials" (use two queries with *distinguishing* filters, see M10 in section 11.4) |
| `vct_values` list | equivalent types with identical claim names | types whose claims differ |
| `trusted_authorities` | narrowing issuers | replacing your own trust check |

### 9.1 From a requirement to DCQL

| The requirement says | Write | Section |
|---|---|---|
| "We need name and birth date" | `claims` with these three claims (given name and family name are separate) | 4 |
| "We need proof of being 18" | only the age flag. No `values`, check it yourself | 12.8 |
| "The age flag, or the birth date if there is none" | `claim_sets: [["over18"], ["birthdate"]]` | 12.1 |
| "SD-JWT or mdoc, we do not care" | two queries, one set with two options | 12.2 |
| "PID or driving licence" | two queries, one set with two options | 7.4 |
| "PID **and** driving licence" | two queries, no `credential_sets` | 12.9 |
| "Any two of these three proofs" | one set with the three pairs as options | 12.14 |
| "The title, if the person has one" | `claim_sets`, longer option first. Treat `""` as missing | 5.3 |
| "The address, if the person wants to give it" | ask on your page, then send the matching query | 8.3 |
| "The customer card, if the person likes" | an optional set | 7.3 |
| "All customer cards" | `multiple: true` | 3.4 |
| "Two different customer cards" | not possible without a distinguishing mark | 18 |
| "Only the ticket for tonight" | `values` on the event id | 12.12 |
| "Only people from Cologne" | `values` on the postal code, or better a check in the backend with a clear message | 12.11 |
| "Not from country X" | request the claim, check in the backend | 6.2 |
| "Only credentials from recognised issuers" | `trusted_authorities` **and** your own check | 12.15 |
| "Between 18 and 25" | the birth date. Two flags prove only lower limits | 18 |
| "Recognise a returning customer" | a credential of your own with a stable id. The PID has none | 12.16 |
| "As much data as possible" | not possible, and not permitted by data minimisation | 4.1 |

---

## 10. Overlaps and recommendations

Several constructs can express similar things. They are not equivalent.

### 10.1 `vct_values` list or separate queries?

```json
"meta": { "vct_values": ["https://example.com/vct/student", "https://example.com/vct/pupil"] }
```

versus two queries joined by `credential_sets`.

**Recommendation:** use one query with a list if both types share claim paths and you treat them alike. Use separate queries if paths or `claim_sets` differ, or if you want to see from the `vp_token` key which type was chosen. For mdoc there is no choice: `doctype_value` is a single string.

### 10.2 `claim_sets` or two queries with `credential_sets`?

Both can express "`over18`, otherwise `birthdate`" for one credential type.

**Recommendation:** `claim_sets`. It is shorter, keeps the preference order, and produces one presentation. With two queries the order is lost (section 7.2) and the user may be offered the more revealing variant as an equal choice.

### 10.3 `values: ["a","b"]` or one query per value?

**Recommendation:** one `values` list. Split only if different values require different further claims (section 12.7).

### 10.4 `multiple: true` or several queries?

`multiple` returns a variable number of credentials of **one** kind under one id. Several queries return **specific, distinguishable** things. With `multiple: true`, each credential has to satisfy the query on its own.

### 10.5 `required` sets or no `credential_sets` at all?

```json
"credential_sets": [ { "options": [["a"]] }, { "options": [["b"]] } ]
```

means the same as omitting `credential_sets`. **Recommendation:** omit it. Add it only when there is an alternative or something optional.

### 10.6 Overlapping queries

Two queries that match the same credential (for example `pid_name` and `pid_address`) are legal. Be aware that one presentation may then contain claims selected by the other query, the user may see the same card twice, and two instances may be used. Do not treat the split as a way to separate data.

### 10.7 One request with fallbacks or two requests?

A fallback inside one request is answered before you have seen anything. Sometimes it is better to ask again.

| | One request with `claim_sets` | Two requests one after the other |
|---|---|---|
| User effort | one consent | two, but only if the second is needed |
| Data sent | the fallback claim whenever the wallet thinks it is needed | the additional claim only after **you** decided that it is needed |
| Can react to a value such as `false` | no | yes |
| Fits | "the claim may be missing" | "the claim may say no" |

**Recommendation:** use a fallback for *missing* data and a second request for *unfavourable* data. Section 12.18 shows an example.

---

## 11. Pitfalls and misconceptions

### 11.1 Structure

| # | Mistake | Consequence | Correct |
|---|---|---|---|
| 1 | `"credential_sets": [["pid"]]` | invalid: each entry must be an object | `[{"options": [["pid"]]}]` |
| 2 | `"options": ["pid"]` | invalid: each option must be an array | `"options": [["pid"]]` |
| 3 | `"options": [["a","b"]]` for "a or b" | requires **both** | `[["a"],["b"]]` |
| 4 | `"claim_sets": ["a","b"]` | invalid | `[["a"],["b"]]` |
| 5 | `claim_sets` contains claim **names** or paths | invalid reference | use claim `id`s |
| 6 | `claim_sets` without `id` on claims | invalid | give every claim an `id` |
| 7 | `claims: []`, `values: []`, `claim_sets: []` | invalid: arrays must be non-empty | omit the member |
| 8 | `claim_set`, `vct_value`, `optional`, `purpose` | **silently ignored**, the query means something else than you think | check spelling, validate your requests |
| 9 | `"vct_values"` as string, `"doctype_value"` as array | invalid | array for `vct_values`, string for `doctype_value` |

Pitfall 8 is the most dangerous one. Implementations MUST ignore unknown members, so a typo does not necessarily cause an error. A misspelled `claim_sets` turns your alternatives into "all claims required".

### 11.2 Semantics

| # | Misconception | Reality |
|---|---|---|
| 10 | "No `claims` means all claims" | It means no selectively disclosable claims |
| 11 | "Claims are optional by default" | Every listed claim is required (without `claim_sets`) |
| 12 | "One missing claim is just left out" | The whole credential is withheld |
| 13 | "One missing credential is just left out" | Without `credential_sets` the whole request fails |
| 14 | "`claim_sets` lets the user choose" | It is the verifier's preference list, not a user menu |
| 15 | "The first `credential_sets` option wins" | No preference is defined there |
| 16 | "`claim_sets` can fall back to another credential" | It cannot leave its Credential Query |
| 17 | "`required: false` makes a claim optional" | `required` exists only on credential sets |
| 18 | "`values` guarantees the value" | Best effort only, re-check |
| 19 | "`values: [false]` lets me detect minors" | A silent wallet looks the same as a refusal |
| 20 | "`values` filters without disclosure" | The claim is requested and disclosed |
| 21 | "`values` on one claim filters the credential" | Only in options that contain that claim |
| 22 | "`multiple: true` requests two credentials" | It only allows several |
| 23 | "`vp_token` contains one string per id" | Each value is an **array**, even with `multiple: false` |
| 24 | "I receive exactly the claims I asked for" | You may receive non-selectively-disclosable claims, claims from another query on the same credential, or an mdoc substitute element |
| 25 | "Both credentials belong to the same person" | Not guaranteed by two valid signatures (section 13) |
| 26 | "Two queries give me two different credentials" | The same credential may answer both |
| 27 | "`vct_values: ["a","b"]` means the credential has both types" | One of them is enough |
| 28 | "An empty string triggers the fallback" | `""` is an existing claim (section 15.4) |
| 29 | "`age_over_18 = false` proves a minor" | It proves only that the flag was not true at issuance |
| 30 | "`trusted_authorities` replaces my trust check" | It is a filter hint, and some wallets ignore it |
| 31 | "The array index of my request is the index in my result" | Undisclosed elements disappear, positions shift (section 4.6) |
| 32 | "The PID tells me that this is the same customer as last time" | It contains no unique, stable identifier (section 12.16) |
| 33 | "A wallet always answers" | It may simply stop. Use a timeout |
| 34 | "`access_denied` means the user said no" | It also covers "no matching credential" and "authentication failed" |
| 35 | "A longer option after a shorter one is a bonus" | It is dead (section 5.5) |

### 11.3 Design

- **Asking for claims the credential type does not have.** The German PID has no `portrait`, `document_number`, `resident_address` or `email_address`. Requesting one of them without a fallback makes the whole credential undeliverable.
- **Requesting age thresholds that do not exist.** The PID rulebook lists 12, 13, 14, 16, 18, 21 and 65 (the developer guide omits 13). The German mDL only has 14, 16, 18 and 21.
- **Requiring claims that not every credential has.** Address or title claims may be missing (or empty, see section 15.4), and the national driving categories of the mDL are omitted for most holders. Required, a missing claim excludes those users. Put it behind `claim_sets` or an optional set.
- **Alternatives your backend cannot process.** Every option must be implemented and tested, not only the first.
- **Too many alternatives.** They are hard to test, to register and to explain to users.

### 11.4 Misconceptions, before and after

Each case shows what was written, how a wallet reads it, and the correct form.

#### M1 "PID or driving licence"

<!-- counterexample:M1 -->
```json
{ "options": [["pid", "mdl"]] }
```

- **The wallet reads:** "PID **and** driving licence, both together."
- **Effect:** everyone who has only one of them gets nothing.
- **Correct:** `{ "options": [["pid"], ["mdl"]] }`. Commas inside the inner brackets mean AND, commas between the brackets mean OR.

#### M2 "I list both formats, the wallet will pick one"

<!-- counterexample:M2 -->
```json
{
  "credentials": [
    { "id": "pid_sdjwt", "format": "dc+sd-jwt", "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [ { "path": ["family_name"] } ] },
    { "id": "pid_mdoc", "format": "mso_mdoc", "meta": { "doctype_value": "eu.europa.ec.eudi.pid.1" },
      "claims": [ { "path": ["eu.europa.ec.eudi.pid.1", "family_name"] } ] }
  ]
}
```

- **The wallet reads:** "Give me the PID twice, once in each format."
- **Effect:** it works on your test device, which has both. It fails for a user who has one, and it asks everyone else for twice as much as needed.
- **Correct:** add `"credential_sets": [ { "options": [["pid_sdjwt"], ["pid_mdoc"]] } ]` (section 12.2).

#### M3 One missing letter

<!-- counterexample:M3 -->
```json
{
  "id": "pid", "format": "dc+sd-jwt", "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
  "claims": [
    { "id": "over18", "path": ["age_equal_or_over", "18"] },
    { "id": "birthdate", "path": ["birthdate"] }
  ],
  "claim_set": [["over18"], ["birthdate"]]
}
```

- **The wallet reads:** "Age flag **and** birth date." The unknown member `claim_set` is ignored without an error.
- **Effect:** you collect the birth date of every user. Nothing in the logs looks wrong.
- **Correct:** `claim_sets`. Check your queries with a strict validator that rejects unknown members (section 20), because wallets are not allowed to.

#### M4 "Without `claims` I get everything"

<!-- counterexample:M4 -->
```json
{ "id": "pid", "format": "dc+sd-jwt", "meta": { "vct_values": ["urn:eudi:pid:de:1"] } }
```

- **The wallet reads:** "Prove that you have a PID, and tell me nothing."
- **Effect:** a valid presentation without a name. This is useful if possession is the whole question, for example with a membership card.
- **Correct:** list the claims you need.

#### M5 "`required: false` makes the claim optional"

<!-- counterexample:M5 -->
```json
"claims": [
  { "path": ["family_name"] },
  { "path": ["birth_name"], "required": false }
]
```

- **The wallet reads:** "Family name and birth name." The member `required` does not exist on claims and is ignored.
- **Effect:** a credential without `birth_name` is not returned at all.
- **Correct:** `claim_sets: [["family", "birth"], ["family"]]`, with an `id` on both claims.

#### M6 "The wallet will notice that the other card is more economical"

<!-- counterexample:M6 -->
```json
"claim_sets": [["pid_over18"], ["mdl_over18"], ["pid_birthdate"]]
```

- **The intention:** first the flag from the PID, then the flag from the driving licence, and only then the birth date.
- **The problem:** claim ids are valid inside one Credential Query only. The PID query knows no `mdl_over18`, so the reference is invalid.
- **Correct:** two queries and `credential_sets`. The ranking across credentials is lost, DCQL has none (section 8.2). If the birth date must be the last resort, leave it out and ask for it in a second request.

#### M7 "First the short version, then the complete one"

<!-- counterexample:M7 -->
```json
"claim_sets": [["given", "family"], ["given", "family", "title"]]
```

- **The wallet reads:** "Given name and family name." It never gets to the second option.
- **Effect:** the title never arrives, and it looks as if nobody had one.
- **Correct:** turn the order around (section 5.3).

#### M8 The name as it is written on the invitation

<!-- counterexample:M8 -->
```json
{ "path": ["family_name"], "values": ["Mustermann"] }
```

- **The wallet reads:** "Only if the family name is exactly `Mustermann`."
- **Effect:** the PID says `MUSTERMANN`. No match, no answer, no explanation for the user.
- **Correct:** request the name without `values` and compare in the backend without regard to case.

#### M9 The right claim in the wrong namespace

<!-- counterexample:M9 -->
```json
{ "path": ["eu.europa.ec.eudi.pid.1", "age_over_18"] }
```

- **The wallet reads:** "An element that this document does not have."
- **Effect:** the whole mdoc PID is not returned.
- **Correct:** `["eu.europa.ec.eudi.pid.de.1", "age_over_18"]`. In the mDL, however, the same element is in `org.iso.18013.5.1`.

#### M10 "Two queries, so two membership cards"

<!-- counterexample:M10 -->
```json
{
  "credentials": [
    { "id": "card_1", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.com/vct/membership"] },
      "claims": [ { "path": ["member_number"] } ] },
    { "id": "card_2", "format": "dc+sd-jwt", "meta": { "vct_values": ["https://example.com/vct/membership"] },
      "claims": [ { "path": ["member_number"] } ] }
  ]
}
```

- **The wallet reads:** "Something for `card_1`, something for `card_2`." One card fits both.
- **Effect:** a user with a single card passes. You receive the same number twice.
- **Correct:** if the cards differ in a known feature, put it into `values` (for example one query per `programme`). Otherwise use `multiple: true` and count different numbers in the backend.

#### M11 "Nothing is mandatory, so nothing can go wrong"

<!-- counterexample:M11 -->
```json
"credential_sets": [
  { "options": [["loyalty"]], "required": false },
  { "options": [["student"]], "required": false }
]
```

- **The wallet reads:** "Everything is voluntary."
- **Effect:** if the user agrees to nothing, the result is an error, because a `vp_token` must not be empty. An error therefore is an expected result here, not a fault.
- **Correct:** keep it if that is what you want, and treat the error as "no, thank you". Otherwise have at least one required set.

#### M12 "The adult check also filters out minors"

<!-- counterexample:M12 -->
```json
{ "path": ["age_equal_or_over", "18"], "values": [true] }
```

- **The wallet reads:** "Only return the credential if the flag is `true`."
- **Effect:** no harm by itself, but the 17-year-old sees an unexplained failure, and you cannot tell it from a technical one. Together with a birth date fallback it becomes a data leak (section 6.6).
- **Correct:** request the flag without `values`. With `false` you can say clearly what is wrong. A wallet may also ignore `values` and send `false`, so the check in the backend is needed anyway.

---

## 12. Worked examples

Each example is a complete `dcql_query`. In the result tables, "nothing" means that no credential is returned (error or abort).

| You want to … | Example | Shows |
|---|---|---|
| check an age | 12.1, 12.3, 12.8 | fallback, both formats, smallest query |
| read a name or an address | 12.2, 12.4, 12.5 | format choice, optional part, graded fallback |
| identify somebody completely | 12.10 | many claims, empty strings |
| combine several proofs | 12.6, 12.9, 12.14 | alternatives plus options, two needs, two of three |
| filter by content | 12.7, 12.11, 12.12 | branching, postal codes, the right ticket |
| accept credentials from others | 12.13, 12.15, 12.17 | no device key, issuer filter, several countries |
| log somebody in | 12.16 | own credential, PID as a way back |
| ask step by step, or approve something | 12.18, 12.19 | second request, `transaction_data` |

### 12.1 Age check with a fallback to the birth date

<!-- example:E1 -->
```json
{
  "credentials": [
    {
      "id": "pid",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "id": "over18", "path": ["age_equal_or_over", "18"] },
        { "id": "birthdate", "path": ["birthdate"] }
      ],
      "claim_sets": [["over18"], ["birthdate"]]
    }
  ]
}
```

| Wallet content | Expected disclosure |
|---|---|
| PID with `age_equal_or_over.18` and `birthdate` | `age_equal_or_over.18` |
| PID with `birthdate` only | `birthdate` |
| PID with `age_equal_or_over.18 = false` | `age_equal_or_over.18` (= false), you reject |
| No German SD-JWT PID | nothing |

No `values` on purpose, see section 6.6. By the PID rulebook every German PID carries the age flags, so the second row is a safety net (and the normal case for credential types without such flags).

### 12.2 PID in either format

<!-- example:E2 -->
```json
{
  "credentials": [
    {
      "id": "pid_sdjwt",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["given_name"] },
        { "path": ["family_name"] },
        { "path": ["birthdate"] }
      ]
    },
    {
      "id": "pid_mdoc",
      "format": "mso_mdoc",
      "meta": { "doctype_value": "eu.europa.ec.eudi.pid.1" },
      "claims": [
        { "path": ["eu.europa.ec.eudi.pid.1", "given_name"] },
        { "path": ["eu.europa.ec.eudi.pid.1", "family_name"] },
        { "path": ["eu.europa.ec.eudi.pid.1", "birth_date"] }
      ]
    }
  ],
  "credential_sets": [
    { "options": [["pid_sdjwt"], ["pid_mdoc"]] }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| SD-JWT PID only | key `pid_sdjwt` |
| mdoc PID only | key `pid_mdoc` |
| both | one of the two, not defined which (user or wallet chooses) |
| neither | nothing |

Without the `credential_sets` block, **both** formats would be required.

### 12.3 Age check across both formats, each with its own fallback

<!-- example:E3 -->
```json
{
  "credentials": [
    {
      "id": "pid_sdjwt",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "id": "over18", "path": ["age_equal_or_over", "18"] },
        { "id": "birthdate", "path": ["birthdate"] }
      ],
      "claim_sets": [["over18"], ["birthdate"]]
    },
    {
      "id": "pid_mdoc",
      "format": "mso_mdoc",
      "meta": { "doctype_value": "eu.europa.ec.eudi.pid.1" },
      "claims": [
        { "id": "over18", "path": ["eu.europa.ec.eudi.pid.de.1", "age_over_18"] },
        { "id": "birthdate", "path": ["eu.europa.ec.eudi.pid.1", "birth_date"] }
      ],
      "claim_sets": [["over18"], ["birthdate"]]
    }
  ],
  "credential_sets": [
    { "options": [["pid_sdjwt"], ["pid_mdoc"]] }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| SD-JWT PID with age flag | `pid_sdjwt`: age flag |
| mdoc PID without age flag | `pid_mdoc`: `birth_date` |
| SD-JWT PID without age flag, mdoc PID with age flag | either `pid_sdjwt` with `birthdate` **or** `pid_mdoc` with the flag (section 8.2) |

### 12.4 Required name, address at the user's discretion

<!-- example:E4 -->
```json
{
  "credentials": [
    {
      "id": "pid_name",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["given_name"] },
        { "path": ["family_name"] }
      ]
    },
    {
      "id": "pid_address",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["given_name"] },
        { "path": ["family_name"] },
        { "path": ["address", "street_address"] },
        { "path": ["address", "postal_code"] },
        { "path": ["address", "locality"] }
      ]
    }
  ],
  "credential_sets": [
    { "options": [["pid_name"]] },
    { "options": [["pid_address"]], "required": false }
  ]
}
```

| Wallet content / user action | Expected result |
|---|---|
| PID with address, user agrees to all | `pid_name` and `pid_address` |
| PID with address, user declines the optional part | `pid_name` |
| PID without address | `pid_name` |
| No PID | nothing |

The name is repeated in `pid_address` so that the verifier can check that both presentations describe the same person.

### 12.5 Address if available, otherwise city only

<!-- example:E5 -->
```json
{
  "credentials": [
    {
      "id": "pid",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "id": "given", "path": ["given_name"] },
        { "id": "family", "path": ["family_name"] },
        { "id": "street", "path": ["address", "street_address"] },
        { "id": "zip", "path": ["address", "postal_code"] },
        { "id": "city", "path": ["address", "locality"] }
      ],
      "claim_sets": [
        ["given", "family", "street", "zip", "city"],
        ["given", "family", "zip", "city"],
        ["given", "family"]
      ]
    }
  ]
}
```

| Wallet content | Expected disclosure |
|---|---|
| full address | name, street, postal code, city |
| address without street | name, postal code, city |
| no address | name |

"Without" means that the claim is **absent**. The PID rulebook says a German PID without a verified address carries **empty strings** instead. Such claims exist, so the first option is chosen and your backend receives `""` (section 15.4).

Here the order is **most data first**, because the verifier wants the address. This departs from the specification's advice (SHOULD) to order by least disclosure, so it needs a real reason: the address must be needed whenever it exists. A wallet may also deviate and use a smaller option, so the backend must cope with name only.

### 12.6 PID plus one of two proofs, plus optional memberships

<!-- example:E6 -->
```json
{
  "credentials": [
    {
      "id": "pid",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["given_name"] },
        { "path": ["family_name"] },
        { "path": ["birthdate"] }
      ]
    },
    {
      "id": "student_card",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["https://example.com/vct/student"] },
      "claims": [
        { "path": ["family_name"] },
        { "path": ["valid_for_term"], "values": ["WS2026"] }
      ]
    },
    {
      "id": "enrolment",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["https://example.com/vct/enrolment"] },
      "claims": [
        { "path": ["family_name"] },
        { "path": ["university"] }
      ]
    },
    {
      "id": "membership",
      "format": "dc+sd-jwt",
      "multiple": true,
      "meta": { "vct_values": ["https://example.com/vct/membership"] },
      "claims": [
        { "path": ["programme"] },
        { "path": ["member_number"] }
      ]
    }
  ],
  "credential_sets": [
    { "options": [["pid"]] },
    { "options": [["student_card"], ["enrolment"]] },
    { "options": [["membership"]], "required": false }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| PID, current student card | `pid`, `student_card` |
| PID, outdated student card (`SS2026`), enrolment | `pid`, `enrolment` |
| PID, current student card, 2 memberships | `pid`, `student_card`, optionally `membership` with 1 or 2 entries |
| PID only | nothing |
| student card only | nothing |

### 12.7 Branching on a value

Citizens of DE or AT need only the PID. Everyone else also needs a residence permit credential.

<!-- example:E7 -->
```json
{
  "credentials": [
    {
      "id": "pid_dach",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["family_name"] },
        { "path": ["nationalities", null], "values": ["DE", "AT"] }
      ]
    },
    {
      "id": "pid_other",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["family_name"] },
        { "path": ["nationalities"] }
      ]
    },
    {
      "id": "permit",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["https://example.com/vct/residence-permit"] },
      "claims": [
        { "path": ["family_name"] },
        { "path": ["permit_type"] }
      ]
    }
  ],
  "credential_sets": [
    { "options": [["pid_dach"], ["pid_other", "permit"]] }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| PID with `["DE"]` | `pid_dach` (a wallet may also offer `pid_other` + `permit` if the user holds a permit) |
| PID with `["TR"]` and a permit | `pid_other`, `permit` |
| PID with `["TR"]`, no permit | nothing |

The backend **must** check the rule itself: a `pid_dach` answer is only acceptable if the disclosed array really contains `DE` or `AT`. Note that value matching on array elements is partly not defined (section 6.3), so test this with your target wallets.

### 12.8 Online shop: 18 or older, nothing else

<!-- example:E10 -->
```json
{
  "credentials": [
    {
      "id": "age",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["age_equal_or_over", "18"] }
      ]
    }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| PID, flag is `true` | the flag, you accept |
| PID, flag is `false` | the flag, you reject with a clear message |
| No German SD-JWT PID | nothing |

**Why like this:** one claim, no fallback, no `values`. The German PID always has the flag, so a fallback would only add a claim that has to be registered. You learn no name and no birth date.

**Backend:** check that the value is the boolean `true`, not just that the claim is present.

### 12.9 Car rental: licence plus identity, PID in either format

<!-- example:E11 -->
```json
{
  "credentials": [
    {
      "id": "mdl",
      "format": "mso_mdoc",
      "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
      "claims": [
        { "path": ["org.iso.18013.5.1", "family_name"] },
        { "path": ["org.iso.18013.5.1", "given_name"] },
        { "path": ["org.iso.18013.5.1", "birth_date"] },
        { "path": ["org.iso.18013.5.1", "driving_privileges"] },
        { "path": ["org.iso.18013.5.1", "expiry_date"] }
      ]
    },
    {
      "id": "pid_sdjwt",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["family_name"] },
        { "path": ["given_name"] },
        { "path": ["birthdate"] }
      ]
    },
    {
      "id": "pid_mdoc",
      "format": "mso_mdoc",
      "meta": { "doctype_value": "eu.europa.ec.eudi.pid.1" },
      "claims": [
        { "path": ["eu.europa.ec.eudi.pid.1", "family_name"] },
        { "path": ["eu.europa.ec.eudi.pid.1", "given_name"] },
        { "path": ["eu.europa.ec.eudi.pid.1", "birth_date"] }
      ]
    }
  ],
  "credential_sets": [
    { "options": [["mdl"]] },
    { "options": [["pid_sdjwt"], ["pid_mdoc"]] }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| mDL, SD-JWT PID | `mdl`, `pid_sdjwt` |
| mDL, mdoc PID | `mdl`, `pid_mdoc` |
| mDL, both PIDs | `mdl` and one of the two |
| mDL only | nothing |
| PIDs only | nothing |

**Why two sets:** the needs "licence" and "identity" are independent. One set with `[["mdl","pid_sdjwt"], ["mdl","pid_mdoc"]]` would mean the same here, but it doubles with every further alternative.

**Backend:**

- Compare name and birth date of the two credentials (section 13.3).
- Look for category `B` in `driving_privileges` and check the dates of that entry.
- "At least 25 years old" has to be computed from the birth date. Neither the PID nor the mDL has such a flag.
- The portrait in the mDL is a silhouette. Do not show it as a photo.

### 12.10 Opening an account: the full set of identity data

<!-- example:E12 -->
```json
{
  "credentials": [
    {
      "id": "pid",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["family_name"] },
        { "path": ["given_name"] },
        { "path": ["birthdate"] },
        { "path": ["place_of_birth", "locality"] },
        { "path": ["nationalities"] },
        { "path": ["address", "street_address"] },
        { "path": ["address", "postal_code"] },
        { "path": ["address", "locality"] },
        { "path": ["address", "country"] }
      ]
    }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| PID with a verified address | all nine claims |
| PID without a verified address, claims are `""` | all nine claims, four of them empty |
| PID in which the address claims are absent | nothing |

**Why like this:** if every item is really needed, a fallback only postpones the problem. The third row shows the risk: the rulebook promises empty strings, the developer guide speaks of omitted claims (section 15.4). If you want to serve these users as well, add a second option without the address and collect it in another way.

**Backend:** treat `""` as "not provided". Nationality can be `QU` (unknown), `QS` (none) or a national code such as `XK`, so do not validate against the plain ISO list.

### 12.11 Local discount: only certain postal codes

<!-- example:E13 -->
```json
{
  "credentials": [
    {
      "id": "resident",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["address", "postal_code"], "values": ["50667", "50668", "50670"] }
      ]
    }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| PID with postal code `50667` | the postal code |
| PID with postal code `10115` | nothing |
| PID with postal code `""` | nothing |

**Two designs for the same requirement:**

| | With `values` (as above) | Without `values` |
|---|---|---|
| A resident | discloses the postal code | discloses the postal code |
| A non-resident | discloses nothing, sees an unexplained failure | discloses the postal code, sees a clear message |
| Your page | must say **beforehand** who qualifies | can explain afterwards |

Both are defensible. With `values` you should name the area on your page before the wallet opens.

### 12.12 The right ticket out of many

<!-- example:E14 -->
```json
{
  "credentials": [
    {
      "id": "ticket",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["https://example.com/vct/event-ticket"] },
      "claims": [
        { "path": ["event_id"], "values": ["EVT-2027-014"] },
        { "path": ["seat"] }
      ]
    }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| tickets for three events, one of them `EVT-2027-014` | this one ticket |
| two tickets for `EVT-2027-014` | one of the two |
| tickets for other events only | nothing |

**Why `values` is right here:** all tickets have the same type. Without the filter the user would have to find the right one in a list. The filter reveals nothing that the visitor standing at the entrance has not already shown.

**Backend:** check `event_id` again, and mark the seat as used. For families, set `multiple: true` and let everyone in for whom a ticket arrives.

### 12.13 A diploma without a device key, tied to a person by name

<!-- example:E15 -->
```json
{
  "credentials": [
    {
      "id": "diploma",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["https://example.com/vct/diploma"] },
      "require_cryptographic_holder_binding": false,
      "claims": [
        { "path": ["family_name"] },
        { "path": ["given_name"] },
        { "path": ["birthdate"] },
        { "path": ["degree"] }
      ]
    },
    {
      "id": "pid",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["family_name"] },
        { "path": ["given_name"] },
        { "path": ["birthdate"] }
      ]
    }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| diploma without `cnf`, PID | both |
| diploma with `cnf`, PID | both. The base specification lets the wallet leave out the key binding, HAIP demands it whenever the credential supports it |
| diploma only | nothing |

**Why like this:** the diploma belongs to a person, not to a device. The PID proves who is there, and the matching name and birth date connect the two. If you left out `require_cryptographic_holder_binding: false`, a diploma without `cnf` could never be returned.

**Backend:** the request needs a fresh `state` (section 3.3). Without the PID you would only know that somebody has a copy of the diploma.

### 12.14 Any two of three proofs

<!-- example:E16 -->
```json
{
  "credentials": [
    {
      "id": "utility",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["https://example.com/vct/utility-contract"] },
      "claims": [ { "path": ["customer_name"] }, { "path": ["address"] } ]
    },
    {
      "id": "bank",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["https://example.com/vct/bank-account"] },
      "claims": [ { "path": ["account_holder"] }, { "path": ["address"] } ]
    },
    {
      "id": "tenancy",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["https://example.com/vct/tenancy"] },
      "claims": [ { "path": ["tenant_name"] }, { "path": ["address"] } ]
    }
  ],
  "credential_sets": [
    { "options": [["utility", "bank"], ["utility", "tenancy"], ["bank", "tenancy"]] }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| all three | one of the three pairs |
| bank and tenancy | `bank`, `tenancy` |
| one of them | nothing |

**Limits:** "k of n" grows quickly. 2 of 3 are 3 options, 3 of 6 are already 20. Beyond a handful, a sequence of simple requests is easier for everyone.

### 12.15 Professional credential from recognised issuers

<!-- example:E17 -->
```json
{
  "credentials": [
    {
      "id": "licence",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["https://example.com/vct/medical-licence"] },
      "trusted_authorities": [
        { "type": "aki", "values": ["s9tIpPmhxdiuNkHMEWNpYim8S8Y"] }
      ],
      "claims": [
        { "path": ["family_name"] },
        { "path": ["given_name"] },
        { "path": ["profession"], "values": ["physician", "dentist"] }
      ]
    }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| physician, issuer matches | the three claims |
| physician, issuer does not match | nothing from a wallet that evaluates `trusted_authorities`, otherwise the three claims |
| nurse, issuer matches | nothing |

**Why the second row is so important:** wallets SHOULD follow the filter, they need not. Your backend must reject the unknown issuer itself. Only then is the filter a convenience and not a hole.

### 12.16 Login of a returning customer

<!-- example:E18 -->
```json
{
  "credentials": [
    {
      "id": "customer",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["https://example.com/vct/customer"] },
      "claims": [ { "path": ["customer_id"] } ]
    },
    {
      "id": "pid",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["family_name"] },
        { "path": ["given_name"] },
        { "path": ["birthdate"] },
        { "path": ["place_of_birth", "locality"] }
      ]
    }
  ],
  "credential_sets": [
    { "options": [["customer"], ["pid"]] }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| customer credential and PID | one of the two, not defined which |
| PID only | `pid` |
| neither | nothing |

**Why the customer credential:** the specification only allows a claim for authentication if it is stable, unique at the issuer and never given to somebody else. The German PID has no such claim. `personal_administrative_number` and `document_number` are not included, and every PID is used only once, so its key is not an identifier either. Name, birth date and place of birth are a *search*, not an *identity*: they change by marriage, and two people can share them.

**Backend:** a hit through `customer_id` (together with the issuer) logs the user in. A hit through the PID data starts account recovery with a further check. After that, issue a new customer credential.

### 12.17 Customers with PIDs from several countries

<!-- example:E19 -->
```json
{
  "credentials": [
    {
      "id": "pid",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1", "urn:eudi:pid:1", "https://example.com/vct/pid-xx"] },
      "claims": [
        { "id": "over18", "path": ["age_equal_or_over", "18"] },
        { "id": "birthdate", "path": ["birthdate"] }
      ],
      "claim_sets": [["over18"], ["birthdate"]]
    }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| German PID | the flag |
| PID of country XX, without the flag | `birthdate` |
| PID of a type that is not listed | nothing |

**Why one query is enough:** the types share the claim paths. As soon as a country names a claim differently, it needs a query of its own (section 10.1).

**Why the fallback makes sense here:** the age flags are a German addition to the PID. What is only a safety net in section 12.1 is needed here in everyday use.

### 12.18 Step-up: ask for more only when you need it

A cinema grants entry from 16, and accompanied by a parent from 14. First request: the flag for 16, as in section 12.8. Only if it is `false`, and the visitor chooses "I am accompanied", the second request follows:

<!-- example:E20 -->
```json
{
  "credentials": [
    {
      "id": "age14",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "path": ["age_equal_or_over", "14"] }
      ]
    }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| PID, flag for 14 is `true` | the flag |
| no PID | nothing |

**Why not in one request:** both flags together would tell you the age bracket of every 14 and 15 year old, also of those who then leave. `claim_sets` does not help, because it reacts to missing claims and not to the value `false`.

### 12.19 Approving a transaction with either PID format

`transaction_data` stands outside the DCQL query, but refers to it through `credential_ids`. With format alternatives, name **both** ids, otherwise a wallet with the other format cannot authorise the transaction. For the query from section 12.2:

```json
{
  "type": "https://example.com/txn/contract-approval",
  "credential_ids": ["pid_sdjwt", "pid_mdoc"],
  "contract_id": "C-4711"
}
```

- The wallet MUST use only **one** of the listed credentials for the authorisation.
- A wallet that does not know the parameter or the type has to reject the request. It must not ignore it.
- Do not put `transaction_data` into a request in which you can do without it. **Observed:** the German Android wallet rejected all requests with it (section 14).

---

## 13. Validating the response

`vp_token` is a JSON object keyed by Credential Query id:

```json
{
  "pid": ["eyJ…~…~…"],
  "membership": ["eyJ…~…", "eyJ…~…"]
}
```

For every response, check:

**Shape**
1. Only ids that you requested appear.
2. Every value is a non-empty array, with exactly one entry unless `multiple: true`.

**Completeness**
3. Without `credential_sets`: every id is present.
4. With `credential_sets`: every required set has one option whose ids are **all** present.
5. Ids that fit no complete option: ignore or reject them, consistently. Do not process them as if requested.

**Each presentation**
6. Signature, issuer trust (your own check, independent of `trusted_authorities`), validity period, status.
7. Key binding with your `nonce` and `client_id` (audience).
8. Format and type (`vct` / `aka_vcts` / `docType`) match the query of that id.
9. At least one of your `claim_sets` options (or all `claims`) is fully present. Determine which.
10. Every `values` constraint of that option is re-checked, including the JSON type.
11. Unrequested claims are ignored and not stored.

**Across presentations**
12. Valid signatures on two credentials do not prove that both belong to the same person. Credentials in one response can have different holder keys, and researchers have described "credential pooling", where colluding holders combine credentials from different wallets. Compare identity attributes (name, birth date) between the credentials, and request those attributes for that purpose. Between German PID and mDL, compare names case-insensitively (section 15.6).

**With the Digital Credentials API** two points of this list change: the audience in the key binding is not your `client_id` but your origin with the prefix `origin:` (for example `origin:https://verifier.example.com`), and there is no `state`.

### 13.1 Which option was answered?

The response does not say so. The following Python function does the completeness check (points 3, 4 and 9 to 10) on presentations whose signatures have **already** been verified. `vp` contains the processed claims for each query id: a dictionary for SD-JWT, and for mdoc a dictionary of namespaces.

<!-- code:check -->
```python
def select(data, path):
    """Claims path pointer. Returns the selected elements, [] on any error."""
    sel = [data]
    for step in path:
        nxt = []
        for el in sel:
            if isinstance(step, str) and isinstance(el, dict):
                nxt += [el[step]] if step in el else []
            elif step is None and isinstance(el, list):
                nxt += el
            elif isinstance(step, int) and isinstance(el, list):
                nxt += [el[step]] if step < len(el) else []
            else:
                return []
        sel = nxt
    return sel

def claim_ok(data, claim):
    found = select(data, claim["path"])
    if "values" not in claim:
        return bool(found)
    return any(type(f) is type(v) and f == v
               for f in found for v in claim["values"])

def used_option(data, query):
    """Index of the first satisfied claim_sets option, 0 without claim_sets, else None."""
    claims = query.get("claims", [])
    if "claim_sets" not in query:
        return 0 if all(claim_ok(data, c) for c in claims) else None
    by_id = {c["id"]: c for c in claims}
    for i, option in enumerate(query["claim_sets"]):
        if all(claim_ok(data, by_id[c]) for c in option):
            return i
    return None

def check(dcql, vp):
    """True if the response satisfies the whole query."""
    queries = {q["id"]: q for q in dcql["credentials"]}
    if not vp or not set(vp) <= set(queries):
        return False
    for qid, entries in vp.items():
        query = queries[qid]
        if not entries or (len(entries) > 1 and not query.get("multiple", False)):
            return False
        if any(used_option(e, query) is None for e in entries):
            return False
    if "credential_sets" not in dcql:
        return set(vp) == set(queries)
    return all(any(set(option) <= set(vp) for option in s["options"])
               for s in dcql["credential_sets"] if s.get("required", True))
```

What the function deliberately does not do:

- It does not check signatures, issuers, validity, status, `nonce`, audience or type. These checks come first.
- A path with an array position is not suitable here (section 4.6).
- For `age_over_NN` of the mDL, a substitute element would be rejected (section 4.4). Extend `claim_ok` if you want to accept it.
- An empty string counts as present. Check for `""` separately.

### 13.2 Errors and silence

| Response | Possible reasons | What you do |
|---|---|---|
| `access_denied` | no matching credential, the user declined, or the user could not be authenticated | neutral text, offer another way. Do not write "declined by user" into the log |
| `invalid_request` | malformed request, `dcql_query` and `scope` together. **Errata draft:** a requested format is missing in your `vp_formats_supported` | your mistake, raise an alarm |
| `vp_formats_not_supported` | the wallet supports none of the formats | offer the other format as an option |
| `invalid_transaction_data` | unknown type, `credential_ids` do not match, or the credential named there is not available | check the type and the ids. Not a refusal by the user |
| `wallet_unavailable` | no wallet could be opened | offer another way |
| nothing | closed, cancelled, no network. **Observed:** a test note in the German iOS project says that neither platform sends anything after three wrong PIN entries | your own timeout, then an offer to try again |

A message that fits all cases of `access_denied`: *"We did not receive any data from your wallet. You can try again or choose another method."* Do not claim that the user lacks a credential. You do not know it.

### 13.3 Do two presentations describe the same person?

Two valid signatures do not answer this question (point 12). When you compare attributes, expect differences that mean nothing:

| Attribute | Harmless difference | Recommendation |
|---|---|---|
| Name | `MUSTERMANN` and `Mustermann`, `STRASSE` and `Straße` | normalise to NFC, then compare with full case folding (Python: `casefold()`). `lower()` does not turn `ß` into `ss` |
| Given names | all given names in one source, one given name in the other | compare as a list of words. Send a partial match to a manual check |
| Birth date | the PID replaces an unknown day or month by the highest possible value, another source may do it differently | for `12-31` or the last day of a month, do not reject automatically |
| Place of birth | a text in the mDL, an object in the PID, possibly `""` | additional hint only |

For high-value transactions a comparison of attributes may not be enough. The literature on credential pooling (see References) explains why.

### 13.4 Test wallets for every query

Test each query against at least these wallets before it goes live:

| # | Wallet | Question |
|---|---|---|
| 1 | has everything | does the preferred option arrive? |
| 2 | the conditional claims are **absent** | does the fallback work? |
| 3 | the conditional claims are **empty strings** | does the backend notice? |
| 4 | the age flag is `false` | is the message right? |
| 5 | only the other format | does the alternative work? |
| 6 | two matching credentials | what arrives, what does the user see? |
| 7 | one required credential is missing | do you handle the error or the silence? |
| 8 | the user declines | the same result as 7? |
| 9 | sends a claim you did not ask for | is it ignored and not stored? |
| 10 | ignores `values` and sends a wrong value | does the backend reject it? |
| 11 | credential of an unknown issuer | does your own trust check work? |

Numbers 9 to 11 need a test wallet that you control. A real wallet will not produce them.

---

## 14. German ecosystem notes and wallet support

### Registration certificate and over-asking

- The wallet compares the request with your registration certificate. The developer guide says in one place that it **rejects** over-asking and in another that it **flags** it to the user. **Observed:** both German wallet apps refuse the request before the user sees the consent screen.
- The verifier guidelines (V-08) require that only registered attributes are requested, and only the claims needed.
- **Recommendation:** register every claim of **every** `claim_sets` option and every `credential_sets` option, including both format variants. The wallet may end up using any of them. This is a conclusion from the selection rules, not a sentence found in the guide. The published Android source code works this way (see below).
- Each extra fallback therefore widens what you must justify.

### What is documented about support

| Feature | What was found |
|---|---|
| `credential_sets` | The German developer guide describes it for accepting equivalent credentials in SD-JWT or mdoc |
| `claim_sets` | No statement found in the parts of the German developer guide that were reviewed. The EU reference implementation for Android lists support. Source code: see below |
| `values` | No statement found, neither in the parts of the German guide reviewed nor on the reviewed part of the Android README. Source code: see below |
| `multiple` | Listed by the EU Android reference implementation |

The reference implementation is not the German wallet. **Test each feature against the wallet you target** before you rely on it. In particular:

1. Does it honour the `claim_sets` order?
2. Does it fall back when the first option is missing?
3. Does it apply `values`, and what does the user see on a mismatch?
4. How does it present `credential_sets` options and optional sets?
5. What happens with two queries for the same credential?

Suitable test cases in `scenarios.json`:

| Topic | Scenario ids |
|---|---|
| Preference order | `pid_sdjwt_claim_sets_preference` |
| Unreferenced claim | `pid_sdjwt_claim_sets_unreferenced` |
| No satisfiable option | `pid_sdjwt_claim_sets_unsatisfiable` |
| `values` | `pid_sdjwt_age18_values`, `pid_sdjwt_age18_values_negative`, `pid_mdoc_given_name_v3`, `pid_sdjwt_nationalities_values` |
| Fallback option | `pid_sdjwt_cs_fallback` |
| Optional sets | `pid_sdjwt_cs_all_optional`, `pid_sdjwt_cs_optional_unavailable` |
| Required set missing | `pid_sdjwt_cs_required_unavailable` |
| Unreferenced query | `pid_sdjwt_cs_unreferenced` |

### What the published wallet source code shows

The source code of the German wallet apps is public ([Android](https://github.com/german-national-wallet/de-eudi-wallet-android), [iOS](https://github.com/german-national-wallet/de-eudi-wallet-ios)). The table is the result of **reading** the code on 27 December 2026. Nothing was run on a device, and the app in the store may differ. Use it to know what to test, not as a substitute for testing.

| Feature | German app, Android | German app, iOS | EU reference library, Android |
|---|---|---|---|
| Order of `claim_sets` | first satisfiable option | first satisfiable option | first satisfiable option |
| `values` | applied, exact. No match counts as "claim missing" | the same | the same |
| `values` with `null` in the path | one matching element is enough | the same | the same |
| `vct_values` | exact comparison with `vct`, no `aka_vcts` | the same | the same |
| `trusted_authorities` | no evaluation found | no evaluation found | read, but no evaluation found |
| Several satisfiable options | **the first one is used**, no choice for the user | **the first one is used**, no choice | returns all of them, the app decides |
| Optional sets | **not offered**, see below | **not offered**, see below | returned as optional, the app decides |
| `multiple: false`, several matches | the first match | the first match | returns all of them, the app decides |
| `multiple: true` | all matches together | all matches together | the app decides |
| Request exceeds the registration | **refused** before the consent screen | **refused** before the consent screen | reported to the app |
| `transaction_data` | every request with it is rejected | not checked | supported for configured types |
| Substitute for `age_over_NN` in OpenID4VP requests | not found | not found | not found |

**Why optional sets disappear:** the wallet core builds a list of all possible answers. For an optional set, the variant *without* the set comes first. Both apps then take the first entry of the list. The user therefore never sees the optional part. A request that consists of optional sets only behaves differently: Android finds an empty first entry and reports that nothing matches, iOS removes the empty entry and offers the first real one. All of this looks like a gap and may be closed at any time.

**What to do about it today:**

1. Never put anything you really need into an optional set.
2. Put the option you like best first, for `credential_sets` as well.
3. If the user is supposed to choose, ask on your own page (section 8.3, variant C).
4. Repeat the tests with every new wallet version.

<details>
<summary>Versions that were read</summary>

| Source | State |
|---|---|
| `de-eudi-wallet-android` | version 0.121.8, commit `4c8ad94`, 18 December 2026 |
| wallet core used by it, `eudi-lib-android-wallet-core`, branch `develop-0.30.2` | commit `a91a4e6`, 3 November 2026 |
| `de-eudi-wallet-ios` | commit `2ae5ceb`, 18 December 2026 |
| wallet kit used by it, `de-eudi-lib-ios-wallet-kit` | commit `ea43ff2`, 8 December 2026 |
| EU reference `eudi-lib-android-wallet-core` | commit `47ed6e9`, 24 December 2026 |

</details>

### What counts as over-asking

**Observed**, in the same source code:

- **Android looks at the complete query.** Every path in `claims` of every Credential Query has to be registered, including fallbacks, optional queries and claims that no `claim_sets` option mentions. One unregistered path is enough for a refusal.
- **iOS looks at the possible answers.** It checks the claims that would be sent from the credentials actually held. The same request can therefore pass on one device and fail on another.
- **The format counts.** A registration for `dc+sd-jwt` does not cover `mso_mdoc`.
- **A missing or invalid registration certificate** leads to a refusal as well.

How paths are compared (Android):

| Registered | Requested | Covered? |
|---|---|---|
| `["address"]` | `["address", "locality"]` | yes, the shorter path covers everything below |
| `["address", "locality"]` | `["address"]` | **no** |
| `["nationalities"]` | `["nationalities", null]` | yes |
| `["nationalities", null]` | `["nationalities", 0]` | yes |
| `["nationalities", null]` | `["nationalities"]` | **no** |
| a credential without a list of claims | any claim of this credential | yes |

**Recommendation:** use exactly the same paths in the registration and in the query. Compare the two automatically in your build, over **all** `claims` of all queries.

---

## 15. Attribute cheat sheet: German PID and mDL

### 15.1 Sources and status

| Document | Version | Status |
|---|---|---|
| German PID Rulebook (PID-DE) | 1.0.1, 27 October 2026 | defines requirements. The current implementation status is described in the developer guide |
| Attestation Rulebook for the German mDL, Kraftfahrt-Bundesamt | 0.0.6, 2 December 2026 | **DRAFT** |

The tables follow the rulebooks. Section 15.4 lists where the developer guide says something else.

**mDL availability:** the sources disagree. The [FAQ of the d-you wallet](https://d-you.gov.de/faq) says that the driving licence is planned from the launch, currently scheduled for 2 January 2027. A press report of December 2026 says that no official date is set. Do not plan with the mDL until you have seen it in the app. The driving licence in the i-Kfz app is a separate thing.

### 15.2 Identifiers

| | PID (SD-JWT VC) | PID (mdoc) | mDL |
|---|---|---|---|
| `format` | `dc+sd-jwt` | `mso_mdoc` | `mso_mdoc` (SD-JWT VC is not supported) |
| `meta` | `"vct_values": ["urn:eudi:pid:de:1"]` | `"doctype_value": "eu.europa.ec.eudi.pid.1"` | `"doctype_value": "org.iso.18013.5.1.mDL"` |
| Namespaces | none | `eu.europa.ec.eudi.pid.1`, `eu.europa.ec.eudi.pid.de.1` | `org.iso.18013.5.1`, `org.iso.18013.5.1.DE` |

The mDL doctype comes from ISO/IEC 18013-5; the German draft rulebook does not repeat it.

### 15.3 German PID

In the mdoc column, **eu** stands for `eu.europa.ec.eudi.pid.1` and **de** for `eu.europa.ec.eudi.pid.de.1`. In a real query write the full namespace.

**Mandatory attributes (CIR 2026/1731)**

| Meaning | SD-JWT VC `path` | mdoc `path` | Type (SD-JWT / mdoc) | Notes |
|---|---|---|---|---|
| Family name | `["family_name"]` | `[eu,"family_name"]` | string / tstr | upper case |
| Given names | `["given_name"]` | `[eu,"given_name"]` | string / tstr | upper case |
| Birth date | `["birthdate"]` | `[eu,"birth_date"]` | string `YYYY-MM-DD` / full-date | unknown month or day is replaced by the maximum value |
| Place of birth | `["place_of_birth","locality"]` | `[eu,"place_of_birth"]` | object / map | only `locality`; empty string for "NoPlaceInfo" |
| Nationality | `["nationalities"]` | `[eu,"nationality"]` | array of strings | exactly one code. `QU` unknown, `QS` none. National codes such as `XK` occur |

**Optional CIR attributes (residence)**

| Meaning | SD-JWT VC `path` | mdoc `path` | Type | Notes |
|---|---|---|---|---|
| Country | `["address","country"]` | `[eu,"resident_country"]` | string | alpha-2 code |
| State | `["address","region"]` | `[eu,"resident_state"]` | string | for example `NORDRHEIN-WESTFALEN` |
| City | `["address","locality"]` | `[eu,"resident_city"]` | string | for example `KÖLN` |
| Postal code | `["address","postal_code"]` | `[eu,"resident_postal_code"]` | string | a string, not a number |
| Street and house number | `["address","street_address"]` | `[eu,"resident_street"]` | string | there is no separate house number |

All five are empty strings when the eID says "NoPlaceInfo".

**Metadata**

| Meaning | SD-JWT VC `path` | mdoc `path` | Type | Notes |
|---|---|---|---|---|
| Issuing authority | `["issuing_authority"]` | `[eu,"issuing_authority"]` | string | currently `Bundesministerium für Digitales und Staatsmodernisierung`; changes if the ministry is renamed |
| Issuing country | `["issuing_country"]` | `[eu,"issuing_country"]` | string | always `DE` |
| Status | `status` | `status` | object | Token Status List reference, always included. Not an identity attribute |

**National attributes**

| Meaning | SD-JWT VC `path` | mdoc `path` | Type | Notes |
|---|---|---|---|---|
| Source document | `["source_document_type"]` | `[de,"source_document_type"]` | string | `ID` (identity card), `AR`, `AS`, `AF` (residence permits) |
| Age over NN | `["age_equal_or_over","NN"]` | `[de,"age_over_NN"]` | boolean | NN = 12, 13, 14, 16, 18, 21, 65 |
| Academic title | `["title"]` | `[de,"academic_title"]` | string | **different names per format** |
| Birth name | `["birth_name"]` | `[de,"birth_name"]` | string | may combine given and family name at birth |
| Birth date as on the eID | `["raw_eid_birth_date"]` | `[de,"raw_eid_birth_date"]` | string `YYYY-MM-DD` | may contain `00` |

National attributes may be unpopulated. Unpopulated string attributes are **empty strings**.

**Technical SD-JWT claims:** `vct`, `vct#integrity`, `cnf` and `metadata` are not selectively disclosable, so you receive them anyway. `nbf` and `exp` give the lifetime of the PID, not of the eID.

**Not part of the German PID**

`portrait` (not included initially), `resident_address`, `personal_administrative_number`, `family_name_birth`, `given_name_birth`, `sex`, `email_address`, `mobile_phone_number`, `expiry_date`, `document_number`, `issuing_jurisdiction`, `issuance_date`.

### 15.4 PID: traps and open conflicts

**Traps for DCQL**

- **Upper case.** All strings from the eID are upper case, with umlauts kept: `"values": ["KÖLN"]` can match, `["Köln"]` and `["KOELN"]` cannot.
- **Empty is not absent.** An empty string is a claim that exists. A `claim_sets` fallback does not trigger on it, and `values` cannot express "not empty". Treat `""` as missing in your backend.
- **Age flags are frozen at issuance.** `true` proves "at least NN". `false` does **not** prove "younger than NN". PIDs live for 2 months and are used once each.
- **Do not put `values` on `issuing_authority`.** The text may change.

**Where the developer guide differs**

| Topic | PID Rulebook 1.0.1 | Developer guide, PID reference |
|---|---|---|
| Title in SD-JWT | `title` | `academic_title` ("there is no claim named `title`") |
| Age threshold 13 | listed | not listed |
| Expiry date | not included | one page lists `date_of_expiry` / `expiry_date` as mandatory, the other does not |
| `issuing_authority` | ministry name | `DE` |
| `also_known_as` | not listed | optional |
| Address without structured place | empty strings | claims omitted |
| Unknown month or day | maximum value | one page says `00`, the other the maximum value |
| `source_document_type` | `ID`, `AR`, `AS`, `AF` | also `IC` |
| `sex` | not included | listed as not available, but also described as `9` in residence permit PIDs |

**Recommendation:** request by the rulebook, do not depend on any disputed point, and test against the sandbox. Where a name differs, `claim_sets` can cover both variants:

<!-- example:E8 -->
```json
{
  "credentials": [
    {
      "id": "pid",
      "format": "dc+sd-jwt",
      "meta": { "vct_values": ["urn:eudi:pid:de:1"] },
      "claims": [
        { "id": "given", "path": ["given_name"] },
        { "id": "family", "path": ["family_name"] },
        { "id": "title", "path": ["title"] },
        { "id": "academic_title", "path": ["academic_title"] }
      ],
      "claim_sets": [
        ["given", "family", "title"],
        ["given", "family", "academic_title"],
        ["given", "family"]
      ]
    }
  ]
}
```

| Wallet content | Expected disclosure |
|---|---|
| PID with `title` (also as `""`) | name, `title` |
| PID with `academic_title` | name, `academic_title` |
| PID with neither | name |

Both names then have to be covered by your registration certificate.

### 15.5 German mDL

**Namespace `org.iso.18013.5.1`, all mandatory**

| Data element | Type | Value / notes |
|---|---|---|
| `family_name` | tstr | for example `Mustermann` |
| `given_name` | tstr | for example `Erika` |
| `birth_date` | full-date | `YYYY-MM-DD` |
| `birth_place` | tstr | mandatory here, optional in ISO 18013-5 |
| `issue_date` | full-date | of the physical licence |
| `expiry_date` | full-date | of the licence, not of the mDL credential |
| `issuing_country` | tstr | always `DE` |
| `issuing_authority` | tstr | authority that issued the physical licence |
| `document_number` | tstr | licence number |
| `portrait` | bstr (JPEG) | **generic silhouette, not a photo of the holder** |
| `driving_privileges` | array of maps | 1 or more entries, structure below |
| `un_distinguishing_sign` | tstr | always `D` |
| `age_over_14`, `age_over_16`, `age_over_18`, `age_over_21` | bool | fixed at issuance |

**Namespace `org.iso.18013.5.1.DE`**

| Data element | Type | Presence | Value / notes |
|---|---|---|---|
| `digital_issuer` | tstr | mandatory | always `KBA` |
| `digital_issuedate` | tdate | mandatory | issuance time of the mDL, UTC |
| `portrait_present` | bool | mandatory | `false` while the silhouette is used |
| `driving_privileges` | array of maps | **optional** | national categories such as `L` and `T`; omitted if there are none |

**Entry of `driving_privileges`**

| Field | Type | Count |
|---|---|---|
| `vehicle_category_code` | tstr | 1 |
| `issue_date` | full-date | 0..1 |
| `expiry_date` | full-date | 0..1 |
| `codes` | array of `{ "code": tstr }` | 0..n |

**Not in the German rulebook:** other ISO 18013-5 elements such as `sex`, `height`, `weight`, `eye_colour`, `hair_colour`, `nationality`, the `resident_*` elements, `age_in_years` and other `age_over_NN` thresholds.

**Validity and revocation:** at most 12 months, revocable through an OAuth Token Status List.

### 15.6 mDL: what this means for queries

- **No identification with the mDL alone.** The portrait is a silhouette and MUST NOT be used for face matching. If you need to identify the person, request the PID as well.
- **You cannot filter by vehicle category.** An mdoc path ends at the data element, and `values` cannot look into an array of maps. Request `driving_privileges` as a whole and evaluate it on the server, including the dates and restriction codes of each category.
- **Ask for both `driving_privileges` elements** if national categories matter, with the national one behind a fallback (example below).
- **Age:** there is no 12, 13 or 65. A request for a missing threshold may be answered with a substitute element or not at all (section 4.4). A `false` value may be outdated by up to 12 months.
- **Comparing with the PID:** PID names are upper case, the mDL examples are mixed case. Compare case-insensitively. The place of birth is `birth_place` (text) in the mDL and `place_of_birth` (map) in the PID.
- **Trusted authorities:** the Authority Key Identifier of the IACA root printed in the draft rulebook is `HFFYCRRsg-8NQoTLExxnKEWZSKY` in the `aki` encoding (computed from that certificate). Test environments use other certificates.

<!-- example:E9 -->
```json
{
  "credentials": [
    {
      "id": "mdl",
      "format": "mso_mdoc",
      "meta": { "doctype_value": "org.iso.18013.5.1.mDL" },
      "claims": [
        { "id": "family", "path": ["org.iso.18013.5.1", "family_name"] },
        { "id": "given", "path": ["org.iso.18013.5.1", "given_name"] },
        { "id": "dp", "path": ["org.iso.18013.5.1", "driving_privileges"] },
        { "id": "dp_de", "path": ["org.iso.18013.5.1.DE", "driving_privileges"] }
      ],
      "claim_sets": [
        ["family", "given", "dp", "dp_de"],
        ["family", "given", "dp"]
      ]
    },
    {
      "id": "pid",
      "format": "mso_mdoc",
      "meta": { "doctype_value": "eu.europa.ec.eudi.pid.1" },
      "claims": [
        { "path": ["eu.europa.ec.eudi.pid.1", "family_name"] },
        { "path": ["eu.europa.ec.eudi.pid.1", "given_name"] },
        { "path": ["eu.europa.ec.eudi.pid.1", "birth_date"] }
      ]
    }
  ]
}
```

| Wallet content | Expected result |
|---|---|
| mDL with national categories, PID | both; mDL with both `driving_privileges` elements |
| mDL without national categories, PID | both; mDL with the ISO element only |
| mDL but no mdoc PID | nothing |
| mdoc PID but no mDL | nothing |

---

## 16. DCQL cheat sheet

```text
credentials               all required, unless credential_sets says otherwise
claims absent             no selectively disclosable claims
claims only               all of them required
claim_sets                OR of ANDs, ordered by preference, wallet decides, per credential
values                    OR within the list, exact type and value, best effort
credential_sets entries   AND between required entries
options                   OR of ANDs, no defined preference, user typically chooses
required                  default true
multiple                  default false, "may", not "must"
unknown members           silently ignored
aka_vcts                  further types, errata draft only, list concrete types instead
array position            position in the wallet's credential, not in your result
empty string              exists, does not trigger a fallback
no answer                 not a special case: timeout, error and refusal look alike
failure                   all or nothing
```

Before you ship a query:

- [ ] Would the request still work for a user whose credential lacks the conditional claims?
- [ ] Can the backend process **every** option?
- [ ] Is no preferred option guarded by `values` while a later one reveals more?
- [ ] Does every `values` filter appear in every option that needs it?
- [ ] Are all claims of all options covered by the registration certificate?
- [ ] Are the values re-checked on the server?
- [ ] Are multiple presentations linked to one person?
- [ ] Is there an option that can never be reached (section 5.5)?
- [ ] Does it still work if a wallet ignores optional sets and always takes the first option (section 14)?
- [ ] Are empty strings handled as missing?
- [ ] Are there a timeout and a neutral text for errors and silence (section 13.2)?
- [ ] Has the request been run through a validator and against a real wallet?

---

## 17. Edge case catalogue

The column "Basis" says how firm the answer is: **Spec** (1.0 Final), **Errata** (editor's drafts), **Derived** (follows from the rules, but is not stated), **Not defined**, **Rulebook** (PID or mDL).

### 17.1 Types and matching

| # | Situation | What applies | Basis | What to do |
|---|---|---|---|---|
| T1 | The credential inherits from the requested type but has a different `vct` | may be returned, may be missing | Spec / Errata | list concrete types |
| T2 | `meta` is `{}` for `dc+sd-jwt` | `vct_values` is REQUIRED for this format | Spec | always fill it |
| T3 | The format is unknown to the wallet | the query cannot be satisfied. If all formats are unknown: `vp_formats_not_supported` | Spec | offer a second format |
| T4 | A requested format is missing in your `vp_formats_supported` | `invalid_request` | Errata | derive both from the same configuration |
| T5 | Expired or revoked credential in the wallet | DCQL says nothing about it | Not defined | check validity and status yourself |
| T6 | The same person has two PIDs, for example on two phones | both are valid. The rulebook allows up to two enrolled wallet instances per eID | Rulebook | do not treat a second PID as fraud |
| T7 | Two Credential Queries have the same `id` | invalid | Spec | validator (section 20) |
| T8 | An `id` contains a dot or a space | invalid. Only letters, digits, `_` and `-` | Spec | validator |

### 17.2 Claims and paths

| # | Situation | What applies | Basis | What to do |
|---|---|---|---|---|
| C1 | The claim exists but is not selectively disclosable | you receive it whether you ask or not | Spec | ignore what you did not request |
| C2 | You request only claims that are always visible | allowed, the condition is satisfied | Derived | check whether you need them |
| C3 | The path leads to an empty array and ends with `null` | empty selection, so an error | Spec | request the array itself |
| C4 | `["degrees", null, "type"]`, and one element has no `type` | this element is dropped, the rest stays. An error only if nothing is left | Spec | do not count elements |
| C5 | `["degrees", null, "type"]`, and one element is not an object | error for the whole path | Spec | request the array itself |
| C6 | One claim is a parent of another, `["address"]` and `["address","locality"]` | redundant. 1.0 Final forbids pointing to the same claim twice | Spec / Derived | request only one of them |
| C7 | A claim name contains a dot or a slash | works, because a path is an array and not a string | Spec | never build paths with `split(".")` |
| C8 | mdoc path with three elements | processing error | Spec | request the whole element |
| C9 | The value is `null` in the credential | the element exists. `values` cannot match `null` | Derived | test it, treat it as missing |

### 17.3 `claim_sets`

| # | Situation | What applies | Basis | What to do |
|---|---|---|---|---|
| S1 | The wallet returns the second option although the first was possible | permitted (SHOULD, not MUST) | Spec | accept every option |
| S2 | The response contains the claims of two options | possible through always visible claims or a second query | Derived | count the first satisfied option |
| S3 | Two PIDs are held, only one satisfies the preferred option | which one is chosen is open | Not defined | accept both results |
| S4 | A single option in `claim_sets` | allowed. The same as `claims` with exactly these claims | Derived | leave `claim_sets` out |
| S5 | A claim appears in no option | it is never requested, but may count as over-asking (section 14) | Spec / Observed | delete it |
| S6 | An empty inner array, `[["a"], []]`, meant as "or nothing" | not a defined form. The options are lists of ids, and an empty one says nothing | Not defined | use an optional set, or variant C in section 8.3 |

### 17.4 `values`

| # | Situation | What applies | Basis | What to do |
|---|---|---|---|---|
| V1 | The wallet cannot read the value before consent | it cannot filter | Spec | backend check |
| V2 | `values: [false]` for the age flag, to find minors | formally possible, in practice indistinguishable from a refusal | Spec | request the flag without `values` |
| V3 | A float, `null` or an object in `values` | not allowed. Only strings, integers and booleans | Spec | validator |
| V4 | `values: [18]`, and the credential says `"18"` | no match, the type differs | Spec | look up the type of the issuer |
| V5 | A very long list, for example all postal codes of a region | allowed, but wallets SHOULD limit sizes | Errata | short lists, otherwise check in the backend |
| V6 | `values` with a single entry that identifies one person | the response confirms a guess | Spec (privacy) | do not do it |

### 17.5 `credential_sets` and `multiple`

| # | Situation | What applies | Basis | What to do |
|---|---|---|---|---|
| K1 | A query is referenced by no set | it is not requested | Spec | delete it. It may still count as over-asking |
| K2 | An id in `options` does not exist | invalid reference | Spec | validator |
| K3 | A query is in a required and in an optional set | it is mandatory through the required set | Derived | keep only the required set |
| K4 | All sets are optional and the user agrees to nothing | error response, never an empty `vp_token` | Errata | treat it as "no, thank you" |
| K5 | Half of an optional pair is available | the option is not complete. It must not count as satisfied | Spec | two separate sets, if half is useful |
| K6 | Both alternatives arrive | permitted if they belong to different sets, otherwise open | Not defined | use the first complete option, ignore the rest |
| K7 | `multiple: true` in a set with two ids | one array for each id. There is no pairing between the entries | Derived | match the entries by content |
| K8 | `multiple: true`, and the wallet sends one | correct | Spec | do not expect two |

### 17.6 People and data in Germany

| # | Situation | What applies | Basis | What to do |
|---|---|---|---|---|
| D1 | Unknown day of birth on the eID (`1960-00-00`) | `birthdate` is `1960-12-31`. `raw_eid_birth_date` shows the original | Rulebook | the computed age is never too high. For "at least" checks this is safe, for "at most" checks it is not |
| D2 | 18th birthday was yesterday, the PID is from last week | the flag is still `false` | Rulebook | explain, offer to renew the PID or a step-up with the birth date |
| D3 | The mDL is up to 12 months old | the flag may lag behind by up to a year | Rulebook | prefer the PID for age checks |
| D4 | No verified address | five empty strings, or omitted claims according to the developer guide | Rulebook / guide | handle both |
| D5 | Kosovo, unknown nationality, stateless | `XK`, `QU`, `QS` | Rulebook | extend your country list |
| D6 | Residence permit instead of an identity card | `source_document_type` is `AR`, `AS` or `AF` | Rulebook | do not limit to `ID` without a reason |
| D7 | Only one name, or a very long one | the rulebook caps strings at 150 characters | Rulebook | generous field lengths, no mandatory split |
| D8 | An old eID without nationality | `DE` is entered automatically for German identity cards | Rulebook | nothing |
| D9 | Name change after a marriage | the PID has to be renewed by the user. The driving licence may still show the old name | Rulebook / Derived | manual check instead of a rejection |
| D10 | The PID expires while the eID is still valid, or the other way round | `exp` belongs to the PID. The PID can outlive the eID | Rulebook | never infer the validity of the identity card |

---

## 18. What DCQL cannot express

| Requirement | Why not | What to do instead |
|---|---|---|
| "Between 18 and 25", "older than 25" | no comparisons and no ranges | request the birth date and compute, or use existing thresholds (`18` and `21`) |
| "Not from X" | no negation | request the claim, check in the backend |
| "Value not empty" | `""` is a value | check in the backend |
| "Prefer credential A to B" | no ranking in `options` | place A first, accept both. If A is a must when available: two requests |
| "Prefer the least data across all credentials" | `claim_sets` ranks inside one query only | offer only economical alternatives |
| "Exactly one of the two" | options say what is sufficient | ignore surplus answers |
| "At least two memberships", "at most three" | `multiple` has no numbers | count in the backend |
| "Two *different* credentials of one type" | several queries may hit the same credential | distinguishing `values`, otherwise count |
| "Both credentials belong to the same person" | no comparison across credentials | compare attributes (section 13.3) |
| "Name in A equals name in B" | no reference from one claim to another | compare in the backend |
| "All claims that exist" | no wildcard for claims | list them, `claim_sets` for missing ones |
| "Optional claim, the user decides" | `claim_sets` is not a menu | variant B or C in section 8.3 |
| "Category B in the driving licence" | no path into mdoc arrays | request `driving_privileges`, evaluate it |
| "C, but only if B was chosen" | sets do not refer to each other | put both into one option |
| "Not older than one week", "issued after …" | no condition on issuance or validity | check `nbf`, `exp` or an issuance claim in the backend |
| "Tell me why nothing came" | protected on purpose, so that nobody can be probed | explain the conditions **before** the request |

---

## 19. Versions of the specification

| Document | State | Use |
|---|---|---|
| OpenID4VP 1.0 Final | 9 July 2025 | the normative basis |
| 1.0 incorporating errata set 1 | editor's draft | shows how unclear passages are meant |
| 1.1 | editor's draft | next version |

In the repository state of 21 December 2026, the sections on DCQL and on claims path pointers are **identical** in the errata draft and in 1.1. For DCQL there is therefore no "1.1 syntax". Older copies of the 1.1 draft lack some of the points below.

What the drafts change compared with 1.0 Final, as far as it concerns DCQL:

| Topic | 1.0 Final | Errata draft and 1.1 | Section |
|---|---|---|---|
| Matching of `vct_values` | `vct`, inheriting types MAY be returned | three explicit ways including `aka_vcts` (RECOMMENDED) | 3.1 |
| Matching of `doctype_value` | implied | MUST be equal | 3.1 |
| Same claim twice in a query | MUST NOT | rule removed | 4.7 |
| Substitute elements in mdoc, `age_over_NN` | not mentioned | wallet SHOULD apply the rules of the document type | 4.4 |
| "Selectively disclosable" | used without a definition | defined for each format, including the parents of nested claims | 4.6 |
| Claims sent because of `transaction_data` | not mentioned | explicit exception to the ban on unrequested claims | 2 |
| Empty `vp_token` | not mentioned | MUST NOT be sent, an error response instead | 7.3 |
| Format missing in `vp_formats_supported` | not mentioned | `invalid_request` | 13.2 |
| Size limits for queries | not mentioned | wallets SHOULD enforce limits | 17.4 |

**Recommendation:** build queries that work under both readings: concrete types, no duplicate claims, no reliance on substitutes.

---

## 20. Checking queries automatically

Wallets have to ignore unknown members. Your build should not. The following JSON Schema (draft 2020-12) is **stricter than the specification on purpose**: it rejects every unknown member, and it knows only the two HAIP formats.

<!-- code:schema -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "required": ["credentials"],
  "additionalProperties": false,
  "properties": {
    "credentials": { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/query" } },
    "credential_sets": { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/set" } }
  },
  "$defs": {
    "id": { "type": "string", "pattern": "^[A-Za-z0-9_-]+$" },
    "idList": { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/id" } },
    "set": {
      "type": "object",
      "required": ["options"],
      "additionalProperties": false,
      "properties": {
        "options": { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/idList" } },
        "required": { "type": "boolean" }
      }
    },
    "claim": {
      "type": "object",
      "required": ["path"],
      "additionalProperties": false,
      "properties": {
        "id": { "$ref": "#/$defs/id" },
        "path": {
          "type": "array", "minItems": 1,
          "items": { "anyOf": [ { "type": "string" }, { "type": "null" }, { "type": "integer", "minimum": 0 } ] }
        },
        "values": {
          "type": "array", "minItems": 1,
          "items": { "type": ["string", "integer", "boolean"] }
        },
        "intent_to_retain": { "type": "boolean" }
      }
    },
    "authority": {
      "type": "object",
      "required": ["type", "values"],
      "additionalProperties": false,
      "properties": {
        "type": { "enum": ["aki", "etsi_tl", "openid_federation"] },
        "values": { "type": "array", "minItems": 1, "items": { "type": "string" } }
      }
    },
    "query": {
      "type": "object",
      "required": ["id", "format", "meta"],
      "additionalProperties": false,
      "properties": {
        "id": { "$ref": "#/$defs/id" },
        "format": { "enum": ["dc+sd-jwt", "mso_mdoc"] },
        "meta": { "type": "object" },
        "multiple": { "type": "boolean" },
        "require_cryptographic_holder_binding": { "type": "boolean" },
        "trusted_authorities": { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/authority" } },
        "claims": { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/claim" } },
        "claim_sets": { "type": "array", "minItems": 1, "items": { "$ref": "#/$defs/idList" } }
      },
      "allOf": [
        {
          "if": { "properties": { "format": { "const": "dc+sd-jwt" } } },
          "then": { "properties": {
            "meta": {
              "required": ["vct_values"], "additionalProperties": false,
              "properties": { "vct_values": { "type": "array", "minItems": 1, "items": { "type": "string" } } }
            },
            "claims": { "items": { "properties": { "intent_to_retain": false } } }
          } }
        },
        {
          "if": { "properties": { "format": { "const": "mso_mdoc" } } },
          "then": { "properties": {
            "meta": {
              "required": ["doctype_value"], "additionalProperties": false,
              "properties": { "doctype_value": { "type": "string" } }
            },
            "claims": { "items": { "properties": {
              "path": { "minItems": 2, "maxItems": 2, "items": { "type": "string" } }
            } } }
          } }
        },
        {
          "if": { "required": ["claim_sets"] },
          "then": {
            "required": ["claims"],
            "properties": { "claims": { "items": { "required": ["id", "path"] } } }
          }
        }
      ]
    }
  }
}
```

A schema cannot compare values with each other. Add these checks in code:

| # | Check | Severity |
|---|---|---|
| 1 | Ids in `credentials` are unique, claim ids are unique within their query | error |
| 2 | Every id in `claim_sets` exists in the `claims` of the same query | error |
| 3 | Every id in `options` exists in `credentials` | error |
| 4 | A path occurs only once in `claims` | error (1.0 Final) |
| 5 | A claim is in no `claim_sets` option | warning |
| 6 | A query is in no set although `credential_sets` exists | warning |
| 7 | A `claim_sets` option contains an earlier one (section 5.5) | warning |
| 8 | A claim with `values` in one option, and a later option without it (sections 6.6 and 6.7) | warning |
| 9 | No required set | warning |
| 10 | A path is not covered by the registration certificate | error |

---

## 21. Glossary

| Term | Meaning |
|---|---|
| **AKI** | Authority Key Identifier. Identifies the key of the CA that issued a certificate |
| **Batch issuance** | the issuer creates many copies of a credential with different keys, so that presentations cannot be linked |
| **Claim** | a single statement in a credential, for example the family name. In mdoc: data element |
| **Claims path pointer** | the array in `path` that leads to a claim |
| **Credential Query** | an entry in `credentials`: one kind of credential in one format |
| **Credential Set Query** | an entry in `credential_sets`: one need of the verifier with alternatives |
| **DC API** | Digital Credentials API. The browser or the operating system passes the request on to the wallet |
| **Disclosure** | the part of an SD-JWT that reveals one hidden claim |
| **HAIP** | High Assurance Interoperability Profile. Narrows OpenID4VP down to interoperable choices |
| **Holder binding** | proof that the presenter controls the key to which the credential was issued |
| **mdoc** | credential format of ISO/IEC 18013-5 in CBOR |
| **mDL** | mobile driving licence, an mdoc |
| **Over-asking** | the request goes beyond the registered purpose |
| **PID** | Person Identification Data, the digital identity in the EUDI Wallet |
| **Registration certificate** | states what a verifier may request and why |
| **SD-JWT VC** | JSON-based credential format with selective disclosure |
| **Selectively disclosable** | the claim can be left out of a presentation without breaking the signature |
| **`vct`** | type of an SD-JWT VC. In mdoc: document type |
| **Verifier** | whoever requests and checks the credentials. In EUDI terms: relying party |

---

## References

- [OpenID for Verifiable Presentations 1.0](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html): sections 6 (DCQL), 7 (claims path pointer), 8 (response), security and privacy considerations, appendix B (formats)
- [OpenID4VC High Assurance Interoperability Profile 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html)
- [German developer guide: PID reference](https://bmi.usercontent.opencode.de/eudi-wallet/developer-guide/resources/pid_reference/)
- [German developer guide: PID verifier guidelines](https://bmi.usercontent.opencode.de/eudi-wallet/developer-guide/rp/policies/pid_verifier_guidelines/)
- [German developer guide: registration certificate](https://bmi.usercontent.opencode.de/eudi-wallet/developer-guide/rp/guide/presentation/registrar_certificate_usage/)
- [EU reference implementation, Android wallet core](https://github.com/eu-digital-identity-wallet/eudi-lib-android-wallet-core/blob/main/README.md)
- [Credential pooling attacks and CRESTA (arXiv preprint)](https://arxiv.org/pdf/2610.41655)
- German PID Rulebook (PID-DE) 1.0.1; [published version](https://bmi.usercontent.opencode.de/eudi-wallet/eidas-2.0-architekturkonzept/content/features/PID/german-pid-rulebook/)
- Attestation Rulebook for the German Mobile Driving Licence 0.0.6 (draft), Kraftfahrt-Bundesamt
- [German developer guide: PID reference (second page)](https://bmi.usercontent.opencode.de/eudi-wallet/developer-guide/rp/pid_reference/)
- [OpenID4VP repository with the editor's drafts](https://github.com/openid/OpenID4VP) (state `0b0e68b`, 21 December 2026)
- [SD-JWT-based Verifiable Digital Credentials, draft 25](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-25): `aka_vcts`, claims that cannot be hidden
- [German wallet app for Android](https://github.com/german-national-wallet/de-eudi-wallet-android), [wallet core](https://github.com/german-national-wallet/eudi-lib-android-wallet-core/tree/develop-0.30.2)
- [German wallet app for iOS](https://github.com/german-national-wallet/de-eudi-wallet-ios), [wallet kit](https://github.com/german-national-wallet/de-eudi-lib-ios-wallet-kit)
- [d-you wallet: frequently asked questions](https://d-you.gov.de/faq)
- [inFranken: what is still open for d-you](https://www.infranken.de/ratgeber/verbraucher/digitaler-personalausweis-ab-2-januar-d-you-eudi-wallet-fuehrerschein-datenschutz-art-6403915)
