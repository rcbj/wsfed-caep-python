---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Signature algorithms

### Verified

`src/wsfed_caep/sigalgs.py` verifies every signature iya-sts can put on what this library receives: the Security Event Tokens on the signal stream (`ssf/jws.py`, `verify_compact_jws`) and the XML Signature on the SAML 2.0 assertion carried in a WS-Federation token (`signature.py`, `verify_signed`). The algorithm is taken from the library's own list and must fit the key; it is never taken from the token alone.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | JWS, RSASSA-PKCS1-v1_5 SHA-256 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `RS384` | JWS, RSASSA-PKCS1-v1_5 SHA-384 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `RS512` | JWS, RSASSA-PKCS1-v1_5 SHA-512 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `PS256` | JWS, RSASSA-PSS SHA-256 | Security Event Tokens | `RSA` key, 2048 bits or more; salt = hash length |
| `PS384` | JWS, RSASSA-PSS SHA-384 | Security Event Tokens | `RSA` key, 2048 bits or more; salt = hash length |
| `PS512` | JWS, RSASSA-PSS SHA-512 | Security Event Tokens | `RSA` key, 2048 bits or more; salt = hash length |
| `ES256` | JWS, ECDSA P-256 SHA-256 | Security Event Tokens | `EC` key on `P-256`; signature `r \|\| s`, never DER |
| `ES384` | JWS, ECDSA P-384 SHA-384 | Security Event Tokens | `EC` key on `P-384`; `r \|\| s` |
| `ES512` | JWS, ECDSA P-521 SHA-512 | Security Event Tokens | `EC` key on `P-521`; `r \|\| s` |
| `ES256K` | JWS, ECDSA secp256k1 SHA-256 (RFC 8812) | Security Event Tokens | `EC` key on `secp256k1`; `r \|\| s` |
| `EdDSA` | JWS, EdDSA (RFC 8037) | Security Event Tokens | `OKP` key; its `crv` decides: Ed25519, or Ed448 with an empty context |
| `Ed25519` | JWS, EdDSA on Ed25519 (RFC 9864) | Security Event Tokens | `OKP` key with `crv` `Ed25519` only. iya-sts does not sign with this name; the test signs one locally |
| `ML-DSA-44` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key, `alg` `ML-DSA-65`; pure, empty context |
| `ML-DSA-87` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key, `alg` `ML-DSA-87`; pure, empty context |
| `SLH-DSA-SHA2-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP` key, `alg` `SLH-DSA-SHA2-128s`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP` key, `alg` `SLH-DSA-SHAKE-128s`; pure, empty context |
| `ML-DSA-44-ES256` | JWS, composite ML-DSA-44 + ECDSA P-256 | Security Event Tokens | `AKP` key; -07 and -03 encodings |
| `ML-DSA-65-ES256` | JWS, composite ML-DSA-65 + ECDSA P-256 | Security Event Tokens | `AKP` key; -07 and -03 encodings |
| `ML-DSA-65-ES384` | JWS, composite ML-DSA-65 + ECDSA P-384 | Security Event Tokens | `AKP` key; a -07 name; either ECDSA encoding is read |
| `ML-DSA-87-ES384` | JWS, composite ML-DSA-87 + ECDSA P-384 | Security Event Tokens | `AKP` key; -07 and -03 encodings |
| `ML-DSA-44-Ed25519` | JWS, composite ML-DSA-44 + Ed25519 | Security Event Tokens | `AKP` key |
| `ML-DSA-65-Ed25519` | JWS, composite ML-DSA-65 + Ed25519 | Security Event Tokens | `AKP` key; a -03 name |
| `ML-DSA-87-Ed448` | JWS, composite ML-DSA-87 + Ed448 | Security Event Tokens | `AKP` key; a -03 name; SHAKE256 pre-hash, 64 octets |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA PKCS#1 v1.5 SHA-256 | the SAML 2.0 assertion in the RSTR | RSA certificate key, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA PKCS#1 v1.5 SHA-384 | the SAML 2.0 assertion in the RSTR | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA PKCS#1 v1.5 SHA-512 | the SAML 2.0 assertion in the RSTR | RSA, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA SHA-256 | the SAML 2.0 assertion in the RSTR | EC P-256, P-384 or P-521; raw `r \|\| s` (XML Signature 1.1), never DER. See rcbj/iya-sts#2692 below |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA SHA-384 | the SAML 2.0 assertion in the RSTR | EC P-256, P-384 or P-521; raw `r \|\| s` (XML Signature 1.1), never DER. See rcbj/iya-sts#2692 below |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA-44 | the SAML 2.0 assertion in the RSTR | ML-DSA-44 certificate key (RFC 9881); pure, empty context |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA-65 | the SAML 2.0 assertion in the RSTR | ML-DSA-65 certificate key; pure, empty context |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA-87 | the SAML 2.0 assertion in the RSTR | ML-DSA-87 certificate key; pure, empty context |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA-SHA2-128s | the SAML 2.0 assertion in the RSTR | SLH-DSA-SHA2-128s certificate key (RFC 9909); pure, empty context |

- **Certificates.** The XML signature is checked with the identity provider's signing certificates from the configuration or metadata, never with the certificate in `KeyInfo` alone. Metadata accepts any certificate that parses; the key must then fit the SignatureMethod: RSA of 2048 bits or more, EC on P-256, P-384 or P-521 (any of the three with either ECDSA method), ML-DSA-44/65/87 (OIDs `2.16.840.1.101.3.4.3.17`–`.19`) or SLH-DSA-SHA2-128s (`2.16.840.1.101.3.4.3.20`), parameters absent. DigestMethod is SHA-256, SHA-384 or SHA-512. The relying party only accepts SAML 2.0 assertions; a SAML 1.1 token is refused before any signature check.
- **Composites.** The draft-ietf-jose-pq-composite-sigs-07 and -03 encodings are both read (-07: `0x04` point and DER ECDSA; -03: `x || y` and `r || s`), and both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. Registered names: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (RFC 9964), `ES256K` (RFC 8812), `EdDSA` (RFC 8037), `Ed25519` (RFC 9864). The `SLH-DSA-*` JWS names and the seven composite names are draft names. The post-quantum XML URIs come from an individual draft, draft-eastlake-rfc9231bis-xmlsec-uris-11, and may change.
- **Keys.** A SET's key comes from the transmitter's JWKS: by `kid` when the header has one, `use` `sig` or absent, `alg` absent or equal. The key must fit the algorithm: `kty`, the EC curve, the OKP `crv`, the AKP `alg`. RSA under 2048 bits, or with an even exponent or one below 3, is refused.
- **Refused.** An unsigned SET, `alg` `none`, `HS256`/`HS384`/`HS512`, any name not in the table (including `Ed448`, `ESP256`, `ESP384`, `ESP512`), a `crit` header, and every SHA-1 XML method (`rsa-sha1`, `ecdsa-sha1`).
- **Canonicalization.** A Reference that lists no canonicalization Transform is canonicalized with inclusive Canonical XML 1.0, as XMLDSig section 4.4.3.2 says.
- **rcbj/iya-sts#2692.** iya-sts's ECDSA XML signatures list only the `enveloped-signature` Transform and omit exclusive c14n. In WS-Federation the assertion is always nested inside the RSTR, so until #2692 is fixed an ECDSA-signed assertion from iya-sts fails its digest here. This library follows XML Signature and does not work around it; use an RSA or post-quantum signing key for a WS-Federation realm.
- **Runtime.** Python 3.11 or later (the Docker images use 3.15). The JWS algorithms RS, PS, ES, ES256K and EdDSA are joserfc's, and the XML SignatureMethods rsa, ecdsa and ml-dsa are signxml's ([Providers](#providers)); both rest on `cryptography` 50 or later (Apache-2.0 or BSD-3-Clause), which this library's own ML-DSA JWS and composite code also uses. SLH-DSA is `pqcrypto` 1.0.0 or later (Apache-2.0), because `cryptography` has no SLH-DSA. XML is `lxml` 6.2.x (BSD-3-Clause), the release line whose libxml2 (2.14.6) is the one python-xmlsec 1.3.18's wheels are built on; python-xmlsec does not load beside any other, so the two are pinned as a pair.
- **Interop.** `tests/test_signature_algorithms.py` runs every vector in `tests/fixtures/sig-interop` (made by iya-sts's signer) through `verify_compact_jws` and `verify_signed`: every valid one verifies and every altered one is refused. `test_every_listed_jws_algorithm_has_a_passing_case` and `test_every_listed_xml_method_has_a_passing_vector` fail if an allowed algorithm has nothing that verifies.

### Signed by the library

This library signs no protocol message. The `wsignin1.0` sign-in request (`RelyingParty.login`) and the `wsignout1.0` sign-out URL (`RelyingParty.logout`) are plain query strings, as WS-Federation passive requests are, and the relying-party metadata (`metadata.write_rp_metadata`) is not signed. The only signatures it makes are these:

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| The certificate written by `wsfed-caep generate-keys` (`x509util.create_key_pair`) | `--alg rsa`: `sha256WithRSAEncryption`, self-signed; `ec-p256/384/521`: `ecdsa-with-SHA256/384/512`, self-signed; `ml-kem-512/768/1024`: ML-DSA-65 by a one-off issuer key (`CN=<cn> issuer`) that is discarded, because an ML-KEM key cannot sign (the certificate is a public-key container) | `rsa` | RSA 3072 bits (`--bits`), EC P-256/384/521, ML-KEM | CLI only; key usage `digitalSignature` and `keyEncipherment` (RSA), `digitalSignature` and `keyAgreement` (EC), `keyEncipherment` (ML-KEM); not a CA |
| The TLS client handshake to the Shared Signals transmitter (mutual TLS) | Whatever Python's `ssl` (OpenSSL) negotiates for the key | — | `ssf.clientKey` (any key OpenSSL accepts; the demo's is EC P-256), or else the relying party's `privateKey` when it is RSA or EC (an ML-KEM key cannot be a TLS key) | `ssf.clientCertificate` and `ssf.clientKey`; else `privateKey` and `certificate` (`ResolvedConfig.ssf_tls_client`) |

At configuration time `config.client_identity_problem` signs a fixed test string (RSA PKCS#1 v1.5 SHA-256, or ECDSA SHA-256) only to check that the key matches its certificate; nothing is sent. The optional embedded PEP (`pep` section, the `iya-pep` package) signs its own assertion and DPoP proofs with `pep.assertionKey`; that is `iya-pep`'s signing, and this library only refuses a PEP key that is its `privateKey` (RSA or EC; an ML-KEM key cannot be a signing key).

## Providers

Every algorithm above is verified or decrypted by one of two providers, and `src/wsfed_caep/providers.py` is the one table that says which. `standard` is a maintained library: [joserfc](https://pypi.org/project/joserfc/) 1.8.0 or later (BSD-3-Clause) for the Security Event Token JWS, [signxml](https://pypi.org/project/signxml/) 5.6.1 or later (Apache-2.0) for XML Signature, [python-xmlsec](https://pypi.org/project/xmlsec/) 1.3.18 or later (MIT; its wheels carry xmlsec1 1.3.13) for XML Encryption. `iya` is this library's own code, kept only for what those libraries do not support yet. The checks in the list above (which algorithms are accepted, key types and sizes, the configured certificates and the transmitter's JWKS as the only keys, exactly one Reference to the element itself, duplicate IDs, the one decryption error) are made above both providers and do not depend on which one runs.

| Algorithm | Kind | Provider |
|---|---|---|
| `RS256` | JWS | `standard`: joserfc |
| `RS384` | JWS | `standard`: joserfc |
| `RS512` | JWS | `standard`: joserfc |
| `PS256` | JWS | `standard`: joserfc |
| `PS384` | JWS | `standard`: joserfc |
| `PS512` | JWS | `standard`: joserfc |
| `ES256` | JWS | `standard`: joserfc |
| `ES384` | JWS | `standard`: joserfc |
| `ES512` | JWS | `standard`: joserfc |
| `ES256K` | JWS | `standard`: joserfc |
| `EdDSA` | JWS | `standard`: joserfc |
| `Ed25519` | JWS | `standard`: joserfc |
| `ML-DSA-44` | JWS | `iya`: joserfc 1.8.0 has no ML-DSA and no AKP key type |
| `ML-DSA-65` | JWS | `iya`: joserfc 1.8.0 has no ML-DSA and no AKP key type |
| `ML-DSA-87` | JWS | `iya`: joserfc 1.8.0 has no ML-DSA and no AKP key type |
| `SLH-DSA-SHA2-128s` | JWS | `iya`: draft name; no joserfc release has it |
| `SLH-DSA-SHAKE-128s` | JWS | `iya`: draft name; no joserfc release has it |
| `ML-DSA-44-ES256` | JWS | `iya`: draft name; no joserfc release has it |
| `ML-DSA-65-ES256` | JWS | `iya`: draft name; no joserfc release has it |
| `ML-DSA-65-ES384` | JWS | `iya`: draft name; no joserfc release has it |
| `ML-DSA-87-ES384` | JWS | `iya`: draft name; no joserfc release has it |
| `ML-DSA-44-Ed25519` | JWS | `iya`: draft name; no joserfc release has it |
| `ML-DSA-65-Ed25519` | JWS | `iya`: draft name; no joserfc release has it |
| `ML-DSA-87-Ed448` | JWS | `iya`: draft name; no joserfc release has it |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature | `standard`: signxml |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature | `standard`: signxml |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature | `standard`: signxml |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature | `standard`: signxml |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature | `standard`: signxml |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature | `standard`: signxml |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature | `standard`: signxml |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature | `standard`: signxml |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature | `iya`: signxml 5.6.1 has no SLH-DSA |
| `http://www.w3.org/2009/xmlenc11#rsa-oaep` | XML Encryption key management | `standard`: python-xmlsec |
| `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` | XML Encryption key management | `standard`: python-xmlsec |
| `http://www.w3.org/2001/04/xmlenc#kw-aes128` | XML Encryption key management | `iya`: python-xmlsec 1.3.18 fails the iya-sts ECDH-ES vector |
| `http://www.w3.org/2001/04/xmlenc#kw-aes192` | XML Encryption key management | `iya`: python-xmlsec 1.3.18 fails the iya-sts ECDH-ES vector |
| `http://www.w3.org/2001/04/xmlenc#kw-aes256` | XML Encryption key management | `iya`: python-xmlsec 1.3.18 fails the iya-sts ECDH-ES vector |
| `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512` | XML Encryption key management | `iya`: no xmlsec1 release has ML-KEM |
| `http://www.w3.org/2026/08/xmldsig-more#ml-kem-768` | XML Encryption key management | `iya`: no xmlsec1 release has ML-KEM |
| `http://www.w3.org/2026/08/xmldsig-more#ml-kem-1024` | XML Encryption key management | `iya`: no xmlsec1 release has ML-KEM |
| `http://www.w3.org/2009/xmlenc11#aes128-gcm` | XML Encryption content | `standard`: python-xmlsec |
| `http://www.w3.org/2009/xmlenc11#aes192-gcm` | XML Encryption content | `standard`: python-xmlsec |
| `http://www.w3.org/2009/xmlenc11#aes256-gcm` | XML Encryption content | `standard`: python-xmlsec |
| `http://www.w3.org/2001/04/xmlenc#aes128-cbc` | XML Encryption content | `standard`: python-xmlsec |
| `http://www.w3.org/2001/04/xmlenc#aes192-cbc` | XML Encryption content | `standard`: python-xmlsec |
| `http://www.w3.org/2001/04/xmlenc#aes256-cbc` | XML Encryption content | `standard`: python-xmlsec |

- **How each is used.** joserfc parses every SET and applies a per-call allow-list of the one `alg` chosen; the `iya` JWS algorithms are joserfc algorithm models held in this library's own table, built once at import, and verified through joserfc's parsing; joserfc's own tables are never changed, and joserfc's EdDSA deprecation warning is not raised (`ssf/jose.py`). signxml gets a detached copy of the assertion with its `KeyInfo` removed and the configured certificate, expects exactly one Reference, and only the octets it reports as signed are read afterwards (`xmldsig.py`). python-xmlsec decrypts the one chosen `EncryptedKey` and then the `EncryptedData` with the key given explicitly, never one found through `KeyInfo` (`xmlenc.py`); an `iya` key transport hands it the content key. python-xmlsec is imported on first use, so a relying party that receives no encrypted token works where it cannot be loaded.
- **Refusals the providers brought.** Base64url segments are decoded strictly: a SET segment or JWK member that is not the one canonical encoding of its octets (a spare low bit set in its last character, padding, a stray character) is refused. ML-DSA XML signatures require the empty context: a `SignatureMethod` with any child element (such as a `SignatureContext`) is refused. DER-encoded ECDSA XML signature values are no longer read; XML Signature 1.1 defines raw `r || s`, which is what iya-sts sends. Any `crit` header member, even `null`, is refused before joserfc sees the header.
- **Size limits.** A SET is refused, with the message `the SET is larger than this receiver accepts`, when an encoded segment is longer than 65536 characters (header), 1048576 (payload) or 16384 (signature). They allow an x5c chain of ML-DSA-87 certificates, an 8192-bit RSA signature and an SLH-DSA-SHA2-128s signature (10475 characters). joserfc is given the same limits, so it never refuses first.
- **Messages.** No caller-visible message carries a library's exception text; the library logs it at debug level on the `wsfed_caep` logger.
- **Moving a row.** `IYA_PENDING` in `providers.py` names, for each `iya` row, the library release expected to add it. `tests/test_providers.py` fails when a pinned library starts supporting an `iya` row (flip the row, delete its note, and the vectors must still pass) or stops supporting a `standard` one, and checks that every vector goes through the provider its row names.

## Encryption algorithms

The library decrypts; it encrypts nothing. Decryption is `src/wsfed_caep/encryption.py` (`decrypt_element`) with the relying party's `privateKey` matching `certificate` (`deckeys.load_decryption_key`): RSA of at least 2048 bits (smaller is refused; `generate-keys` makes 3072), EC P-256/384/521, or ML-KEM-512/768/1024 (RFC 9935 PKCS#8 holding the 64-octet seed, alone or with the expanded key as OpenSSL 3.5 writes it; the certificate's SPKI is `id-alg-ml-kem-*`). iya-sts encrypts no WS-Federation token today (OUTBOUND_SPEC section 7); the methods below are the ones it uses for SAML (section 10), so a WS-Federation identity provider that encrypts the same way is read.

| What | Key management | Content encryption | Refused | Config |
|---|---|---|---|---|
| The token in the RSTR as `saml:EncryptedAssertion` or a bare `xenc:EncryptedData`, `saml:EncryptedID` in the `Subject`, `saml:EncryptedAttribute` in an `AttributeStatement` (`token.py`) | **RSA:** `http://www.w3.org/2009/xmlenc11#rsa-oaep` and `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`. The OAEP `ds:DigestMethod` (`http://www.w3.org/2000/09/xmldsig#sha1`, the default when absent, `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384`, `http://www.w3.org/2001/04/xmlenc#sha512`) and the MGF1 hash (`xenc11:MGF` `http://www.w3.org/2009/xmlenc11#mgf1sha1` (default), `#mgf1sha256`, `#mgf1sha384`, `#mgf1sha512`; always SHA-1 for `rsa-oaep-mgf1p`) are read independently. No OAEP label. **EC:** `http://www.w3.org/2009/xmlenc11#ECDH-ES` (`xenc:AgreementMethod` in the `EncryptedKey`'s `KeyInfo`, the originator's `dsig11:ECKeyValue` on the key's curve) with `http://www.w3.org/2009/xmlenc11#ConcatKDF` (DigestMethod SHA-256/384/512) and `http://www.w3.org/2001/04/xmlenc#kw-aes128`, `#kw-aes192`, `#kw-aes256`. **ML-KEM:** `http://www.w3.org/2026/08/xmldsig-more#ml-kem-512`, `#ml-kem-768`, `#ml-kem-1024` with `xenc11:KeyDerivationMethod` `http://www.w3.org/2021/04/xmldsig-more#hkdf`, `HKDFParams` PRF `http://www.w3.org/2001/04/xmldsig-more#hmac-sha256` (or `-sha384`, `-sha512`), `Info` and `Salt` as sent, `KeyLength` the cipher's; the CipherValue is the ML-KEM ciphertext and the HKDF output is the content key (draft-eastlake-rfc9231bis-xmlsec-uris). The first `xenc:EncryptedKey` inside the element is used | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (12-byte IV, 16-byte tag). `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` only with `allowCbcEncryption` (unauthenticated; off by default); their padding is XML Encryption's: only the last octet (1 to 16) is read | RSA PKCS#1 v1.5 (`http://www.w3.org/2001/04/xmlenc#rsa-1_5`) and every other key transport; DH, ECDH on another curve; a key management that does not fit the key; an HKDF `KeyLength` that is not the cipher's; AES-CBC without `allowCbcEncryption`; 3DES and every other content algorithm; an `EncryptedKey` reached only by `RetrievalMethod` or held elsewhere | `privateKey` and `certificate`; `allowCbcEncryption` (default `false`). `wantAssertionsEncrypted` (default `false`) refuses an unencrypted assertion; an encrypted one is decrypted whenever a key is configured |

Every cryptographic failure (a wrong key, an altered key or ciphertext, a GCM tag, CBC padding, a content key of the wrong length, text that is not UTF-8) is the one error `the encrypted element cannot be decrypted with this relying party's key`, so no failure tells a padding error from a wrong key. `tests/test_outbound.py` decrypts every iya-sts vector in `tests/fixtures/outbound/xmlenc` (ML-KEM-512/768/1024, RSA `rsa-oaep` and `rsa-oaep-mgf1p`, EC P-256), fails each with a wrong key and with altered values, and reads every key type through `handle_reply`.

**Encryption key in metadata.** When `certificate` is set, `write_rp_metadata` publishes it in a `md:KeyDescriptor use="encryption"` with exactly the `md:EncryptionMethod`s accepted for its key type (`metadata.encryption_methods`): the GCM ciphers (and the CBC ones when `allowCbcEncryption` is on), then the key management URIs. An **EC** key is not published: iya-sts refuses metadata with an EC encryption key ([rcbj/iya-sts#2710](https://github.com/rcbj/iya-sts/issues/2710)).

**Making the key.** `wsfed-caep generate-keys --alg <alg>` (`rsa`, the default, `ec-p256`, `ec-p384`, `ec-p521`, `ml-kem-512`, `ml-kem-768`, `ml-kem-1024`). OpenSSL 3.5 makes an ML-KEM pair too: `openssl genpkey -algorithm ML-KEM-768 -out rp.key`, `openssl pkey -in rp.key -pubout -out rp.pub`, then a certificate for that public key issued by any signing key you hold: `openssl x509 -new -subj "/CN=rp encryption" -force_pubkey rp.pub -CA ca.crt -CAkey ca.key -days 1095 -extfile ext.cnf -out rp.crt` with `ext.cnf` holding `keyUsage=critical,keyEncipherment`. An ML-KEM `privateKey` cannot be the Shared Signals TLS client key; give `ssf.clientCertificate` and `ssf.clientKey`.

**Runtime:** RSA-OAEP, AES-GCM and AES-CBC are python-xmlsec's ([Providers](#providers)); ECDH, AES Key Wrap, ConcatKDF, HKDF and ML-KEM-768/1024 are the `cryptography` package's (50 or later), driven by this library's own code; ML-KEM-512 decapsulation is `pqcrypto`'s, from the expanded key `pqkem.mlkem_expand` derives from the 64-octet seed (FIPS 203, checked against the certificate's public key). TLS (to the metadata URL and the Shared Signals transmitter) is the platform's: Python's `ssl` module over OpenSSL.

**Other cryptography:** the sign-in request id carried in `wctx` is 20 random bytes (`secrets.token_hex(20)`, `RelyingParty.login`); the replay cache keys assertions by their `ID` (`replay.py`); the generated certificate's subject key identifier is SHA-1 of the public key (RFC 5280 method 1, an identifier, not a signature).
