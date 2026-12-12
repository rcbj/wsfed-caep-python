<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# wsfed-caep

Server-side WS-Federation relying party for Python. It accepts SAML 2.0 bearer assertions, reads identity-provider federation metadata, writes relying-party metadata, verifies XML signatures, decrypts encrypted assertions, and remembers assertion ids so a bearer token cannot be replayed. A Shared Signals poll receiver for CAEP and RISC is included. The relying party does not start that receiver.

License: MIT. A pull request merged into `main` publishes the package to PyPI after the test workflow succeeds on that commit. A direct push does not. There is no API token: PyPI Trusted Publishing trades the workflow's GitHub OIDC token for a short-lived upload token, from the `pypi` environment, and PyPI holds the publisher for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. `develop` and `main` are the same commit when this tree is published; nothing here creates a remote.

## Usage

```python
from wsfed_caep import RelyingParty

rp = RelyingParty.from_file("wsfed.json")
request = rp.login(relay_state="/")
who = rp.handle_reply({"method": "POST", "url": "/wsfed", "body": body}, request.id)
```

JSON keys match the Node configuration: `realm`, `replyUrl`, `idpMetadata`, `privateKey`, `certificate`, `idpCa`, `idpEntityId`, `clockSkewSeconds`, `wantAssertionsEncrypted`, `allowUnsolicited`, `requestTokenType`, `signals`, `ssf`. `file:` and `env:` prefixes are accepted. The default subject attribute is `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier`.

`signals` omitted or `true` is on. The resolved configuration omits the key in that case. `false` is kept, does not start a receiver, and does not require transmitter metadata. Sign-in is unchanged either way: WS-Federation does not send OAuth scopes. Any other value raises a config error whose message is `signals must be true or false`.

```sh
docker compose build
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  wsfed-caep-python-demo \
  wsfed-caep generate-keys --config demo/wsfed.json
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/demo:/app/demo" \
  wsfed-caep-python-demo \
  wsfed-caep metadata --config demo/wsfed.json
```

The generated certificate's subject is `CN=wsfed-caep-python demo RP` (or `--cn`), `OU=<realm>` (cut at 64 characters), with the realm as a subjectAltName URI. The realm is `--realm`, else the configuration's; the install script passes the realm the demo serves.

**Plain http (#13).** Federation metadata from a URL and every Shared Signals transmitter call (configuration, JWKS, stream and poll) use https. A plain `http://` URL is refused before any connection unless its host is loopback (`127.0.0.0/8`, `::1`, `localhost`), because metadata carries the signing keys and Shared Signals carry SETs and the bearer token. A URL with userinfo is never loopback, and a URL with whitespace or a control character is refused. The `WsFedError` keeps the fetch's code (`metadata`, `ssf`) and names the scheme and host only. There is no opt-out. The relying party's own realm and reply URL may stay http; they are never fetched.

## Signature algorithms

`src/wsfed_caep/sigalgs.py` verifies every signature iya-sts can put on what this library receives. The verifier picks the algorithm from its own list and the key, never from the token alone: the key's `kty` must fit, an `EC` key's `crv` must be the algorithm's curve, and an `AKP` key's `alg` must name the algorithm.

Security Event Tokens are verified with these. HMAC and `none` are refused.

| Family | `alg` | Key |
|---|---|---|
| RSA | `RS256` `RS384` `RS512` `PS256` `PS384` `PS512` (PSS salt = hash length) | `RSA`, 2048 bits or more |
| ECDSA | `ES256` `ES384` `ES512` `ES256K`; signature `r \|\| s`, never DER | `EC` on `P-256`, `P-384`, `P-521`, `secp256k1` |
| EdDSA | `EdDSA` (RFC 8037): the key's `crv` decides, Ed25519 or Ed448 (empty context); `Ed25519` (RFC 9864) on an Ed25519 key only | `OKP` |
| ML-DSA (FIPS 204, RFC 9964) | `ML-DSA-44` `ML-DSA-65` `ML-DSA-87`, pure, empty context | `AKP` |
| SLH-DSA (FIPS 205) | `SLH-DSA-SHA2-128s` `SLH-DSA-SHAKE-128s`, pure, empty context | `AKP` |
| Composite ML-DSA (draft-ietf-jose-pq-composite-sigs-07 and -03) | `ML-DSA-44-ES256` `ML-DSA-65-ES256` `ML-DSA-65-ES384` `ML-DSA-87-ES384` `ML-DSA-44-Ed25519` `ML-DSA-65-Ed25519` `ML-DSA-87-Ed448`; both halves must verify; the -07 (`0x04` point, DER) and -03 (`x \|\| y`, `r \|\| s`) ECDSA encodings are both read | `AKP` |

XML signatures (the assertion inside a WS-Federation token) are checked with the identity provider certificate from the configuration or metadata, never the certificate in `KeyInfo`:

| SignatureMethod | Certificate key | SignatureValue |
|---|---|---|
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256`, `#rsa-sha384`, `#rsa-sha512` | RSA, 2048 bits or more | PKCS#1 v1.5 |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256`, `#ecdsa-sha384` | EC P-256, P-384 or P-521 | raw `r \|\| s` (DER is also read) |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44`, `#ml-dsa-65`, `#ml-dsa-87` | ML-DSA (RFC 9881) | pure, empty context |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | SLH-DSA-SHA2-128s (RFC 9909) | pure, empty context |

The post-quantum URIs come from draft-eastlake-rfc9231bis-xmlsec-uris-11 and may change. SHA-1 is refused. A Reference that lists no canonicalization Transform (iya-sts's ECDSA signatures list only `enveloped-signature`) is canonicalized with inclusive Canonical XML 1.0, as XMLDSig says.

ML-DSA, ECDSA, EdDSA and RSA are the `cryptography` package's (47 or later has ML-DSA with a context string). SLH-DSA is [`pqcrypto`](https://pypi.org/project/pqcrypto/) (Apache-2.0), because `cryptography` has no SLH-DSA. `tests/test_signature_algorithms.py` runs every vector in `tests/fixtures/sig-interop` (made by iya-sts's signer) through the library's public verification path and fails if a listed algorithm has no passing vector.

## Embedded PEP

Ask iya-sts's authorization policy whether a signed-in person may act on a resource, through the embedded Remote PEP (the shared [`iya-pep`](https://github.com/rcbj/iya-pep-python) package; iya-sts [#1206](https://github.com/rcbj/iya-sts/issues/1206)). **[docs/remote-pep.md](docs/remote-pep.md) is the full guide**: setting up iya-sts, choosing `central` or `local`, every configuration member, obligations, policy-change events, operating it and troubleshooting.

The PEP is optional: the `pep` extra. `pip install "wsfed-caep[pep]"` installs an `iya-pep` release from PyPI, and `-r requirements-pep.txt` pins the one this library is tested with (`iya-pep==0.1.0`). The engine is not vendored. Without the package the library works, and a `pep` section is refused at load with how to install it. The Docker `test` stage and the demo stage install the extra from the pin.

```json
"pep": { "name": "pep-orders", "mode": "local", "assertionKey": "pep-key.pem" }
```

```python
from wsfed_caep.pep import access_of

decision = party.decide_session(receiver, session_id, login, access_of("read", "order", "42"))
status = decision.http_status()  # 200 for a Permit, 403 for anything else
```

The section is off unless present. A section without `mode` is `local`. `pdpUrl` defaults to the identity provider's entityID (the realm issuer, `/realm/<id>` included). `application` defaults to `realm`. `signals` is the library's. `tlsCa` is `idpCa`. The PEP's key must be its own: `RelyingParty` refuses `pep.assertionKey` equal to `privateKey`, and `SignalsReceiver` refuses it equal to the receiver's TLS client key, both by JWK thumbprint. Only the claims the realm's AuthZEN catalogue declares are sent. The subject id is the `name` claim, else the NameID. `nameidentifier` is the opaque sub and is never the id. Every PEP failure (no policy yet, iya-sts unreachable, an engine fault) is Unavailable, and `http_status()` answers 403 like a Deny. `decide` does not throw once `iya_pep` is installed. A `SignalsReceiver` given the PEP asks its stream for `pep-policies-changed`, adds the application as an opaque subject that is never removed, and tells the PEP whether the stream is `requested`, `excluded` or `down`. The demo protects `/orders/{id}` and `/attribute-protected` and answers each with the decision's `http_status()` after its own 401 for no sign-in.

## Thread safety

- **One `RelyingParty` is shared by every request thread.** `login`, `handle_reply`, `logout`, `metadata` and the PEP calls may be called from any number of threads at once. An assertion is accepted once even when several threads present it together: `MemoryReplayCache` checks and records in one step under a lock.
- **One `SignalsReceiver` is shared too.** `track` and `untrack` may be called from request threads while the poll thread ends sessions. Calls about the same person are serialised, index change and Add or Remove Subject together, so the transmitter's last word on a person matches whether they are signed in; calls about different people do not wait for each other.
- **A replacement replay cache or session index must be thread-safe.** It is called from request threads and the poll thread at once, and must make each method atomic, as the memory ones do. An index that also offers `peek(local_id)` lets the receiver serialise per person; one without it is serialised as a whole.
- **The demo** builds its application once, before it listens, and ends only the sessions of the person a session-revoked event names.

## Tests

```bash
docker build --target test .
```

The suite runs in a container. `tests/test_concurrency.py` is the concurrency suite: barrier-started threads over many rounds for the replay cache, the session index, Shared Signals ordering, and the demo with several browsers.

The suite includes a stub identity provider. Those tests do not start iya-sts.

`python3 scripts/live_iya_sts.py` is the live half. It uses iya-sts (the latest main branch, in memory mode with persistence and clustering off, when `IYA_STS_URL` is unset; `IYA_STS_IMAGE` starts a fresh container from an image), copies this checkout to a scratch build context, builds the demo image, runs the install script inside it (which registers the demo, generates the key pair and writes the `idpCa` chain), then builds the demo image again so it carries the chain, checks the image holds the chain and no key, starts the demo with no CA mount, signs in through `GET /login`, and requires a credential-change event and a session-revoked event on `GET /live-status`. The second event ends the local session. `--pep` (or `LIVE_PEP=1`) also mounts `pep-key.pem`, runs central and then local (`WSFED_CONFIG=/app/demo/wsfed.pep-local.json`), checks both pages, requires central and local to agree, and requires a policy change to arrive on the event stream. The result has `pep.central` and `pep.local`. It uses the host's Python and Docker and does not import this library. It uses two high ports (defaults 18556 and 18656, `LIVE_STS_PORT` and `LIVE_DEMO_PORT`) and never binds 3000, 8081 or 18481-18495. No secret appears on a docker command line, and sign-in requests are logged by fixed labels, not URLs. The nightly workflow (06:35 UTC) runs the unit suite and this script once every 24 hours. `scripts/live_authzen.py` and `scripts/live_ui.py` are separate; the nightly script does not run them.

## Demo with its embedded PEP

**Shared Signals identity.** With an `ssf` block and signals on, the install script lets the application manage its own stream (`oauthAllowedScope` `ssf.manage`, a member of `SSF_MANAGE`). It then has the realm issue the application a TLS client certificate (`POST /admin-api/applications/issue-tls-client-certificate`, `keyAlg` `ec-p256`). The key goes to `demo/generated/ssf-client.key` (mode 0600, decrypted with `openssl`, never printed). The leaf and chain go to `demo/generated/ssf-client.crt`, and the script names both in `ssf.clientKey` and `ssf.clientCertificate`. A re-run keeps a certificate the application still holds. Earlier versions pinned the relying party's self-signed certificate. Once the new certificate is in place, the script removes both by that certificate's SHA-256. A missing anchor, or a 403, does not stop the run. `.dockerignore` keeps the key and certificate out of the image. Compose mounts `demo/generated` read-only.

One command registers the demo and sets up its PEP:

```sh
ADMIN_API_CLIENT_SECRET=... python3 scripts/configure_iya_sts.py --idp https://localhost:8443 --pep central
```

A bare `--pep` is `local`. It needs an iya-sts with embedded-PEP support (iya-sts #2026–#2028) and `openssl` (the demo image has it; the live script runs this command inside that image). Beside the registration it creates the PEP's service account (`pep-wsfed-caep-python-demo`, or `--pep-name`) in `remote-peps`, makes its P-256 key in `demo/generated/pep-key.pem` (0600, never printed, never in the image), certifies it bound to the demo's application, adds the catalogue row `subject.acr` → `urn:example:acr`, gives the application its own enforced policy (read on an order needs an `acr`; read on `attribute-protected` needs the directory attribute `attr1=abc123`; anything else is denied; the realm root is never touched), and writes the `pep` section into `demo/wsfed.json` with `assertionKey` left as `file:generated/pep-key.pem`. Run it again with `--pep local` to switch modes: the account and key are kept, and so is the policy unless it is this script's own (`urn:example:wsfeddemo-orders`), which is brought up to date. The application display name is `wsfed-caep-python demo`. [docs/remote-pep.md](docs/remote-pep.md#the-demo) has the details.

**`GET /attribute-protected`** is decided on a directory attribute rather than a claim: the policy permits `read` on `attribute-protected` when the person's `attr1` is `abc123`, and the PEP asks iya-sts's PIP for it. Defining `attr1` uses a second token, `admin:read admin:security`, and only when `--pep` is set, so a nightly run against an older iya-sts does not call that path. The page is 401 when signed out, 200 with the heading Allowed on a Permit, 403 with Not allowed on a Deny, and 403 with No decision when the PEP could not decide. `GET /orders/{id}` is `read` (a Permit may say Order) and any other method is `write`. The signed-in page shows the username.

## Credentials

Every credential the library, the demo and its scripts use: what it is, where it lives, and how it is replaced. Paths are relative to `demo/`. No script prints a key, a password or a secret: only paths.

### The application's own credentials

These are the relying party's own credentials, for its WS-Federation registration and sign-in and for its Shared Signals stream.

| Credential | What it is | Made or issued by | Where it lives | Used for | How iya-sts learns of it | Rotation |
|---|---|---|---|---|---|---|
| WS-Federation key pair | An RSA key and a self-signed certificate. The subject is `CN=wsfed-caep-python demo RP, OU=<realm>` with the realm as a subjectAltName URI. | `wsfed-caep generate-keys`, run inside the demo image. The install script runs that when neither file exists. It does not generate the key on the host. | `privateKey` → `generated/rp.key` and `certificate` → `generated/rp.crt`. | Decrypting encrypted assertions. It is also the receiver's TLS client identity when the configuration names no `ssf.clientCertificate`. | The registration is the realm and the reply URL. The install script writes `generated/rp-metadata.xml` and does not upload it. Earlier versions pinned this certificate for Shared Signals; the current one removes that. | Run `generate-keys` again inside the image, then the install script, then restart the demo. |
| Shared Signals client certificate | An EC P-256 key and a TLS client certificate (`clientAuth`, subjectAltName `urn:sts:application:<realm>`), with its chain. | iya-sts's realm tls-client Issuing CA, through `POST /admin-api/applications/issue-tls-client-certificate` (`keyAlg` `ec-p256`), called by the install script whenever signals are on. The one-time encrypted key is decrypted with `openssl`. The password is passed as `WSFED_SSF_CLIENT_KEY_PASSWORD` and is never printed. | `ssf.clientKey` → `generated/ssf-client.key` (0600) and `ssf.clientCertificate` → `generated/ssf-client.crt` (leaf, then chain). | Mutual TLS on every call the receiver makes to `/ssf/*`. | iya-sts issued it, and the application's record lists it. | Revoke it, or delete the two files, then run the install script again and restart the demo. A re-run keeps a certificate the application still holds. |
| Fallback: the WS-Federation key pair at `/ssf/*` | The row above's key pair, presented when `ssf.clientCertificate` and `ssf.clientKey` are absent. | (as above) | (as above) | Mutual TLS at `/ssf/*`. | Only if an administrator trusts that self-signed certificate. The install script no longer sets this up. | (as above) |
| Test user's password | The password of `wsfed-caep-python-demo-user` (`--test-user`). | `WSFED_DEMO_USER_PASSWORD` when set; otherwise iya-sts generates one when the install script creates the user. | `generated/wsfed-caep-python-demo-user.password` (0600), written only when iya-sts generated it. Only the path is printed. | Signing in at iya-sts's sign-in page. | It is iya-sts's directory entry. | Set `WSFED_DEMO_USER_PASSWORD` and run the install script again, or change it on the console. |
| Session cookie key | 32 random bytes per demo process, used for HMAC. | The demo. | Memory only. | Signing the `sid` and `wsfed_pending` cookies. | It doesn't. | Every restart. |

The live script makes its own users and passwords for each run and keeps them in memory. They reach containers as `-e NAME`.

### The embedded PEP's credentials

The PEP is a separate client of iya-sts with an identity of its own; [docs/remote-pep.md](docs/remote-pep.md#credentials) has the details.

| Credential | What it is | Made or issued by | Where it lives | Used for | Rotation |
|---|---|---|---|---|---|
| The PEP's service account | `pep-wsfed-caep-python-demo` (`--pep-name`): a service account with no password (`credential: none`), owned by `admin-write`, and a member of `remote-peps`. | The install script (`--pep`), only when `GET /users?user=` says it doesn't exist. | iya-sts's directory; the `pep` section's `name`. | Being the PEP: the bound application, registration and audit name it. | Kept on every run. |
| The PEP's key | An EC P-256 key. | `openssl genpkey`, where the install script runs. Inside the live script that is the demo image. Only its certificate request (`CN=<name>`) is sent, to `POST /admin-api/xacml/issue-pep-credential` with `application` = the realm. | `pep.assertionKey` → `generated/pep-key.pem` (0600). It is never printed and never in the image. | Signing the PEP's assertion for its access tokens. | `--pep` keeps an existing key and only binds it again (`set-pep-application`). To replace it, delete the file and run `--pep` again. |

The library refuses a PEP key that is one of the application's own keys. `RelyingParty.create` refuses `pep.assertionKey` equal to `privateKey`, and `SignalsReceiver` refuses it equal to the receiver's TLS client key, including `ssf.clientKey`. Both compare JWK thumbprints, and a thumbprint that cannot be computed refuses the configuration (`config`).

### Install-time only

| Credential | What it is | Where it lives | Used for |
|---|---|---|---|
| The management client's secret | The secret of iya-sts's `sts-api-client`. | `ADMIN_API_CLIENT_SECRET` (or `STS_ADMIN_API_CLIENT_SECRET`) in the environment of `scripts/configure_iya_sts.py`. It is never written to a file or printed. | A `client_credentials` token with `admin:read admin:write` for every management call. A second token, `admin:read admin:security`, is minted only for the one `--pep` call that defines the realm's custom attribute `attr1`. |

Neither the demo nor the library ever sees this secret.

### Trust material

All of it is public; none of it is a secret.

| What | Where | What it verifies |
|---|---|---|
| iya-sts's listener CA chain | `idpCa` → `generated/idp-ca.pem`, written by the install script on every run through `scripts/trust_chain.py` and copied into the demo image at `/app/demo/generated/idp-ca.pem`. | iya-sts's TLS certificate, for the metadata fetch, every Shared Signals call, and the PEP's calls (`tlsCa` defaults to `idpCa`). |
| The identity provider's metadata | `idpMetadata` → `generated/idp-metadata.xml`. | The XML signature on every security token. Its `entityID` is the PEP's default `pdpUrl`. |
| The transmitter's JWKS | Fetched at run time from the transmitter's `jwks_uri`. | The signature on every Security Event Token. |
| The relying party's metadata | `generated/rp-metadata.xml`, written by the install script before the Shared Signals client certificate exists, so the document does not read that certificate. After the realm issues it, the script waits until `ssf.clientKey` and `ssf.clientCertificate` are readable. | Nothing here; it is for an identity provider that wants this relying party's encryption certificate. |

### Development and product iya-sts

- **Realm-issued certificates work in both modes.** A certificate iya-sts issues chains to its Service Root. The main port trusts that Root while issued client certificates are trusted, so nothing has to be pinned in its client-certificate truststore.
- **Why not pin the RP's certificate.** That truststore is process-wide. A self-signed certificate added there is trusted for every realm and ties the Shared Signals identity to the WS-Federation key pair. The install script has the realm issue a certificate and removes the anchor earlier versions added.
- **Development checks fewer passwords.** iya-sts's development sign-in page checks no password: the username is the identity. Product checks the test user's password.
- **The PEP's credential is the same in both modes:** its certified key and the `remote-peps` membership.

## Layout

- `src/wsfed_caep/` library (`pep.py` builds the embedded PEP when a section is present)
- `tests/` pytest, fixtures, stub identity provider, the AuthZEN table
- `demo/app.py` stdlib HTTP demo
- `docs/remote-pep.md` the embedded PEP
- `scripts/configure_iya_sts.py` registers the demo with iya-sts, writes the listener CA trust chain to the file `idpCa` names, and `--pep` sets up the embedded PEP
- `scripts/trust_chain.py` holds `save_trust_chain()` and refreshes that file
- `scripts/live_iya_sts.py` live sign-in against iya-sts; `--pep` checks central, local, both pages and a policy change
- `scripts/live_authzen.py` central against local for the AuthZEN table, inside the demo image
- `scripts/live_ui.py` and `scripts/live_ui_browser.py` a headless browser through the two protected pages
- `.github/workflows/nightly.yml` unit suite and live script, once every 24 hours
- `Dockerfile`, `docker-compose.yml` (`network_mode: host`, `PORT=3000`)

## The iya-sts trust chain (`idpCa`)

`idpCa` in `demo/wsfed.json` names the iya-sts TLS listener CA trust chain the library trusts for the IdP metadata URL and the Shared Signals transmitter. The default is `file:generated/idp-ca.pem`, relative to `demo/`. The value may also be a plain path, `env:<NAME>`, or the PEM itself. The library loads every certificate in it as a trust anchor (`ssl` `load_verify_locations(cadata=...)`), so the whole chain works and OpenSSL ends the path at the self-signed Root. The presented leaf must still verify to one of those anchors (a forged leaf followed by the real CA certificates is refused), and the host name is checked against the leaf's subject alternative names (a DNS name, or an IP literal such as `127.0.0.1`).

`scripts/configure_iya_sts.py`, the install script, writes that file on every run (`scripts/trust_chain.py`, `save_trust_chain()`). It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page. A password iya-sts generates for the test user is never printed: it goes to `demo/generated/<user>.password`, mode 0600.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image, and rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`: the relying party's key, certificate and the IdP metadata stay out of the image (compose still mounts `demo/generated` read-only for them). A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `idpCa` file.

The mechanism is `COPY demo ./demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, both BuildKit and the classic builder fail. A directory COPY of `demo/` (which always exists) succeeds in both. `python scripts/trust_chain.py --config demo/wsfed.json --idp <iya-sts URL>` refreshes the file by hand.

## Demo

The signed-in home page has three tabs: **Identity**, **CAEP & RISC events** (**Request verification event**), and **Policy enforcement** (four panes: Decisions, Cached policy, The PEP, and Control plane). [docs/remote-pep.md](docs/remote-pep.md) describes them.

`PORT` defaults to 3000. A loopback realm and reply URL follow that port. Any other host stays as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. The default `http://localhost:3000` is not an explicit public URL. `GET /healthz` returns `200` and the body `ok` even when generated keys are absent. `GET /login` redirects to the identity provider with `wa=wsignin1.0`, `wtrealm`, `wreply`, and `wctx`. The reply URL accepts the sign-in POST and `wsignoutcleanup1.0`. `POST /logout` signs out, including at the identity provider. `GET /live-status` is JSON: `signedIn`, `subject`, the receiver state, and the Shared Signals events this process has accepted (`type` and `jti` only). No token is in that body.

Demo JSON uses `file:` paths under `demo/generated/`. Those keys are not in the tree. `"signals"` is omitted, so the receiver is on when a transmitter is configured.

```sh
PORT=40123 docker compose up --build
```
