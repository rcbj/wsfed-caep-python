<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# wsfed-caep

Python port of the server-side WS-Federation relying party. Import `wsfed_caep`. Distribution name `wsfed-caep`. License MIT (`LICENSE`). A pull request merged into `main` publishes the package to PyPI after the test workflow succeeds on that commit. A direct push does not. There is no API token: PyPI Trusted Publishing trades the workflow's GitHub OIDC token for a short-lived upload token, from the `pypi` environment, and PyPI holds the publisher for this repository and `publish.yml`. A release happens when the library's files changed since the last release's tag: `publish.yml` takes one patch above the highest published version, publishes it, and creates the matching tag and GitHub Release. A change to tests, the demo, or the docs releases nothing. To choose a version or start a new minor, raise `VERSION`; the version is stamped in CI and is not committed, so the manifests can trail what is published. When this tree is published, `develop` and `main` are the same commit.

## Usage

`RelyingParty.from_file("wsfed.json")`, then `login(relay_state=...)` and `handle_reply({"method", "url", "body"}, request_id)`. JSON keys are the Node keys. Methods are snake_case: `from_file`, `login`, `handle_reply`, `resolve_config`, `read_config_file`.

The party accepts SAML 2.0 assertions with bearer confirmation `urn:oasis:names:tc:SAML:2.0:cm:bearer`. It reads IdP metadata, writes RP metadata, verifies XML signatures (README, [Signature algorithms](docs/algorithms.md#signature-algorithms)), decrypts encrypted elements, and caches assertion ids. Status success is `urn:oasis:names:tc:SAML:2.0:status:Success`. The default subject attribute is `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/nameidentifier`. `wsfed-caep generate-keys --alg` writes an RSA, EC or ML-KEM key and a certificate for it.

Signature algorithms: README, [Signature algorithms](docs/algorithms.md#signature-algorithms), is the one list (every JWS `alg` and full XML SignatureMethod URI, certificate key types, runtime); keep it in step with `sigalgs.py` (`JWS_ALGS`, `XML_SIGNATURE_METHODS`). `tests/test_signature_algorithms.py` runs the iya-sts interop vectors in `tests/fixtures/sig-interop` and fails if a listed algorithm has no passing case. A Reference with no c14n Transform is canonicalized inclusively: do not "fix" rcbj/iya-sts#2692 (ECDSA assertions nested in an RSTR fail their digest) by assuming exclusive c14n.

Signing and encryption: the same section's "Signed by the library" table (no protocol message is signed; only the `generate-keys` certificate, `x509util.create_key_pair`, and the Shared Signals mTLS handshake) and the README's [Encryption algorithms](docs/algorithms.md#encryption-algorithms) section (`encryption.py`: RSA-OAEP with the digest and MGF1 read independently, ECDH-ES with ConcatKDF and kw-aes, ML-KEM with HKDF (`pqkem.py` for ML-KEM-512), AES-GCM, AES-CBC only with `allowCbcEncryption`, one `DECRYPT_FAILED` error; `deckeys.py` loads an RSA (2048+), EC or ML-KEM `privateKey`; `metadata.encryption_methods` lists exactly what is accepted, and an EC key is not published until rcbj/iya-sts#2710) are read from the code. Change them with it. `tests/test_outbound.py` decrypts the iya-sts vectors in `tests/fixtures/outbound/xmlenc`.

## Embedded PEP

A `pep` section builds an `iya_pep` PEP after metadata is read. `pdpUrl` defaults to the identity provider's entityID. `application` defaults to `realm`. `mode` defaults to `local`. `http_status()` is 200 only for a Permit. The package is the optional `pep` extra. `pyproject.toml` names the lowest release that works (`iya-pep>=0.1.0`), and `requirements-pep.txt` pins the release the suite is tested with (`iya-pep==0.1.0`), by version from PyPI, never a git commit or a branch; bump the pin there. `tests/test_pep_pin.py` holds both. It is not vendored. A `pep` section without it is refused at load. The Dockerfile installs the extra from the pin before `pytest` and in the demo image. [docs/remote-pep.md](docs/remote-pep.md) is the guide. `party.decide_session(receiver, session_id, login, access)` denies an ended or untracked session without asking.

## signals

Omitted or `true` means on. The resolved configuration omits `signals` in that case. `false` does not start the receiver and does not require transmitter metadata. The relying party never starts the receiver itself; `SignalsReceiver` is separate. Sign-in does not change when signals are off, because WS-Federation does not send OAuth scopes. A non-boolean raises a config error: `signals must be true or false`. The shipped demo omits the key.

**Plain http (#13).** `send()` in `src/wsfed_caep/http_client.py` is the one place every fetch goes through (metadata URL, SSF configuration, JWKS, stream and poll). It refuses a URL with whitespace or a control character, and plain `http://` to a host that is not loopback (`127.0.0.0/8`, `::1`, `localhost`, by `is_loopback_host()` on the urlsplit hostname), before any lookup or connection, keeping the fetch's `WsFedError` code and naming only `http://host[:port]`; userinfo is never loopback. `http.client` follows no redirect, so there is no redirect target to check. No opt-out. `tests/test_plain_http.py` covers it; `http://0.0.0.0:<port>` reaches a 127.0.0.1 listener on Linux, so its tripwire listener proves no connection is opened.

## Session state

`docs/session-state.md` is the page; keep it in step with the code. `ssf/session_index.py`'s `MemorySessionIndex` is a `token_cache.SealedCache` (AES-256-GCM envelopes, AAD `iya-token-cache/v1` + namespace + slot + kid, HMAC slot keys, `sub`/`email`/`sid` indexes in the same store, idle and absolute lifetimes and the session's `expires_at` checked at read, compare-and-set writes) over a `MemoryRecordStore` with a `RandomCacheKeyProvider` by default; `store=` and `cache_key_provider=` share it between processes. `peek` and `take` read without the expiry check. `token.py` hands the replay cache `replay.replay_key(issuer, id)`, never the id. `DEFAULT_ENDING_EVENTS` includes `identifier-changed`; `credential-change` does not end a session. `harden_process()` is opt-in, never called by the library.

## Tests

```bash
docker build --target test .
```

The `test` stage runs `pip install --no-cache-dir -r requirements-pep.txt ".[dev,pep]" && pytest` in `python:3.15-slim`. GitHub Actions uses `docker build --target test`. Do not run pytest on the host. The demo image does not run the suite. It installs the same package, and `openssl`, because the install script's `--pep` key is made there.

Pytest covers the stub IdP (a signed SAML assertion the library accepts), replay, metadata, the self-signed certificate, the SSF poll receiver, the setup script's plan, the embedded PEP against a stub PDP, the AuthZEN table in `local` mode, and the demo handler. Those tests do not start iya-sts. The PEP tests need `iya_pep`, which the image installs.

`python3 scripts/live_iya_sts.py` runs the install script inside the demo image against a scratch copy of this checkout (writing the `idpCa` chain), then builds the demo image again (which carries the chain), starts it with no CA mount, signs it in to iya-sts and checks credential-change and session-revoked on `GET /live-status`. `--pep` checks central against local, both protected pages, and a policy change on the event stream. The nightly workflow (06:35 UTC) runs the unit suite and that script once every 24 hours. Neither binds port 3000, 8081 or 18481-18495; the live defaults are 18556 and 18656. `scripts/live_authzen.py` uses 18558 and 18658. Secrets reach docker as `-e NAME`, and sign-in requests are logged by fixed labels, never URLs. `tests/test_trust_chain.py`: the install script writes the whole chain to `idpCa`'s path every run; the library trusts an HTTPS IdP through that file, refuses a forged leaf followed by the real CA certificates, and refuses the right chain under the wrong host name; a generated password goes to a 0600 file and is not printed. `tests/test_password_file.py`: that file is opened with mode 0600 (never wider, even for a moment), an existing wider file is narrowed to 0600, and a user name that is not a file name is refused.

## Layout

`src/wsfed_caep/` library (`ssf/` is the poll receiver, `pep.py` the embedded PEP). `tests/` pytest. `demo/app.py` stdlib server. `docs/remote-pep.md` the PEP guide. `scripts/configure_iya_sts.py` registers the demo with iya-sts, writes the `idpCa` chain (`scripts/trust_chain.py`) and, with `--pep`, the PEP; the container `PORT` wins over the shell `PORT`. `scripts/live_iya_sts.py` is the live sign-in. `scripts/live_authzen.py`, `scripts/live_ui.py` and `scripts/live_ui_browser.py` are the AuthZEN and browser checks. `.github/workflows/nightly.yml` runs the unit suite and the live script once every 24 hours. `Dockerfile` and comment-free `docker-compose.yml` use `network_mode: host`, `ENV PORT=3000`, and a health check of `http://127.0.0.1:${PORT}/healthz`. The live script never binds 3000, 8081 or 18481-18495.

## The iya-sts trust chain (`idpCa`)

`idpCa` in `demo/wsfed.json` names the iya-sts TLS listener CA trust chain the library trusts for the IdP metadata URL and the Shared Signals transmitter. The default is `file:generated/idp-ca.pem`, relative to `demo/`. The value may also be a plain path, `env:<NAME>`, or the PEM itself. The library loads every certificate in it as a trust anchor (`ssl` `load_verify_locations(cadata=...)`), so the whole chain works and OpenSSL ends the path at the self-signed Root. The presented leaf must still verify to one of those anchors (a forged leaf followed by the real CA certificates is refused), and the host name is checked against the leaf's subject alternative names (a DNS name, or an IP literal such as `127.0.0.1`).

`scripts/configure_iya_sts.py`, the install script, writes that file on every run (`scripts/trust_chain.py`, `save_trust_chain()`). It saves the whole chain iya-sts publishes at `GET /tls/server-certificate` (leaf, TLS Issuing CA, Intermediate, Root), or the chain from the TLS handshake when that path does not answer. It prints the path, the trust anchor's subject and its SHA-256 fingerprint. Compare the anchor with the Root CA on iya-sts's PKI page. A password iya-sts generates for the test user is never printed: it goes to `demo/generated/<user>.password`, mode 0600.

The demo image build copies that file into the image at `/app/demo/generated/idp-ca.pem`, so the image trusts that iya-sts with no bind mount and no fetch. Run the install script before you build the image, and rebuild the image after running the install script against a different iya-sts. `.dockerignore` admits only that file from `demo/generated`: the relying party's key, certificate and the IdP metadata stay out of the image (compose still mounts `demo/generated` read-only for them). A build with no chain file yet (a fresh clone, CI) still succeeds; the image then has no `idpCa` file.

The mechanism is `COPY demo ./demo` plus `.dockerignore`'s `demo/generated/*` and `!demo/generated/idp-ca.pem`. Do not replace it with a COPY that names the file or globs for it: when the file is absent, both BuildKit and the classic builder fail. A directory COPY of `demo/` (which always exists) succeeds in both. `python scripts/trust_chain.py --config demo/wsfed.json --idp <iya-sts URL>` refreshes the file by hand.

## Demo

`PORT` defaults to 3000. Loopback realm and reply URLs follow the running port. Other hosts stay as written. `PUBLIC_URL` or `--public-url` replaces the origin and keeps the path. `GET /healthz` returns `200` and `ok`. The page links to `/login`, which redirects with `wa=wsignin1.0`, `wtrealm`, `wreply`, and `wctx`. The reply URL handles the POST and sign-out cleanup. `POST /logout` signs out. Signed in, the page shows the username and links Home, Order 42 and Attribute-protected. `GET /orders/{id}` is `read` and any other method is `write`. `GET /attribute-protected` is always `read` of `attr1`. No sign-in is 401. A decision's `http_status()` is the response: 200 only for a Permit. `GET /live-status` is JSON: `signedIn`, `subject`, the receiver state, accepted Shared Signals events (`type` and `jti` only), and `pep` when a section is present. `GET /pep-status` is that status alone, holds no secret, and answers 401 `sign in first` without a sign-in, as Rust's demo does. Demo JSON uses `file:` placeholders. Do not commit `demo/generated`.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
