# Changelog — waffle-commons/auth

All notable changes to this component are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Released in lockstep with the Waffle Commons umbrella tag.

## [Unreleased]

### Added
- `JwtAuthenticator` and `BasicAuthenticator` take an optional `realm` (default `api`). A rejection carries the scheme's `WWW-Authenticate` challenge through the contracts' `AuthenticationChallengeExceptionInterface`: `Bearer realm="…", error="invalid_token"` on `InvalidTokenException` (RFC 6750 §3), `Basic realm="…", charset="UTF-8"` on the new `AuthenticationChallengeException` (RFC 7617 §2). A realm a quoted header value cannot carry is refused at construction (FRZ-03).
- `Exception\ClientCredentialsException`: an OAuth failure that is also a PSR-18 `ClientExceptionInterface` (D-013).
- `BasicAuthenticator` takes an optional PSR-3 `logger`, its last parameter: at construction, it is told which users have a weak password hash (MD5-crypt, a bcrypt cost below 10, SHA-crypt rounds below 5,000). Such a hash still logs its user in.
- `JwksKeyResolver::RETRY_INTERVAL` (10 seconds).
- `AuthenticationMiddleware` takes an optional `ClientIpResolverInterface`, its last parameter: a rejection is logged with the client behind the trusted proxies (`ip`) and the TCP peer (`peer`).
- Tests: the literal W3C test vectors of Web Authentication Level 3 (§16, the Recommendation of 25 August 2026) run through `WebAuthnLibAdapter` (SPK-03). Examples 16.2 (ES256, no attestation) and 16.6 (a 1023-byte credential id) register, then authenticate with the credential their registration produced; 16.4 and 16.5 (ceremonies in a cross-origin iframe) are refused, at registration and at authentication. Eight refusals each change one thing against 16.2: the challenge and the user-verification requirement in both ceremonies, the RP ID and the origin at registration, the signature and the signed authenticator data at authentication. The examples with an attestation statement are outside the adapter's scope, since it verifies the `none` format only. The self-signed fixture no longer stands in for the vectors (the beta5 note below).

### Deprecated
- `WebAuthn\WebAuthnChallengeStoreInterface`: the store is a contract, `Waffle\Commons\Contracts\Auth\WebAuthn\WebAuthnChallengeStoreInterface`, which this one extends until it is removed in 1.0.0-RC1 (D-039).
- `WebAuthn\WebAuthnCeremony::finishRegistration()`: use `completeRegistration()`, which replays the options the server kept. Removed in 1.0.0-RC1.
- `Codec\Base64Url::encode()` and `decode()`, with their class: use utils' `Codec\Base64Url`, which they delegate to. Removed in 1.0.0-RC1.

### Security
- `web-auth/webauthn-lib` 5.3.18 (GHSA-3m9m-888v-4275: an `x5c` sent as a CBOR map bypassed attestation chain validation); the floor is now `^5.3.18`. The lock also takes `spomky-labs/cbor-php` 3.5.2 and `spomky-labs/pki-framework` 1.6.4, which fix the advisories published on 2026-12-05 (memory exhaustion in CBOR decoding, and the name, path and policy checks of certificate chains) and on 2026-12-31 (GHSA-g5f9-xc77-6mhq: maps nested through their keys make CBOR decoding take seconds and exhaust memory).
- S-A01-01.
- S-B1-02 (MEDIUM, queue).
- S-B1-07 (LOW, queue).
- S-B1-08 (LOW, queue).
- S-A04-01 (MEDIUM, auth).
- S-A04-02 (MEDIUM, auth).
- S-A07-02 (MEDIUM, auth).
- S-W2-03 (LOW, auth).
- S-WA-01 (MEDIUM, auth).
- S-WA-02 (MEDIUM, auth).
- S-WA-03 (LOW, auth).
- S-WA-05 (LOW, auth).
- S-A04-04 (LOW, auth).
- S-A04-05 (LOW, auth).
- S-A07-06 (LOW, auth).
- S-A04-09 (LOW, auth).
- S-A07-05 (LOW, auth).
- S-A03-04 (LOW, auth).
- SPK-03, W3C example 16.4 (LOW, auth).
- Second audit, S-A04-02 (LOW, utils): the fix is in `waffle-commons/utils`; the JWT suite covers it.
- Second audit, S-A10-03 (MEDIUM, auth).
- Second audit, S-A04-01 (LOW, auth).
- Second audit, S-A04-03 (LOW, auth).
- Second audit, S-WA-01 (LOW, auth).
- Second audit, S-WA-02 (LOW, auth).
- `symfony/serializer` `~8.1.15 || ^8.2.2`, the first releases without the published advisories (CVE-2026-133752, CVE-2026-133761, and the seven of 2026-12-16: CVE-2026-149609, -149611, -149613, -149614, -149615, -149636 and -151725), so a project can no longer resolve an affected version. 8.2.0 and 8.2.1 are affected too, which the constraint excludes. The lock also takes `spomky-labs/pki-framework` 1.7.0 (GHSA-p4fv-3wh4-fgcj: the cost of a certificate chain's name constraints).
- Second audit, S-A09-02 (LOW, auth).
- Second audit, S-A03-01 (MEDIUM, skeleton).

### Changed
- `WebAuthnAuthenticator` reads at most 64 KiB of an assertion body, sixteen levels deep: the caller is not authenticated yet, and a browser sends a few kilobytes. A longer or deeper body is refused (401).
- **The 0.1.0-beta8 auth contracts (FRZ-01).**
  - `JwtAuthenticator` and `BasicAuthenticator` match their scheme name case-insensitively, followed by one or more spaces (RFC 9110 §11.1, D-011, D-012).
  - `ClientCredentialsProvider` throws `ClientCredentialsException` when the grant fails, instead of `OauthException`, and `AuthenticatedSettlingClient::settleRequests()` settles a request a provider refuses as that failure instead of throwing: the rest of the batch still goes out (D-013).
  - `TokenSet::isExpired()` requires the caller's time: the set no longer reads the system clock (D-024).
  - `WebAuthnAuthenticator` and `WebAuthnCeremony` take the contracts' WebAuthn stores and compare-and-set interface. Auth's own `SignCountCompareAndSetInterface` and `WebAuthnRegistrationStoreInterface`, added during this release, are gone (D-037, D-038). `WebAuthnAuthenticator::CEREMONY_HEADER` is the contract's constant (D-040).
  - `UserIdentity::$claims` is typed `array<string, scalar|array|null>` (D-015).
- `WebAuthn\WebAuthnLibAdapter` is a `readonly` class: its constructor sets everything it holds, once. A container now locks on every boot (D-076), so its dev-mode compliance scan (DIAG-02) checks each shared service, and it refused the adapter's plain properties.
- Depends on `waffle-commons/utils` (allowed by the perimeter).
- **Breaking:** requires PHP `^8.5.14` (was `^8.5`), the security release of December 2026.
- CI: TruffleHog v3.100.1 (pinned with its `version:` input), igor-php 0.11.0 (pinned for every step of the igor job), Composer 2.11.2 and the Codecov CLI v11.3.2, each a fixed release.
- Development dependencies: PHPUnit 12.5.45, psalm 6.21.4, igor-php `^0.11.0` and mago `^1.61`. `phpunit.xml` drops `cacheResult`, the PHPUnit 12.5 default.
- `composer igor` runs `scripts/igor-pinned.sh`: igor-php 0.11.0, the release pinned there, kept in `vendor/` after its first download.
- `composer mago` runs `scripts/mago-pinned.sh`: Mago 1.61.0, the release pinned there, checked against its SHA-256 before it runs, kept in `vendor/` after its first download.
- `igor.json`: `Psr\` is back among the safe namespaces, which igor's own defaults include.
- Three method-level `#[WorkerSafe]` marks on writes through the injected PSR-16 store are gone: with `Psr\` among igor's safe namespaces, igor no longer flags them.
- The decoded JSON shapes (JWT header and claims, OIDC discovery, token responses, WebAuthn options) are documented as `array<string, scalar|array|null>` instead of `mixed` values (M-security-02); `UserIdentity::$claims` keeps the contracts' `UserIdentityInterface` type.
- `BasicAuthenticator` accepts bcrypt costs 4 to 14, SHA-crypt (`$5$`, `$6$`) rounds 1 to 1,000,000, and Argon2 hashes with memory 8 KiB per lane to 256 MiB, time 1 to 8 and threads 1 to 16 (the PHP defaults included); a configured hash outside these bounds aborts construction with `InvalidCredentialConfigurationException`, whose message names them.
- An RS256 key is an RSA key of 2048 bits or more (RFC 7518 §3.3), wherever it comes from: `StaticKeyResolver` throws `MissingAuthSecretException` at construction for any other `RS256` key, and `JwtValidator` refuses a token whose resolver returns one. The keys of a JWKS already had to be.
- `JwksKeyResolver` remembers a failed fetch: while the provider is down and no key document is cached, one request every 10 seconds asks it again, and the others are refused at once.
- `StaticKeyResolver`: an HS-family key must carry 32 bytes of key material; a hex or base64 (or base64url) key is decoded before counting, and the material must hold at least 10 distinct bytes, no repeated 8-byte sequence and no `changeme` placeholder. Construction otherwise throws `MissingAuthSecretException`, whose message states the rule.
- Secrets must carry 32 bytes of key material; hex and base64 are decoded first. `StaticKeyResolver`, `AuthBridgeSigner`, `AuthBridgeVerifier`, `OauthTransactionCodec`, the WebAuthn decoy secret and every configured `ApiKeyAuthenticator` key share the rule of utils' `Security\KeyMaterial` (at least 10 distinct bytes, no repeated 8-byte sequence, no `changeme` in the key or in its decoded bytes) and otherwise throw `MissingAuthSecretException`, whose message states the rule. An even-length all-digit API key reads as hex, so it needs 64 digits.
- `OauthClient::exchangeCode()` marks the authorization code and the PKCE verifier `#[\SensitiveParameter]`, and `createAuthorizationUrl()` its state, nonce and code challenge (M-security-04).
- M-security-05: `Codec\Base64Url` delegates to utils' `Codec\Base64Url`, the one copy the security paths share; its API and behaviour are unchanged.
- M-http-20: `Credential\HostAllowList` uses utils' `Http\DefaultPort::web()` for the default port of the two schemes credentials may travel over.

## [0.1.0-beta7] — 2026-11

**Theme: outbound credentials over concurrent batches.**

### Added
- `Client\AuthenticatedSettlingClient` (RFC-021 §4.7, RFC-024 §3.3) — the outbound credentials decorator over a settling client (the contracts' `HttpClient\SettlingClientInterface`): every supporting provider attaches its credentials to each request, and `sendRequests()`, `settleRequests()` and `promise()` go to the inner client as one batch or promise instead of one request at a time. Put it under the resilience decorators so credentials are applied again on every attempt. `AuthenticatedClient` stays the plain PSR-18 decorator; both share `Client\Credentials`.

## [0.1.0-beta6] — 2026-09

**Theme: authentication hardening.**

### Fixed
- `BasicAuthenticator` always performs a password-hash-shaped comparison against a precomputed dummy hash, closing the username-enumeration timing side-channel that contradicted its own constant-time docblock (CWE-208).
- `StaticKeyResolver` enforces the `Constant::MIN_SECRET_BYTES` (32) floor for HS* algorithms at construction, matching every sibling secret consumer; previously only an empty string was rejected.
- Authentication-failure audit logging carries the client IP and is wired to the SECURITY channel in both reference apps (Beta6 audit FIX-01).

### Documentation
- The README now links into the central Diátaxis documentation tree (DOC-02).

## [0.1.0-beta5] — 2026-07-08

**Theme: WebAuthn / passkeys (RFC-021 AUTH-01).**

### Added
- **WebAuthn / passkeys (AUTH-01)** — `WebAuthnLibAdapter`, the stateless
  cryptographic core wrapping the audited `web-auth/webauthn-lib`
  (registration + assertion ceremonies, `none` attestation, ES256/RS256). The
  adapter takes a constructor-configurable **user-verification (UV) requirement**
  (`'preferred'` default, `'required'` for passwordless logins). When
  `'required'`, the requirement is advertised on both the registration and the
  assertion options so the library's `CheckUserVerification` step rejects any
  authenticator response missing the UV flag (fail-closed; an unsupported value
  is rejected at construction).

### Dependencies
- Promoted `symfony/serializer` and `symfony/uid` from transitive to declared
  `require` (used directly by `WebAuthnLibAdapter`).
- Declared `spomky-labs/cbor-php` and `web-auth/cose-lib` in `require-dev`
  (used directly by the WebAuthn test fixture).

### Notes
- **W3C-test-vector acceptance criterion (AUTH-01) — accepted, equivalent
  substitution.** The criterion is satisfied via an *equivalent self-signing
  fixture* (`tests/.../Helper/WebAuthnFixtureFactory`) rather than the literal
  FIDO/W3C interop vectors, which do not ship offline with the installed
  `web-auth/webauthn-lib` distribution. The fixture plays the authenticator role
  end-to-end with the **same** audited primitives the adapter verifies with (a
  real ES256 keypair via openssl, the `spomky-labs/cbor-php` CBOR encoder, and
  the `web-auth/cose-lib` signer), so an accept is cryptographically equivalent
  to passing a literal vector — only the keypair's provenance differs, not the
  validation code path. The deviation is also documented prominently in the
  fixture's class docblock.

## [0.1.0-beta4] — 2026-06-13

### Changed
- Worker-safety migration to igor-php 0.7 (`#[WorkerSafe]`); lockstep version bump with the Beta-4 wave. No new authentication behaviour since `0.1.0-beta3` — the RFC-021 Universal Authentication Bridge is unchanged.

## [0.1.0-beta3] — 2026-06-07

**Theme: the Universal Authentication Bridge — every authN scheme, fail-closed, stateless (RFC-021).**

Initial release of the `waffle-commons/auth` component. Owns **all** inbound and
outbound authentication for the ecosystem (the former gateway-specific bridge is
generalised here). Depends only on `waffle-commons/contracts` (+ PSR, PHP core).

### Added
- **SecurityContext** — `final` request-scoped identity holder implementing
  `SecurityContextInterface` + `ResettableInterface`; `reset()` purges the
  authenticated identity and bound client IP between FrankenPHP worker requests.
- **AuthenticationBridge** — orchestrator that walks the configured authenticator
  chain and populates the `SecurityContext`; anonymous when no scheme matches.
- **Inbound authenticators** (one per scheme):
  - `AssertionAuthenticator` — verifies the `X-Wfl-Assert-User` gateway assertion.
  - `JwtAuthenticator` — `Authorization: Bearer` tokens (RS256 + HS256).
  - `ApiKeyAuthenticator` — `X-Api-Key` header matching.
  - `BasicAuthenticator` — HTTP Basic with `password_verify()`.
- **UAB assertion protocol (`X-Wfl-Assert-User`)** — `UserAssertion` immutable
  value object (PHP 8.5 property hooks + asymmetric visibility; compact wire
  claims `usr`/`eml`/`rol`/`ten`/`iat`/`exp`/`iph`), `AuthBridgeSigner`
  (HMAC-SHA256, hex MAC, HMAC-hashed client IP) and `AuthBridgeVerifier`
  (constant-time `hash_equals()` MAC + IP comparison, strict temporal window
  `exp ≤ iat + 5s`). Tamper, expiry, and IP mismatch each raise a dedicated
  `403` exception.
- **OAuth2 / OIDC (stateless)** — `OauthClient` with PKCE (S256),
  `OidcDiscovery` (cached `/.well-known/openid-configuration`),
  `OauthTransactionCodec` (state + nonce carried in a signed cookie — no server
  session), `Pkce`, `TokenSet`, `OauthConfig`, `ProviderMetadata`.
- **JWT engine** — `JwtValidator` (algorithm allowlist, `exp`/`nbf`/`iss`/`aud`
  claim enforcement), `JwtParser` / `JwtParts`, `JwtConfig`, and key resolution
  via static keys or a JWKS endpoint (PSR-16 cached, TTL-bound).
- **Outbound credential providers** (PSR-18 `AuthenticatedClient` decorator):
  `AssertionCredentialsProvider` (host-allowlisted `X-Wfl-Assert-User`
  propagation; never overwrites an existing header; skips anonymous),
  `BearerCredentialsProvider`, `ClientCredentialsProvider`,
  `ApiKeyCredentialsProvider`, `BasicCredentialsProvider`.
- **Middleware** — PSR-15 `AuthenticationMiddleware` (inbound chain entry) and
  `GatewayAssertionMiddleware` (assertion-specific shortcut).
- **Identity** — `UserIdentity`, the concrete `UserIdentityInterface`.
- **Codec** — `Base64Url` (RFC 4648 §5, padding-free).
- **Exceptions** — typed, contracts-backed taxonomy consumed by the RFC 7807
  error handler: `AuthenticationException` / `InvalidTokenException` (`401`),
  `SignatureVerificationException` / `ClientIpHijackingException` /
  `ExpiredAssertionException` / `InvalidAssertionException` (`403`),
  `MissingAuthSecretException` (`500`), `OauthException`, on the `AuthException`
  base — each implementing its `waffle-commons/contracts` marker interface.

### Security
- **Fail-closed boot** — a missing, empty, or short (< 32 bytes)
  `WAFFLE_AUTH_SECRET` aborts the kernel with `MissingAuthSecretException`;
  the bridge never starts in a permissive state.
- **Constant-time everywhere** — every MAC and IP-hash comparison goes through
  `hash_equals()`; no early-return string comparison on secrets.
- **Replay containment** — assertions live at most 5 seconds and are bound to
  the originating client IP (`iph` claim).

### Tests
- Suites covering Authenticator, Credential, Jwt, Oauth, Uab, Identity,
  Exception, Codec (+ shared helpers): chain order, every accept/reject path per
  scheme, signer/verifier round-trips incl. tamper/expiry/IP-mismatch, PKCE and
  discovery caching, JWKS resolution, and the `reset()` purge contract.
- ≥95% line coverage; zero Mago baselines (`composer mago && composer tests`
  green: fmt + lint + analyze + guard + PHPUnit).

### Dependencies
- `php: ^8.5`, `waffle-commons/contracts: self.version`.
