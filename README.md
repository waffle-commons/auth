[![Discord](https://img.shields.io/discord/755288001592033391?logo=discord)](https://discord.gg/eKgywnfXr2)
[![PHP Version Require](http://poser.pugx.org/waffle-commons/auth/require/php)](https://packagist.org/packages/waffle-commons/auth)
[![PHP CI](https://github.com/waffle-commons/auth/actions/workflows/main.yml/badge.svg)](https://github.com/waffle-commons/auth/actions/workflows/main.yml)
[![Latest Stable Version](http://poser.pugx.org/waffle-commons/auth/v)](https://packagist.org/packages/waffle-commons/auth)
[![Latest Unstable Version](http://poser.pugx.org/waffle-commons/auth/v/unstable)](https://packagist.org/packages/waffle-commons/auth)
[![Total Downloads](https://img.shields.io/packagist/dt/waffle-commons/auth.svg)](https://packagist.org/packages/waffle-commons/auth)
[![Packagist License](https://img.shields.io/packagist/l/waffle-commons/auth)](https://github.com/waffle-commons/auth/blob/main/LICENSE.md)

Waffle Auth Component
=====================

> **Release:** `0.1.0-beta7` &nbsp;|&nbsp; [`CHANGELOG.md`](./CHANGELOG.md)

The **Universal Authentication Bridge** (UAB, RFC-021): Waffle's entire authentication
layer. Connect a Waffle application to popular authentication services **without technical
debt** — natively, statelessly, fail-closed — in both directions:

- **Inbound** — interchangeable authenticators for OAuth2/OIDC providers (Google,
  Microsoft, Keycloak, Auth0, …), JWT bearer tokens (HS256/RS256 + JWKS), HMAC-signed
  gateway assertions, API keys, and HTTP Basic.
- **Outbound** — a host-gated PSR-18 `AuthenticatedClient` decorator that attaches
  credentials (signed assertion, Bearer token, API key, Basic) to outgoing requests.

Authentication only: *who are you?* Authorization (*may you do this?*) remains in
`waffle-commons/security` (RFC-002 ABAC).

## 📦 Installation

```bash
composer require waffle-commons/auth
```

## 🧱 Surface

| Class | Role |
| :--- | :--- |
| `Waffle\Commons\Auth\SecurityContext` | Request-scoped identity holder. Implements `ResettableInterface` — wiped between FrankenPHP worker loops (zero-leak). |
| `Waffle\Commons\Auth\AuthenticationBridge` | Orchestrator: runs registered authenticators in order; first `supports()` wins; rejection throws (fail-closed); none ⇒ anonymous. |
| `Waffle\Commons\Auth\Middleware\AuthenticationMiddleware` | PSR-15 entry point: bridge + `SecurityContext` + `_auth_identity` request attribute. |
| `Waffle\Commons\Auth\Middleware\GatewayAssertionMiddleware` | Downstream PSR-15 middleware verifying `X-Wfl-Assert-User` (signature, expiry, IP-binding) and hydrating the context. |
| `Waffle\Commons\Auth\Uab\UserAssertion` | Immutable assertion VO (PHP 8.5 hooks + asymmetric visibility): `usr`, `eml`, `rol`, `ten`, `iat`, `exp`, `iph`. |
| `Waffle\Commons\Auth\Uab\AuthBridgeSigner` | Signs assertions: `base64url(payload).hex(HMAC-SHA256)` with `WAFFLE_AUTH_SECRET`. Fail-closed boot (≥ 32-byte secret). |
| `Waffle\Commons\Auth\Uab\AuthBridgeVerifier` | Verifies assertions: `hash_equals()` MAC check, `exp`/`iat` window (≤ 5 s), keyed IP-hash binding. |
| `Waffle\Commons\Auth\Authenticator\JwtAuthenticator` | `Authorization: Bearer` — HS256/RS256, strict alg allow-list, `alg:none` rejected, `iss`/`aud`/`exp`/`nbf` enforced. |
| `Waffle\Commons\Auth\Authenticator\ApiKeyAuthenticator` | `X-Api-Key` — constant-time key matching. |
| `Waffle\Commons\Auth\Authenticator\BasicAuthenticator` | `Authorization: Basic` — `password_verify()` / `hash_equals()`. |
| `Waffle\Commons\Auth\Authenticator\AssertionAuthenticator` | Inbound scheme wrapper around `AuthBridgeVerifier`. |
| `Waffle\Commons\Auth\Oauth\OauthClient` | Authorization-code + PKCE (S256) and client-credentials grants over any PSR-18 client. |
| `Waffle\Commons\Auth\Oauth\OidcDiscovery` | `/.well-known/openid-configuration` resolution, PSR-16 cached. |
| `Waffle\Commons\Auth\Client\AuthenticatedClient` | PSR-18 decorator applying host-gated `CredentialsProviderInterface`s to outgoing requests. |
| `Waffle\Commons\Auth\Client\AuthenticatedSettlingClient` | *Beta-7* (RFC-021 §4.7, RFC-024 §3.3): the same credentials over a `SettlingClientInterface`. `sendRequests()`, `settleRequests()` and `promise()` reach the inner client as one batch or promise, not one request at a time. Put it under the resilience decorators, so credentials are applied again on every attempt; both clients share `Client\Credentials`. |

## 🔐 Security mandates (RFC-021 §5)

- Every MAC/secret comparison uses `hash_equals()` — constant time, zero exceptions.
- **Basic credentials:** every configured value must be printable ASCII with no leading or trailing
  space; a control character (NUL, tab, newline, DEL, …) or a non-ASCII character (a fullwidth `＄`, …)
  aborts construction (`InvalidCredentialConfigurationException`, naming the username only). A value that
  contains `$` anywhere, starts with a `{SCHEME}` prefix (`{SSHA}`, `{CRYPT}`, …), or has the DES crypt(3)
  shape (13 characters, or 20 starting with `_`, from `./0-9A-Za-z`), is always a password hash, never an
  opaque token, so an opaque token must not contain `$` or start with `{`. A bare hex or base64 digest
  cannot be told from a token and is compared as one: configure hashes in a format PHP's `password_verify()`
  supports. A hash format `BasicAuthenticator` does not verify (yescrypt `$y$`, scrypt `$7$`, DES, any
  `{SCHEME}` value, Django `pbkdf2_sha256$…`, Werkzeug `pbkdf2:sha256:…$…` or `scrypt:…$…`, …) never
  authenticates; a bcrypt cost outside 4–14 (the PHP default 12 is inside it), a SHA-crypt (`$5$`, `$6$`)
  `rounds=` count outside 1–1,000,000 (the default is 5,000), or an Argon2
  memory, time or thread cost outside the accepted range (memory 8 KiB per lane to 256 MiB, time 1 to 8,
  threads 1 to 16, each a plain decimal number; the PHP defaults 64 MiB, 4, 1 are inside it), aborts
  construction (`InvalidCredentialConfigurationException`). The caps keep the dummy hash built at
  construction under about 2 s; the far larger maxima `password_hash()` itself accepts are refused.
- **Fail-closed boot:** missing/empty/short (< 32 bytes) `WAFFLE_AUTH_SECRET` ⇒
  `MissingAuthSecretException` aborts the kernel.
- **Anti-replay:** assertions carry `iat`/`exp` with a strict ≤ 5 s window and a keyed
  client-IP hash (`iph`); OAuth `state`/`nonce` ride a signed, short-TTL cookie.
- **WebAuthn stores and repositories (app-provided, all in `Waffle\Commons\Contracts\Auth\WebAuthn`):** the
  login challenge store (`WebAuthnChallengeStoreInterface`) and the registration store (`WebAuthnRegistrationStoreInterface`)
  return each ceremony's options at most once and expire them (no longer than the options' `timeout`;
  five minutes is a sensible ceiling). A `CredentialRepositoryInterface` implementation MUST enforce a
  unique credential id on `save()` (a unique index, or an insert that fails when the id exists): the
  ceremony's own lookup before saving cannot close the gap between two concurrent registrations. A
  repository that also implements `SignCountCompareAndSetInterface` gets an atomic sign-counter update;
  without it, `WebAuthnAuthenticator` warns once at construction through its optional PSR-3 logger.
- **Stateless:** no `$_SESSION`, no superglobals, no static state; the `SecurityContext`
  resets every worker loop; `igor-php` green.

## ✅ Quality gates

```bash
composer mago   # fmt + lint + analyze + guard — zero baselines
composer tests  # PHPUnit 12, ≥ 95% coverage
composer igor   # zero state-mutation errors (FrankenPHP)
```

## 📚 Documentation

Central framework docs live in the [waffle-commons/documentation](https://github.com/waffle-commons/documentation) repository:

- Reference: [auth](https://github.com/waffle-commons/documentation/blob/main/reference/auth.md)
- Reference: [webauthn](https://github.com/waffle-commons/documentation/blob/main/reference/webauthn.md)
- Explanation: [Universal Authentication Bridge](https://github.com/waffle-commons/documentation/blob/main/explanation/authentication-universal-bridge.md)
- Explanation: [WebAuthn / passkeys](https://github.com/waffle-commons/documentation/blob/main/explanation/webauthn-passkeys.md)

Design rationale: RFC-021 — Universal Authentication Bridge (monorepo `project_system/RFCs/`).
