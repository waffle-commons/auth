<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Oauth\Transaction;

use InvalidArgumentException;
use Waffle\Commons\Auth\Oauth\Pkce;

/**
 * One in-flight OAuth login transaction (RFC-021 §4.5): the `state`,
 * `nonce`, and PKCE verifier minted at redirect time, carried statelessly
 * in a signed cookie until the provider calls back.
 *
 * `returnTo` is where the application redirects after login, so it is only
 * ever a local path: a value starting with one `/` and holding no backslash or
 * control character. Anything else (`https://evil.example`, `//evil.example`,
 * `/\evil.example`, a relative path) fails closed to `/`, so the transaction
 * can never carry an open redirect.
 */
final readonly class OauthTransaction
{
    /** Where the application redirects after login: always a local path. */
    public string $returnTo;

    /**
     * @throws InvalidArgumentException Empty state, nonce, or verifier.
     */
    public function __construct(
        public string $state,
        public string $nonce,
        #[\SensitiveParameter]
        public string $codeVerifier,
        string $returnTo = '/',
    ) {
        if ($this->state === '' || $this->nonce === '' || $this->codeVerifier === '') {
            throw new InvalidArgumentException('OAuth transaction requires non-empty state, nonce, and verifier.');
        }

        $this->returnTo = self::localPath($returnTo);
    }

    /** The value when it is a safe local path, otherwise `/`. */
    public static function localPath(string $returnTo): string
    {
        $isLocal =
            str_starts_with($returnTo, '/')
            && !str_starts_with($returnTo, '//')
            && !str_contains($returnTo, '\\')
            && preg_match('/[\x00-\x1F\x7F]/', $returnTo) === 0;

        return $isLocal ? $returnTo : '/';
    }

    /**
     * Mints a fresh transaction with high-entropy values.
     *
     * @throws \Random\RandomException   The platform CSPRNG is unavailable.
     * @throws InvalidArgumentException  Unreachable in practice: the minted
     *         values are always non-empty (declared for `check-throws`).
     */
    public static function start(string $returnTo = '/'): self
    {
        return new self(
            state: bin2hex(random_bytes(16)),
            nonce: bin2hex(random_bytes(16)),
            codeVerifier: Pkce::generateVerifier(),
            returnTo: $returnTo,
        );
    }
}
