<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Authenticator;

use Psr\Http\Message\ServerRequestInterface;
use Waffle\Commons\Auth\Exception\InvalidTokenException;
use Waffle\Commons\Contracts\Auth\AuthenticatorInterface;
use Waffle\Commons\Contracts\Auth\Constant;
use Waffle\Commons\Contracts\Auth\Exception\InvalidTokenExceptionInterface;
use Waffle\Commons\Contracts\Auth\Token\TokenValidatorInterface;
use Waffle\Commons\Contracts\Auth\UserIdentityInterface;

/**
 * Inbound JWT bearer scheme (RFC 6750, RFC-021 §4.4): extracts the compact
 * token from `Authorization: Bearer …` and delegates every cryptographic
 * and claim decision to the {@see TokenValidatorInterface}.
 *
 * The scheme name matches case-insensitively, followed by one or more spaces
 * (RFC 9110 §11.1, D-011). A rejected token is an {@see InvalidTokenException}
 * whose challenge names the configured realm,
 * `Bearer realm="…", error="invalid_token"` (RFC 6750 §3).
 */
final readonly class JwtAuthenticator implements AuthenticatorInterface
{
    /** The `WWW-Authenticate` challenge a rejected token answers with. */
    private string $challenge;

    /**
     * @param string $realm The protection space the challenge names: printable
     *                      ASCII without `"` or `\`.
     *
     * @throws \InvalidArgumentException A realm a quoted header value cannot carry.
     */
    public function __construct(
        private TokenValidatorInterface $validator,
        string $realm = AuthorizationScheme::DEFAULT_REALM,
    ) {
        $this->challenge = AuthorizationScheme::bearerChallenge($realm);
    }

    #[\Override]
    public function supports(ServerRequestInterface $request): bool
    {
        return AuthorizationScheme::credentials($request, Constant::BEARER_PREFIX) !== null;
    }

    #[\Override]
    public function authenticate(ServerRequestInterface $request): UserIdentityInterface
    {
        $token = AuthorizationScheme::credentials($request, Constant::BEARER_PREFIX) ?? '';

        try {
            return $this->validator->validate($token);
        } catch (InvalidTokenExceptionInterface $rejected) {
            throw new InvalidTokenException($rejected->getMessage(), previous: $rejected, challenge: $this->challenge);
        }
    }
}
