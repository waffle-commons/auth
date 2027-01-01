<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Exception;

use Throwable;
use Waffle\Commons\Contracts\Auth\Exception\AuthenticationChallengeExceptionInterface;
use Waffle\Commons\Contracts\Auth\Exception\InvalidTokenExceptionInterface;

/**
 * Bearer-token validation failure (RFC-021 §4.4): structural decode error,
 * `alg: none` or non-allow-listed algorithm, signature mismatch, key
 * resolution failure, or claim violation. Always HTTP 401.
 *
 * It carries the `WWW-Authenticate` challenge of its 401 (RFC 6750 §3):
 * {@see \Waffle\Commons\Auth\Authenticator\JwtAuthenticator} names its
 * configured realm; a failure raised outside it answers
 * {@see self::DEFAULT_CHALLENGE}.
 */
final class InvalidTokenException extends AuthenticationException implements
    InvalidTokenExceptionInterface,
    AuthenticationChallengeExceptionInterface
{
    /** The challenge of a failure that names no realm. */
    public const string DEFAULT_CHALLENGE = 'Bearer error="invalid_token"';

    /**
     * @param string $challenge The `WWW-Authenticate` value, as the scheme built it: never empty, no CR or LF.
     */
    public function __construct(
        string $message,
        int $code = 401,
        ?Throwable $previous = null,
        private readonly string $challenge = self::DEFAULT_CHALLENGE,
    ) {
        parent::__construct($message, $code, $previous);
    }

    #[\Override]
    public function challenge(): string
    {
        return $this->challenge;
    }
}
