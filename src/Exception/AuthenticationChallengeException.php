<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Exception;

use Throwable;
use Waffle\Commons\Contracts\Auth\Exception\AuthenticationChallengeExceptionInterface;

/**
 * Rejected inbound credentials that answer with their scheme's `WWW-Authenticate` challenge (RFC 9110 §11.6.1):
 * HTTP Basic's, `Basic realm="…", charset="UTF-8"` (RFC 7617 §2), naming the authenticator's configured realm.
 * Always HTTP 401.
 */
final class AuthenticationChallengeException extends AuthenticationException implements
    AuthenticationChallengeExceptionInterface
{
    /**
     * @param string $challenge The `WWW-Authenticate` value, as the scheme built it: never empty, no CR or LF.
     */
    public function __construct(
        string $message,
        private readonly string $challenge,
        ?Throwable $previous = null,
    ) {
        parent::__construct($message, 401, $previous);
    }

    #[\Override]
    public function challenge(): string
    {
        return $this->challenge;
    }
}
