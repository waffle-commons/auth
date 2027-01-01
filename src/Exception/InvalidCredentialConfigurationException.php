<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Exception;

use Throwable;

/**
 * Fail-closed boot violation: a configured credential cannot be honoured, for
 * example a password hash whose parameters are outside the range its algorithm
 * accepts (a bcrypt cost outside 4–31). Aborts construction with a clear
 * message instead of an engine `ValueError`; the message names the entry, never
 * the stored hash. HTTP 500: a wiring fault, never request data.
 */
final class InvalidCredentialConfigurationException extends AuthException
{
    public function __construct(string $message, int $code = 500, ?Throwable $previous = null)
    {
        parent::__construct(message: $message, code: $code, previous: $previous);
    }
}
