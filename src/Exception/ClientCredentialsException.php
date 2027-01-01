<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Exception;

use Psr\Http\Client\ClientExceptionInterface;
use Throwable;
use Waffle\Commons\Contracts\Auth\Exception\OauthExceptionInterface;

/**
 * The client-credentials grant failed while an outbound request was being credentialed (RFC-021 §4.7): the token
 * endpoint failed, or the cache rejected its configured key.
 *
 * Both an OAuth failure and a PSR-18 client exception, so it crosses `sendRequest()` and `settleRequests()` as a
 * PSR-18 failure (D-013). The OAuth failure is its previous exception, and it keeps that failure's code (502, an
 * upstream fault, by default).
 */
final class ClientCredentialsException extends AuthException implements
    OauthExceptionInterface,
    ClientExceptionInterface
{
    public function __construct(string $message, int $code = 502, ?Throwable $previous = null)
    {
        parent::__construct(message: $message, code: $code, previous: $previous);
    }
}
