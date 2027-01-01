<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Exception;

use Psr\Http\Client\RequestExceptionInterface;
use Psr\Http\Message\RequestInterface;
use Throwable;

/**
 * An outbound provider was asked to authenticate a request whose scheme or
 * port its allow-list does not permit for that host (RFC-021 §4.7): typically
 * `http://` to a host allow-listed for https only. Credentials are never
 * attached in clear text; the request is refused before transport.
 *
 * A PSR-18 {@see RequestExceptionInterface}, so a caller that handles
 * `ClientExceptionInterface` around `sendRequest()` sees it like any other
 * invalid request. HTTP 500: a wiring fault, never request data.
 */
final class InsecureCredentialTransportException extends AuthException implements RequestExceptionInterface
{
    public function __construct(
        private readonly RequestInterface $request,
        string $message,
        int $code = 500,
        ?Throwable $previous = null,
    ) {
        parent::__construct(message: $message, code: $code, previous: $previous);
    }

    #[\Override]
    public function getRequest(): RequestInterface
    {
        return $this->request;
    }
}
