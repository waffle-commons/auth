<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Authenticator;

use InvalidArgumentException;
use Psr\Http\Message\ServerRequestInterface;
use Waffle\Commons\Contracts\Auth\Constant;

/**
 * The HTTP authentication framework (RFC 9110 §11) as the bearer and Basic schemes use it: reading a scheme's
 * credentials from the `Authorization` header, and building the `WWW-Authenticate` challenge a rejection answers
 * with.
 *
 * @internal Shared by JwtAuthenticator and BasicAuthenticator; not covered by the BC promise.
 */
final class AuthorizationScheme
{
    /** The realm a challenge names when none is configured. */
    public const string DEFAULT_REALM = 'api';

    /** A realm a quoted string carries as it is: printable ASCII without `"` or `\` (RFC 9110 §5.6.4). */
    private const string REALM_PATTERN = '/^[\x20\x21\x23-\x5B\x5D-\x7E]+$/';

    /**
     * Sealed: a static-only helper that must never be instantiated.
     *
     * @codeCoverageIgnore
     */
    private function __construct() {}

    /**
     * The credentials the request's `Authorization` header carries for the scheme of `$prefix`, or null when the
     * header names another scheme. The scheme name matches case-insensitively and is followed by one or more
     * spaces (RFC 9110 §11.1, D-011, D-012); the credentials after them may be empty, which the scheme rejects.
     *
     * @param string $prefix The scheme's canonical prefix, {@see Constant::BEARER_PREFIX} or
     *                       {@see Constant::BASIC_PREFIX}: its name and one space.
     */
    public static function credentials(ServerRequestInterface $request, string $prefix): ?string
    {
        $header = $request->getHeaderLine(Constant::AUTHORIZATION_HEADER);
        if (strncasecmp($header, $prefix, strlen($prefix)) !== 0) {
            return null;
        }

        return ltrim(substr($header, strlen($prefix)), ' ');
    }

    /**
     * `Bearer realm="…", error="invalid_token"`, the challenge of a rejected bearer token (RFC 6750 §3).
     *
     * @throws InvalidArgumentException A realm a quoted header value cannot carry.
     */
    public static function bearerChallenge(string $realm): string
    {
        return sprintf('Bearer realm="%s", error="invalid_token"', self::realm($realm));
    }

    /**
     * `Basic realm="…", charset="UTF-8"`, the challenge of rejected Basic credentials (RFC 7617 §2).
     *
     * @throws InvalidArgumentException A realm a quoted header value cannot carry.
     */
    public static function basicChallenge(string $realm): string
    {
        return sprintf('Basic realm="%s", charset="UTF-8"', self::realm($realm));
    }

    /**
     * @throws InvalidArgumentException A realm that is empty, or holds a character a quoted string cannot carry as
     *         it is (a control character, CR or LF included, a double quote, a backslash, non-ASCII).
     */
    private static function realm(string $realm): string
    {
        if (preg_match(self::REALM_PATTERN, $realm) !== 1) {
            throw new InvalidArgumentException(
                'An authentication realm is printable ASCII without a double quote or a backslash, and not empty.',
            );
        }

        return $realm;
    }
}
