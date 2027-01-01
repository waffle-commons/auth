<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Oauth;

use Waffle\Commons\Utils\Assert;

/**
 * Transport rule for every identity-provider URL the bridge talks to (RFC-021
 * §4.4/§4.5; OIDC Discovery §4 and RFC 8414 §3 require TLS): the issuer, the
 * discovery document, the authorization, token and userinfo endpoints, and the
 * JWKS URI must be `https://`. The single exception is plain HTTP to a loopback
 * host (`localhost`, `127.0.0.0/8`, `::1`) for a local development provider,
 * which no on-path attacker can sit in front of.
 *
 * Pure and stateless.
 */
final class SecureUrl
{
    /**
     * Sealed: a static-only helper that must never be instantiated.
     *
     * @codeCoverageIgnore
     */
    private function __construct() {}

    /** True when the URL is https with a host, or http to a loopback host. */
    public static function isSecure(string $url): bool
    {
        $parts = parse_url($url);
        if (!is_array($parts)) {
            return false;
        }

        $scheme = strtolower($parts['scheme'] ?? '');
        $host = strtolower($parts['host'] ?? '');
        if ($host === '') {
            return false;
        }

        return $scheme === 'https' || $scheme === 'http' && self::isLoopback(trim($host, '[]'));
    }

    private static function isLoopback(string $host): bool
    {
        return $host === 'localhost' || Assert::ipInCidr($host, '127.0.0.0/8') || Assert::ipInCidr($host, '::1/128');
    }
}
