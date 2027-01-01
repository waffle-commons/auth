<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Jwt\Key;

use Waffle\Commons\Auth\Exception\InvalidTokenException;
use Waffle\Commons\Utils\Codec\Base64Url;

/**
 * Key selection over a JWKS `keys` member (RFC 7517 §4, RFC-021 §4.4), used by
 * {@see JwksKeyResolver}: only RSA signature keys are eligible (`use` absent or
 * `sig`, `alg` absent or RS256) with a modulus of at least
 * {@see self::MIN_MODULUS_BITS} bits.
 *
 * Pure and stateless.
 *
 */
final class JwkSet
{
    /** RSA modulus floor, in bits (NIST SP 800-131A; RFC 7518 §3.3). */
    public const int MIN_MODULUS_BITS = 2_048;

    /** The JWK members key selection reads. */
    private const array SELECTION_MEMBERS = ['kty', 'use', 'alg', 'kid', 'n', 'e'];

    /**
     * Sealed: a static-only helper that must never be instantiated.
     *
     * @codeCoverageIgnore
     */
    private function __construct() {}

    /**
     * The PEM of the first eligible key matching `$keyId` (any eligible key
     * when the token carries none), or null.
     *
     * @param list<array<string, string>> $keys
     *
     * @throws InvalidTokenException Malformed base64url key members.
     */
    public static function select(array $keys, ?string $keyId): ?string
    {
        foreach ($keys as $jwk) {
            $modulus = $jwk['n'] ?? '';
            $exponent = $jwk['e'] ?? '';
            $eligible =
                ($jwk['kty'] ?? null) === 'RSA'
                && ($jwk['use'] ?? 'sig') === 'sig'
                && ($jwk['alg'] ?? 'RS256') === 'RS256'
                && ($keyId === null || ($jwk['kid'] ?? null) === $keyId)
                && $exponent !== ''
                && self::modulusBits($modulus) >= self::MIN_MODULUS_BITS;

            if ($eligible) {
                return JwkConverter::rsaToPem($modulus, $exponent);
            }
        }

        return null;
    }

    /** Bit length of a base64url big-endian modulus (0 when malformed). */
    private static function modulusBits(string $modulus): int
    {
        $bytes = ltrim(Base64Url::decode($modulus) ?? '', "\x00");
        if ($bytes === '') {
            return 0;
        }

        return ((strlen($bytes) - 1) * 8) + strlen(decbin(ord($bytes[0])));
    }

    /**
     * The JWKS `keys` member reduced to the string members key selection reads
     * (`kty`, `use`, `alg`, `kid`, `n`, `e`); non-object entries are dropped.
     *
     * The argument is a decoded document's `keys` or a cached copy, both of
     * unknown shape, so every entry and member is narrowed here.
     *
     * @return list<array<string, string>>
     */
    public static function signatureKeys(array $keys): array
    {
        $normalized = [];
        foreach (array_keys($keys) as $index) {
            if (!is_array($keys[$index] ?? null)) {
                continue;
            }

            $jwk = $keys[$index];

            $members = [];
            foreach (self::SELECTION_MEMBERS as $member) {
                if (!is_string($jwk[$member] ?? null)) {
                    continue;
                }

                $members[$member] = $jwk[$member];
            }

            $normalized[] = $members;
        }

        return $normalized;
    }
}
