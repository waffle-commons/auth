<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Jwt\Key;

use OpenSSLAsymmetricKey;

/**
 * The one check of an RS256 verification key, wherever it comes from: RFC 7518 §3.3 requires an RSA key of 2048 bits
 * or more ({@see JwkSet::MIN_MODULUS_BITS}).
 *
 * @internal Shared by the static resolver and the JWT validator.
 */
final class RsaPublicKey
{
    /**
     * Sealed: a static-only helper that must never be instantiated.
     *
     * @codeCoverageIgnore
     */
    private function __construct() {}

    /** The key a PEM holds, or null when it does not load, is not RSA, or is too short. */
    public static function load(string $pem): ?OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_get_public($pem);
        $details = $key === false ? false : openssl_pkey_get_details($key);
        if (
            $key === false
            || $details === false
            || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA
            || ($details['bits'] ?? 0) < JwkSet::MIN_MODULUS_BITS
        ) {
            return null;
        }

        return $key;
    }
}
