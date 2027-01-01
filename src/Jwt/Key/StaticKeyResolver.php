<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Jwt\Key;

use Waffle\Commons\Auth\Exception\InvalidTokenException;
use Waffle\Commons\Auth\Exception\MissingAuthSecretException;
use Waffle\Commons\Contracts\Auth\Constant;
use Waffle\Commons\Contracts\Auth\Token\KeyResolverInterface;
use Waffle\Commons\Utils\Security\KeyMaterial;

/**
 * Static key material (RFC-021 §4.4): a configured shared secret per
 * algorithm — `['HS256' => $secret]`, `['RS256' => $pemPublicKey]`. The
 * `kid` hint is ignored; static deployments pin exactly one key per
 * algorithm.
 *
 * Fail-closed boot: an HS-family shared secret that carries fewer than
 * `Constant::MIN_SECRET_BYTES` bytes of key material aborts construction,
 * under the shared rule of {@see KeyMaterial}: a key written entirely in hex
 * (even length) is decoded first, then one in strict base64 or base64url;
 * any other key counts as raw bytes. The material must also hold at least 10
 * distinct bytes and no repeated 8-byte sequence, and neither the key nor its
 * decoded material may contain `changeme` in any case. `random_bytes(32)`,
 * its hex and its base64 all pass; 32 hex characters (16 bytes) do not.
 * Scoped to HS-family algorithms only — RSA/ECDSA keys are PEM material, not
 * a raw HMAC secret, so the rule doesn't apply to them. An `RS256` key must be
 * a PEM RSA public key of at least 2048 bits ({@see RsaPublicKey}), as the keys
 * of a JWKS must. The resolver always returns the key as configured, never the
 * decoded material.
 */
final readonly class StaticKeyResolver implements KeyResolverInterface
{
    /**
     * @param array<string, string> $keysByAlgorithm Algorithm → key material
     *        (shared secret for HS256, PEM public key for RS256).
     * @throws MissingAuthSecretException Fail-closed boot when an HS* secret
     *         is missing, empty, or carries too little key material, or when
     *         the RS256 key is not a PEM RSA key of at least 2048 bits.
     */
    public function __construct(
        #[\SensitiveParameter]
        private array $keysByAlgorithm,
    ) {
        foreach ($this->keysByAlgorithm as $algorithm => $key) {
            if ($algorithm === 'RS256' && (!str_contains($key, '-----BEGIN') || RsaPublicKey::load($key) === null)) {
                throw new MissingAuthSecretException(sprintf(
                    'The static key for algorithm "RS256" is not a PEM RSA public key of at least %d bits; refusing '
                    . 'to initialize the resolver.',
                    JwkSet::MIN_MODULUS_BITS,
                ));
            }

            if (!str_starts_with($algorithm, 'HS')) {
                continue;
            }

            if (!KeyMaterial::isStrong($key, Constant::MIN_SECRET_BYTES)) {
                throw new MissingAuthSecretException(sprintf(
                    'The static key for algorithm "%s" is missing or weaker than %s; refusing to initialize the '
                    . 'resolver.',
                    $algorithm,
                    KeyMaterial::rule(Constant::MIN_SECRET_BYTES),
                ));
            }
        }
    }

    #[\Override]
    public function resolve(string $algorithm, ?string $keyId = null): string
    {
        $key = $this->keysByAlgorithm[$algorithm] ?? null;
        if ($key === null || $key === '') {
            throw new InvalidTokenException(sprintf('No static key configured for algorithm "%s".', $algorithm));
        }

        return $key;
    }
}
