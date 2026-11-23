<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Jwt\Key;

use Waffle\Commons\Auth\Exception\InvalidTokenException;
use Waffle\Commons\Auth\Exception\MissingAuthSecretException;
use Waffle\Commons\Contracts\Auth\Constant;
use Waffle\Commons\Contracts\Auth\Token\KeyResolverInterface;

/**
 * Static key material (RFC-021 §4.4): a configured shared secret per
 * algorithm — `['HS256' => $secret]`, `['RS256' => $pemPublicKey]`. The
 * `kid` hint is ignored; static deployments pin exactly one key per
 * algorithm.
 *
 * Fail-closed boot: an HS-family shared secret that carries fewer than
 * `Constant::MIN_SECRET_BYTES` bytes of key material aborts construction. A
 * key written entirely in hex (even length) is decoded first, then one in
 * strict base64 or base64url (length a multiple of 4, valid padding); any
 * other key counts as raw bytes. The material must also hold at least 10
 * distinct bytes and no repeated 8-byte sequence, and the key must not
 * contain `changeme` in any case. `random_bytes(32)`, its hex and its base64
 * all pass; 32 hex characters (16 bytes) do not. Scoped to HS-family
 * algorithms only — RSA/ECDSA keys are PEM material, not a raw HMAC secret,
 * so the rule doesn't apply to them. The resolver always returns the key as
 * configured, never the decoded material.
 */
final readonly class StaticKeyResolver implements KeyResolverInterface
{
    /** The fewest distinct bytes the key material may hold. */
    private const int MIN_DISTINCT_BYTES = 10;

    /** The length of a byte sequence that may not appear twice. */
    private const int REPEAT_WINDOW = 8;

    /** The example-value marker refused in any case. */
    private const string PLACEHOLDER_MARKER = 'changeme';

    private const string HEX_PATTERN = '/^(?:[0-9a-fA-F]{2})+$/';

    private const string BASE64_PATTERN = '/^[A-Za-z0-9+\/]+={0,2}$/';

    private const string BASE64URL_PATTERN = '/^[A-Za-z0-9_-]+={0,2}$/';

    /**
     * @param array<string, string> $keysByAlgorithm Algorithm → key material
     *        (shared secret for HS256, PEM public key for RS256).
     * @throws MissingAuthSecretException Fail-closed boot when an HS* secret
     *         is missing, empty, or carries too little key material.
     */
    public function __construct(
        #[\SensitiveParameter]
        private array $keysByAlgorithm,
    ) {
        foreach ($this->keysByAlgorithm as $algorithm => $key) {
            if (!str_starts_with($algorithm, 'HS')) {
                continue;
            }

            if (!self::isStrong($key)) {
                throw new MissingAuthSecretException(sprintf(
                    'The static key for algorithm "%s" is missing or weaker than %d bytes of key material (a hex '
                    . 'or base64 key is decoded first), with at least %d distinct bytes, no repeated %d-byte '
                    . 'sequence and no "%s" placeholder; refusing to initialize the resolver.',
                    $algorithm,
                    Constant::MIN_SECRET_BYTES,
                    self::MIN_DISTINCT_BYTES,
                    self::REPEAT_WINDOW,
                    self::PLACEHOLDER_MARKER,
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

    private static function isStrong(#[\SensitiveParameter] string $key): bool
    {
        $material = self::material($key);

        return (
            strlen($material) >= Constant::MIN_SECRET_BYTES
            && count(array_unique(str_split($material))) >= self::MIN_DISTINCT_BYTES
            && !str_contains(strtolower($key), self::PLACEHOLDER_MARKER)
            && !self::repeatsASequence($material)
        );
    }

    /** The bytes the key encodes: hex, then strict base64 or base64url, else the key itself. */
    private static function material(#[\SensitiveParameter] string $key): string
    {
        if (preg_match(self::HEX_PATTERN, $key) === 1) {
            return (string) hex2bin($key);
        }

        if ((strlen($key) % 4) !== 0) {
            return $key;
        }

        $standard = self::standardBase64($key);
        if ($standard === null) {
            return $key;
        }

        $decoded = base64_decode($standard, strict: true);

        // Canonical encodings only: unused trailing bits must be zero.
        return $decoded !== false && base64_encode($decoded) === $standard ? $decoded : $key;
    }

    /** The key in the standard base64 alphabet, or null when it is neither base64 nor base64url. */
    private static function standardBase64(#[\SensitiveParameter] string $key): ?string
    {
        if (preg_match(self::BASE64_PATTERN, $key) === 1) {
            return $key;
        }

        if (preg_match(self::BASE64URL_PATTERN, $key) === 1) {
            return strtr($key, '-_', '+/');
        }

        return null;
    }

    /** True when a sequence of {@see self::REPEAT_WINDOW} bytes appears twice (overlaps included). */
    private static function repeatsASequence(#[\SensitiveParameter] string $material): bool
    {
        $seen = [];
        $last = strlen($material) - self::REPEAT_WINDOW;
        for ($offset = 0; $offset <= $last; $offset++) {
            $window = substr($material, $offset, self::REPEAT_WINDOW);
            if (array_key_exists($window, $seen)) {
                return true;
            }

            $seen[$window] = true;
        }

        return false;
    }
}
