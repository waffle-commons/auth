<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Authenticator;

/**
 * What a crypt(3) password hash says of its own cost: bcrypt's two-digit cost, SHA-crypt's `rounds=` segment, and
 * whether it is cheap to attack once the credentials leak.
 *
 * @internal The hash formats of {@see BasicAuthenticator}.
 */
final class CryptHash
{
    /** A bcrypt value with its two-digit cost captured. */
    private const string BCRYPT_COST_PATTERN = '/^\$2[abxy]\$(\d{2})\$/';

    /** A SHA-256-crypt or SHA-512-crypt value with an explicit `rounds=` segment captured. */
    private const string SHA_CRYPT_ROUNDS_PATTERN = '/^\$[56]\$rounds=([^$]*)\$/';

    /** The cost, and the rounds (SHA-crypt's default), under which a hash is weak. */
    private const int SOUND_BCRYPT_COST = 10;

    private const int SOUND_SHA_CRYPT_ROUNDS = 5_000;

    /**
     * Sealed: a static-only helper that must never be instantiated.
     *
     * @codeCoverageIgnore
     */
    private function __construct() {}

    /** The cost of a bcrypt value, or null when `$hash` is not one. */
    public static function bcryptCost(#[\SensitiveParameter] string $hash): ?int
    {
        $match = [];

        return preg_match(self::BCRYPT_COST_PATTERN, $hash, $match) === 1 ? (int) ($match[1] ?? '0') : null;
    }

    /** The text of a SHA-crypt value's `rounds=` segment, or null when it has none (5,000 rounds) or is not one. */
    public static function shaCryptRounds(#[\SensitiveParameter] string $hash): ?string
    {
        $match = [];

        return preg_match(self::SHA_CRYPT_ROUNDS_PATTERN, $hash, $match) === 1 ? $match[1] ?? '' : null;
    }

    /** Why a hash is cheap to attack, or null for a sound one, one of another format, or an opaque token. */
    public static function weakness(#[\SensitiveParameter] string $hash): ?string
    {
        if (str_starts_with($hash, '$1$')) {
            return 'MD5-crypt';
        }

        $cost = self::bcryptCost($hash);
        if ($cost !== null) {
            return $cost < self::SOUND_BCRYPT_COST ? sprintf('bcrypt with cost %d', $cost) : null;
        }

        $rounds = self::shaCryptRounds($hash);

        return $rounds !== null && (int) $rounds < self::SOUND_SHA_CRYPT_ROUNDS
            ? sprintf('SHA-crypt with %d rounds', (int) $rounds)
            : null;
    }
}
