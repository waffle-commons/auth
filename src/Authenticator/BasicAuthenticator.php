<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Authenticator;

use Psr\Http\Message\ServerRequestInterface;
use Psr\Log\LoggerInterface;
use Waffle\Commons\Auth\Exception\AuthenticationChallengeException;
use Waffle\Commons\Auth\Exception\InvalidCredentialConfigurationException;
use Waffle\Commons\Auth\Identity\UserIdentity;
use Waffle\Commons\Contracts\Auth\AuthenticatorInterface;
use Waffle\Commons\Contracts\Auth\Constant;
use Waffle\Commons\Contracts\Auth\UserIdentityInterface;

/**
 * Inbound HTTP Basic scheme (RFC 7617, RFC-021 §4.6).
 *
 * Credentials are validated in constant time: `password_verify()` when the
 * configured secret is a password hash (`password_hash()` output), or
 * `hash_equals()` for opaque shared tokens. Plain-text password storage is
 * the caller's responsibility to avoid — hashes are strongly recommended.
 *
 * Every configured value must be printable ASCII (`0x20`–`0x7E`) with no
 * leading or trailing space: a value holding a control character (NUL, tab,
 * newline, DEL, …) or a non-ASCII character (a fullwidth `＄` look-alike, …)
 * aborts construction with an {@see InvalidCredentialConfigurationException}
 * naming the username only.
 *
 * A configured value is a hash, never an opaque token, when it contains `$`
 * anywhere (any `$<id>$…` crypt(3) or PHC string, and the `<algo>$…` or
 * `<algo>:<params>$…` formats of other stacks, such as Django or Werkzeug),
 * starts with a `{SCHEME}` prefix (LDAP style: `{SSHA}`, `{CRYPT}`, …), or has
 * the shape of a DES crypt(3) value (13 characters, or 20 starting with `_`,
 * from `./0-9A-Za-z`): an opaque token must therefore not contain `$`, start
 * with `{…}` nor have that shape. A bare hex (or base64) digest is
 * indistinguishable from a token and is compared as one: configure hashes in a
 * format `password_verify()` supports. Supported hashes are those
 * `password_hash()` writes plus bcrypt `$2a$`/`$2b$`/`$2x$`, MD5-crypt `$1$`,
 * SHA-256-crypt `$5$` and SHA-512-crypt `$6$`. Any other hash (yescrypt `$y$`,
 * scrypt `$7$`, DES, any `{SCHEME}` value, Django `pbkdf2_sha256$…`, Werkzeug
 * `pbkdf2:sha256:…$…`, …) fails closed: it pays the dummy-hash verification,
 * never authenticates, and is never compared as a token. A hash whose
 * parameters are out of range (a bcrypt cost outside 4–14; a SHA-crypt
 * `rounds=` count that is not a plain decimal number within 1–1,000,000; an
 * Argon2 memory, time or thread cost that is not a plain decimal number within
 * memory 8 KiB per thread to 256 MiB, time 1-8 and threads 1-16) aborts
 * construction with an {@see InvalidCredentialConfigurationException}.
 *
 * A supported hash that is cheap to attack once the map leaks (MD5-crypt, a
 * bcrypt cost below 10, a SHA-crypt `rounds=` below 5,000) still logs its user
 * in, and the logger is told at construction: replace it with a
 * `password_hash()` one (`password_needs_rehash()` finds them in a store).
 *
 * The scheme name matches case-insensitively, followed by one or more spaces
 * (RFC 9110 §11.1, D-012). A rejection is an
 * {@see AuthenticationChallengeException} carrying the scheme's challenge,
 * `Basic realm="…", charset="UTF-8"`, with the configured realm (RFC 7617 §2).
 */
final readonly class BasicAuthenticator implements AuthenticatorInterface
{
    /** Timing-safe-comparison filler for a $known that isn't a real opaque token. */
    private const string COMPARISON_FILLER = 'waffle-never-a-real-configured-value';

    /** Never-configured password the dummy hash is built over. */
    private const string DUMMY_INPUT = 'waffle-timing-safe-dummy';

    /**
     * crypt(3) formats `password_verify()` accepts but `password_get_info()` does
     * not name: bcrypt `$2a$`/`$2b$`/`$2x$` (what Node and Python bcrypt write),
     * MD5-crypt `$1$`, SHA-256-crypt `$5$` and SHA-512-crypt `$6$` (mkpasswd).
     */
    private const string CRYPT_HASH_PATTERN = '/^\$(?:2[abxy]|1|5|6)\$/';

    /** An LDAP-style `{SCHEME}` prefix (`{SSHA}`, `{CRYPT}`, …). */
    private const string SCHEME_PREFIX_PATTERN = '/^\{[^}]*\}/';

    /** A value holding anything but printable ASCII, or a leading or trailing space. */
    private const string UNPRINTABLE_PATTERN = '/[^\x20-\x7E]|^ | $/';

    /** Traditional (13 characters) and extended (`_` + 19) DES crypt(3) values. */
    private const string DES_HASH_PATTERN = '/^(?:[.\/0-9A-Za-z]{13}|_[.\/0-9A-Za-z]{19})$/';

    /**
     * The bcrypt costs accepted: 4 (the library floor) to 14. The cap sits well
     * below the 31 `password_hash()` accepts because the dummy hash is computed
     * at construction: cost 14 takes about 1 s, cost 31 about 31 hours. The PHP
     * default (12) stays inside it.
     */
    private const int BCRYPT_MIN_COST = 4;

    private const int BCRYPT_MAX_COST = 14;

    /** A run of decimal digits, nothing else. */
    private const string DECIMAL_PATTERN = '/^\d+$/';

    /**
     * The SHA-crypt rounds accepted: 1 to 1,000,000 (the default is 5,000). The
     * cap keeps the dummy hash built at construction near 1 s, where the
     * library maximum (999,999,999) takes about 25 minutes.
     */
    private const int SHA_CRYPT_MAX_ROUNDS = 1_000_000;

    private const string WEAK_HASH_WARNING =
        'The Basic credential of "{username}" is a weak password hash ({weakness}), quick to attack if the '
            . 'credentials leak: replace it with a password_hash() one.';

    /** The canonical Argon2 parameter segment, each cost a run of decimal digits. */
    private const string ARGON2_PARAMETERS_PATTERN = '/^\$argon2id?\$v=\d+\$m=(\d+),t=(\d+),p=(\d+)\$/';

    /**
     * The Argon2 costs accepted: memory from 8 KiB per lane (the libargon2
     * floor) to 256 MiB, time 1 to 8, lanes 1 to 16. The caps sit well below
     * what `password_hash()` accepts (2^32 - 1 KiB, 2^32 - 1 passes, 2^24 - 1
     * lanes) because the dummy hash is computed at construction: at the caps it
     * takes under 2 s on one lane, where the library maxima fail to allocate or
     * stall boot. The PHP defaults (64 MiB, 4, 1) stay well inside them.
     */
    private const int ARGON2_MIN_MEMORY_PER_THREAD = 8;

    private const int ARGON2_MAX_MEMORY = 262_144;

    private const int ARGON2_MAX_TIME = 8;

    private const int ARGON2_MAX_THREADS = 16;

    /**
     * Valid-shaped hash of a never-configured password, built ONCE at
     * construction (per worker boot, never per request) with the algorithm and
     * cost of the first configured hash, so an unknown username pays the same
     * `password_verify()` cost as a known, hash-configured one even when the map
     * was hashed on another runtime or by another tool (a cost-10 bcrypt map
     * against a cost-12 default was a measurable username oracle). With no
     * configured hash it falls back to `PASSWORD_DEFAULT`. A map that mixes
     * costs or algorithms keeps a gap for the users whose hash differs from the
     * first one: hash every user with the same parameters.
     */
    private string $dummyHash;

    /** The `WWW-Authenticate` challenge a rejection answers with (RFC 7617 §2). */
    private string $challenge;

    /**
     * @param array<string, string> $users     Map of username → password hash
     *                                         (preferred) or opaque token.
     * @param list<string>          $roles     Roles granted to every Basic
     *                                         identity (scheme-level grant).
     * @param string                $realm     The protection space the
     *                                         challenge of a rejection names:
     *                                         printable ASCII without `"` or `\`.
     * @param LoggerInterface|null  $logger    Told here, at construction (per
     *                                         worker boot, never per request),
     *                                         which users have a weak hash.
     *
     * @throws InvalidCredentialConfigurationException A configured hash whose
     *         parameters its algorithm does not accept.
     * @throws \InvalidArgumentException A realm a quoted header value cannot
     *         carry.
     */
    public function __construct(
        #[\SensitiveParameter]
        private array $users,
        private array $roles = [],
        string $realm = AuthorizationScheme::DEFAULT_REALM,
        ?LoggerInterface $logger = null,
    ) {
        $this->dummyHash = self::dummyHashFor($this->users, $logger);
        $this->challenge = AuthorizationScheme::basicChallenge($realm);
    }

    #[\Override]
    public function supports(ServerRequestInterface $request): bool
    {
        return AuthorizationScheme::credentials($request, Constant::BASIC_PREFIX) !== null;
    }

    #[\Override]
    public function authenticate(ServerRequestInterface $request): UserIdentityInterface
    {
        $encoded = AuthorizationScheme::credentials($request, Constant::BASIC_PREFIX) ?? '';

        $decoded = base64_decode($encoded, strict: true);
        if ($decoded === false) {
            throw new AuthenticationChallengeException('Malformed Basic credentials.', $this->challenge);
        }

        $separator = strpos($decoded, ':');
        if ($separator === false) {
            throw new AuthenticationChallengeException('Malformed Basic credentials.', $this->challenge);
        }

        $username = substr($decoded, 0, $separator);
        $password = substr($decoded, $separator + 1);

        // CWE-208: always run a password-hash-shaped comparison, even for an
        // unknown username, so timing cannot reveal which usernames exist.
        // The known-vs-unknown decision is gated on array_key_exists(), never
        // on short-circuiting matches() away.
        $known = $this->users[$username] ?? $this->dummyHash;
        $isKnownUser = array_key_exists($username, $this->users);
        $matches = $this->matches($known, $password);

        if (!$isKnownUser || !$matches) {
            throw new AuthenticationChallengeException('Invalid Basic credentials.', $this->challenge);
        }

        try {
            return new UserIdentity(subject: $username, roles: $this->roles);
        } catch (\InvalidArgumentException $e) {
            // Empty username — schema violation surfaces as a 401, never a 500.
            throw new AuthenticationChallengeException('Invalid Basic credentials.', $this->challenge, $e);
        }
    }

    /**
     * Constant-time credential comparison (hash-aware).
     *
     * Runs BOTH `password_verify()` and `hash_equals()` unconditionally,
     * discarding whichever result doesn't apply — not just an "either/or"
     * branch on $known's shape. A branch that only pays ONE of the two costs
     * is itself a second, narrower timing oracle: a token-configured known
     * user would resolve via the fast `hash_equals()` path while an unknown
     * username or a hash-configured known user resolves via the slow
     * `password_verify()` path, letting an attacker distinguish "this
     * username is token-based" from "unknown, or hash-based" by timing alone.
     * Paying both costs every time removes that branch as a signal.
     */
    private function matches(#[\SensitiveParameter] string $known, #[\SensitiveParameter] string $candidate): bool
    {
        $isHash = self::isHash($known);
        // An unsupported hash pays the dummy verification and fails closed.
        $isVerifiable = $isHash && self::isSupportedHash($known);

        $hashResult = password_verify($candidate, $isVerifiable ? $known : $this->dummyHash);
        $tokenResult = hash_equals($isHash ? self::COMPARISON_FILLER : $known, $candidate);

        return $isHash ? $isVerifiable && $hashResult : $tokenResult;
    }

    /**
     * True when the configured secret has the shape of a password hash, never
     * compared as an opaque token: comparing a hash with `hash_equals()` would
     * let the stored hash string itself log in. Any value containing `$`
     * (fail-closed: prefix matching missed foreign formats) or starting with a
     * `{SCHEME}` prefix counts, as does the DES crypt(3) shape.
     */
    private static function isHash(#[\SensitiveParameter] string $known): bool
    {
        return (
            str_contains($known, '$')
            || preg_match(self::SCHEME_PREFIX_PATTERN, $known) === 1
            || preg_match(self::DES_HASH_PATTERN, $known) === 1
        );
    }

    /**
     * True for the hash formats this authenticator verifies (`password_hash()`
     * output and the crypt(3) formats of {@see self::CRYPT_HASH_PATTERN}).
     */
    private static function isSupportedHash(#[\SensitiveParameter] string $known): bool
    {
        return (
            password_get_info($known)['algoName'] !== 'unknown'
            || preg_match(self::CRYPT_HASH_PATTERN, $known) === 1
        );
    }

    /**
     * Checks every configured value (an unusable one is refused, a weak hash is reported), and builds the dummy hash
     * from the first supported one.
     *
     * @param array<string, string> $users
     *
     * @throws InvalidCredentialConfigurationException
     */
    private static function dummyHashFor(#[\SensitiveParameter] array $users, ?LoggerInterface $logger): string
    {
        $dummy = null;
        foreach ($users as $username => $known) {
            self::assertPrintable($username, $known);
            self::assertUsableParameters($username, $known);

            $weakness = CryptHash::weakness($known);
            if ($weakness !== null) {
                $logger?->warning(self::WEAK_HASH_WARNING, ['username' => $username, 'weakness' => $weakness]);
            }

            if ($dummy !== null || !self::isHash($known) || !self::isSupportedHash($known)) {
                continue;
            }

            $dummy = self::dummyLike($known);
        }

        return $dummy ?? password_hash(self::DUMMY_INPUT, PASSWORD_DEFAULT);
    }

    /**
     * A dummy hash with the algorithm and cost of `$known`, or null when crypt()
     * cannot reuse its settings.
     */
    private static function dummyLike(#[\SensitiveParameter] string $known): ?string
    {
        $info = password_get_info($known);
        if ($info['algoName'] !== 'unknown') {
            return password_hash(self::DUMMY_INPUT, $info['algo'], $info['options']);
        }

        $cost = CryptHash::bcryptCost($known);
        if ($cost !== null) {
            return password_hash(self::DUMMY_INPUT, PASSWORD_BCRYPT, ['cost' => $cost]);
        }

        // `$1$`, `$5$`, `$6$`: the settings (id, rounds, salt) are everything
        // before the last `$`; crypt() reuses them for the same cost.
        $dummy = crypt(self::DUMMY_INPUT, substr($known, 0, (int) strrpos($known, '$')));

        return str_starts_with($dummy, '*') ? null : $dummy;
    }

    /**
     * Refuses a value with a control or non-ASCII character, or a leading or
     * trailing space: such a value would dodge the hash-shape detection and be
     * compared as a token. The message names the username, never the value.
     *
     * @throws InvalidCredentialConfigurationException
     */
    private static function assertPrintable(int|string $username, #[\SensitiveParameter] string $known): void
    {
        if (preg_match(self::UNPRINTABLE_PATTERN, $known) !== 1) {
            return;
        }

        throw new InvalidCredentialConfigurationException(sprintf(
            'The Basic credential of "%s" holds a control or non-ASCII character, or a leading or trailing space.',
            $username,
        ));
    }

    /**
     * Refuses, before any `password_hash()` call could raise a `ValueError`, a
     * hash whose parameters its algorithm does not accept.
     *
     * @throws InvalidCredentialConfigurationException A bcrypt cost outside 4–14,
     *         a SHA-crypt rounds count that is not a plain decimal number within
     *         1–1,000,000, or an Argon2 value whose memory, time or thread cost is
     *         not a plain decimal number within the accepted range.
     */
    private static function assertUsableParameters(int|string $username, #[\SensitiveParameter] string $known): void
    {
        $cost = CryptHash::bcryptCost($known);
        if ($cost !== null && ($cost < self::BCRYPT_MIN_COST || $cost > self::BCRYPT_MAX_COST)) {
            throw new InvalidCredentialConfigurationException(sprintf(
                'The Basic credential of "%s" is a bcrypt hash with cost %d, outside %d-%d.',
                $username,
                $cost,
                self::BCRYPT_MIN_COST,
                self::BCRYPT_MAX_COST,
            ));
        }

        self::assertUsableShaCryptRounds($username, $known);

        $info = password_get_info($known);
        if (!str_starts_with($info['algoName'], 'argon2')) {
            return;
        }

        // Parsed from the string, never from password_get_info(): its integer
        // scan saturates (or, on another C library, may wrap) a 20-digit cost.
        $match = [];
        $matched = preg_match(self::ARGON2_PARAMETERS_PATTERN, $known, $match) === 1;
        $threads = self::boundedCost($match[3] ?? '', self::ARGON2_MAX_THREADS);
        $time = self::boundedCost($match[2] ?? '', self::ARGON2_MAX_TIME);
        $memory = self::boundedCost($match[1] ?? '', self::ARGON2_MAX_MEMORY);
        if (
            $matched
            && $threads !== null
            && $threads >= 1
            && $time !== null
            && $time >= 1
            && $memory !== null
            && $memory >= (self::ARGON2_MIN_MEMORY_PER_THREAD * $threads)
        ) {
            return;
        }

        throw new InvalidCredentialConfigurationException(sprintf(
            'The Basic credential of "%s" is an %s hash with memory, time or thread costs outside the accepted '
            . 'range (memory %d KiB per thread to %d KiB, time 1-%d, threads 1-%d).',
            $username,
            $info['algoName'],
            self::ARGON2_MIN_MEMORY_PER_THREAD,
            self::ARGON2_MAX_MEMORY,
            self::ARGON2_MAX_TIME,
            self::ARGON2_MAX_THREADS,
        ));
    }

    /**
     * Refuses a `$5$`/`$6$` value whose `rounds=` segment is not a plain decimal
     * number from 1 to {@see self::SHA_CRYPT_MAX_ROUNDS}: crypt() reuses it for
     * the dummy hash at construction and for every login.
     *
     * @throws InvalidCredentialConfigurationException
     */
    private static function assertUsableShaCryptRounds(int|string $username, #[\SensitiveParameter] string $known): void
    {
        $digits = CryptHash::shaCryptRounds($known);
        if ($digits === null) {
            return;
        }

        $rounds = preg_match(self::DECIMAL_PATTERN, $digits) === 1
            ? self::boundedCost($digits, self::SHA_CRYPT_MAX_ROUNDS)
            : null;
        if ($rounds !== null && $rounds >= 1) {
            return;
        }

        throw new InvalidCredentialConfigurationException(sprintf(
            'The Basic credential of "%s" is a %s hash with a rounds count outside the accepted range (1-%d).',
            $username,
            str_starts_with($known, '$5$') ? 'sha256-crypt' : 'sha512-crypt',
            self::SHA_CRYPT_MAX_ROUNDS,
        ));
    }

    /**
     * The value of a run of decimal digits, or null when it is empty or above
     * `$max`. The length is checked before the cast, so no input can overflow.
     */
    private static function boundedCost(string $digits, int $max): ?int
    {
        if ($digits === '') {
            return null;
        }

        $significant = ltrim($digits, '0');
        if (strlen($significant) > strlen((string) $max)) {
            return null;
        }

        $value = (int) $significant;

        return $value <= $max ? $value : null;
    }
}
