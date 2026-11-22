<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Authenticator;

use Psr\Http\Message\ServerRequestInterface;
use Waffle\Commons\Auth\Exception\AuthenticationException;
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

    /**
     * @param array<string, string> $users     Map of username → password hash
     *                                         (preferred) or opaque token.
     * @param list<string>          $roles     Roles granted to every Basic
     *                                         identity (scheme-level grant).
     */
    public function __construct(
        #[\SensitiveParameter]
        private array $users,
        private array $roles = [],
    ) {
        $this->dummyHash = self::dummyHashFor($this->users);
    }

    #[\Override]
    public function supports(ServerRequestInterface $request): bool
    {
        return str_starts_with($request->getHeaderLine(Constant::AUTHORIZATION_HEADER), Constant::BASIC_PREFIX);
    }

    #[\Override]
    public function authenticate(ServerRequestInterface $request): UserIdentityInterface
    {
        $encoded = substr($request->getHeaderLine(Constant::AUTHORIZATION_HEADER), strlen(Constant::BASIC_PREFIX));

        $decoded = base64_decode($encoded, strict: true);
        if ($decoded === false) {
            throw new AuthenticationException('Malformed Basic credentials.');
        }

        $separator = strpos($decoded, ':');
        if ($separator === false) {
            throw new AuthenticationException('Malformed Basic credentials.');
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
            throw new AuthenticationException('Invalid Basic credentials.');
        }

        try {
            return new UserIdentity(subject: $username, roles: $this->roles);
        } catch (\InvalidArgumentException $e) {
            // Empty username — schema violation surfaces as a 401, never a 500.
            throw new AuthenticationException('Invalid Basic credentials.', previous: $e);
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

        $hashResult = password_verify($candidate, $isHash ? $known : $this->dummyHash);
        $tokenResult = hash_equals($isHash ? self::COMPARISON_FILLER : $known, $candidate);

        return $isHash ? $hashResult : $tokenResult;
    }

    /**
     * True when the configured secret is a password hash (`password_hash()` or a
     * crypt(3) format), never compared as an opaque token: comparing a hash with
     * `hash_equals()` would let the stored hash string itself log in.
     */
    private static function isHash(#[\SensitiveParameter] string $known): bool
    {
        return (
            password_get_info($known)['algoName'] !== 'unknown'
            || preg_match(self::CRYPT_HASH_PATTERN, $known) === 1
        );
    }

    /**
     * @param array<string, string> $users
     */
    private static function dummyHashFor(#[\SensitiveParameter] array $users): string
    {
        foreach ($users as $known) {
            if (!self::isHash($known)) {
                continue;
            }

            $info = password_get_info($known);
            if ($info['algoName'] !== 'unknown') {
                return password_hash(self::DUMMY_INPUT, $info['algo'], $info['options']);
            }

            if (preg_match('/^\$2[abxy]\$\d{2}\$/', $known) === 1) {
                return password_hash(self::DUMMY_INPUT, PASSWORD_BCRYPT, ['cost' => (int) substr($known, 4, 2)]);
            }

            // `$1$`, `$5$`, `$6$`: the settings (id, rounds, salt) are everything
            // before the last `$`; crypt() reuses them for the same cost.
            $dummy = crypt(self::DUMMY_INPUT, substr($known, 0, (int) strrpos($known, '$')));
            if (!str_starts_with($dummy, '*')) {
                return $dummy;
            }
        }

        return password_hash(self::DUMMY_INPUT, PASSWORD_DEFAULT);
    }
}
