<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Authenticator;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use Waffle\Commons\Auth\Authenticator\BasicAuthenticator;
use Waffle\Commons\Auth\Authenticator\CryptHash;
use Waffle\Commons\Auth\Exception\AuthenticationException;
use Waffle\Commons\Auth\Exception\InvalidCredentialConfigurationException;
use Waffle\Commons\Contracts\Auth\Constant;
use WaffleTests\Commons\Auth\AbstractTestCase;
use WaffleTests\Commons\Auth\Helper\FakeServerRequest;
use WaffleTests\Commons\Auth\Helper\RecordingLogger;

/**
 * S-A07-02: every hash format `password_verify()` accepts is treated as a hash
 * (never as an opaque token the stored hash itself would match). S-W2-03: the
 * dummy hash an unknown username pays for has the configured hashes' cost.
 * Follow-up: any hash-shaped value is a hash, an unsupported one fails closed,
 * and out-of-range hash parameters abort construction with a domain exception.
 */
#[CoversClass(BasicAuthenticator::class)]
#[CoversClass(CryptHash::class)]
#[CoversClass(InvalidCredentialConfigurationException::class)]
final class BasicAuthenticatorHashFormatTest extends AbstractTestCase
{
    private const string PHRASE = 'correct horse';

    /** An opaque value with `:` separators and no `$`. */
    private const string OPAQUE_VALUE = 'svc:v1_9f86d081884c7d659a2feaa0c55ad015';

    /**
     * @return iterable<string, array{string}>
     */
    public static function hashes(): iterable
    {
        $bcrypt = password_hash(self::PHRASE, PASSWORD_BCRYPT, ['cost' => 4]);

        yield 'bcrypt $2b$' => ['$2b$' . substr($bcrypt, 4)];
        yield 'bcrypt $2x$' => ['$2x$' . substr($bcrypt, 4)];
        yield 'sha512-crypt $6$' => [crypt(self::PHRASE, '$6$rounds=5000$saltsaltsalt$')];
        yield 'sha256-crypt $5$' => [crypt(self::PHRASE, '$5$saltsaltsalt$')];
        yield 'md5-crypt $1$' => [crypt(self::PHRASE, '$1$saltsalt$')];
        yield 'argon2id' => [password_hash(self::PHRASE, PASSWORD_ARGON2ID)];
    }

    #[DataProvider('hashes')]
    public function testTheRealPasswordAuthenticates(string $hash): void
    {
        $authenticator = new BasicAuthenticator(['ada' => $hash]);

        self::assertSame('ada', $authenticator->authenticate(self::request('ada', self::PHRASE))->subject);
    }

    #[DataProvider('hashes')]
    public function testTheStoredHashStringNeverAuthenticates(string $hash): void
    {
        $authenticator = new BasicAuthenticator(['ada' => $hash]);

        $this->expectException(AuthenticationException::class);
        $authenticator->authenticate(self::request('ada', $hash));
    }

    /**
     * Hash-shaped values `password_verify()` cannot honour: they never log in,
     * neither as themselves nor with the password they were made from.
     *
     * @return iterable<string, array{string, string}>
     */
    public static function unsupportedHashes(): iterable
    {
        yield 'yescrypt $y$' => ['$y$j9T$F5Jx5fExrKuPp53xLKQ..1$X3DX6M94c7o.9agCG9G317fhZg9SqC.5i5rd.RhAtQ7', 'secret'];
        yield 'scrypt $7$' => ['$7$C6..../....SodiumChloride$kBGj9fHznVYFQMEn/qDCfrDevf9YDtcDdKvEqHJLV8D', 'secret'];
        yield 'DES crypt' => [crypt('secret', 'ab'), 'secret'];
        yield 'extended DES crypt' => [crypt('secret', '_J9..abcd'), 'secret'];
        yield 'opaque token starting with $' => ['$not-a-hash-but-treated-as-one', 'secret'];
        yield 'LDAP {SSHA}' => ['{SSHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=', 'secret'];
        yield 'LDAP {CRYPT} bcrypt' => ['{CRYPT}' . password_hash('secret', PASSWORD_BCRYPT, ['cost' => 4]), 'secret'];
        yield 'any {SCHEME} prefix' => ['{X-CUSTOM}opaque-looking-value', 'secret'];
        yield 'Django pbkdf2_sha256' => [
            'pbkdf2_sha256$870000$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g=',
            'secret',
        ];
        yield 'Werkzeug pbkdf2:sha256' => [
            'pbkdf2:sha256:600000$c2FsdHNhbHQ$9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
            'secret',
        ];
        yield 'Werkzeug scrypt' => [
            'scrypt:32768:8:1$c2FsdHNhbHQ$9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
            'secret',
        ];
        yield 'any value holding $' => ['opaque$looking$value', 'secret'];
    }

    #[DataProvider('unsupportedHashes')]
    public function testAnUnsupportedHashNeverAuthenticatesAsItself(
        string $stored,
        #[\SensitiveParameter]
        string $password,
    ): void {
        $authenticator = new BasicAuthenticator(['ada' => $stored]);

        $this->expectException(AuthenticationException::class);
        $authenticator->authenticate(self::request('ada', $stored));
    }

    #[DataProvider('unsupportedHashes')]
    public function testAnUnsupportedHashFailsClosed(string $stored, #[\SensitiveParameter] string $password): void
    {
        $authenticator = new BasicAuthenticator(['ada' => $stored]);

        $this->expectException(AuthenticationException::class);
        $authenticator->authenticate(self::request('ada', $password));
    }

    /**
     * @return iterable<string, array{array<string, string>}>
     */
    public static function unusableHashParameters(): iterable
    {
        $bcrypt = password_hash(self::PHRASE, PASSWORD_BCRYPT, ['cost' => 4]);

        yield 'bcrypt cost 99' => [['ada' => '$2y$99$' . substr($bcrypt, 7)]];
        yield 'bcrypt cost 03' => [['ada' => '$2b$03$' . substr($bcrypt, 7)]];
        yield 'a later bcrypt cost 32' => [['ada' => $bcrypt, 'bob' => '$2y$32$' . substr($bcrypt, 7)]];
        yield 'bcrypt cost 15, above the cap of 14' => [['ada' => '$2y$15$' . substr($bcrypt, 7)]];
        yield 'bcrypt cost 31, the library maximum' => [['ada' => '$2b$31$' . substr($bcrypt, 7)]];
        yield 'argon2id memory below range' => [['ada' => '$argon2id$v=19$m=1,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo']];
        yield 'argon2id 20-digit memory' => [['ada' => self::argon2('m=99999999999999999999,t=1,p=1')]];
        yield 'argon2id memory above 2^32 - 1' => [['ada' => self::argon2('m=4294967296,t=1,p=1')]];
        yield 'argon2id time above 2^32 - 1' => [['ada' => self::argon2('m=65536,t=4294967296,p=1')]];
        yield 'argon2id 20-digit time' => [['ada' => self::argon2('m=65536,t=99999999999999999999,p=1')]];
        yield 'argon2id threads above 2^24 - 1' => [['ada' => self::argon2('m=65536,t=1,p=16777216')]];
        yield 'argon2id 20-digit threads' => [['ada' => self::argon2('m=65536,t=1,p=99999999999999999999')]];
        yield 'argon2i 20-digit memory' => [[
            'ada' => '$argon2i$v=19$m=99999999999999999999,t=1,p=1$c2FsdHNhbHQ$aGFzaA',
        ]];
        yield 'argon2id memory above the 256 MiB cap' => [['ada' => self::argon2('m=262145,t=1,p=1')]];
        yield 'argon2id memory at 2^32 - 1' => [['ada' => self::argon2('m=4294967295,t=1,p=1')]];
        yield 'argon2id time above the cap of 8' => [['ada' => self::argon2('m=65536,t=9,p=1')]];
        yield 'argon2id threads above the cap of 16' => [['ada' => self::argon2('m=65536,t=1,p=17')]];
        yield 'argon2id signed memory' => [['ada' => self::argon2('m=+65536,t=1,p=1')]];
        yield 'a later argon2id 20-digit memory' => [[
            'ada' => password_hash(self::PHRASE, PASSWORD_BCRYPT, ['cost' => 4]),
            'bob' => self::argon2('m=99999999999999999999,t=1,p=1'),
        ]];
    }

    /**
     * @param array<string, string> $users
     */
    #[DataProvider('unusableHashParameters')]
    public function testAHashWithUnusableParametersAbortsConstructionWithADomainException(array $users): void
    {
        $this->expectException(InvalidCredentialConfigurationException::class);
        $this->expectExceptionCode(500);

        new BasicAuthenticator($users);
    }

    /**
     * Values that could slip past the hash-shape detection (or are look-alikes
     * of a hash) are refused at construction instead of becoming a token.
     *
     * @return iterable<string, array{string}>
     */
    public static function unprintableValues(): iterable
    {
        $bcrypt = password_hash(self::PHRASE, PASSWORD_BCRYPT, ['cost' => 4]);

        yield 'bcrypt with a leading space' => [' ' . $bcrypt];
        yield 'bcrypt with a trailing space' => [$bcrypt . ' '];
        yield 'bcrypt with a trailing newline' => [$bcrypt . "\n"];
        yield 'NUL before $' => ["\0" . $bcrypt];
        yield 'tab inside' => ["opaque\ttoken"];
        yield 'DEL inside' => ["opaque\x7Ftoken"];
        yield 'fullwidth dollar look-alike' => ["\u{FF04}2y\u{FF04}" . substr($bcrypt, 4)];
        yield 'non-ASCII token' => ["t\u{F6}ken"];
    }

    #[DataProvider('unprintableValues')]
    public function testAValueWithWhitespaceControlOrNonAsciiCharactersAbortsConstruction(string $stored): void
    {
        try {
            new BasicAuthenticator(['ada' => $stored]);
            self::fail('An unprintable configured value must abort construction.');
        } catch (InvalidCredentialConfigurationException $e) {
            self::assertSame(500, $e->getCode());
            self::assertStringContainsString('"ada"', $e->getMessage());
            self::assertStringNotContainsString(trim($stored), $e->getMessage());
        }
    }

    public function testAnInnerSpaceInAnOpaqueTokenIsAccepted(): void
    {
        $authenticator = new BasicAuthenticator(['svc' => 'opaque shared token']);

        self::assertSame('svc', $authenticator->authenticate(self::request('svc', 'opaque shared token'))->subject);
    }

    public function testAnOpaqueTokenWithoutADollarStillAuthenticates(): void
    {
        $authenticator = new BasicAuthenticator(['svc' => self::OPAQUE_VALUE]);

        self::assertSame('svc', $authenticator->authenticate(self::request('svc', self::OPAQUE_VALUE))->subject);
    }

    public function testAnUnsupportedHashPaysTheDummyVerification(): void
    {
        // Timing parity: a `$`-holding value with no supported format is verified
        // against the dummy hash (same cost as a known hash user), then refused.
        $bcrypt = password_hash(self::PHRASE, PASSWORD_BCRYPT, ['cost' => 5]);
        $authenticator = new BasicAuthenticator([
            'ada' => 'pbkdf2_sha256$870000$c2FsdHNhbHQ$aGFzaA=',
            'bob' => $bcrypt,
        ]);

        self::assertSame(['cost' => 5], password_get_info(self::dummyHash($authenticator))['options']);
        $this->expectException(AuthenticationException::class);
        $authenticator->authenticate(self::request('ada', 'pbkdf2_sha256$870000$c2FsdHNhbHQ$aGFzaA='));
    }

    public function testTheConfigurationErrorNeverEchoesTheStoredHash(): void
    {
        $bcrypt = password_hash(self::PHRASE, PASSWORD_BCRYPT, ['cost' => 4]);
        $bad = '$2y$99$' . substr($bcrypt, 7);

        try {
            new BasicAuthenticator(['ada' => $bad]);
            self::fail('An unusable bcrypt cost must abort construction.');
        } catch (InvalidCredentialConfigurationException $e) {
            self::assertStringNotContainsString(substr($bad, 7), $e->getMessage());
            self::assertStringContainsString('"ada"', $e->getMessage());
        }
    }

    public function testTheDummyHashTracksTheConfiguredBcryptCost(): void
    {
        $authenticator = new BasicAuthenticator([
            'svc' => 'opaque-shared-token',
            'ada' => password_hash(self::PHRASE, PASSWORD_BCRYPT, ['cost' => 5]),
        ]);

        self::assertSame(['cost' => 5], password_get_info(self::dummyHash($authenticator))['options']);
    }

    public function testTheDummyHashTracksANonPhpBcryptCost(): void
    {
        $bcrypt = password_hash(self::PHRASE, PASSWORD_BCRYPT, ['cost' => 6]);
        $authenticator = new BasicAuthenticator(['ada' => '$2b$' . substr($bcrypt, 4)]);

        self::assertSame(['cost' => 6], password_get_info(self::dummyHash($authenticator))['options']);
    }

    public function testTheDummyHashTracksTheConfiguredArgon2Parameters(): void
    {
        $options = ['memory_cost' => 8_192, 'time_cost' => 2, 'threads' => 1];
        $authenticator = new BasicAuthenticator(['ada' => password_hash(self::PHRASE, PASSWORD_ARGON2ID, $options)]);

        $info = password_get_info(self::dummyHash($authenticator));
        self::assertSame('argon2id', $info['algo']);
        self::assertSame($options, $info['options']);
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function argon2CostsAboveTheCap(): iterable
    {
        yield 'memory' => ['m=262145,t=1,p=1', 'to 262144 KiB'];
        yield 'time' => ['m=65536,t=9,p=1', 'time 1-8'];
        yield 'threads' => ['m=65536,t=1,p=17', 'threads 1-16'];
    }

    #[DataProvider('argon2CostsAboveTheCap')]
    public function testAnArgon2CostAboveTheCapNamesTheBound(string $parameters, string $bound): void
    {
        $this->expectException(InvalidCredentialConfigurationException::class);
        $this->expectExceptionMessage($bound);

        new BasicAuthenticator(['ada' => self::argon2($parameters)]);
    }

    public function testABcryptCostAboveTheCapNamesTheBound(): void
    {
        $bcrypt = password_hash(self::PHRASE, PASSWORD_BCRYPT, ['cost' => 4]);

        $this->expectException(InvalidCredentialConfigurationException::class);
        $this->expectExceptionMessage('cost 15, outside 4-14');

        new BasicAuthenticator(['ada' => '$2y$15$' . substr($bcrypt, 7)]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function shaCryptRoundsAboveTheCap(): iterable
    {
        yield 'sha256-crypt rounds 1000001' => ['$5$rounds=1000001$saltsaltsalt$' . str_repeat('A', 43)];
        yield 'sha512-crypt rounds 1000001' => ['$6$rounds=1000001$saltsaltsalt$' . str_repeat('A', 86)];
        yield 'sha512-crypt rounds 999999999' => ['$6$rounds=999999999$saltsaltsalt$' . str_repeat('A', 86)];
        yield 'sha512-crypt 20-digit rounds' => ['$6$rounds=99999999999999999999$saltsaltsalt$' . str_repeat('A', 86)];
        yield 'sha256-crypt signed rounds' => ['$5$rounds=+5000$saltsaltsalt$' . str_repeat('A', 43)];
        yield 'sha512-crypt empty rounds' => ['$6$rounds=$saltsaltsalt$' . str_repeat('A', 86)];
    }

    #[DataProvider('shaCryptRoundsAboveTheCap')]
    public function testAShaCryptRoundsCountOutsideTheCapNamesTheBound(string $stored): void
    {
        $this->expectException(InvalidCredentialConfigurationException::class);
        $this->expectExceptionMessage('rounds count outside the accepted range (1-1000000)');

        new BasicAuthenticator(['ada' => $stored]);
    }

    public function testTheShaCryptRoundsCapItselfIsAccepted(): void
    {
        $authenticator = new BasicAuthenticator(['ada' => crypt(self::PHRASE, '$6$rounds=1000$saltsaltsalt$')]);
        self::assertStringStartsWith('$6$rounds=1000$', self::dummyHash($authenticator));

        $capped = new BasicAuthenticator(['ada' => '$5$rounds=1000000$saltsaltsalt$' . str_repeat('A', 43)]);
        self::assertStringStartsWith('$5$rounds=1000000$', self::dummyHash($capped));
    }

    public function testTheDefaultBcryptCostIsAccepted(): void
    {
        $authenticator = new BasicAuthenticator(['ada' => password_hash(self::PHRASE, PASSWORD_BCRYPT)]);

        self::assertSame(
            password_get_info(password_hash('x', PASSWORD_BCRYPT))['options'],
            password_get_info(self::dummyHash($authenticator))['options'],
        );
    }

    public function testTheBcryptCapItselfIsAccepted(): void
    {
        // Built from a cost-4 hash: only the dummy hash is computed at cost 14.
        $bcrypt = password_hash(self::PHRASE, PASSWORD_BCRYPT, ['cost' => 4]);
        $authenticator = new BasicAuthenticator(['ada' => '$2y$14$' . substr($bcrypt, 7)]);

        self::assertSame(['cost' => 14], password_get_info(self::dummyHash($authenticator))['options']);
    }

    public function testTheDefaultArgon2CostsAreAccepted(): void
    {
        $authenticator = new BasicAuthenticator(['ada' => password_hash(self::PHRASE, PASSWORD_ARGON2ID)]);

        self::assertSame('argon2id', password_get_info(self::dummyHash($authenticator))['algo']);
    }

    public function testTheArgon2CapsThemselvesAreAccepted(): void
    {
        $authenticator = new BasicAuthenticator(['ada' => self::argon2('m=262144,t=8,p=16')]);

        self::assertSame(
            ['memory_cost' => 262_144, 'time_cost' => 8, 'threads' => 16],
            password_get_info(self::dummyHash($authenticator))['options'],
        );
    }

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function weakHashes(): iterable
    {
        $bcrypt = password_hash(self::PHRASE, PASSWORD_BCRYPT, ['cost' => 4]);

        yield 'md5-crypt' => [crypt(self::PHRASE, '$1$saltsalt$'), 'MD5-crypt'];
        yield 'bcrypt cost 4' => [$bcrypt, 'bcrypt with cost 4'];
        yield 'bcrypt $2b$ cost 9' => ['$2b$09$' . substr($bcrypt, 7), 'bcrypt with cost 9'];
        yield 'sha256-crypt, 1 round' => [
            '$5$rounds=1$saltsaltsalt$' . str_repeat('A', 43),
            'SHA-crypt with 1 rounds',
        ];
        yield 'sha512-crypt, 4999 rounds' => [
            crypt(self::PHRASE, '$6$rounds=4999$saltsaltsalt$'),
            'SHA-crypt with 4999 rounds',
        ];
    }

    /** A hash that is cheap to attack still logs its user in; the log names the user and why, never the hash. */
    #[DataProvider('weakHashes')]
    public function testAWeakHashIsReportedOnceAtConstruction(string $hash, string $weakness): void
    {
        $logger = new RecordingLogger();

        new BasicAuthenticator(['ada' => $hash, 'svc' => 'opaque-shared-token'], logger: $logger);

        self::assertCount(1, $logger->entries);
        $entry = $logger->entries[0] ?? null;
        self::assertSame('warning', $entry['level'] ?? null);
        self::assertSame(['username' => 'ada', 'weakness' => $weakness], $entry['context']);
        self::assertStringContainsString('{username}', $entry['message']);
        self::assertStringNotContainsString(substr($hash, 12), $entry['message']);
    }

    public function testAWeakHashStillAuthenticates(): void
    {
        $authenticator = new BasicAuthenticator(['ada' => crypt(
            self::PHRASE,
            '$1$saltsalt$',
        )], logger: new RecordingLogger());

        self::assertSame('ada', $authenticator->authenticate(self::request('ada', self::PHRASE))->subject);
    }

    public function testASoundHashOrATokenIsNotReported(): void
    {
        $logger = new RecordingLogger();

        new BasicAuthenticator([
            'bcrypt' => password_hash(self::PHRASE, PASSWORD_BCRYPT, ['cost' => 10]),
            'argon2id' => password_hash(self::PHRASE, PASSWORD_ARGON2ID),
            'sha256-crypt' => '$5$rounds=5000$saltsaltsalt$' . str_repeat('A', 43),
            'sha512-crypt' => crypt(self::PHRASE, '$6$saltsaltsalt$'),
            'svc' => 'opaque-shared-token',
        ], logger: $logger);

        self::assertSame([], $logger->entries);
    }

    public function testTheDummyHashReusesTheCryptRounds(): void
    {
        $authenticator = new BasicAuthenticator(['ada' => crypt(self::PHRASE, '$6$rounds=7000$saltsaltsalt$')]);

        self::assertStringStartsWith('$6$rounds=7000$', self::dummyHash($authenticator));
    }

    public function testAnUnusableCryptSettingFallsBackToTheDefault(): void
    {
        // A `$5$` value crypt() cannot reuse (rounds out of range) still yields
        // a valid default-cost dummy, never a "*0" failure marker.
        $authenticator = new BasicAuthenticator(['ada' => '$5$rounds=1$x$y']);

        self::assertNotSame('unknown', password_get_info(self::dummyHash($authenticator))['algoName']);
    }

    public function testTokenOnlyMapsUseTheDefaultCost(): void
    {
        $authenticator = new BasicAuthenticator(['svc' => 'opaque-shared-token']);

        self::assertSame(
            password_get_info(password_hash('x', PASSWORD_DEFAULT))['options'],
            password_get_info(self::dummyHash($authenticator))['options'],
        );
    }

    /**
     * The private dummy hash, read from the object's export (a string, so the
     * test needs no untyped reflection read).
     */
    private static function dummyHash(BasicAuthenticator $authenticator): string
    {
        $match = [];
        if (preg_match("/'dummyHash' => '([^']*)'/", var_export($authenticator, true), $match) !== 1) {
            self::fail('The dummy hash is not exported.');
        }

        return $match[1] ?? '';
    }

    private static function argon2(string $parameters): string
    {
        return '$argon2id$v=19$' . $parameters . '$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo';
    }

    private static function request(string $user, #[\SensitiveParameter] string $password): FakeServerRequest
    {
        return new FakeServerRequest(headers: [
            Constant::AUTHORIZATION_HEADER => Constant::BASIC_PREFIX . base64_encode($user . ':' . $password),
        ]);
    }
}
