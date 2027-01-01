<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Jwt\Key;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use Waffle\Commons\Auth\Exception\InvalidTokenException;
use Waffle\Commons\Auth\Exception\MissingAuthSecretException;
use Waffle\Commons\Auth\Jwt\Key\RsaPublicKey;
use Waffle\Commons\Auth\Jwt\Key\StaticKeyResolver;
use WaffleTests\Commons\Auth\AbstractTestCase;
use WaffleTests\Commons\Auth\Helper\JwtMinter;

#[CoversClass(StaticKeyResolver::class)]
#[CoversClass(RsaPublicKey::class)]
final class StaticKeyResolverTest extends AbstractTestCase
{
    /** Draws per key encoding: a false refusal of a strong key must not hide in a lucky draw. */
    private const int DRAWS = 1000;

    /** Raw HS256 test key: 44 bytes, outside the hex and base64 alphabets. */
    private static function validHs256Key(): string
    {
        return 'waffle.static.key-test.0123456789.abcdefghij';
    }

    public function testResolvesTheConfiguredKeyPerAlgorithm(): void
    {
        $resolver = new StaticKeyResolver(['HS256' => self::validHs256Key()]);

        self::assertSame(self::validHs256Key(), $resolver->resolve('HS256'));
        self::assertSame(self::validHs256Key(), $resolver->resolve('HS256', 'ignored-kid'));
    }

    public function testRejectsUnconfiguredAlgorithms(): void
    {
        $this->expectException(InvalidTokenException::class);
        new StaticKeyResolver(['HS256' => self::validHs256Key()])->resolve('RS256');
    }

    public function testRejectsEmptyConfiguredKeys(): void
    {
        // Empty is a degenerate case of "too short" — caught at construction now.
        $this->expectException(MissingAuthSecretException::class);
        new StaticKeyResolver(['HS256' => '']);
    }

    public function testRejectsHs256KeyShorterThanTheMinimumFloor(): void
    {
        $this->expectException(MissingAuthSecretException::class);
        $this->expectExceptionMessage('weaker than 32 bytes');

        new StaticKeyResolver(['HS256' => 'only-sixteen-by.']);
    }

    /** An algorithm no validator verifies here is not judged: its key is returned as configured. */
    public function testAnotherAlgorithmsKeyIsReturnedAsConfigured(): void
    {
        self::assertSame('short', new StaticKeyResolver(['ES256' => 'short'])->resolve('ES256'));
    }

    public function testAnRs256KeyOf2048BitsIsAccepted(): void
    {
        $pem = JwtMinter::rsaKeyPair()->publicPem;

        self::assertSame($pem, new StaticKeyResolver(['RS256' => $pem])->resolve('RS256'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function unfitRsaKeys(): iterable
    {
        yield 'empty' => [''];
        yield 'not PEM' => ['short'];
        yield 'a PEM that does not parse' => ["-----BEGIN PUBLIC KEY-----\ngarbage\n-----END PUBLIC KEY-----"];
        yield 'RSA, 1024 bits' => [JwtMinter::rsaKeyPair(1_024)->publicPem];
        yield 'an elliptic-curve key' => [JwtMinter::ecPublicPem()];
    }

    #[DataProvider('unfitRsaKeys')]
    public function testAnRs256KeyThatIsNotAnRsaKeyOf2048BitsStopsTheBoot(string $key): void
    {
        $this->expectException(MissingAuthSecretException::class);
        $this->expectExceptionMessage(
            'The static key for algorithm "RS256" is not a PEM RSA public key of at least 2048 bits',
        );

        new StaticKeyResolver(['RS256' => $key]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function weakKeys(): iterable
    {
        yield '32 times the same byte' => [str_repeat('a', 32)];
        yield '32 hex characters (16 bytes)' => ['0123456789abcdef0123456789abcdef'];
        yield '32 random hex characters (16 bytes)' => ['9f86d081884c7d659a2feaa0c55ad015'];
        yield 'the repeated placeholder' => ['ChangeMeInProduction-ChangeMeInProduction'];
        yield 'a placeholder in any case' => ['waffle.static.key-test.0123456789.CHANGEME'];
        yield 'a placeholder after strong material' => [bin2hex(random_bytes(32)) . 'changeme'];
        yield 'a placeholder inside hex' => [bin2hex('changeme-production-secret-key-2026!!')];
        yield 'a placeholder inside base64' => [base64_encode('ChangeMe-production-secret-key-2026!!')];
        yield 'base64 of 24 bytes' => [base64_encode(random_bytes(24))];
        yield 'base64url of 24 bytes' => [strtr(base64_encode(random_bytes(24)), '+/', '-_')];
        yield 'a 32-character alphanumeric passphrase (base64 of 24 bytes)' => ['abcdefghijklmnopqrstuvwxyz012345'];
        yield 'fewer than 10 distinct bytes' => ['abcdefghihgfedcbaabcdefghihgfedcbaa'];
        yield 'an 8-byte sequence repeated' => ['waffle.k-0123456789.waffle.k-ABCDEFGHIJ.'];
        yield 'hex of a repeated 8-byte block' => [str_repeat(bin2hex('0123456789'), 2) . bin2hex('01234567890123')];
    }

    #[DataProvider('weakKeys')]
    public function testRefusesAKeyWithoutEnoughKeyMaterial(string $key): void
    {
        try {
            new StaticKeyResolver(['HS256' => $key]);
            self::fail('A weak HS256 key must abort construction.');
        } catch (MissingAuthSecretException $e) {
            self::assertStringContainsString('weaker than 32 bytes of key material', $e->getMessage());
            self::assertStringNotContainsString($key, $e->getMessage());
        }
    }

    public function testRefusesAPemPublicKeyAsAnHmacKey(): void
    {
        $this->expectException(MissingAuthSecretException::class);

        new StaticKeyResolver(['HS256' => JwtMinter::rsaKeyPair()->publicPem]);
    }

    public function testTheRefusalStatesTheRule(): void
    {
        $this->expectException(MissingAuthSecretException::class);
        $this->expectExceptionMessage(
            'at least 10 distinct bytes, no repeated 8-byte sequence and no "changeme" placeholder',
        );

        new StaticKeyResolver(['HS384' => str_repeat('a', 64)]);
    }

    /**
     * @return iterable<string, array{\Closure(): string}>
     */
    public static function strongKeyEncodings(): iterable
    {
        yield 'raw random_bytes(32)' => [static fn(): string => random_bytes(32)];
        yield 'bin2hex(random_bytes(32))' => [static fn(): string => bin2hex(random_bytes(32))];
        yield 'upper-case hex of 32 bytes' => [static fn(): string => strtoupper(bin2hex(random_bytes(32)))];
        yield 'base64_encode(random_bytes(32))' => [static fn(): string => base64_encode(random_bytes(32))];
        yield 'padded base64url of 32 bytes' => [
            static fn(): string => strtr(base64_encode(random_bytes(32)), '+/', '-_'),
        ];
        yield 'unpadded base64url of 32 bytes' => [
            static fn(): string => rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='),
        ];
    }

    /**
     * @param \Closure(): string $draw
     */
    #[DataProvider('strongKeyEncodings')]
    public function testAcceptsAStrongKeyInEveryEncoding(\Closure $draw): void
    {
        for ($i = 0; $i < self::DRAWS; $i++) {
            $key = $draw();

            self::assertSame($key, new StaticKeyResolver(['HS256' => $key])->resolve('HS256'));
        }
    }
}
