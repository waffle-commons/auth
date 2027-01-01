<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Authenticator;

use PHPUnit\Framework\Attributes\CoversClass;
use Waffle\Commons\Auth\Authenticator\ApiKeyAuthenticator;
use Waffle\Commons\Auth\Exception\AuthenticationException;
use Waffle\Commons\Auth\Exception\MissingAuthSecretException;
use Waffle\Commons\Auth\Identity\UserIdentity;
use Waffle\Commons\Contracts\Auth\Constant;
use WaffleTests\Commons\Auth\AbstractTestCase;
use WaffleTests\Commons\Auth\Helper\FakeServerRequest;

#[CoversClass(ApiKeyAuthenticator::class)]
final class ApiKeyAuthenticatorTest extends AbstractTestCase
{
    /** A 32-byte raw key (outside the hex and base64 alphabets): the `Constant::MIN_SECRET_BYTES` floor. */
    private const string KEY = 'k.0123456789-abcdefghij:ABCDEFGH';

    public function testSupportsOnlyWhenTheHeaderIsPresent(): void
    {
        $authenticator = new ApiKeyAuthenticator([self::KEY => new UserIdentity(subject: 'svc')]);

        self::assertTrue($authenticator->supports(new FakeServerRequest(headers: [
            Constant::API_KEY_HEADER => self::KEY,
        ])));
        self::assertFalse($authenticator->supports(new FakeServerRequest()));
    }

    public function testAuthenticatesAConfiguredKey(): void
    {
        $identity = new UserIdentity(subject: 'svc-reporting', roles: ['ROLE_SERVICE']);
        $authenticator = new ApiKeyAuthenticator([self::KEY => $identity]);

        $request = new FakeServerRequest(headers: [Constant::API_KEY_HEADER => self::KEY]);

        self::assertSame($identity, $authenticator->authenticate($request));
    }

    public function testRejectsUnknownKeys(): void
    {
        $authenticator = new ApiKeyAuthenticator([self::KEY => new UserIdentity(subject: 'svc')]);

        $this->expectException(AuthenticationException::class);
        $this->expectExceptionCode(401);

        $authenticator->authenticate(new FakeServerRequest(headers: [Constant::API_KEY_HEADER => 'wrong-key']));
    }

    public function testHonoursACustomHeaderName(): void
    {
        $identity = new UserIdentity(subject: 'svc');
        $authenticator = new ApiKeyAuthenticator([self::KEY => $identity], headerName: 'X-Custom-Key');

        self::assertTrue($authenticator->supports(new FakeServerRequest(headers: ['X-Custom-Key' => self::KEY])));
        self::assertSame($identity, $authenticator->authenticate(new FakeServerRequest(headers: [
            'X-Custom-Key' => self::KEY,
        ])));
    }

    /**
     * S-A04-04: a key below `Constant::MIN_SECRET_BYTES`, the empty one
     * included, aborts construction.
     */
    public function testShortAndEmptyKeysAbortConstruction(): void
    {
        foreach (['', 'short-key', substr(self::KEY, 1)] as $key) {
            try {
                new ApiKeyAuthenticator([$key => new UserIdentity(subject: 'svc')]);
                self::fail('A key below the floor must be refused.');
            } catch (MissingAuthSecretException $e) {
                self::assertStringNotContainsString($key === '' ? 'never-in-message' : $key, $e->getMessage());
            }
        }
    }

    /**
     * S-A04-07: 32 characters are not 32 bytes of key material: a repeated
     * key, 32 hex characters (16 bytes) and a placeholder hidden in hex are
     * refused, and the message states the rule without the key.
     */
    public function testAKeyWithoutEnoughKeyMaterialAbortsConstruction(): void
    {
        $weak = [str_repeat('k', 32), bin2hex(random_bytes(16)), bin2hex('changeme-production-secret-key-2026!!')];
        foreach ($weak as $key) {
            try {
                new ApiKeyAuthenticator([$key => new UserIdentity(subject: 'svc')]);
                self::fail('A key without enough key material must be refused.');
            } catch (MissingAuthSecretException $e) {
                self::assertStringContainsString('weaker than 32 bytes of key material', $e->getMessage());
                self::assertStringNotContainsString($key, $e->getMessage());
            }
        }
    }

    /**
     * S-A04-05: PHP turns an all-digit array key into an int only up to
     * PHP_INT_MAX (19 digits), below the 32-byte floor, so an accepted all-digit
     * key always stays a string. This guards that such a long key still matches
     * next to another one; the int-key path itself is refused at boot (below).
     */
    public function testAnAllDigitKeyComparesAsAString(): void
    {
        // 64 digits: an even-length all-digit key reads as hex, so it carries 32 bytes.
        $digits = '3141592653589793238462643383279502884197169399375105820974944592';
        $first = new UserIdentity(subject: 'digits');
        $second = new UserIdentity(subject: 'second');
        $authenticator = new ApiKeyAuthenticator([$digits => $first, self::KEY => $second]);

        self::assertSame($first, $authenticator->authenticate(new FakeServerRequest(headers: [
            Constant::API_KEY_HEADER => $digits,
        ])));
        self::assertSame($second, $authenticator->authenticate(new FakeServerRequest(headers: [
            Constant::API_KEY_HEADER => self::KEY,
        ])));
    }

    public function testAShortAllDigitKeyIsRefusedAtBootNotAtRequestTime(): void
    {
        $this->expectException(MissingAuthSecretException::class);

        new ApiKeyAuthenticator(['12345678' => new UserIdentity(subject: 'svc')]);
    }

    /**
     * The longest key PHP stores as an int (PHP_INT_MAX, 19 digits) arrives as
     * an int array key: it is read back as a string and refused at boot.
     */
    public function testTheLongestIntegerArrayKeyIsRefusedAtBoot(): void
    {
        $identities = [(string) PHP_INT_MAX => new UserIdentity(subject: 'svc')];
        self::assertSame([PHP_INT_MAX], array_keys($identities));

        $this->expectException(MissingAuthSecretException::class);

        new ApiKeyAuthenticator($identities);
    }
}
