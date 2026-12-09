<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Authenticator;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use Waffle\Commons\Auth\Authenticator\AuthorizationScheme;
use Waffle\Commons\Contracts\Auth\Constant;
use WaffleTests\Commons\Auth\AbstractTestCase;
use WaffleTests\Commons\Auth\Helper\FakeServerRequest;

#[CoversClass(AuthorizationScheme::class)]
final class AuthorizationSchemeTest extends AbstractTestCase
{
    /** @return iterable<string, array{string, string|null}> */
    public static function headers(): iterable
    {
        yield 'canonical' => ['Bearer abc', 'abc'];
        yield 'lower case, three spaces' => ['bearer   abc', 'abc'];
        yield 'no credentials' => ['Bearer ', ''];
        yield 'the scheme alone' => ['Bearer', null];
        yield 'no space' => ['Bearerabc', null];
        yield 'another scheme' => ['Basic abc', null];
    }

    /** D-011, D-012: RFC 9110 §11.1, a case-insensitive scheme name, then one or more spaces. */
    #[DataProvider('headers')]
    public function testTheCredentialsOfAScheme(string $header, ?string $credentials): void
    {
        $request = new FakeServerRequest(headers: [Constant::AUTHORIZATION_HEADER => $header]);

        self::assertSame($credentials, AuthorizationScheme::credentials($request, Constant::BEARER_PREFIX));
    }

    public function testTheChallengesNameTheRealm(): void
    {
        self::assertSame('Bearer realm="api", error="invalid_token"', AuthorizationScheme::bearerChallenge('api'));
        self::assertSame(
            'Basic realm="My Intranet", charset="UTF-8"',
            AuthorizationScheme::basicChallenge('My Intranet'),
        );
    }

    /** @return iterable<string, array{string}> */
    public static function realmsAHeaderCannotCarry(): iterable
    {
        yield 'empty' => [''];
        yield 'a double quote' => ['a"b'];
        yield 'a backslash' => ['a\\b'];
        yield 'CR LF' => ["api\r\nSet-Cookie: x=1"];
        yield 'non-ASCII' => ['café'];
    }

    #[DataProvider('realmsAHeaderCannotCarry')]
    public function testARealmAHeaderCannotCarryIsRefused(string $realm): void
    {
        $this->expectException(InvalidArgumentException::class);

        AuthorizationScheme::basicChallenge($realm);
    }
}
