<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Authenticator;

use PHPUnit\Framework\Attributes\CoversClass;
use Waffle\Commons\Auth\Authenticator\JwtAuthenticator;
use Waffle\Commons\Auth\Exception\InvalidTokenException;
use Waffle\Commons\Auth\Jwt\JwtConfig;
use Waffle\Commons\Auth\Jwt\JwtValidator;
use Waffle\Commons\Auth\Jwt\Key\StaticKeyResolver;
use Waffle\Commons\Contracts\Auth\Constant;
use WaffleTests\Commons\Auth\AbstractTestCase;
use WaffleTests\Commons\Auth\Helper\FakeServerRequest;
use WaffleTests\Commons\Auth\Helper\JwtMinter;

#[CoversClass(JwtAuthenticator::class)]
final class JwtAuthenticatorTest extends AbstractTestCase
{
    private static function sharedSecret(): string
    {
        return 'waffle.uab.test-secret.0123456789.abcdefghij';
    }

    public function testSupportsOnlyBearerHeaders(): void
    {
        $authenticator = $this->authenticator();

        self::assertTrue($authenticator->supports(new FakeServerRequest(headers: [
            Constant::AUTHORIZATION_HEADER => 'Bearer abc',
        ])));
        self::assertFalse($authenticator->supports(new FakeServerRequest(headers: [
            Constant::AUTHORIZATION_HEADER => 'Basic abc',
        ])));
        self::assertFalse($authenticator->supports(new FakeServerRequest()));
    }

    public function testExtractsTheTokenAndDelegatesValidation(): void
    {
        $token = JwtMinter::hs256(self::sharedSecret(), [
            'sub' => 'user-42',
            'iss' => 'https://idp.example.test',
            'aud' => 'waffle-app',
            'exp' => time() + 60,
        ]);

        $identity = $this->authenticator()->authenticate(new FakeServerRequest(headers: [
            Constant::AUTHORIZATION_HEADER => Constant::BEARER_PREFIX . $token,
        ]));

        self::assertSame('user-42', $identity->subject);
    }

    public function testTheSchemeMatchesCaseInsensitivelyWithOneOrMoreSpaces(): void
    {
        // D-011: RFC 9110 §11.1, the scheme name is case-insensitive, then one or more spaces.
        $token = JwtMinter::hs256(self::sharedSecret(), [
            'sub' => 'user-42',
            'iss' => 'https://idp.example.test',
            'aud' => 'waffle-app',
            'exp' => time() + 60,
        ]);
        $authenticator = $this->authenticator();

        $identity = $authenticator->authenticate(new FakeServerRequest(headers: [
            Constant::AUTHORIZATION_HEADER => 'bEARER   ' . $token,
        ]));

        self::assertSame('user-42', $identity->subject);
        self::assertFalse($authenticator->supports(new FakeServerRequest(headers: [
            Constant::AUTHORIZATION_HEADER => 'Bearer',
        ])));
        self::assertFalse($authenticator->supports(new FakeServerRequest(headers: [
            Constant::AUTHORIZATION_HEADER => 'Bearertoken',
        ])));
    }

    public function testARejectedTokenAnswersWithTheRealmsBearerChallenge(): void
    {
        $rejected = self::rejectionOf(new JwtAuthenticator($this->validator(), realm: 'billing'));

        self::assertSame('Bearer realm="billing", error="invalid_token"', $rejected->challenge());
        self::assertSame(401, $rejected->getCode());
        self::assertInstanceOf(InvalidTokenException::class, $rejected->getPrevious());
        self::assertSame(
            'Bearer realm="api", error="invalid_token"',
            self::rejectionOf($this->authenticator())->challenge(),
        );
    }

    public function testARealmAHeaderCannotCarryIsRefusedAtConstruction(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new JwtAuthenticator($this->validator(), realm: "api\r\nSet-Cookie: x=1");
    }

    private static function rejectionOf(JwtAuthenticator $authenticator): InvalidTokenException
    {
        try {
            $authenticator->authenticate(new FakeServerRequest(headers: [
                Constant::AUTHORIZATION_HEADER => 'Bearer not-a-jwt',
            ]));
        } catch (InvalidTokenException $rejected) {
            return $rejected;
        }

        self::fail('The token was not rejected.');
    }

    private function authenticator(): JwtAuthenticator
    {
        return new JwtAuthenticator($this->validator());
    }

    private function validator(): JwtValidator
    {
        return new JwtValidator(
            config: new JwtConfig(algorithms: ['HS256'], issuer: 'https://idp.example.test', audience: 'waffle-app'),
            keys: new StaticKeyResolver(['HS256' => self::sharedSecret()]),
        );
    }
}
