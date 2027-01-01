<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Oauth;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use Waffle\Commons\Auth\Exception\OauthException;
use Waffle\Commons\Auth\Jwt\Key\JwksKeyResolver;
use Waffle\Commons\Auth\Oauth\OidcDiscovery;
use Waffle\Commons\Auth\Oauth\ProviderMetadata;
use Waffle\Commons\Auth\Oauth\SecureUrl;
use WaffleTests\Commons\Auth\AbstractTestCase;
use WaffleTests\Commons\Auth\Helper\FakeCache;
use WaffleTests\Commons\Auth\Helper\FakeFactories;
use WaffleTests\Commons\Auth\Helper\FakeHttpClient;
use WaffleTests\Commons\Auth\Helper\FakeResponse;

/**
 * S-A04-02: the issuer, every provider endpoint, the discovery document and the
 * JWKS URI must be https; plain HTTP is accepted for a loopback host only.
 */
#[CoversClass(SecureUrl::class)]
#[CoversClass(ProviderMetadata::class)]
#[CoversClass(OidcDiscovery::class)]
#[CoversClass(JwksKeyResolver::class)]
final class SecureUrlTest extends AbstractTestCase
{
    /**
     * @return iterable<string, array{string, bool}>
     */
    public static function urls(): iterable
    {
        yield 'https' => ['https://idp.example.test/token', true];
        yield 'HTTPS upper case' => ['HTTPS://IDP.example.test', true];
        yield 'http' => ['http://idp.example.test/token', false];
        yield 'http localhost' => ['http://localhost:8080/realms/dev', true];
        yield 'http 127.0.0.1' => ['http://127.0.0.1:9000', true];
        yield 'http 127.8.0.1' => ['http://127.8.0.1', true];
        yield 'http ::1' => ['http://[::1]:8080', true];
        yield 'http lookalike' => ['http://localhost.evil.example', false];
        yield 'http private ip' => ['http://10.0.0.1', false];
        yield 'no host' => ['https:///token', false];
        yield 'relative' => ['/token', false];
        yield 'ftp' => ['ftp://idp.example.test', false];
        yield 'unparseable' => ['http://:80', false];
    }

    #[DataProvider('urls')]
    public function testTransportRule(string $url, bool $secure): void
    {
        self::assertSame($secure, SecureUrl::isSecure($url));
    }

    /**
     * @return iterable<string, array{string, string, string, ?string, ?string}>
     */
    public static function insecureMetadata(): iterable
    {
        $https = 'https://idp.example.test';

        yield 'issuer' => ['http://idp.example.test', $https . '/a', $https . '/t', null, null];
        yield 'authorization' => [$https, 'http://idp.example.test/a', $https . '/t', null, null];
        yield 'token' => [$https, $https . '/a', 'http://idp.example.test/t', null, null];
        yield 'jwks' => [$https, $https . '/a', $https . '/t', 'http://idp.example.test/jwks', null];
        yield 'userinfo' => [$https, $https . '/a', $https . '/t', null, 'http://idp.example.test/u'];
    }

    #[DataProvider('insecureMetadata')]
    public function testProviderMetadataRefusesPlainHttp(
        string $issuer,
        string $authorization,
        string $tokenEndpoint,
        ?string $jwks,
        ?string $userinfo,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('must be https');

        new ProviderMetadata($issuer, $authorization, $tokenEndpoint, $jwks, $userinfo);
    }

    public function testProviderMetadataAcceptsALoopbackDevelopmentProvider(): void
    {
        $metadata = new ProviderMetadata(
            'http://localhost:8080',
            'http://localhost:8080/auth',
            'http://localhost:8080/token',
            'http://localhost:8080/jwks',
            'http://localhost:8080/userinfo',
        );

        self::assertSame('http://localhost:8080/token', $metadata->tokenEndpoint);
    }

    public function testDiscoveryRefusesAPlainHttpIssuerBeforeAnyFetch(): void
    {
        $http = new FakeHttpClient();
        $discovery = new OidcDiscovery($http, new FakeFactories(), new FakeCache());

        try {
            $discovery->discover('http://idp.example.test');
            self::fail('A plain-HTTP issuer must be refused.');
        } catch (OauthException $e) {
            self::assertStringContainsString('https issuer', $e->getMessage());
        }

        self::assertCount(0, $http->sent);
    }

    public function testDiscoveryRefusesADocumentThatDowngradesAnEndpoint(): void
    {
        $http = new FakeHttpClient();
        $http->queue(
            new FakeResponse(
                200,
                (string) json_encode([
                    'issuer' => 'https://idp.example.test',
                    'authorization_endpoint' => 'https://idp.example.test/authorize',
                    'token_endpoint' => 'http://idp.example.test/token',
                    'jwks_uri' => 'https://idp.example.test/jwks.json',
                ]),
            ),
        );

        $this->expectException(OauthException::class);
        $this->expectExceptionMessage('non-https');

        new OidcDiscovery($http, new FakeFactories(), new FakeCache())->discover('https://idp.example.test');
    }

    public function testJwksResolverRefusesAPlainHttpUri(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('must be https');

        new JwksKeyResolver(
            'http://idp.example.test/jwks.json',
            new FakeHttpClient(),
            new FakeFactories(),
            new FakeCache(),
        );
    }
}
