<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Credential;

use InvalidArgumentException;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Client\RequestExceptionInterface;
use Waffle\Commons\Auth\Credential\ApiKeyCredentialsProvider;
use Waffle\Commons\Auth\Credential\AssertionCredentialsProvider;
use Waffle\Commons\Auth\Credential\BasicCredentialsProvider;
use Waffle\Commons\Auth\Credential\BearerCredentialsProvider;
use Waffle\Commons\Auth\Credential\ClientCredentialsProvider;
use Waffle\Commons\Auth\Credential\HostAllowList;
use Waffle\Commons\Auth\Exception\InsecureCredentialTransportException;
use Waffle\Commons\Auth\Oauth\OauthClient;
use Waffle\Commons\Auth\Oauth\OauthConfig;
use Waffle\Commons\Auth\Oauth\ProviderMetadata;
use Waffle\Commons\Auth\SecurityContext;
use Waffle\Commons\Auth\Uab\AuthBridgeSigner;
use Waffle\Commons\Contracts\Auth\CredentialsProviderInterface;
use WaffleTests\Commons\Auth\AbstractTestCase;
use WaffleTests\Commons\Auth\Helper\FakeCache;
use WaffleTests\Commons\Auth\Helper\FakeFactories;
use WaffleTests\Commons\Auth\Helper\FakeHttpClient;
use WaffleTests\Commons\Auth\Helper\FakeRequest;
use WaffleTests\Commons\Auth\Helper\FakeUri;

/**
 * S-A04-01: every outbound provider attaches credentials over https only (an
 * explicit `http://` entry opts one in-cluster host into plain HTTP), matches the
 * port as well as the host, and refuses loudly to authenticate a plain-HTTP
 * request to an https-only host.
 */
#[CoversClass(HostAllowList::class)]
#[CoversClass(InsecureCredentialTransportException::class)]
#[CoversClass(BearerCredentialsProvider::class)]
#[CoversClass(ApiKeyCredentialsProvider::class)]
#[CoversClass(BasicCredentialsProvider::class)]
#[CoversClass(ClientCredentialsProvider::class)]
#[CoversClass(AssertionCredentialsProvider::class)]
final class CredentialTransportTest extends AbstractTestCase
{
    /**
     * @return iterable<string, array{string}>
     */
    public static function providers(): iterable
    {
        yield 'bearer' => ['bearer'];
        yield 'api key' => ['api-key'];
        yield 'basic' => ['basic'];
        yield 'client credentials' => ['client-credentials'];
        yield 'assertion' => ['assertion'];
    }

    #[DataProvider('providers')]
    public function testPlainHttpToAnHttpsOnlyHostFailsLoudly(string $kind): void
    {
        $provider = self::provider($kind, ['api.example.test']);
        $request = new FakeRequest(uri: new FakeUri(host: 'api.example.test', scheme: 'http'));

        try {
            $provider->supports($request);
            self::fail('A plain-HTTP request to an https-only host must be refused.');
        } catch (InsecureCredentialTransportException $e) {
            self::assertInstanceOf(RequestExceptionInterface::class, $e);
            self::assertSame($request, $e->getRequest());
            self::assertStringNotContainsString('the-token', $e->getMessage());
        }
    }

    #[DataProvider('providers')]
    public function testHttpsOnTheDefaultPortIsSupported(string $kind): void
    {
        $provider = self::provider($kind, ['api.example.test']);

        self::assertTrue($provider->supports(new FakeRequest(uri: new FakeUri(host: 'api.example.test'))));
        self::assertTrue($provider->supports(new FakeRequest(uri: new FakeUri(host: 'api.example.test', port: 443))));
    }

    #[DataProvider('providers')]
    public function testThePortIsPartOfTheMatch(string $kind): void
    {
        $provider = self::provider($kind, ['api.example.test', 'svc.example.test:8443']);

        self::assertFalse($provider->supports(new FakeRequest(uri: new FakeUri(host: 'api.example.test', port: 8443))));
        self::assertTrue($provider->supports(new FakeRequest(uri: new FakeUri(host: 'svc.example.test', port: 8443))));
        self::assertFalse($provider->supports(new FakeRequest(uri: new FakeUri(host: 'svc.example.test'))));
    }

    /**
     * @param list<string> $hosts
     */
    private static function provider(string $kind, array $hosts): CredentialsProviderInterface
    {
        return match ($kind) {
            'bearer' => new BearerCredentialsProvider('the-token', $hosts),
            'api-key' => new ApiKeyCredentialsProvider('the-key', $hosts),
            'basic' => new BasicCredentialsProvider('ada', str_repeat('p', 8), $hosts),
            'client-credentials' => new ClientCredentialsProvider(
                new OauthClient(
                    config: new OauthConfig(
                        provider: new ProviderMetadata(
                            issuer: 'https://idp.example.test',
                            authorizationEndpoint: 'https://idp.example.test/authorize',
                            tokenEndpoint: 'https://idp.example.test/token',
                        ),
                        clientId: 'client-1',
                        clientSecret: str_repeat('cs', 8),
                        redirectUri: 'https://app.example.test/callback',
                    ),
                    http: new FakeHttpClient(),
                    requests: new FakeFactories(),
                    streams: new FakeFactories(),
                ),
                new FakeCache(),
                $hosts,
            ),
            default => new AssertionCredentialsProvider(
                new AuthBridgeSigner('transport.test-secret:0123456789-abcdefghij'),
                new SecurityContext(),
                $hosts,
            ),
        };
    }

    public function testAnExplicitHttpEntryOptsOneHostIntoPlainHttp(): void
    {
        $list = new HostAllowList(['http://billing.internal:8080', 'HTTPS://Api.Example.Test']);

        self::assertTrue($list->allows(new FakeUri(host: 'billing.internal', scheme: 'http', port: 8080)));
        self::assertFalse($list->allows(new FakeUri(host: 'billing.internal', scheme: 'http')));
        self::assertTrue($list->allows(new FakeUri(host: 'api.example.test')));
        self::assertTrue($list->allows(new FakeUri(host: 'API.example.test', scheme: 'HTTPS')));
    }

    public function testAnExplicitHttpEntryOnTheDefaultPort(): void
    {
        $list = new HostAllowList(['http://billing.internal']);

        self::assertTrue($list->allows(new FakeUri(host: 'billing.internal', scheme: 'http')));
        self::assertTrue($list->allows(new FakeUri(host: 'billing.internal', scheme: 'http', port: 80)));
    }

    public function testUnlistedHostsAndOtherSchemesAreNeverSupported(): void
    {
        $list = new HostAllowList(['api.example.test']);

        self::assertFalse($list->allows(new FakeUri(host: 'other.example.test', scheme: 'http')));
        self::assertFalse($list->allows(new FakeUri(host: '')));
        self::assertFalse($list->allows(new FakeUri(host: 'api.example.test', scheme: 'ftp')));
        self::assertFalse($list->supports(
            new FakeRequest(uri: new FakeUri(host: 'other.example.test', scheme: 'http')),
        ));
    }

    /** M-http-20: only http and https carry credentials, though ftp and ldap have a default port too. */
    public function testAnEntryWithANonWebSchemeIsRefused(): void
    {
        $this->expectException(InvalidArgumentException::class);

        new HostAllowList(['ldap://directory.example.test']);
    }

    public function testASchemeLessRequestToAListedHostIsRefused(): void
    {
        $this->expectException(InsecureCredentialTransportException::class);
        $this->expectExceptionMessage('a scheme-less URI');

        new HostAllowList(['api.example.test'])->supports(
            new FakeRequest(uri: new FakeUri(host: 'api.example.test', scheme: '')),
        );
    }

    public function testIpv6EntriesMatch(): void
    {
        $list = new HostAllowList(['[::1]:9443']);

        self::assertTrue($list->allows(new FakeUri(host: '[::1]', port: 9443)));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function malformedEntries(): iterable
    {
        yield 'empty' => [''];
        yield 'ftp scheme' => ['ftp://files.example.test'];
        yield 'with a path' => ['https://api.example.test/v1'];
        yield 'with user info' => ['https://ada@api.example.test'];
        yield 'with a query' => ['api.example.test?x=1'];
        yield 'unparseable' => ['http://:80'];
    }

    #[DataProvider('malformedEntries')]
    public function testMalformedEntriesAbortConstruction(string $entry): void
    {
        $this->expectException(InvalidArgumentException::class);

        new HostAllowList([$entry]);
    }
}
