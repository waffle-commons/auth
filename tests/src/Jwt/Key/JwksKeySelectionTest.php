<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Jwt\Key;

use PHPUnit\Framework\Attributes\CoversClass;
use Psr\Http\Client\ClientInterface;
use Waffle\Commons\Auth\Exception\InvalidTokenException;
use Waffle\Commons\Auth\Jwt\Key\JwkConverter;
use Waffle\Commons\Auth\Jwt\Key\JwkSet;
use Waffle\Commons\Auth\Jwt\Key\JwksKeyResolver;
use WaffleTests\Commons\Auth\AbstractTestCase;
use WaffleTests\Commons\Auth\Helper\FakeCache;
use WaffleTests\Commons\Auth\Helper\FakeFactories;
use WaffleTests\Commons\Auth\Helper\FakeHttpClient;
use WaffleTests\Commons\Auth\Helper\FakeResponse;
use WaffleTests\Commons\Auth\Helper\JwtMinter;
use WaffleTests\Commons\Auth\Helper\RsaKeyPair;

/**
 * S-A04-09: only RSA signature keys of at least 2048 bits are eligible, and an
 * unknown `kid` refetches a cached document once per interval.
 */
#[CoversClass(JwksKeyResolver::class)]
#[CoversClass(JwkSet::class)]
#[CoversClass(JwkConverter::class)]
final class JwksKeySelectionTest extends AbstractTestCase
{
    private const string JWKS_URI = 'https://idp.example.test/jwks.json';

    public function testEncryptionKeysAndOtherAlgorithmsAreSkipped(): void
    {
        $wrong = JwtMinter::rsaKeyPair();
        $right = JwtMinter::rsaKeyPair();
        $resolver = self::resolver(self::documentResponse([
            self::jwk($wrong, 'k1', ['use' => 'enc']),
            self::jwk($wrong, 'k1', ['alg' => 'RS512']),
            self::jwk($wrong, 'k1', ['alg' => 'RSA-OAEP']),
            self::jwk($right, 'k1', ['use' => 'sig', 'alg' => 'RS256']),
        ]));

        self::assertSame(JwkConverter::rsaToPem($right->modulus, $right->exponent), $resolver->resolve('RS256', 'k1'));
    }

    public function testAModulusBelow2048BitsIsNeverSelected(): void
    {
        $weak = JwtMinter::rsaKeyPair(1_024);
        $resolver = self::resolver(self::documentResponse([
            self::jwk($weak, 'k1'),
            ['kty' => 'RSA', 'kid' => 'k1', 'n' => 'AAAA', 'e' => 'AQAB'],
        ]));

        $this->expectException(InvalidTokenException::class);
        $this->expectExceptionMessage('No RSA signature key');

        $resolver->resolve('RS256', 'k1');
    }

    public function testAnUnknownKidRefetchesACachedDocumentOncePerInterval(): void
    {
        $old = JwtMinter::rsaKeyPair();
        $rotated = JwtMinter::rsaKeyPair();
        $http = new FakeHttpClient();
        $http->queue(self::documentResponse([self::jwk($old, 'old')]));
        $http->queue(self::documentResponse([self::jwk($old, 'old'), self::jwk($rotated, 'new')]));
        $cache = new FakeCache();
        $resolver = new JwksKeyResolver(self::JWKS_URI, $http, new FakeFactories(), $cache);

        $resolver->resolve('RS256', 'old');
        self::assertCount(1, $http->sent);

        // The provider rotated: the cached document lacks `new`, so it is refetched once.
        self::assertSame(
            JwkConverter::rsaToPem($rotated->modulus, $rotated->exponent),
            $resolver->resolve('RS256', 'new'),
        );
        self::assertCount(2, $http->sent);
        self::assertContains(JwksKeyResolver::REFRESH_INTERVAL, $cache->ttls);

        // Another unknown kid inside the interval: no third fetch.
        try {
            $resolver->resolve('RS256', 'forged');
            self::fail('An unknown kid must still be rejected.');
        } catch (InvalidTokenException) {
            self::assertCount(2, $http->sent);
        }
    }

    /** A provider that is down costs one fetch per interval, whatever the number of requests, and is found again. */
    public function testAProviderThatIsDownIsAskedOncePerInterval(): void
    {
        $pair = JwtMinter::rsaKeyPair();
        $http = new FakeHttpClient();
        $cache = new FakeCache();
        $resolver = new JwksKeyResolver(self::JWKS_URI, $http, new FakeFactories(), $cache);

        foreach ([1, 2] as $fetches) {
            $http->queue(new FakeResponse(503, ''));
            foreach (['a', 'b', 'c'] as $kid) {
                self::assertRefused($resolver, $kid);
                self::assertCount($fetches, $http->sent);
            }

            self::expire($cache, JwksKeyResolver::RETRY_INTERVAL);
        }

        $http->queue(self::documentResponse([self::jwk($pair, 'k1')]));
        foreach ([1, 2] as $attempt) {
            self::assertSame(
                JwkConverter::rsaToPem($pair->modulus, $pair->exponent),
                $resolver->resolve('RS256', 'k1'),
                sprintf('Attempt %d finds the provider again.', $attempt),
            );
        }

        self::assertCount(3, $http->sent);

        // The outage is forgotten: a document that expires later is fetched by whoever needs it.
        self::expire($cache, 3_600);
        $http->queue(self::documentResponse([self::jwk($pair, 'k1')]));
        $resolver->resolve('RS256', 'k1');
        self::assertCount(4, $http->sent);
    }

    /** While one request asks a provider that was down again, the others are refused without waiting for it. */
    public function testOnlyOneRequestAsksAgainAProviderThatWasDown(): void
    {
        $cache = new FakeCache();
        $down = new FakeHttpClient();
        $down->queue(new FakeResponse(503, ''));
        self::assertRefused(new JwksKeyResolver(self::JWKS_URI, $down, new FakeFactories(), $cache), 'k1');
        self::expire($cache, JwksKeyResolver::RETRY_INTERVAL);

        $other = new FakeHttpClient();
        $meanwhile = new JwksKeyResolver(self::JWKS_URI, $other, new FakeFactories(), $cache);
        $slow = $this->createMock(ClientInterface::class);
        $slow
            ->expects(self::once())
            ->method('sendRequest')
            ->willReturnCallback(static function () use ($meanwhile): FakeResponse {
                self::assertRefused($meanwhile, 'k1');

                return new FakeResponse(503, '');
            });

        self::assertRefused(new JwksKeyResolver(self::JWKS_URI, $slow, new FakeFactories(), $cache), 'k1');
        self::assertCount(0, $other->sent);
    }

    public function testATokenWithoutKidNeverTriggersARefetch(): void
    {
        $http = new FakeHttpClient();
        $http->queue(self::documentResponse([['kty' => 'oct', 'k' => 'secret'], 'not-an-object']));
        $resolver = new JwksKeyResolver(self::JWKS_URI, $http, new FakeFactories(), new FakeCache());

        foreach ([1, 2] as $attempt) {
            try {
                $resolver->resolve('RS256');
                self::fail('No eligible key must be found.');
            } catch (InvalidTokenException) {
                self::assertCount(1, $http->sent, sprintf('Attempt %d stays on the cached document.', $attempt));
            }
        }
    }

    private static function assertRefused(JwksKeyResolver $resolver, string $kid): void
    {
        try {
            $resolver->resolve('RS256', $kid);
            self::fail('No key can be resolved without the document.');
        } catch (InvalidTokenException $refused) {
            self::assertStringContainsString('JWKS', $refused->getMessage());
        }
    }

    /** Lets the entries stored for `$ttl` seconds expire. */
    private static function expire(FakeCache $cache, int $ttl): void
    {
        foreach (array_keys($cache->ttls, $ttl, true) as $key) {
            $cache->delete($key);
        }
    }

    /**
     * @param array<string, string> $extra
     *
     * @return array<string, string>
     */
    private static function jwk(RsaKeyPair $pair, string $kid, array $extra = []): array
    {
        return ['kty' => 'RSA', 'kid' => $kid, 'n' => $pair->modulus, 'e' => $pair->exponent, ...$extra];
    }

    /**
     * @param list<array<string, string>|string> $keys
     */
    private static function documentResponse(array $keys): FakeResponse
    {
        return new FakeResponse(200, json_encode(['keys' => $keys], flags: JSON_THROW_ON_ERROR));
    }

    private static function resolver(FakeResponse $response): JwksKeyResolver
    {
        $http = new FakeHttpClient();
        $http->queue($response);

        return new JwksKeyResolver(self::JWKS_URI, $http, new FakeFactories(), new FakeCache());
    }
}
