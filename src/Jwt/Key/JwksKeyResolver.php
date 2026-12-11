<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Jwt\Key;

use InvalidArgumentException;
use JsonException;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\SimpleCache\CacheInterface;
use Waffle\Commons\Auth\Exception\InvalidTokenException;
use Waffle\Commons\Auth\Oauth\SecureUrl;
use Waffle\Commons\Contracts\Auth\Token\KeyResolverInterface;

/**
 * Resolves RS256 verification keys from a provider's JWKS document
 * (RFC-021 §4.4): fetched over PSR-18, selected by `kid`, converted to PEM
 * via {@see JwkConverter}, and cached in an injected PSR-16 cache (RFC-013)
 * with a bounded TTL — never in static state (FrankenPHP rule).
 *
 * Only signature keys are eligible: `kty` RSA, `use` absent or `sig`, `alg`
 * absent or RS256, and a modulus of at least 2048 bits ({@see JwkSet}). When the token's `kid`
 * is absent from a CACHED document (the provider rotated its keys), the
 * document is refetched once, at most every {@see self::REFRESH_INTERVAL}
 * seconds, the guard itself living in the injected cache.
 *
 */
final readonly class JwksKeyResolver implements KeyResolverInterface
{
    /** Minimum seconds between two unknown-`kid` refetches of one JWKS URI. */
    public const int REFRESH_INTERVAL = 60;

    /**
     * @throws InvalidArgumentException A JWKS URI that is not https (plain HTTP
     *         is accepted for a loopback host only): keys fetched in clear text
     *         could be substituted by an on-path attacker (fail-closed boot).
     */
    public function __construct(
        private string $jwksUri,
        private ClientInterface $http,
        private RequestFactoryInterface $requests,
        private CacheInterface $cache,
        private int $cacheTtl = 3_600,
    ) {
        if (!SecureUrl::isSecure($this->jwksUri)) {
            throw new InvalidArgumentException(sprintf(
                'The JWKS URI "%s" must be https (plain HTTP is accepted for a loopback host only).',
                $this->jwksUri,
            ));
        }
    }

    #[\Override]
    public function resolve(string $algorithm, ?string $keyId = null): string
    {
        if ($algorithm !== 'RS256') {
            throw new InvalidTokenException(sprintf(
                'JWKS resolution only supports RS256 (got "%s") — shared HMAC secrets never travel in a JWKS.',
                $algorithm,
            ));
        }

        $cacheKey = 'waffle.auth.jwks.' . hash('sha256', $this->jwksUri);

        try {
            $cached = $this->cache->get($cacheKey);
            $keys = is_array($cached) ? JwkSet::signatureKeys($cached) : $this->refresh($cacheKey);
            $pem = JwkSet::select($keys, $keyId);

            if ($pem === null && is_array($cached) && $keyId !== null && $this->mayRefresh($cacheKey)) {
                $pem = JwkSet::select($this->refresh($cacheKey), $keyId);
            }
        } catch (\Psr\SimpleCache\InvalidArgumentException $e) {
            // The key is generated internally (sha256 hex) — a backend that
            // still rejects it is a wiring fault, surfaced fail-closed.
            throw new InvalidTokenException('JWKS cache rejected its internally generated key.', previous: $e);
        }

        if ($pem === null) {
            throw new InvalidTokenException(sprintf(
                'No RSA signature key matches kid "%s" in the JWKS document.',
                $keyId ?? '(none)',
            ));
        }

        return $pem;
    }

    /**
     * Claims the once-per-interval refetch slot for this JWKS URI.
     *
     * @throws \Psr\SimpleCache\InvalidArgumentException
     */
    private function mayRefresh(string $cacheKey): bool
    {
        $guardKey = $cacheKey . '.refresh';
        if ($this->cache->has($guardKey)) {
            return false;
        }

        $this->cache->set($guardKey, true, self::REFRESH_INTERVAL);

        return true;
    }

    /**
     * Fetches the document, caches its signature keys, and returns them.
     *
     * @return list<array<string, string>>
     *
     * @throws InvalidTokenException Unreachable or malformed JWKS document.
     * @throws \Psr\SimpleCache\InvalidArgumentException
     */
    private function refresh(string $cacheKey): array
    {
        $keys = $this->fetch();
        $this->cache->set($cacheKey, $keys, $this->cacheTtl);

        return $keys;
    }

    /**
     * @return list<array<string, string>> The document's signature-key members.
     *
     * @throws InvalidTokenException Unreachable or malformed JWKS document.
     */
    private function fetch(): array
    {
        try {
            $response = $this->http->sendRequest($this->requests->createRequest('GET', $this->jwksUri));
        } catch (ClientExceptionInterface $e) {
            throw new InvalidTokenException('JWKS document is unreachable.', previous: $e);
        }

        if ($response->getStatusCode() !== 200) {
            throw new InvalidTokenException(sprintf('JWKS endpoint answered HTTP %d.', $response->getStatusCode()));
        }

        try {
            $document = json_decode((string) $response->getBody(), associative: true, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new InvalidTokenException('JWKS document is not valid JSON.', previous: $e);
        }

        if (!is_array($document) || !is_array($document['keys'] ?? null)) {
            throw new InvalidTokenException('JWKS document is missing its "keys" member.');
        }

        return JwkSet::signatureKeys($document['keys']);
    }
}
