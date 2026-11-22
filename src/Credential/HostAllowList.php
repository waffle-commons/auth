<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Credential;

use InvalidArgumentException;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\UriInterface;
use Waffle\Commons\Auth\Exception\InsecureCredentialTransportException;

/**
 * The target gate every outbound credentials provider shares (RFC-021 §4.7):
 * a request is supported only when its scheme, host AND port match one entry.
 *
 * Entry format (host matched case-insensitively):
 *
 *  - `api.example.com`             — https on port 443 (the default);
 *  - `api.example.com:8443`        — https on port 8443;
 *  - `https://api.example.com`     — the same as a bare host;
 *  - `http://billing.internal:8080` — the explicit, per-host opt-in to plain
 *    HTTP (an in-cluster service with no TLS); never implied.
 *
 * A plain-HTTP (or any non-https) request to a host the list names without such
 * an opt-in is refused loudly with an {@see InsecureCredentialTransportException}
 * instead of silently going out unauthenticated or, worse, in clear text.
 *
 * Immutable and stateless: the entries are parsed once at construction.
 */
final readonly class HostAllowList
{
    /** @var array<string, int> Default port of each scheme credentials may travel over. */
    private const array DEFAULT_PORTS = ['https' => 443, 'http' => 80];

    /** @var array<string, true> The only `parse_url()` components an entry may carry. */
    private const array ENTRY_COMPONENTS = ['scheme' => true, 'host' => true, 'port' => true, 'path' => true];

    /** @var list<array{scheme: string, host: string, port: int}> */
    private array $entries;

    /**
     * @param list<string> $entries Allow-list entries (see the class docblock).
     *
     * @throws InvalidArgumentException An entry is not `[scheme://]host[:port]`
     *         with an http(s) scheme (fail-closed boot).
     */
    public function __construct(array $entries)
    {
        $parsed = [];
        foreach ($entries as $entry) {
            $parsed[] = self::parse($entry);
        }

        $this->entries = $parsed;
    }

    /**
     * True when the request's scheme, host and port match an entry.
     *
     * @throws InsecureCredentialTransportException The host is listed but the
     *         request is not https and no entry opts it into plain HTTP.
     */
    public function supports(RequestInterface $request): bool
    {
        $uri = $request->getUri();
        if ($this->allows($uri)) {
            return true;
        }

        $host = strtolower($uri->getHost());
        $scheme = strtolower($uri->getScheme());
        if ($scheme === 'https' || !$this->lists($host)) {
            return false;
        }

        throw new InsecureCredentialTransportException($request, sprintf(
            'Refusing to attach credentials to "%s" over %s: list the host as "http://%s[:port]" to opt it into plain HTTP.',
            $host,
            $scheme === '' ? 'a scheme-less URI' : $scheme,
            $host,
        ));
    }

    /** True when the URI's scheme, host and port match an entry. */
    public function allows(UriInterface $uri): bool
    {
        $scheme = strtolower($uri->getScheme());
        $defaultPort = self::DEFAULT_PORTS[$scheme] ?? null;
        if ($defaultPort === null) {
            return false;
        }

        $host = strtolower($uri->getHost());
        $port = $uri->getPort() ?? $defaultPort;

        foreach ($this->entries as $entry) {
            if ($entry['scheme'] === $scheme && $entry['host'] === $host && $entry['port'] === $port) {
                return true;
            }
        }

        return false;
    }

    private function lists(string $host): bool
    {
        foreach ($this->entries as $entry) {
            if ($entry['host'] === $host) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return array{scheme: string, host: string, port: int}
     *
     * @throws InvalidArgumentException
     */
    private static function parse(string $entry): array
    {
        $normalized = strtolower($entry);
        $parts = parse_url(str_contains($normalized, '://') ? $normalized : 'https://' . $normalized);
        if (!is_array($parts)) {
            throw self::invalid($entry);
        }

        $scheme = $parts['scheme'] ?? '';
        $host = $parts['host'] ?? '';
        $path = $parts['path'] ?? '';
        $defaultPort = self::DEFAULT_PORTS[$scheme] ?? null;
        $hasExtras = array_diff_key($parts, self::ENTRY_COMPONENTS) !== [];

        if ($host === '' || $defaultPort === null || $hasExtras || $path !== '' && $path !== '/') {
            throw self::invalid($entry);
        }

        return ['scheme' => $scheme, 'host' => $host, 'port' => $parts['port'] ?? $defaultPort];
    }

    private static function invalid(string $entry): InvalidArgumentException
    {
        return new InvalidArgumentException(sprintf(
            'Invalid credentials allow-list entry "%s": expected [http(s)://]host[:port].',
            $entry,
        ));
    }
}
