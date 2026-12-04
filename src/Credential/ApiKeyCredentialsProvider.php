<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Credential;

use Psr\Http\Message\RequestInterface;
use Waffle\Commons\Contracts\Auth\Constant;
use Waffle\Commons\Contracts\Auth\CredentialsProviderInterface;

/**
 * Outbound API-key scheme (RFC-021 §4.6/§4.7): attaches the configured key
 * to allow-listed hosts under the configured header (default `X-Api-Key`).
 */
final readonly class ApiKeyCredentialsProvider implements CredentialsProviderInterface
{
    /** The scheme + host + port gate (https only unless an entry opts a host into http). */
    private HostAllowList $allowedHosts;

    /**
     * @param list<string> $allowedHosts Allow-list entries, `[http(s)://]host[:port]`
     *                                   (see {@see HostAllowList}).
     *
     * @throws \InvalidArgumentException A malformed allow-list entry (fail-closed boot).
     */
    public function __construct(
        #[\SensitiveParameter]
        private string $apiKey,
        array $allowedHosts,
        private string $headerName = Constant::API_KEY_HEADER,
    ) {
        $this->allowedHosts = new HostAllowList($allowedHosts);
    }

    /**
     * @throws \Waffle\Commons\Auth\Exception\InsecureCredentialTransportException
     *         A plain-HTTP request to a host allow-listed for https only.
     */
    #[\Override]
    public function supports(RequestInterface $request): bool
    {
        return $this->allowedHosts->supports($request);
    }

    /**
     * @throws \InvalidArgumentException PSR-7 rejected an internally built
     *         header — a wiring fault, never request data.
     */
    #[\Override]
    public function apply(RequestInterface $request): RequestInterface
    {
        if ($request->hasHeader($this->headerName) || $this->apiKey === '') {
            return $request;
        }

        return $request->withHeader($this->headerName, $this->apiKey);
    }
}
