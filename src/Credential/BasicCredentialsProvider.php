<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Credential;

use Psr\Http\Message\RequestInterface;
use Waffle\Commons\Contracts\Auth\Constant;
use Waffle\Commons\Contracts\Auth\CredentialsProviderInterface;

/**
 * Outbound HTTP Basic scheme (RFC 7617, RFC-021 §4.7): attaches the
 * configured credentials to allow-listed hosts.
 */
final readonly class BasicCredentialsProvider implements CredentialsProviderInterface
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
        private string $username,
        #[\SensitiveParameter]
        private string $password,
        array $allowedHosts,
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
        if ($request->hasHeader(Constant::AUTHORIZATION_HEADER)) {
            return $request;
        }

        $credentials = base64_encode($this->username . ':' . $this->password);

        return $request->withHeader(Constant::AUTHORIZATION_HEADER, Constant::BASIC_PREFIX . $credentials);
    }
}
