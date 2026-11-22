<?php

declare(strict_types=1);

namespace Waffle\Commons\Auth\Credential;

use Psr\Http\Message\RequestInterface;
use Waffle\Commons\Auth\Uab\UserAssertion;
use Waffle\Commons\Contracts\Auth\Assertion\AssertionSignerInterface;
use Waffle\Commons\Contracts\Auth\Constant;
use Waffle\Commons\Contracts\Auth\CredentialsProviderInterface;
use Waffle\Commons\Contracts\Auth\SecurityContextInterface;

/**
 * Outbound Gateway Assertion scheme (RFC-021 §4.3 sender side): when the
 * request targets an allow-listed host AND the SecurityContext holds an
 * authenticated identity with a recorded client IP, a freshly signed
 * `X-Wfl-Assert-User` header is attached (`iat = now`, `exp = iat + 5`).
 *
 * Anonymous context ⇒ no header (anonymous proxying). Existing header ⇒
 * left untouched. Unlisted host ⇒ not supported (credentials never leak).
 */
final readonly class AssertionCredentialsProvider implements CredentialsProviderInterface
{
    /** The scheme + host + port gate (https only unless an entry opts a host into http). */
    private HostAllowList $allowedHosts;

    /**
     * @param list<string> $allowedHosts Allow-list entries, `[http(s)://]host[:port]`
     *                                   (see {@see HostAllowList}).
     * @param string|null  $tenant       Tenant/organisation id stamped into
     *                                   every assertion (`ten`), when used.
     *
     * @throws \InvalidArgumentException A malformed allow-list entry (fail-closed boot).
     */
    public function __construct(
        private AssertionSignerInterface $signer,
        private SecurityContextInterface $context,
        array $allowedHosts,
        private ?string $tenant = null,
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
     * @throws \InvalidArgumentException A claim-schema violation while
     *         building the assertion, or PSR-7 rejecting the internally
     *         built header — wiring faults, never request data.
     */
    #[\Override]
    public function apply(RequestInterface $request): RequestInterface
    {
        if ($request->hasHeader(Constant::ASSERTION_HEADER)) {
            return $request;
        }

        $identity = $this->context->getIdentity();
        $clientIp = $this->context->getClientIp();
        if ($identity === null || $clientIp === null || $clientIp === '') {
            return $request;
        }

        $now = time();
        $assertion = new UserAssertion(
            subject: $identity->subject,
            email: $identity->email,
            roles: $identity->roles,
            tenant: $this->tenant,
            issuedAt: $now,
            expiresAt: $now + Constant::ASSERTION_TTL,
            ipHash: $this->signer->hashClientIp($clientIp),
        );

        return $request->withHeader(Constant::ASSERTION_HEADER, $this->signer->sign($assertion));
    }
}
