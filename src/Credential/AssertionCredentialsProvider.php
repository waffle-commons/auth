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
 *
 * IP binding across a hop: the receiver checks `iph` against the peer IT sees
 * (`REMOTE_ADDR`), which for a service-to-service call is this sender, not the
 * end user. By default `iph` binds the client IP recorded in the
 * SecurityContext, which only matches when the receiver's web server restores
 * that address from a trusted forwarded header. Set `$peerIp` to the address
 * the receiver observes for this sender (its egress IP, e.g. the pod IP) to
 * bind the assertion to that hop instead: a stolen header then only verifies
 * when replayed from the sender's own address.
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
     * @param string|null  $peerIp       The address the receiver sees for this
     *                                   sender; when set, `iph` binds it instead
     *                                   of the context's client IP.
     *
     * @throws \InvalidArgumentException A malformed allow-list entry (fail-closed boot).
     */
    public function __construct(
        private AssertionSignerInterface $signer,
        private SecurityContextInterface $context,
        array $allowedHosts,
        private ?string $tenant = null,
        private ?string $peerIp = null,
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
        $clientIp = $this->peerIp ?? $this->context->getClientIp();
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
