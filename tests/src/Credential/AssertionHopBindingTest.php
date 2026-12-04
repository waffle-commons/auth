<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Credential;

use PHPUnit\Framework\Attributes\CoversClass;
use Waffle\Commons\Auth\Authenticator\AssertionAuthenticator;
use Waffle\Commons\Auth\Client\AuthenticatedClient;
use Waffle\Commons\Auth\Credential\AssertionCredentialsProvider;
use Waffle\Commons\Auth\Exception\ClientIpHijackingException;
use Waffle\Commons\Auth\Identity\UserIdentity;
use Waffle\Commons\Auth\SecurityContext;
use Waffle\Commons\Auth\Uab\AuthBridgeSigner;
use Waffle\Commons\Auth\Uab\AuthBridgeVerifier;
use Waffle\Commons\Contracts\Auth\Constant;
use WaffleTests\Commons\Auth\AbstractTestCase;
use WaffleTests\Commons\Auth\Helper\FakeHttpClient;
use WaffleTests\Commons\Auth\Helper\FakeRequest;
use WaffleTests\Commons\Auth\Helper\FakeServerRequest;
use WaffleTests\Commons\Auth\Helper\FakeUri;

/**
 * S-A07-05: across a service hop the receiver sees the SENDER as its peer, so
 * the assertion can bind the sender's egress address (`$peerIp`) instead of
 * the end user's.
 */
#[CoversClass(AssertionCredentialsProvider::class)]
final class AssertionHopBindingTest extends AbstractTestCase
{
    private const string END_USER_IP = '203.0.113.7';

    private const string GATEWAY_EGRESS_IP = '10.0.4.12';

    public function testAPeerBoundAssertionVerifiesAtTheReceiver(): void
    {
        $header = self::assertionHeader(peerIp: self::GATEWAY_EGRESS_IP);

        $identity = self::receiver()->authenticate(self::inbound($header, self::GATEWAY_EGRESS_IP));

        self::assertSame('user-42', $identity->subject);
    }

    public function testAPeerBoundAssertionReplayedFromElsewhereIsRejected(): void
    {
        $header = self::assertionHeader(peerIp: self::GATEWAY_EGRESS_IP);

        $this->expectException(ClientIpHijackingException::class);

        self::receiver()->authenticate(self::inbound($header, '198.51.100.20'));
    }

    public function testTheDefaultStillBindsTheEndUserAddress(): void
    {
        $header = self::assertionHeader(peerIp: null);

        $this->expectException(ClientIpHijackingException::class);

        self::receiver()->authenticate(self::inbound($header, self::GATEWAY_EGRESS_IP));
    }

    public function testAnAnonymousContextStillSendsNoAssertion(): void
    {
        $transport = new FakeHttpClient();
        new AuthenticatedClient($transport, [
            new AssertionCredentialsProvider(
                new AuthBridgeSigner(self::secret()),
                new SecurityContext(),
                ['legacy.test'],
                peerIp: self::GATEWAY_EGRESS_IP,
            ),
        ])->sendRequest(new FakeRequest(uri: new FakeUri(host: 'legacy.test')));

        self::assertFalse(self::sent($transport)->hasHeader(Constant::ASSERTION_HEADER));
    }

    private static function assertionHeader(?string $peerIp): string
    {
        $context = new SecurityContext();
        $context->authenticate(new UserIdentity(subject: 'user-42'), self::END_USER_IP);

        $transport = new FakeHttpClient();
        new AuthenticatedClient($transport, [
            new AssertionCredentialsProvider(
                new AuthBridgeSigner(self::secret()),
                $context,
                ['legacy.test'],
                peerIp: $peerIp,
            ),
        ])->sendRequest(new FakeRequest(uri: new FakeUri(host: 'legacy.test')));

        return self::sent($transport)->getHeaderLine(Constant::ASSERTION_HEADER);
    }

    private static function receiver(): AssertionAuthenticator
    {
        return new AssertionAuthenticator(new AuthBridgeVerifier(self::secret()));
    }

    private static function inbound(string $header, string $remoteAddress): FakeServerRequest
    {
        return new FakeServerRequest(headers: [Constant::ASSERTION_HEADER => $header], serverParams: [
            'REMOTE_ADDR' => $remoteAddress,
        ]);
    }

    private static function secret(): string
    {
        return 'hop-bind.test-secret:0123456789-abcdefghij';
    }
}
