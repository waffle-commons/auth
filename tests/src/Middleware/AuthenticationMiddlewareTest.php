<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Middleware;

use PHPUnit\Framework\Attributes\CoversClass;
use Psr\Http\Message\UriInterface;
use Psr\Log\AbstractLogger;
use Waffle\Commons\Auth\AuthenticationBridge;
use Waffle\Commons\Auth\Authenticator\ApiKeyAuthenticator;
use Waffle\Commons\Auth\Exception\AuthenticationException;
use Waffle\Commons\Auth\Identity\UserIdentity;
use Waffle\Commons\Auth\Middleware\AuthenticationMiddleware;
use Waffle\Commons\Auth\SecurityContext;
use Waffle\Commons\Contracts\Auth\Constant;
use Waffle\Commons\Contracts\Http\ClientIpResolverInterface;
use WaffleTests\Commons\Auth\AbstractTestCase;
use WaffleTests\Commons\Auth\Helper\FakeServerRequest;
use WaffleTests\Commons\Auth\Helper\PassHandler;
use WaffleTests\Commons\Auth\Helper\RecordingLogger;

use function is_string;

#[CoversClass(AuthenticationMiddleware::class)]
final class AuthenticationMiddlewareTest extends AbstractTestCase
{
    public function testAnonymousRequestsPassThroughUnchanged(): void
    {
        $middleware = new AuthenticationMiddleware($this->bridge());
        $handler = new PassHandler();
        $request = new FakeServerRequest();

        $middleware->process($request, $handler);

        self::assertNotNull($handler->received);
        self::assertNull(self::received($handler)->getAttribute(Constant::REQUEST_ATTRIBUTE));
    }

    public function testAuthenticatedRequestsCarryTheIdentityAttribute(): void
    {
        $middleware = new AuthenticationMiddleware($this->bridge());
        $handler = new PassHandler();
        $request = new FakeServerRequest(headers: [Constant::API_KEY_HEADER => 'k.api-key-test:0123456789-abcdefghij']);

        $middleware->process($request, $handler);

        self::assertNotNull($handler->received);
        $identity = self::received($handler)->getAttribute(Constant::REQUEST_ATTRIBUTE);
        self::assertInstanceOf(UserIdentity::class, $identity);
        self::assertSame('svc-api', $identity->subject);
    }

    public function testRejectionsAreLoggedAndRethrown(): void
    {
        $logger = new class extends AbstractLogger {
            /** @var list<string> */
            public array $messages = [];

            /** @var list<array<array-key, mixed>> */
            public array $contexts = [];

            #[\Override]
            public function log(mixed $level, \Stringable|string $message, array $context = []): void
            {
                $this->messages[] = (string) $message;
                $this->contexts[] = $context;
            }
        };

        $middleware = new AuthenticationMiddleware($this->bridge(), $logger);
        $request = new FakeServerRequest(headers: [Constant::API_KEY_HEADER => 'wrong-key'], serverParams: [
            'REMOTE_ADDR' => '203.0.113.7',
        ]);

        try {
            $middleware->process($request, new PassHandler());
            self::fail('An AuthenticationException was expected.');
        } catch (AuthenticationException) {
            self::assertSame(['Authentication rejected.'], $logger->messages);
            self::assertSame('203.0.113.7', $logger->contexts[0]['ip'] ?? null);
        }
    }

    /** Behind a trusted proxy, the record names the client and the proxy it came through; without a resolver, the peer twice. */
    public function testARejectionNamesTheClientAndThePeer(): void
    {
        $proxied = $this->createStub(ClientIpResolverInterface::class);
        $proxied->method('resolve')->willReturn('198.51.100.7');
        $request = new FakeServerRequest(headers: [Constant::API_KEY_HEADER => 'wrong-key'], serverParams: [
            'REMOTE_ADDR' => '10.0.0.2',
        ]);

        foreach ([
            ['198.51.100.7', $proxied],
            ['10.0.0.2',     null],
        ] as [$client, $resolver]) {
            $logger = new RecordingLogger();

            try {
                new AuthenticationMiddleware($this->bridge(), $logger, $resolver)->process($request, new PassHandler());
                self::fail('An AuthenticationException was expected.');
            } catch (AuthenticationException) {
                $context = $logger->entries[0]['context'] ?? [];
                self::assertSame([$client, '10.0.0.2'], [$context['ip'] ?? null, $context['peer'] ?? null]);
            }
        }
    }

    public function testRejectionLogContextFallsBackToUnknownIpWhenAbsent(): void
    {
        $logger = new class extends AbstractLogger {
            /** @var list<array<array-key, mixed>> */
            public array $contexts = [];

            #[\Override]
            public function log(mixed $level, \Stringable|string $message, array $context = []): void
            {
                $this->contexts[] = $context;
            }
        };

        $middleware = new AuthenticationMiddleware($this->bridge(), $logger);
        $request = new FakeServerRequest(headers: [Constant::API_KEY_HEADER => 'wrong-key']);

        try {
            $middleware->process($request, new PassHandler());
            self::fail('An AuthenticationException was expected.');
        } catch (AuthenticationException) {
            self::assertSame('unknown', $logger->contexts[0]['ip'] ?? null);
        }
    }

    /**
     * S-A01-01: a rejected credential is logged with the path and the query's names only, never the user-info
     * the URI would print, nor a query value.
     */
    public function testTheLoggedUriHoldsNoCredentialAndNoQueryValue(): void
    {
        $logger = new class extends AbstractLogger {
            /** @var list<string> */
            public array $uris = [];

            #[\Override]
            public function log(mixed $level, \Stringable|string $message, array $context = []): void
            {
                $this->uris[] = is_string($context['uri'] ?? null) ? $context['uri'] : '';
            }
        };
        $uri = $this->createConfiguredStub(UriInterface::class, [
            'getPath' => '/admin',
            'getQuery' => 'api_key=leaked',
            '__toString' => 'https://alice:s3cret@app.example/admin?api_key=leaked',
        ]);
        $middleware = new AuthenticationMiddleware($this->bridge(), $logger);
        $request = new FakeServerRequest(uri: $uri, headers: [Constant::API_KEY_HEADER => 'wrong-key']);

        try {
            $middleware->process($request, new PassHandler());
            self::fail('An AuthenticationException was expected.');
        } catch (AuthenticationException) {
            self::assertSame(['/admin?api_key=…'], $logger->uris);
        }
    }

    private function bridge(): AuthenticationBridge
    {
        return new AuthenticationBridge(new SecurityContext(), [
            new ApiKeyAuthenticator(['k.api-key-test:0123456789-abcdefghij' => new UserIdentity(subject: 'svc-api')]),
        ]);
    }
}
