<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Oauth;

use PHPUnit\Framework\Attributes\CoversClass;
use ReflectionMethod;
use SensitiveParameter;
use Waffle\Commons\Auth\Oauth\OauthClient;
use WaffleTests\Commons\Auth\AbstractTestCase;

/**
 * M-security-04: the authorization code, the PKCE verifier and the per-flow
 * state, nonce and challenge never appear in a trace.
 */
#[CoversClass(OauthClient::class)]
final class OauthClientSensitiveParameterTest extends AbstractTestCase
{
    public function testTheCodeAndTheVerifierAreSensitive(): void
    {
        self::assertSame(['code', 'codeVerifier'], self::sensitiveParameters('exchangeCode'));
    }

    public function testTheAuthorizationUrlFlowValuesAreSensitive(): void
    {
        self::assertSame(['state', 'nonce', 'codeChallenge'], self::sensitiveParameters('createAuthorizationUrl'));
    }

    /**
     * @return list<string>
     */
    private static function sensitiveParameters(string $method): array
    {
        $sensitive = [];
        foreach (new ReflectionMethod(OauthClient::class, $method)->getParameters() as $parameter) {
            if ($parameter->getAttributes(SensitiveParameter::class) === []) {
                continue;
            }

            $sensitive[] = $parameter->getName();
        }

        return $sensitive;
    }
}
