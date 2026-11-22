<?php

declare(strict_types=1);

namespace WaffleTests\Commons\Auth\Oauth;

use PHPUnit\Framework\Attributes\CoversClass;
use ReflectionMethod;
use SensitiveParameter;
use Waffle\Commons\Auth\Oauth\OauthClient;
use WaffleTests\Commons\Auth\AbstractTestCase;

/** M-security-04: the authorization code and the PKCE verifier never appear in a trace. */
#[CoversClass(OauthClient::class)]
final class OauthClientSensitiveParameterTest extends AbstractTestCase
{
    public function testTheCodeAndTheVerifierAreSensitive(): void
    {
        $sensitive = [];
        foreach (new ReflectionMethod(OauthClient::class, 'exchangeCode')->getParameters() as $parameter) {
            if ($parameter->getAttributes(SensitiveParameter::class) === []) {
                continue;
            }

            $sensitive[] = $parameter->getName();
        }

        self::assertSame(['code', 'codeVerifier'], $sensitive);
    }
}
